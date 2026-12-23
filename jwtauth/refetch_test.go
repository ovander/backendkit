package jwtauth_test

// Tests for the JWKS-refetch DoS guard (audit H-1): single-flight coalescing,
// a refetch cooldown, and a negative cache for unknown kids — plus the
// exp-required check (audit M-2).

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ovander/backendkit/jwtauth"
)

// jwksBody encodes the given kid→key pairs as a JWKS document.
func jwksBody(t *testing.T, entries map[string]*rsa.PrivateKey) []byte {
	t.Helper()
	keys := make([]map[string]string, 0, len(entries))
	for kid, key := range entries {
		pub := &key.PublicKey
		keys = append(keys, map[string]string{
			"kty": "RSA",
			"use": "sig",
			"kid": kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	b, err := json.Marshal(map[string]interface{}{"keys": keys})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return b
}

// countingJWKS is an httptest JWKS server that counts fetches and lets the test
// swap the served key set (to simulate key rotation) and add a response delay
// (to widen the single-flight window).
type countingJWKS struct {
	mu      sync.Mutex
	body    []byte
	fetches int64
	delay   time.Duration
	srv     *httptest.Server
}

func newCountingJWKS(t *testing.T, delay time.Duration, entries map[string]*rsa.PrivateKey) *countingJWKS {
	t.Helper()
	c := &countingJWKS{delay: delay, body: jwksBody(t, entries)}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&c.fetches, 1)
		if c.delay > 0 {
			time.Sleep(c.delay)
		}
		c.mu.Lock()
		body := c.body
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *countingJWKS) setKeys(t *testing.T, entries map[string]*rsa.PrivateKey) {
	b := jwksBody(t, entries)
	c.mu.Lock()
	c.body = b
	c.mu.Unlock()
}

func (c *countingJWKS) count() int64 { return atomic.LoadInt64(&c.fetches) }

// driveToken drives a single signed token through m and returns the status code.
func driveToken(m *jwtauth.Middleware, token string) int {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	m.Handler(okHandler()).ServeHTTP(w, r)
	return w.Code
}

func validClaims(sub string) jwtauth.SocrateClaims {
	return jwtauth.SocrateClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
}

// (a) Many concurrent requests bearing an unknown kid must coalesce into exactly
// one outbound JWKS fetch (single-flight).
func TestJWKSRefetch_SingleFlight_ConcurrentUnknownKid_OneFetch(t *testing.T) {
	key := generateTestKey(t)
	// A 50ms server delay widens the in-flight window so all goroutines join the
	// same flight rather than racing sequential ones.
	js := newCountingJWKS(t, 50*time.Millisecond, map[string]*rsa.PrivateKey{"k1": key})

	m := jwtauth.New(js.srv.URL, "", testLogger())

	const n = 32
	unknown := signToken(t, key, "unknown-kid", validClaims("42"))

	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-release
			if code := driveToken(m, unknown); code != http.StatusUnauthorized {
				t.Errorf("unknown-kid token: expected 401, got %d", code)
			}
		}()
	}
	close(release)
	wg.Wait()

	if got := js.count(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch for %d concurrent unknown-kid requests, got %d", n, got)
	}
}

// (b) Rapid successive unknown-kid requests within the cooldown window must not
// trigger any further network fetch — even for kids never seen before (so this
// exercises the cooldown, not just the negative cache).
func TestJWKSRefetch_CooldownSuppressesRefetch(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, 0, map[string]*rsa.PrivateKey{"k1": key})

	// Default 15s cooldown; the whole test runs well within it.
	m := jwtauth.New(js.srv.URL, "", testLogger())

	// A valid token performs the one legitimate fetch and arms the cooldown.
	if code := driveToken(m, signToken(t, key, "k1", validClaims("42"))); code != http.StatusOK {
		t.Fatalf("valid token: expected 200, got %d", code)
	}
	if got := js.count(); got != 1 {
		t.Fatalf("expected 1 fetch after first valid token, got %d", got)
	}

	// Distinct, never-before-seen unknown kids: none are negative-cached, so only
	// the cooldown can be what suppresses the fetch.
	for i := 0; i < 8; i++ {
		tok := signToken(t, key, "cooldown-miss-"+string(rune('a'+i)), validClaims("42"))
		if code := driveToken(m, tok); code != http.StatusUnauthorized {
			t.Errorf("unknown-kid token: expected 401, got %d", code)
		}
	}
	if got := js.count(); got != 1 {
		t.Fatalf("expected no additional fetch within cooldown, got %d fetches", got)
	}
}

// (c) After the cooldown elapses, the first miss triggers exactly one refetch, so
// a genuinely-rotated (new) kid resolves and the token validates.
func TestJWKSRefetch_RotatedKidResolvesAfterCooldown(t *testing.T) {
	k1 := generateTestKey(t)
	k2 := generateTestKey(t)

	js := newCountingJWKS(t, 0, map[string]*rsa.PrivateKey{"k1": k1})

	// Short cooldown so the test doesn't have to wait 15s.
	m := jwtauth.New(js.srv.URL, "", testLogger(),
		jwtauth.WithMinRefetchInterval(20*time.Millisecond),
		jwtauth.WithNegativeCacheTTL(20*time.Millisecond),
	)

	// Prime with the original key.
	if code := driveToken(m, signToken(t, k1, "k1", validClaims("42"))); code != http.StatusOK {
		t.Fatalf("initial token: expected 200, got %d", code)
	}
	if got := js.count(); got != 1 {
		t.Fatalf("expected 1 fetch after priming, got %d", got)
	}

	// Rotate: the IdP now publishes a new signing key k2.
	js.setKeys(t, map[string]*rsa.PrivateKey{"k1": k1, "k2": k2})

	// Wait past the cooldown so the next miss is allowed to refetch.
	time.Sleep(80 * time.Millisecond)

	if code := driveToken(m, signToken(t, k2, "k2", validClaims("99"))); code != http.StatusOK {
		t.Fatalf("rotated-kid token: expected 200, got %d", code)
	}
	if got := js.count(); got != 2 {
		t.Fatalf("expected exactly one additional fetch for the rotated kid, got %d total", got)
	}
}

// (M-2) A validly-signed token with no exp claim must be rejected now that
// expiration is required.
func TestHandler_TokenWithoutExp_Rejected(t *testing.T) {
	key := generateTestKey(t)
	srv := jwksServer(t, "k1", key)
	defer srv.Close()

	m := jwtauth.New(srv.URL, "", testLogger())

	// No ExpiresAt set.
	noExp := jwtauth.SocrateClaims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: "42"},
	}
	if code := driveToken(m, signToken(t, key, "k1", noExp)); code != http.StatusUnauthorized {
		t.Fatalf("token without exp: expected 401, got %d", code)
	}

	// Control: an otherwise-identical token WITH exp is accepted.
	if code := driveToken(m, signToken(t, key, "k1", validClaims("42"))); code != http.StatusOK {
		t.Fatalf("token with exp: expected 200, got %d", code)
	}
}

// (d) A cold middleware: calls that arrive while the first JWKS fetch is still
// in flight wait for it instead of failing, and the burst still costs exactly
// one fetch (GPWA#2001: the first page after a restart answered 401 11 times
// out of 12).
func TestJWKSRefetch_ColdBurstWaitsForTheFirstFetch(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, 200*time.Millisecond, map[string]*rsa.PrivateKey{"k1": key})
	m := jwtauth.New(js.srv.URL, "", testLogger())
	tok := signToken(t, key, "k1", validClaims("42"))

	const n = 12
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = driveToken(m, tok)
		}(i)
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()

	for i, c := range codes {
		if c != http.StatusOK {
			t.Errorf("call %d on a cold middleware: got %d, want 200 (it should wait for the first fetch)", i, c)
		}
	}
	if got := js.count(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch for the burst, got %d", got)
	}
}

// (e) Waiting for the fetch in flight must not open a way around the cooldown:
// unknown kids that arrive during a cold middleware's first fetch wait for it,
// are still rejected, and cause no fetch of their own.
func TestJWKSRefetch_UnknownKidDuringFirstFetchAddsNoFetch(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, 200*time.Millisecond, map[string]*rsa.PrivateKey{"k1": key})
	m := jwtauth.New(js.srv.URL, "", testLogger())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if code := driveToken(m, signToken(t, key, "k1", validClaims("42"))); code != http.StatusOK {
			t.Errorf("valid token on a cold middleware: got %d, want 200", code)
		}
	}()
	waitForFetches(t, js, 1) // the valid token's fetch is in flight, so the unknown kids below only wait
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok := signToken(t, key, "in-flight-miss-"+string(rune('a'+i)), validClaims("42"))
			if code := driveToken(m, tok); code != http.StatusUnauthorized {
				t.Errorf("unknown kid during the first fetch: got %d, want 401", code)
			}
		}(i)
	}
	wg.Wait()

	if got := js.count(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch, got %d", got)
	}
}

// waitForFetches blocks until the JWKS server has received n requests, so a
// test knows the first fetch is in flight without relying on a sleep.
func waitForFetches(t *testing.T, js *countingJWKS, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for js.count() < n {
		if time.Now().After(deadline) {
			t.Fatalf("JWKS server saw %d fetches, waited for %d", js.count(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// (f) A request waiting for the fetch in flight stops waiting when its own
// context ends (the client went away), instead of holding on until the fetch
// returns.
func TestJWKSRefetch_WaiterStopsWhenItsRequestEnds(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, time.Second, map[string]*rsa.PrivateKey{"k1": key})
	m := jwtauth.New(js.srv.URL, "", testLogger())
	tok := signToken(t, key, "k1", validClaims("42"))

	first := make(chan int)
	go func() { first <- driveToken(m, tok) }() // starts the first fetch
	waitForFetches(t, js, 1)
	defer func() {
		if c := <-first; c != http.StatusOK {
			t.Errorf("the request that started the fetch: got %d, want 200", c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	start := time.Now()
	m.Handler(okHandler()).ServeHTTP(w, r)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("a cancelled request waited %v for the fetch in flight; it should stop with its context", took)
	}
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a request that gave up waiting: got %d, want 401", w.Code)
	}
}

// (g) Only a cold middleware waits. Once keys are loaded, an unknown kid that
// arrives while a later refetch is in flight is rejected at once, as before:
// random-kid tokens cannot pile up behind a slow JWKS fetch.
func TestJWKSRefetch_WarmMiddlewareDoesNotWaitForARefetch(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, 300*time.Millisecond, map[string]*rsa.PrivateKey{"k1": key})
	m := jwtauth.New(js.srv.URL, "", testLogger(), jwtauth.WithMinRefetchInterval(20*time.Millisecond))

	if code := driveToken(m, signToken(t, key, "k1", validClaims("42"))); code != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", code)
	}
	time.Sleep(40 * time.Millisecond) // past the cooldown: the next miss refetches

	done := make(chan int)
	go func() { done <- driveToken(m, signToken(t, key, "rotated-a", validClaims("42"))) }()
	waitForFetches(t, js, 2) // that refetch is in flight

	start := time.Now()
	code := driveToken(m, signToken(t, key, "rotated-b", validClaims("42")))
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Errorf("a warm middleware made an unknown kid wait %v for a refetch; it should be rejected at once", took)
	}
	if code != http.StatusUnauthorized {
		t.Errorf("unknown kid on a warm middleware: got %d, want 401", code)
	}
	if c := <-done; c != http.StatusUnauthorized {
		t.Errorf("the refetching unknown kid: got %d, want 401", c)
	}
}

// (h) The same holds for a request that joins the fetch through single-flight
// rather than through the cooldown wait: with a cooldown too short to matter,
// every miss joins the fetch in flight, and a cancelled one must still stop.
func TestJWKSRefetch_SingleFlightJoinerStopsWhenItsRequestEnds(t *testing.T) {
	key := generateTestKey(t)
	js := newCountingJWKS(t, time.Second, map[string]*rsa.PrivateKey{"k1": key})
	m := jwtauth.New(js.srv.URL, "", testLogger(), jwtauth.WithMinRefetchInterval(time.Nanosecond))
	tok := signToken(t, key, "k1", validClaims("42"))

	first := make(chan int)
	go func() { first <- driveToken(m, tok) }() // starts the first fetch
	waitForFetches(t, js, 1)
	defer func() {
		if c := <-first; c != http.StatusOK {
			t.Errorf("the request that started the fetch: got %d, want 200", c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	start := time.Now()
	m.Handler(okHandler()).ServeHTTP(w, r)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("a cancelled request waited %v inside single-flight; it should stop with its context", took)
	}
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a request that gave up waiting: got %d, want 401", w.Code)
	}
	if got := js.count(); got != 1 {
		t.Fatalf("expected the joiner to add no fetch, got %d fetches", got)
	}
}
