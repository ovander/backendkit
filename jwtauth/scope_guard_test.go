package jwtauth_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sirupsen/logrus"

	"github.com/ovander/backendkit/apierror"
	"github.com/ovander/backendkit/ctxutil"
	"github.com/ovander/backendkit/jwtauth"
)

// guardRequest serves a token carrying extra claims through
// m.Handler → m.ScopeGuard(scopes...) → handler. When before is non-nil, it
// wraps the chain from the outside (it runs before Handler).
func guardRequest(t *testing.T, opts []jwtauth.Option, scopes []string, extra jwt.MapClaims, before func(http.Handler) http.Handler) scopeResult {
	t.Helper()
	key := generateTestKey(t)
	srv := jwksServer(t, "k1", key)
	defer srv.Close()

	claims := jwt.MapClaims{"sub": "app:7", "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	var res scopeResult
	m := jwtauth.New(srv.URL, "", testLogger(), opts...)
	h := m.Handler(m.ScopeGuard(scopes...)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res.reachedUp = true
		res.scopes = ctxutil.GetScopes(r.Context())
		w.WriteHeader(http.StatusOK)
	})))
	if before != nil {
		h = before(h)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+signToken(t, key, "k1", claims))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	res.code, res.header, res.body = w.Code, w.Header(), w.Body.String()
	return res
}

func TestScopeGuard(t *testing.T) {
	tests := []struct {
		name   string
		opts   []jwtauth.Option
		scopes []string
		extra  jwt.MapClaims
		code   int
	}{
		{"carries the scope", nil, []string{"swingdrift:worker"}, jwt.MapClaims{"scope": "api swingdrift:worker"}, http.StatusOK},
		{"carries it in scp", nil, []string{"swingdrift:worker"}, jwt.MapClaims{"scp": []string{"swingdrift:worker"}}, http.StatusOK},
		{"lacks it", nil, []string{"swingdrift:worker"}, jwt.MapClaims{"scope": "api"}, http.StatusForbidden},
		{"no scope claim", nil, []string{"swingdrift:worker"}, nil, http.StatusForbidden},
		{"prefix is not a match", nil, []string{"swingdrift:worker"}, jwt.MapClaims{"scope": "swingdrift:worker2 swingdrift"}, http.StatusForbidden},
		{"malformed scp", nil, []string{"swingdrift:worker"}, jwt.MapClaims{"scope": "swingdrift:worker", "scp": 1}, http.StatusForbidden},
		{"every listed scope", nil, []string{"a", "b", "a", " "}, jwt.MapClaims{"scope": "b", "scp": "a"}, http.StatusOK},
		{"one of two", nil, []string{"a", "b"}, jwt.MapClaims{"scope": "a"}, http.StatusForbidden},
		{"no scope given: fail closed", nil, nil, jwt.MapClaims{"scope": "a"}, http.StatusForbidden},
		{"only blanks given: fail closed", nil, []string{"", "  "}, jwt.MapClaims{"scope": "a"}, http.StatusForbidden},
		{"RequireScopes still applies", []jwtauth.Option{jwtauth.RequireScopes("api")}, []string{"a"}, jwt.MapClaims{"scope": "a"}, http.StatusForbidden},
		{"with RequireScopes, both met", []jwtauth.Option{jwtauth.RequireScopes("api")}, []string{"a"}, jwt.MapClaims{"scope": "api a"}, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := guardRequest(t, tt.opts, tt.scopes, tt.extra, nil)
			if res.code != tt.code {
				t.Fatalf("code = %d, want %d: %s", res.code, tt.code, res.body)
			}
			if tt.code == http.StatusForbidden {
				if res.reachedUp {
					t.Error("a rejected request reached the handler")
				}
				if h := res.header.Get("WWW-Authenticate"); !strings.HasPrefix(h, `Bearer error="insufficient_scope"`) {
					t.Errorf("WWW-Authenticate = %q", h)
				}
				var env struct {
					Error struct{ Code string } `json:"error"`
				}
				if err := json.Unmarshal([]byte(res.body), &env); err != nil || env.Error.Code != "forbidden" {
					t.Errorf("body = %s", res.body)
				}
			}
		})
	}
}

// The guard names its own scopes in WWW-Authenticate, not the RequireScopes set.
func TestScopeGuard_ChallengeNamesItsScopes(t *testing.T) {
	res := guardRequest(t, nil, []string{"reports:read", "reports:write"}, jwt.MapClaims{"scope": "reports:read"}, nil)
	if h := res.header.Get("WWW-Authenticate"); h != `Bearer error="insufficient_scope", scope="reports:read reports:write"` {
		t.Errorf("WWW-Authenticate = %q", h)
	}
}

// The guard trusts only the scopes of the token Handler validated: scopes
// another middleware put in the request context beforehand do not count.
func TestScopeGuard_IgnoresScopesSetBeforeHandler(t *testing.T) {
	forge := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(ctxutil.WithScopes(r.Context(), []string{"swingdrift:worker"})))
		})
	}
	res := guardRequest(t, nil, []string{"swingdrift:worker"}, nil, forge)
	if res.code != http.StatusForbidden || res.reachedUp {
		t.Fatalf("code = %d, reached = %v: a scope set in the context before Handler was accepted", res.code, res.reachedUp)
	}
}

// Without Handler in front, the guard has no validated token: 401, fail closed.
func TestScopeGuard_WithoutHandler(t *testing.T) {
	m := jwtauth.New("http://example/jwks.json", "", testLogger())
	reached := false
	h := m.ScopeGuard("a")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(ctxutil.WithScopes(r.Context(), []string{"a"}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || reached {
		t.Fatalf("code = %d, reached = %v", w.Code, reached)
	}
}

// One Middleware serves several route groups with different scope needs.
func TestScopeGuard_PerGroup(t *testing.T) {
	key := generateTestKey(t)
	srv := jwksServer(t, "k1", key)
	defer srv.Close()
	m := jwtauth.New(srv.URL, "", testLogger())
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	worker := m.Handler(m.ScopeGuard("svc:worker")(ok))
	reports := m.Handler(m.ScopeGuard("svc:reports")(ok))
	tok := signToken(t, key, "k1", jwt.MapClaims{"sub": "app:7", "scope": "svc:worker", "exp": time.Now().Add(time.Hour).Unix()})
	for name, tc := range map[string]struct {
		h    http.Handler
		code int
	}{"worker group": {worker, http.StatusOK}, "reports group": {reports, http.StatusForbidden}} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		tc.h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s: code = %d, want %d", name, w.Code, tc.code)
		}
	}
}

func TestScopeGuard_ProblemWriter(t *testing.T) {
	res := guardRequest(t, []jwtauth.Option{jwtauth.WithErrorWriter(apierror.ProblemWriter)}, []string{"a"}, jwt.MapClaims{"scope": "b"}, nil)
	if res.code != http.StatusForbidden || res.header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("code %d, content type %q", res.code, res.header.Get("Content-Type"))
	}
}

func TestScopeGuard_LogsWhenGivenNoScope(t *testing.T) {
	var buf bytes.Buffer
	l := logrus.New()
	l.SetOutput(&buf)
	m := jwtauth.New("http://example/jwks.json", "https://issuer.example", logrus.NewEntry(l), jwtauth.WithAudience("app"))

	_ = m.ScopeGuard("a")
	if buf.Len() != 0 {
		t.Errorf("expected no log with a valid scope, got: %s", buf.String())
	}
	_ = m.ScopeGuard(" ", "")
	if !strings.Contains(buf.String(), "every request is rejected") {
		t.Errorf("expected the fail-closed error, got: %s", buf.String())
	}
}

// A nil logger is accepted by New: no rejection path may panic, the guard's
// included.
func TestNilLogger_RejectionsDoNotPanic(t *testing.T) {
	key := generateTestKey(t)
	srv := jwksServer(t, "k1", key)
	defer srv.Close()
	m := jwtauth.New(srv.URL, "", nil)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	lacking := signToken(t, key, "k1", jwt.MapClaims{"sub": "app:7", "scope": "b", "exp": time.Now().Add(time.Hour).Unix()})
	for name, tc := range map[string]struct {
		h     http.Handler
		token string
		code  int
	}{
		"Handler, no token":          {m.Handler(ok), "", http.StatusUnauthorized},
		"guard without Handler":      {m.ScopeGuard("a")(ok), "", http.StatusUnauthorized},
		"guard, token lacking scope": {m.Handler(m.ScopeGuard("a")(ok)), lacking, http.StatusForbidden},
		"guard given no scope":       {m.Handler(m.ScopeGuard()(ok)), lacking, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("panicked with a nil logger: %v", p)
				}
			}()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			tc.h.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Errorf("code = %d, want %d", w.Code, tc.code)
			}
		})
	}
}

// A guard trusts only its own Middleware's Handler: a token another Middleware
// validated (another issuer or audience) does not pass it, even with the scope.
func TestScopeGuard_OtherMiddlewaresTokenDoesNotCount(t *testing.T) {
	key := generateTestKey(t)
	srv := jwksServer(t, "k1", key)
	defer srv.Close()
	authA := jwtauth.New(srv.URL, "", testLogger(), jwtauth.WithAudience("app-a"))
	authB := jwtauth.New(srv.URL, "", testLogger(), jwtauth.WithAudience("app-b"))
	reached := false
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true; w.WriteHeader(http.StatusOK) })
	tok := signToken(t, key, "k1", jwt.MapClaims{"sub": "app:7", "aud": "app-a", "scope": "reports:read", "exp": time.Now().Add(time.Hour).Unix()})

	for name, tc := range map[string]struct {
		h    http.Handler
		code int
	}{
		"own Handler":          {authA.Handler(authA.ScopeGuard("reports:read")(ok)), http.StatusOK},
		"another Middleware's": {authA.Handler(authB.ScopeGuard("reports:read")(ok)), http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			reached = false
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			tc.h.ServeHTTP(w, r)
			if w.Code != tc.code || reached != (tc.code == http.StatusOK) {
				t.Errorf("code = %d (want %d), reached = %v", w.Code, tc.code, reached)
			}
		})
	}
}

// A configured scope that cannot be a scope-token (RFC 6749 §3.3: no space, no
// quote or backslash, no control character) can never match: the requirement
// still rejects every token, and an error says why, for RequireScopes and
// ScopeGuard alike.
func TestScopes_InvalidConfiguredScopeIsLogged(t *testing.T) {
	var buf bytes.Buffer
	l := logrus.New()
	l.SetOutput(&buf)
	entry := logrus.NewEntry(l)

	m := jwtauth.New("http://example/jwks.json", "https://issuer.example", entry, jwtauth.WithAudience("app"), jwtauth.RequireScopes("my-api:read"))
	_ = m.ScopeGuard("reports:read", "a")
	if buf.Len() != 0 {
		t.Fatalf("expected no log with valid scopes, got: %s", buf.String())
	}

	_ = jwtauth.New("http://example/jwks.json", "https://issuer.example", entry, jwtauth.WithAudience("app"), jwtauth.RequireScopes("my-api read"))
	if !strings.Contains(buf.String(), "my-api read") || !strings.Contains(buf.String(), "every token is rejected") {
		t.Errorf("RequireScopes: expected an error naming the invalid scope, got: %s", buf.String())
	}
	buf.Reset()
	_ = m.ScopeGuard("ok", `bad"quote`)
	if out := buf.String(); !strings.Contains(out, "not valid scope-tokens") || !strings.Contains(out, "bad") || !strings.Contains(out, "every request is rejected") {
		t.Errorf("ScopeGuard: expected an error naming the invalid scope, got: %s", buf.String())
	}
}

// An invalid configured scope keeps rejecting: a token cannot satisfy it.
func TestScopeGuard_InvalidScopeStillRejects(t *testing.T) {
	res := guardRequest(t, nil, []string{"my-api read"}, jwt.MapClaims{"scope": "my-api read"}, nil)
	if res.code != http.StatusForbidden || res.reachedUp {
		t.Fatalf("code = %d, reached = %v", res.code, res.reachedUp)
	}
}
