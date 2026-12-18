package bff

import "net/http"

// CookieConfig describes how the session cookie is emitted.
type CookieConfig struct {
	// Name is the cookie name when Secure is false (dev). When Secure is true
	// the __Host- prefix is required and applied automatically, so the wire
	// name becomes "__Host-" + Name.
	Name string
	// Secure sets the Secure attribute and enables the __Host- prefix. It must
	// be true in production.
	Secure bool
	// MaxAge in seconds for the cookie. Server-side idle/absolute expiry is the
	// real bound; this is only the browser-side hint.
	MaxAge int
	// Lax emits the cookie with SameSite=Lax instead of the default Strict, so
	// that a top-level navigation from another site (a link in a webmail)
	// arrives signed in. Cross-site unsafe requests still carry no cookie, and
	// the gateway still requires the CSRF token on them. Opt-in: false keeps
	// SameSite=Strict.
	Lax bool
}

// sameSite is the cookie's SameSite mode: Strict unless Lax is chosen.
func (c CookieConfig) sameSite() http.SameSite {
	if c.Lax {
		return http.SameSiteLaxMode
	}
	return http.SameSiteStrictMode
}

// CookieName returns the on-the-wire cookie name, applying the __Host- prefix
// when Secure. The __Host- prefix binds the cookie to the exact host, forbids
// Domain, and requires Secure + Path=/ — all of which we set.
func (c CookieConfig) CookieName() string {
	if c.Secure {
		return "__Host-" + c.Name
	}
	return c.Name
}

// SetSession writes the session cookie: HttpOnly, SameSite=Strict (Lax when
// chosen), Path=/, and Secure + __Host- in production.
func (c CookieConfig) SetSession(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     c.CookieName(),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   c.Secure,
		SameSite: c.sameSite(),
		MaxAge:   c.MaxAge,
	})
}

// ClearSession expires the session cookie.
func (c CookieConfig) ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     c.CookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   c.Secure,
		SameSite: c.sameSite(),
		MaxAge:   -1,
	})
}

// SessionID reads the opaque session id from the request cookie.
func (c CookieConfig) SessionID(r *http.Request) (string, bool) {
	ck, err := r.Cookie(c.CookieName())
	if err != nil || ck.Value == "" {
		return "", false
	}
	return ck.Value, true
}
