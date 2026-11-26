package bff

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

const (
	CookieHostLogin   = "__Host-stratoid_login"
	CookieHostSession = "__Host-stratoid_session"
	CookieCSRF        = "__Host-stratoid_csrf"
	HeaderCSRF        = "X-StratoID-CSRF"
)

func NewHostCookie(name, value string, maxAgeSeconds int, httpOnly bool) (*http.Cookie, error) {
	if !strings.HasPrefix(name, "__Host-") {
		return nil, errors.New("RFC 10017 BFF cookies require __Host- prefix")
	}
	if value == "" || maxAgeSeconds <= 0 {
		return nil, errors.New("non-empty cookie value and positive MaxAge required")
	}
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   "",
		MaxAge:   maxAgeSeconds,
		Secure:   true,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteLaxMode,
	}
	if err := ValidateHostCookie(c, httpOnly); err != nil {
		return nil, err
	}
	return c, nil
}

func ValidateHostCookie(c *http.Cookie, requireHTTPOnly bool) error {
	if c == nil || !strings.HasPrefix(c.Name, "__Host-") {
		return errors.New("missing __Host- cookie prefix")
	}
	if !c.Secure || c.Domain != "" || c.Path != "/" {
		return errors.New("__Host- cookie requires Secure=true, Domain='', Path='/'")
	}
	if requireHTTPOnly && !c.HttpOnly {
		return errors.New("session/login BFF cookie requires HttpOnly=true")
	}
	if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
		return errors.New("BFF cookie requires SameSite=Lax or SameSite=Strict")
	}
	return nil
}

func ValidateCSRFRequest(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	csrfCookie, err := r.Cookie(CookieCSRF)
	if err != nil || len(csrfCookie.Value) < 32 {
		return errors.New("missing or undersized CSRF cookie")
	}
	header := r.Header.Get(HeaderCSRF)
	if len(header) != len(csrfCookie.Value) || subtle.ConstantTimeCompare([]byte(header), []byte(csrfCookie.Value)) != 1 {
		return errors.New("CSRF token mismatch")
	}
	return nil
}
