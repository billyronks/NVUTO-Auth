package bff

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRFC10017HostCookieAndCSRFInvariants(t *testing.T) {
	sess, err := NewHostCookie(CookieHostSession, strings.Repeat("s", 43), 900, true)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.HttpOnly || !sess.Secure || sess.Domain != "" || sess.Path != "/" || sess.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected BFF session cookie attributes: %+v", sess)
	}

	// Adversarial downgrades must fail closed.
	downgrades := []*http.Cookie{
		{Name: "stratoid_session", Value: "v", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode},
		{Name: CookieHostSession, Value: "v", Path: "/", Domain: "example.com", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode},
		{Name: CookieHostSession, Value: "v", Path: "/sub", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode},
		{Name: CookieHostSession, Value: "v", Path: "/", Secure: false, HttpOnly: true, SameSite: http.SameSiteLaxMode},
		{Name: CookieHostSession, Value: "v", Path: "/", Secure: true, HttpOnly: false, SameSite: http.SameSiteLaxMode},
		{Name: CookieHostSession, Value: "v", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode},
	}
	for i, bad := range downgrades {
		if err := ValidateHostCookie(bad, true); err == nil {
			t.Fatalf("downgrade case %d accepted: %+v", i, bad)
		}
	}

	csrfVal := strings.Repeat("c", 43)
	req := httptest.NewRequest(http.MethodPost, "/bff/logout", nil)
	if err := ValidateCSRFRequest(req); err == nil {
		t.Fatal("POST without CSRF cookie/header accepted")
	}
	req.AddCookie(&http.Cookie{Name: CookieCSRF, Value: csrfVal})
	req.Header.Set(HeaderCSRF, strings.Repeat("x", 43))
	if err := ValidateCSRFRequest(req); err == nil {
		t.Fatal("mismatched CSRF header accepted")
	}
	req.Header.Set(HeaderCSRF, csrfVal)
	if err := ValidateCSRFRequest(req); err != nil {
		t.Fatalf("valid double-submit CSRF rejected: %v", err)
	}
}
