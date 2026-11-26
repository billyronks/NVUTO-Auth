// This is a backend integration example. Apply your own resource authorization.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func newResourceHandler(base, expectedTenant string, client *http.Client) (http.Handler, error) {
	u, e := url.Parse(base)
	if e != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return nil, errors.New("AUTH_URL must be the trusted HTTPS auth origin")
	}
	if expectedTenant == "" {
		return nil, errors.New("EXPECTED_TENANT_ID is required")
	}
	safeClient := *client
	safeClient.CheckRedirect = func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	trimmedBase := strings.TrimRight(base, "/")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		if !strings.HasPrefix(token, "Bearer ") || len(strings.TrimPrefix(token, "Bearer ")) == 0 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		request, e := http.NewRequestWithContext(r.Context(), http.MethodGet, trimmedBase+"/api/v1/auth/me", nil)
		if e != nil {
			http.Error(w, "Unavailable", http.StatusServiceUnavailable)
			return
		}
		request.Header.Set("Authorization", token)
		response, e := safeClient.Do(request)
		if e != nil {
			http.Error(w, "Unavailable", http.StatusServiceUnavailable)
			return
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if response.StatusCode != http.StatusOK {
			http.Error(w, "Unavailable", http.StatusServiceUnavailable)
			return
		}
		var envelope struct{ Data map[string]any }
		if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&envelope) != nil || envelope.Data["id"] == nil {
			http.Error(w, "Unavailable", http.StatusServiceUnavailable)
			return
		}
		if envelope.Data["tenant_id"] != expectedTenant {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": envelope.Data["id"], "message": "Apply product-specific resource authorization here."})
	}), nil
}

func main() {
	client := &http.Client{Timeout: 5 * time.Second}
	handler, err := newResourceHandler(os.Getenv("AUTH_URL"), os.Getenv("EXPECTED_TENANT_ID"), client)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: "127.0.0.1:8090", Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(server.ListenAndServe())
}
