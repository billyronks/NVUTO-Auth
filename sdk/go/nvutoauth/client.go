package nvutoauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type APIError struct {
	Status int
	Code   string
}

func (e APIError) Error() string { return e.Code }
func (e APIError) IsUnavailable() bool {
	return e.Status == http.StatusServiceUnavailable || e.Status == http.StatusTooManyRequests
}

type Client struct {
	baseURL    string
	httpClient *http.Client
}

func NewClient(baseURL string, httpClient *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return nil, errors.New("baseURL must be a trusted HTTPS origin (or loopback HTTP)")
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	if httpClient != nil {
		cp := *httpClient
		hc = &cp
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), httpClient: hc}, nil
}

func (c *Client) DoJSON(ctx context.Context, method, path, bearer string, reqBody, outData any) error {
	var bodyReader io.Reader
	if method != http.MethodGet && reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return APIError{Status: http.StatusServiceUnavailable, Code: "service_unavailable"}
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return APIError{Status: http.StatusServiceUnavailable, Code: "service_unavailable"}
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return APIError{Status: http.StatusServiceUnavailable, Code: "unexpected_redirect"}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64*1024+1))
	if err != nil || len(raw) > 64*1024 {
		return APIError{Status: http.StatusServiceUnavailable, Code: "invalid_upstream_response"}
	}
	if res.StatusCode != http.StatusOK {
		var errEnv struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &errEnv)
		if errEnv.Error == "" {
			errEnv.Error = "service_unavailable"
		}
		return APIError{Status: res.StatusCode, Code: errEnv.Error}
	}
	if outData == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Data) == 0 {
		return APIError{Status: http.StatusServiceUnavailable, Code: "invalid_upstream_response"}
	}
	return json.Unmarshal(env.Data, outData)
}

// ValidateOIDCAuthRequest enforces RFC 9700 / OIDC Core 1.0: PKCE S256 mandatory, state+nonce required, Implicit/ROPC forbidden.
func ValidateOIDCAuthRequest(responseType, grantType, codeChallengeMethod, codeVerifier, expectedChallenge, state, returnedState, nonce, tokenNonce string) error {
	if responseType == "token" || responseType == "id_token token" || grantType == "password" {
		return errors.New("RFC 9700 violation: Implicit and ROPC flows are permanently forbidden")
	}
	if codeChallengeMethod != "S256" {
		return errors.New("RFC 9700 violation: PKCE S256 is mandatory")
	}
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return errors.New("PKCE code_verifier must be 43..128 characters")
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) != 1 {
		return errors.New("PKCE S256 code_challenge mismatch")
	}
	if len(state) < 16 || subtle.ConstantTimeCompare([]byte(state), []byte(returnedState)) != 1 {
		return errors.New("OIDC state mismatch")
	}
	if len(nonce) < 16 || subtle.ConstantTimeCompare([]byte(nonce), []byte(tokenNonce)) != 1 {
		return errors.New("OIDC nonce mismatch")
	}
	return nil
}

type JWKSCache struct {
	mu   sync.RWMutex
	keys map[string]string
}

func NewJWKSCache(initial map[string]string) *JWKSCache {
	cp := make(map[string]string, len(initial))
	for k, v := range initial {
		cp[k] = v
	}
	return &JWKSCache{keys: cp}
}

func (c *JWKSCache) ResolveKey(kid string, refreshFn func() (map[string]string, error)) (string, error) {
	if kid == "" {
		return "", errors.New("missing JWT kid")
	}
	c.mu.RLock()
	pub, ok := c.keys[kid]
	c.mu.RUnlock()
	if ok {
		return pub, nil
	}
	if refreshFn == nil {
		return "", errors.New("unknown kid")
	}
	fresh, err := refreshFn()
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.keys = fresh
	pub, ok = c.keys[kid]
	c.mu.Unlock()
	if !ok {
		return "", errors.New("unknown kid after JWKS rollover refresh")
	}
	return pub, nil
}
