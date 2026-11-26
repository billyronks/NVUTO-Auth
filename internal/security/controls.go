package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
)

var (
	ErrUnsignedOrWeakJWT = errors.New("unsigned or alg=none JWT header rejected")
	ErrUnknownSigningKID = errors.New("unknown JWK kid")
)

type JWKKeyRing struct {
	mu        sync.RWMutex
	activeKID string
	privKeys  map[string]ed25519.PrivateKey
	pubKeys   map[string]ed25519.PublicKey
}

func NewJWKKeyRing(initialKID string) (*JWKKeyRing, error) {
	if initialKID == "" {
		return nil, errors.New("initial kid required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &JWKKeyRing{
		activeKID: initialKID,
		privKeys:  map[string]ed25519.PrivateKey{initialKID: priv},
		pubKeys:   map[string]ed25519.PublicKey{initialKID: pub},
	}, nil
}

func (kr *JWKKeyRing) RotateActiveKey(nextKID string) error {
	if nextKID == "" {
		return errors.New("next kid required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	kr.mu.Lock()
	defer kr.mu.Unlock()
	if _, exists := kr.pubKeys[nextKID]; exists {
		return errors.New("duplicate kid")
	}
	kr.privKeys[nextKID] = priv
	kr.pubKeys[nextKID] = pub
	kr.activeKID = nextKID
	return nil
}

func (kr *JWKKeyRing) SignPayload(claims map[string]any) (string, error) {
	kr.mu.RLock()
	kid := kr.activeKID
	priv := kr.privKeys[kid]
	kr.mu.RUnlock()

	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	pld, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pld)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (kr *JWKKeyRing) VerifyToken(compact string) (map[string]any, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[2] == "" {
		return nil, ErrUnsignedOrWeakJWT
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrUnsignedOrWeakJWT
	}
	var hdr map[string]string
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, ErrUnsignedOrWeakJWT
	}
	if hdr["alg"] != "EdDSA" || strings.EqualFold(hdr["alg"], "none") {
		return nil, ErrUnsignedOrWeakJWT
	}
	kid := hdr["kid"]
	kr.mu.RLock()
	pub, ok := kr.pubKeys[kid]
	kr.mu.RUnlock()
	if !ok {
		return nil, ErrUnknownSigningKID
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid signature encoding")
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("invalid signature")
	}
	pldRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(pldRaw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func RateLimitBuckets(clientIP, tenantSlug, email string) (ipBucket, accountBucket, tenantBucket string) {
	h := func(prefix, raw string) string {
		s := sha256.Sum256([]byte(prefix + "|" + strings.ToLower(strings.TrimSpace(raw))))
		return prefix + ":" + hex.EncodeToString(s[:])
	}
	return h("ip", clientIP), h("acct", tenantSlug+"\x00"+email), h("tenant", tenantSlug)
}

var (
	emailPattern  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	bearerPattern = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9_\-\.=]+`)
	kvSecretPat   = regexp.MustCompile(`(?i)(password|new_password|mfa_secret|secret|refresh_token|access_token|recovery_code|proof|otpauth://[^\s"']+)(["'\s:=]+)([^\s"',}]+)`)
)

func ScrubLogLine(line string) string {
	out := bearerPattern.ReplaceAllString(line, "Bearer [REDACTED]")
	out = kvSecretPat.ReplaceAllString(out, "${1}${2}[REDACTED]")
	out = emailPattern.ReplaceAllString(out, "[REDACTED_EMAIL]")
	if strings.Contains(strings.ToLower(out), "otpauth://") {
		out = regexp.MustCompile(`(?i)otpauth://\S+`).ReplaceAllString(out, "[REDACTED_OTPAUTH]")
	}
	return out
}
