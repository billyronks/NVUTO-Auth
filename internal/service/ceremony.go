package service

import (
	"errors"
	"strings"
	"sync"
	"time"
)

const passkeyCeremonyTTL = 5 * time.Minute

type PasskeyChallenge struct {
	Challenge string
	UserID    string
	TenantID  string
	Origin    string
	RPID      string
	ExpiresAt time.Time
	Consumed  bool
}

type PasskeyCeremonyStore struct {
	mu         sync.Mutex
	challenges map[string]*PasskeyChallenge
	signCounts map[string]uint32
}

func NewPasskeyCeremonyStore() *PasskeyCeremonyStore {
	return &PasskeyCeremonyStore{
		challenges: make(map[string]*PasskeyChallenge),
		signCounts: make(map[string]uint32),
	}
}

func (s *PasskeyCeremonyStore) Begin(userID, tenantID, expectedOrigin, rpID string, now time.Time) (PasskeyChallenge, error) {
	if userID == "" || tenantID == "" || !strings.HasPrefix(expectedOrigin, "https://") || rpID == "" {
		return PasskeyChallenge{}, errors.New("ceremony requires user, tenant, HTTPS origin, and RPID")
	}
	raw := randomToken()
	ch := &PasskeyChallenge{
		Challenge: raw,
		UserID:    userID,
		TenantID:  tenantID,
		Origin:    strings.TrimRight(expectedOrigin, "/"),
		RPID:      strings.ToLower(rpID),
		ExpiresAt: now.Add(passkeyCeremonyTTL),
	}
	s.mu.Lock()
	s.challenges[digest(raw)] = ch
	s.mu.Unlock()
	return *ch, nil
}

func (s *PasskeyCeremonyStore) CompleteAssertion(rawChallenge, userID, tenantID, clientOrigin, rpID, credentialID string, signCount uint32, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ch, ok := s.challenges[digest(rawChallenge)]
	if !ok || ch.Consumed {
		return denied
	}
	// Single-use consumption regardless of subsequent verification failure prevents oracle replay.
	ch.Consumed = true
	delete(s.challenges, digest(rawChallenge))

	if now.After(ch.ExpiresAt) {
		return denied
	}
	if !constantTimeEqualDigest(digest(ch.UserID), digest(userID)) || !constantTimeEqualDigest(digest(ch.TenantID), digest(tenantID)) {
		return denied
	}
	if strings.TrimRight(clientOrigin, "/") != ch.Origin || strings.ToLower(rpID) != ch.RPID {
		return forbidden
	}
	prev, seen := s.signCounts[credentialID]
	if seen && (signCount == 0 || signCount <= prev) {
		return errors.New("authenticator signCount clone or rollback detected")
	}
	s.signCounts[credentialID] = signCount
	return nil
}

