package privacy

import (
	"encoding/json"
	"errors"
	"strings"
)

var (
	ErrStepUpRequiredForDSAR = errors.New("valid step-up proof required for DSAR export or erasure")
	ErrCrossRegionCrossover  = errors.New("sovereign residency violation: cross-region PII transfer denied")
	ErrSubjectTombstoned     = errors.New("subject_id is permanently tombstoned and cannot be recycled")
)

var allowedRegions = map[string]bool{"EU": true, "NG": true, "US": true}

type PrincipalRecord struct {
	SubjectID       string
	TenantID        string
	ResidencyRegion string
	Email           string
	Name            string
	MFASecret       string
	RecoveryCount   int
	Erased          bool
	LegalHoldTicket string
}

type Store struct {
	records    map[string]*PrincipalRecord
	tombstones map[string]bool
}

func NewStore() *Store {
	return &Store{
		records:    make(map[string]*PrincipalRecord),
		tombstones: make(map[string]bool),
	}
}

func (s *Store) Put(rec PrincipalRecord) error {
	if rec.SubjectID == "" || rec.TenantID == "" || !allowedRegions[rec.ResidencyRegion] {
		return errors.New("subject_id, tenant_id, and sovereign residency_region (EU/NG/US) required")
	}
	if s.tombstones[rec.SubjectID] {
		return ErrSubjectTombstoned
	}
	cp := rec
	s.records[rec.SubjectID] = &cp
	return nil
}

func (s *Store) ExportDSAR(subjectID, tenantID string, stepUpVerified bool) ([]byte, error) {
	if !stepUpVerified {
		return nil, ErrStepUpRequiredForDSAR
	}
	rec, ok := s.records[subjectID]
	if !ok || rec.TenantID != tenantID || rec.Erased {
		return nil, errors.New("principal not found in tenant")
	}
	portable := map[string]any{
		"subject_id":       rec.SubjectID,
		"tenant_id":        rec.TenantID,
		"residency_region": rec.ResidencyRegion,
		"email":            rec.Email,
		"name":             rec.Name,
		"mfa_enrolled":     rec.MFASecret != "",
	}
	return json.Marshal(portable)
}

func (s *Store) ErasePrincipal(subjectID, tenantID string, stepUpVerified bool) error {
	if !stepUpVerified {
		return ErrStepUpRequiredForDSAR
	}
	rec, ok := s.records[subjectID]
	if !ok || rec.TenantID != tenantID {
		return errors.New("principal not found in tenant")
	}
	// Cryptographic/PII wipe while preserving non-recyclable subject_id tombstone.
	rec.Email = "erased+" + rec.SubjectID + "@tombstone.invalid"
	rec.Name = ""
	rec.MFASecret = ""
	rec.RecoveryCount = 0
	rec.Erased = true
	s.tombstones[subjectID] = true
	return nil
}

func ValidateResidencyTransfer(tenantRegion, targetStorageRegion string) error {
	tr := strings.ToUpper(strings.TrimSpace(tenantRegion))
	sr := strings.ToUpper(strings.TrimSpace(targetStorageRegion))
	if !allowedRegions[tr] || tr != sr {
		return ErrCrossRegionCrossover
	}
	return nil
}

func ShouldRetainAuditUnderLegalHold(legalHoldTicket string) bool {
	return strings.TrimSpace(legalHoldTicket) != ""
}
