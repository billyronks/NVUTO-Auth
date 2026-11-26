package domain

import (
	"errors"
	"net/mail"
	"strings"

	"github.com/google/uuid"
)

var (
	ErrInvalidTenantID       = errors.New("invalid tenant_id UUID")
	ErrInvalidTenantSlug     = errors.New("invalid tenant slug")
	ErrInvalidSubjectID      = errors.New("invalid subject_id UUID")
	ErrInvalidSessionFamily  = errors.New("invalid session_family_id UUID")
	ErrInvalidEmail          = errors.New("invalid normalized email")
	ErrCrossTenantViolation  = errors.New("cross-tenant boundary violation")
	ErrSubjectIDRecycled     = errors.New("immutable subject_id cannot be recycled")
	ErrStepUpSessionMismatch = errors.New("step-up grant bound to a different session or version")
)

type TenantID struct{ value string }
type TenantSlug struct{ value string }
type SubjectID struct{ value string }
type SessionFamilyID struct{ value string }
type NormalizedEmail struct{ value string }

func ParseTenantID(raw string) (TenantID, error) {
	u, err := uuid.Parse(raw)
	if err != nil || u == uuid.Nil {
		return TenantID{}, ErrInvalidTenantID
	}
	return TenantID{value: u.String()}, nil
}

func (id TenantID) String() string        { return id.value }
func (id TenantID) IsZero() bool          { return id.value == "" }
func (id TenantID) Equal(o TenantID) bool { return id.value != "" && id.value == o.value }

func ParseTenantSlug(raw string) (TenantSlug, error) {
	if len(raw) < 2 || len(raw) > 63 {
		return TenantSlug{}, ErrInvalidTenantSlug
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !ok {
			return TenantSlug{}, ErrInvalidTenantSlug
		}
		if !ok && c != '-' {
			return TenantSlug{}, ErrInvalidTenantSlug
		}
	}
	return TenantSlug{value: raw}, nil
}

func (s TenantSlug) String() string { return s.value }

func ParseSubjectID(raw string) (SubjectID, error) {
	u, err := uuid.Parse(raw)
	if err != nil || u == uuid.Nil || (u.Version() != 4 && u.Version() != 7) {
		return SubjectID{}, ErrInvalidSubjectID
	}
	return SubjectID{value: u.String()}, nil
}

func (id SubjectID) String() string         { return id.value }
func (id SubjectID) IsZero() bool           { return id.value == "" }
func (id SubjectID) Equal(o SubjectID) bool { return id.value != "" && id.value == o.value }

func ParseSessionFamilyID(raw string) (SessionFamilyID, error) {
	u, err := uuid.Parse(raw)
	if err != nil || u == uuid.Nil {
		return SessionFamilyID{}, ErrInvalidSessionFamily
	}
	return SessionFamilyID{value: u.String()}, nil
}

func (id SessionFamilyID) String() string               { return id.value }
func (id SessionFamilyID) Equal(o SessionFamilyID) bool { return id.value != "" && id.value == o.value }

func ParseNormalizedEmail(raw string) (NormalizedEmail, error) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" || len(normalized) > 254 || strings.ContainsRune(normalized, 0) {
		return NormalizedEmail{}, ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(normalized)
	if err != nil || addr.Address != normalized || addr.Name != "" {
		return NormalizedEmail{}, ErrInvalidEmail
	}
	return NormalizedEmail{value: normalized}, nil
}

func (e NormalizedEmail) String() string { return e.value }

type Tenant struct {
	ID     TenantID
	Slug   TenantSlug
	Active bool
}

type User struct {
	ID       SubjectID
	TenantID TenantID
	Email    NormalizedEmail
	Role     string
	Version  int
	Active   bool
	Verified bool
}

type SessionFamily struct {
	ID       SessionFamilyID
	UserID   SubjectID
	TenantID TenantID
	Version  int
	Revoked  bool
}

type StepUpGrant struct {
	UserID    SubjectID
	TenantID  TenantID
	SessionID SessionFamilyID
	Version   int
	Consumed  bool
}

func IssueSessionFamily(tenant Tenant, user User, sessionID SessionFamilyID) (SessionFamily, error) {
	if !tenant.ID.Equal(user.TenantID) {
		return SessionFamily{}, ErrCrossTenantViolation
	}
	if !tenant.Active || !user.Active || !user.Verified {
		return SessionFamily{}, errors.New("inactive or unverified principal cannot open session")
	}
	return SessionFamily{
		ID:       sessionID,
		UserID:   user.ID,
		TenantID: tenant.ID,
		Version:  user.Version,
	}, nil
}

func IssueStepUpGrant(user User, session SessionFamily) (StepUpGrant, error) {
	if !user.TenantID.Equal(session.TenantID) || !user.ID.Equal(session.UserID) {
		return StepUpGrant{}, ErrCrossTenantViolation
	}
	if session.Revoked || session.Version != user.Version {
		return StepUpGrant{}, ErrStepUpSessionMismatch
	}
	return StepUpGrant{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		SessionID: session.ID,
		Version:   user.Version,
	}, nil
}

func AuthorizeTenantAdminMutation(actor User, target User, grant *StepUpGrant, session SessionFamily) error {
	if !actor.TenantID.Equal(target.TenantID) || !actor.TenantID.Equal(session.TenantID) {
		return ErrCrossTenantViolation
	}
	if actor.Role != "owner" || target.Role == "owner" || actor.ID.Equal(target.ID) {
		return errors.New("owner-to-member intra-tenant mutation required")
	}
	if grant == nil || grant.Consumed || !grant.TenantID.Equal(actor.TenantID) || !grant.UserID.Equal(actor.ID) || !grant.SessionID.Equal(session.ID) || grant.Version != actor.Version {
		return ErrStepUpSessionMismatch
	}
	grant.Consumed = true
	return nil
}

type SubjectRegistry struct {
	allocated map[string]TenantID
}

func NewSubjectRegistry() *SubjectRegistry {
	return &SubjectRegistry{allocated: make(map[string]TenantID)}
}

func (r *SubjectRegistry) Allocate(subject SubjectID, tenant TenantID) error {
	if subject.IsZero() || tenant.IsZero() {
		return ErrInvalidSubjectID
	}
	if _, exists := r.allocated[subject.String()]; exists {
		return ErrSubjectIDRecycled
	}
	r.allocated[subject.String()] = tenant
	return nil
}
