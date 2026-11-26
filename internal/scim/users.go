package scim

import (
	"errors"
	"strings"
	"sync"
)

var (
	ErrUnverifiedDomainLink = errors.New("federation rejected: DNS-TXT domain verification required before IdP routing")
	ErrAutoMergeForbidden   = errors.New("federation rejected: never auto-merge federated email into password account without proof")
	ErrBreakGlassProtected  = errors.New("federation rejected: break-glass workspace owner cannot be locked out by IdP deprovisioning")
)

type UserResource struct {
	ID         string
	TenantID   string
	ExternalID string
	UserName   string
	Role       string
	Active     bool
}

type Directory struct {
	mu       sync.Mutex
	users    map[string]*UserResource
	onRevoke func(tenantID, subjectID string) error
}

func NewDirectory(onRevoke func(tenantID, subjectID string) error) *Directory {
	return &Directory{users: make(map[string]*UserResource), onRevoke: onRevoke}
}

func (d *Directory) Provision(bearerTenantID string, u UserResource) error {
	if bearerTenantID == "" || bearerTenantID != u.TenantID || u.ID == "" || u.ExternalID == "" {
		return errors.New("tenant-scoped SCIM bearer and externalId required")
	}
	u.UserName = strings.ToLower(strings.TrimSpace(u.UserName))
	d.mu.Lock()
	cp := u
	d.users[u.TenantID+":"+u.ID] = &cp
	d.mu.Unlock()
	return nil
}

func (d *Directory) Deactivate(bearerTenantID, userID string) error {
	d.mu.Lock()
	rec, ok := d.users[bearerTenantID+":"+userID]
	if !ok {
		d.mu.Unlock()
		return errors.New("SCIM user not found in tenant")
	}
	if rec.Role == "owner" {
		d.mu.Unlock()
		return ErrBreakGlassProtected
	}
	rec.Active = false
	d.mu.Unlock()
	if d.onRevoke != nil {
		return d.onRevoke(bearerTenantID, userID)
	}
	return nil
}

func ValidateFederatedAssertion(domainVerifiedByDNSTXT, existingPasswordAccount, explicitLinkProof bool) error {
	if !domainVerifiedByDNSTXT {
		return ErrUnverifiedDomainLink
	}
	if existingPasswordAccount && !explicitLinkProof {
		return ErrAutoMergeForbidden
	}
	return nil
}
