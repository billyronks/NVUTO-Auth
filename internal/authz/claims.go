package authz

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
)

var (
	ErrAmbiguousClaims      = errors.New("ambiguous or conflicting identity claims rejected")
	ErrInvalidTokenClass    = errors.New("strato_token_class must equal access")
	ErrCrossTenantAccess    = errors.New("cross-tenant authorization denied")
	ErrPDPUnavailableClosed = errors.New("authorization PDP unavailable: failing closed")
)

var allowedAccountTypes = map[string]bool{
	"human":   true,
	"service": true,
	"device":  true,
	"agent":   true,
}

var recognized27Claims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true,
	"acr": true, "amr": true, "azp": true, "sid": true, "client_id": true, "scope": true,
	"tenant_id": true, "strato_tenant_id": true, "ak_tenant_id": true,
	"strato_token_class": true, "strato_access": true, "strato_account_type": true,
	"role": true, "strato_role": true, "ak_role": true,
	"email": true, "email_verified": true, "ver": true, "act": true, "cnf": true,
}

type NormalizedPrincipal struct {
	Issuer      string
	SubjectID   string
	TenantID    string
	AccountType string
	Role        string
	AccessScope string
	AAL         int
}

type ClaimsNormalizer interface {
	Normalize(raw map[string]any) (NormalizedPrincipal, error)
}

type StandardClaimsNormalizer struct {
	AllowedIssuers map[string]bool
}

func (n StandardClaimsNormalizer) Normalize(raw map[string]any) (NormalizedPrincipal, error) {
	if len(raw) == 0 {
		return NormalizedPrincipal{}, ErrAmbiguousClaims
	}
	for k := range raw {
		if !recognized27Claims[k] {
			return NormalizedPrincipal{}, ErrAmbiguousClaims
		}
	}
	iss, _ := raw["iss"].(string)
	if iss == "" || (len(n.AllowedIssuers) > 0 && !n.AllowedIssuers[iss]) {
		return NormalizedPrincipal{}, errors.New("untrusted token issuer")
	}
	tokClass, _ := raw["strato_token_class"].(string)
	if tokClass != "access" {
		return NormalizedPrincipal{}, ErrInvalidTokenClass
	}
	sub, _ := raw["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return NormalizedPrincipal{}, ErrAmbiguousClaims
	}
	tenant, err := resolveUnambiguousString(raw, "tenant_id", "strato_tenant_id", "ak_tenant_id")
	if err != nil || tenant == "" {
		return NormalizedPrincipal{}, ErrAmbiguousClaims
	}
	role, err := resolveUnambiguousString(raw, "role", "strato_role", "ak_role")
	if err != nil || (role != "owner" && role != "member" && role != "viewer") {
		return NormalizedPrincipal{}, ErrAmbiguousClaims
	}
	acctType, _ := raw["strato_account_type"].(string)
	if acctType == "" {
		acctType = "human"
	}
	if !allowedAccountTypes[acctType] {
		return NormalizedPrincipal{}, ErrAmbiguousClaims
	}
	accessScope, _ := raw["strato_access"].(string)
	aal := 1
	if acr, _ := raw["acr"].(string); acr == "aal2" || acr == "urn:nvuto:aal2" {
		aal = 2
	} else if acr == "aal3" || acr == "urn:nvuto:aal3" {
		aal = 3
	}
	return NormalizedPrincipal{
		Issuer:      iss,
		SubjectID:   sub,
		TenantID:    tenant,
		AccountType: acctType,
		Role:        role,
		AccessScope: accessScope,
		AAL:         aal,
	}, nil
}

func resolveUnambiguousString(raw map[string]any, keys ...string) (string, error) {
	resolved := ""
	for _, k := range keys {
		v, exists := raw[k]
		if !exists {
			continue
		}
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return "", ErrAmbiguousClaims
		}
		if resolved != "" && resolved != s {
			return "", ErrAmbiguousClaims
		}
		resolved = s
	}
	return resolved, nil
}

type RelationshipChecker func(ctx context.Context, tenantID, subjectID, permission, resourceID string) (bool, error)

func AuthorizeResource(ctx context.Context, p NormalizedPrincipal, targetTenantID, permission, resourceID string, pdp RelationshipChecker) error {
	if p.TenantID == "" || targetTenantID == "" || p.TenantID != targetTenantID {
		return ErrCrossTenantAccess
	}
	if pdp == nil {
		return ErrPDPUnavailableClosed
	}
	allowed, err := pdp(ctx, p.TenantID, p.SubjectID, permission, resourceID)
	if err != nil {
		return ErrPDPUnavailableClosed
	}
	if !allowed {
		return errors.New("permission denied by ReBAC policy")
	}
	return nil
}

var zedDefPattern = regexp.MustCompile(`(?m)^definition\s+([a-z_]+)\s*\{`)

func ValidateSpiceDBSchemaFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	txt := string(raw)
	defs := map[string]bool{}
	for _, m := range zedDefPattern.FindAllStringSubmatch(txt, -1) {
		defs[m[1]] = true
	}
	for _, reqDef := range []string{"user", "agent", "platform", "organization", "workspace", "resource"} {
		if !defs[reqDef] {
			return errors.New("missing SpiceDB definition: " + reqDef)
		}
	}
	if strings.Count(txt, "{") != strings.Count(txt, "}") {
		return errors.New("unbalanced braces in schema.zed")
	}
	return nil
}

