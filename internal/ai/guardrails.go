package ai

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/billyronks/NVUTO-Auth/internal/security"
)

var (
	ErrAIForbiddenInAuthCore = errors.New("guardrail violation: LLM/MoA/MoE permanently forbidden in synchronous auth, JWT signing, or PDP paths")
	ErrFloatingModelAlias    = errors.New("guardrail violation: floating model alias forbidden; pin immutable model version")
	ErrScopeEscalation       = errors.New("RFC 8693 violation: agentic sub-token cannot exceed human delegator scopes")
	ErrZDRAndOptInRequired   = errors.New("Zero-Trust Data Isolation violation: tenant opt-in and ZDR=true required")
)

const (
	MaxAgentTokenTTL       = 15 * time.Minute
	AdvisoryTimeoutCeiling = 50 * time.Millisecond
)

type AgentInvocationRequest struct {
	TenantID             string
	HumanSubjectID       string
	AgentClientID        string
	TargetTenantID       string
	IsAuthOrTokenSigning bool
	ReadOnlyTool         bool
	TenantOptIn          bool
	ZeroDataRetention    bool
	ModelID              string
	DelegatorScopes      []string
	RequestedScopes      []string
	RequestedTTL         time.Duration
	PromptText           string
}

type ValidatedAdvisoryCall struct {
	SanitizedPrompt string
	EffectiveScopes []string
}

func ValidateAdvisoryInvocation(req AgentInvocationRequest) (ValidatedAdvisoryCall, error) {
	if req.IsAuthOrTokenSigning {
		return ValidatedAdvisoryCall{}, ErrAIForbiddenInAuthCore
	}
	if req.TenantID == "" || req.TargetTenantID == "" || req.TenantID != req.TargetTenantID {
		return ValidatedAdvisoryCall{}, errors.New("cross-tenant AI invocation denied")
	}
	if !req.TenantOptIn || !req.ZeroDataRetention || !req.ReadOnlyTool {
		return ValidatedAdvisoryCall{}, ErrZDRAndOptInRequired
	}
	m := strings.ToLower(strings.TrimSpace(req.ModelID))
	if m == "" || strings.HasSuffix(m, ":latest") || m == "latest" || m == "auto" {
		return ValidatedAdvisoryCall{}, ErrFloatingModelAlias
	}
	if req.RequestedTTL <= 0 || req.RequestedTTL > MaxAgentTokenTTL {
		return ValidatedAdvisoryCall{}, errors.New("RFC 8693 agent token TTL must be >0 and <=15m")
	}
	allowed := make(map[string]bool, len(req.DelegatorScopes))
	for _, s := range req.DelegatorScopes {
		allowed[s] = true
	}
	if len(req.RequestedScopes) == 0 {
		return ValidatedAdvisoryCall{}, ErrScopeEscalation
	}
	for _, want := range req.RequestedScopes {
		if !allowed[want] || strings.HasPrefix(want, "admin:") {
			return ValidatedAdvisoryCall{}, ErrScopeEscalation
		}
	}
	return ValidatedAdvisoryCall{
		SanitizedPrompt: security.ScrubLogLine(req.PromptText),
		EffectiveScopes: append([]string(nil), req.RequestedScopes...),
	}, nil
}

func RunAdvisoryWithFallback(parent context.Context, advisoryFn func(context.Context) (string, error), deterministicFallback string) string {
	ctx, cancel := context.WithTimeout(parent, AdvisoryTimeoutCeiling)
	defer cancel()
	type res struct {
		val string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := advisoryFn(ctx)
		ch <- res{v, err}
	}()
	select {
	case <-ctx.Done():
		return deterministicFallback
	case out := <-ch:
		if out.err != nil || out.val == "" {
			return deterministicFallback
		}
		return out.val
	}
}
