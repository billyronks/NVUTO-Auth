package policy

import "errors"

type Overlay struct {
	Name               string
	MaxAccessTTLSec    int
	MinAuditRetainDays int
	RequiredAAL        int
	RequireFAPI20DPoP  bool
	RequireSIMSwapRisk bool
	ForbidPHIInClaims  bool
}

var BuiltinOverlays = map[string]Overlay{
	"base":       {Name: "base", MaxAccessTTLSec: 900, MinAuditRetainDays: 180, RequiredAAL: 1},
	"fintech":    {Name: "fintech", MaxAccessTTLSec: 300, MinAuditRetainDays: 2555, RequiredAAL: 3, RequireFAPI20DPoP: true},
	"telecom":    {Name: "telecom", MaxAccessTTLSec: 600, MinAuditRetainDays: 365, RequiredAAL: 2, RequireSIMSwapRisk: true},
	"govos":      {Name: "govos", MaxAccessTTLSec: 300, MinAuditRetainDays: 3650, RequiredAAL: 3},
	"healthcare": {Name: "healthcare", MaxAccessTTLSec: 600, MinAuditRetainDays: 2190, RequiredAAL: 2, ForbidPHIInClaims: true},
	"b2b":        {Name: "b2b", MaxAccessTTLSec: 900, MinAuditRetainDays: 365, RequiredAAL: 2},
	"b2c":        {Name: "b2c", MaxAccessTTLSec: 900, MinAuditRetainDays: 180, RequiredAAL: 1},
	"developer":  {Name: "developer", MaxAccessTTLSec: 600, MinAuditRetainDays: 365, RequiredAAL: 2},
}

// MergeStrictest composes two overlays via commutative, associative strictest-wins lattice rules.
func MergeStrictest(a, b Overlay) (Overlay, error) {
	if a.MaxAccessTTLSec <= 0 || b.MaxAccessTTLSec <= 0 {
		return Overlay{}, errors.New("overlay MaxAccessTTLSec must be positive")
	}
	minTTL := a.MaxAccessTTLSec
	if b.MaxAccessTTLSec < minTTL {
		minTTL = b.MaxAccessTTLSec
	}
	if minTTL > 900 {
		minTTL = 900
	}
	maxRetain := a.MinAuditRetainDays
	if b.MinAuditRetainDays > maxRetain {
		maxRetain = b.MinAuditRetainDays
	}
	if maxRetain < 180 {
		maxRetain = 180
	}
	maxAAL := a.RequiredAAL
	if b.RequiredAAL > maxAAL {
		maxAAL = b.RequiredAAL
	}
	if maxAAL < 1 {
		maxAAL = 1
	}
	return Overlay{
		Name:               "merged",
		MaxAccessTTLSec:    minTTL,
		MinAuditRetainDays: maxRetain,
		RequiredAAL:        maxAAL,
		RequireFAPI20DPoP:  a.RequireFAPI20DPoP || b.RequireFAPI20DPoP,
		RequireSIMSwapRisk: a.RequireSIMSwapRisk || b.RequireSIMSwapRisk,
		ForbidPHIInClaims:  a.ForbidPHIInClaims || b.ForbidPHIInClaims,
	}, nil
}
