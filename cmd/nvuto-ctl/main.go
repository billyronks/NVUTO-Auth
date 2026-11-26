package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/billyronks/NVUTO-Auth/internal/authz"
	"github.com/billyronks/NVUTO-Auth/internal/security"
)

func InspectClaimsJSON(rawJSON string) (string, error) {
	var claims map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &claims); err != nil {
		return "", errors.New("invalid claims JSON")
	}
	// Never echo email or raw secret values in diagnostic output.
	delete(claims, "email")
	norm := authz.StandardClaimsNormalizer{}
	p, err := norm.Normalize(claims)
	if err != nil {
		return "", fmt.Errorf("rejected_fail_closed: %s", security.ScrubLogLine(err.Error()))
	}
	report, _ := json.Marshal(map[string]any{
		"verdict":              "VALID_ACCESS_CLAIMS",
		"tenant_id":            p.TenantID,
		"strato_account_type":  p.AccountType,
		"role":                 p.Role,
		"aal":                  p.AAL,
		"pii_redacted_display": true,
	})
	return string(report), nil
}

func main() {
	if len(os.Args) < 3 || os.Args[1] != "inspect-claims" {
		fmt.Fprintln(os.Stderr, "usage: nvuto-ctl inspect-claims '<claims-json>'")
		os.Exit(2)
	}
	out, err := InspectClaimsJSON(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	fmt.Println(out)
}
