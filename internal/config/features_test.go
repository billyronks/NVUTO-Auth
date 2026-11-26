package config

import (
	"strings"
	"testing"
)

func TestStandaloneMITDefaultsRequireZeroEnterpriseBrokers(t *testing.T) {
	reg, err := LoadFeatureRegistry(func(string) string { return "" })
	if err != nil {
		t.Fatalf("expected clean standalone defaults, got error: %v", err)
	}
	if reg.Mode != ModeStandaloneMIT {
		t.Fatalf("expected mode %q, got %q", ModeStandaloneMIT, reg.Mode)
	}
	for _, flag := range []FeatureFlag{
		FlagHydraOIDC,
		FlagSpiceDBAuthz,
		FlagEnterpriseBrokers,
		FlagAgenticDelegation,
		FlagFAPI20Profile,
	} {
		if reg.Enabled(flag) {
			t.Fatalf("standalone MIT default must never enable %q", flag)
		}
	}
	if reg.RequiresExternalDependencies() {
		t.Fatal("standalone MIT mode must never require external brokers or PDPs")
	}
}

func TestAdversarialStandaloneDowngradeAndADR004Enforcement(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantSub string
	}{
		{
			name:    "unknown runtime mode rejected fail-closed",
			env:     map[string]string{"NVUTO_AUTH_MODE": "hybrid-magic"},
			wantSub: "invalid NVUTO_AUTH_MODE",
		},
		{
			name:    "standalone mode rejects Ory Hydra requirement",
			env:     map[string]string{"NVUTO_FEATURE_HYDRA_OIDC": "true"},
			wantSub: "standalone MIT mode forbids",
		},
		{
			name:    "standalone mode rejects SpiceDB requirement",
			env:     map[string]string{"NVUTO_FEATURE_SPICEDB_AUTHZ": "true"},
			wantSub: "standalone MIT mode forbids",
		},
		{
			name:    "standalone mode rejects enterprise brokers",
			env:     map[string]string{"NVUTO_FEATURE_ENTERPRISE_BROKERS": "1"},
			wantSub: "standalone MIT mode forbids",
		},
		{
			name:    "malformed boolean rejected fail-closed",
			env:     map[string]string{"NVUTO_AUTH_MODE": "enterprise", "NVUTO_FEATURE_HYDRA_OIDC": "sometimes"},
			wantSub: "boolean",
		},
		{
			name: "ADR-004 hard-blocks Hydra OSS on YugabyteDB DSN",
			env: map[string]string{
				"NVUTO_AUTH_MODE":          "enterprise",
				"NVUTO_FEATURE_HYDRA_OIDC": "true",
				"HYDRA_DSN":                "postgres://hydra:secret@yugabyte-cluster.internal:5433/hydra?sslmode=verify-full",
			},
			wantSub: "ADR-004",
		},
		{
			name: "ADR-004 hard-blocks Hydra OSS on ysql scheme",
			env: map[string]string{
				"NVUTO_AUTH_MODE":          "enterprise",
				"NVUTO_FEATURE_HYDRA_OIDC": "true",
				"HYDRA_DSN":                "ysql://hydra:secret@db.internal:5433/hydra",
			},
			wantSub: "ADR-004",
		},
		{
			name: "Hydra enabled without PostgreSQL DSN fails closed",
			env: map[string]string{
				"NVUTO_AUTH_MODE":          "enterprise",
				"NVUTO_FEATURE_HYDRA_OIDC": "true",
			},
			wantSub: "HYDRA_DSN",
		},
		{
			name: "Malicious tenant env injection with control chars fails closed",
			env: map[string]string{
				"NVUTO_AUTH_MODE": "enterprise\x00standalone",
			},
			wantSub: "invalid NVUTO_AUTH_MODE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFeatureRegistry(func(k string) string { return tc.env[k] })
			if err == nil {
				t.Fatalf("expected fail-closed error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}
}

func TestEnterpriseModeValidPostgreSQL18HydraAndSpiceDB(t *testing.T) {
	env := map[string]string{
		"NVUTO_AUTH_MODE":                  "enterprise",
		"NVUTO_FEATURE_HYDRA_OIDC":         "true",
		"HYDRA_DSN":                        "postgres://hydra:pw@127.0.0.1:5432/hydra?sslmode=disable",
		"NVUTO_FEATURE_SPICEDB_AUTHZ":      "true",
		"SPICEDB_ENDPOINT":                 "localhost:50051",
		"NVUTO_FEATURE_AGENTIC_DELEGATION": "true",
	}
	reg, err := LoadFeatureRegistry(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("unexpected error for valid enterprise PostgreSQL config: %v", err)
	}
	if reg.Mode != ModeStratoIDEnterprise {
		t.Fatalf("expected enterprise mode, got %q", reg.Mode)
	}
	if !reg.Enabled(FlagHydraOIDC) || !reg.Enabled(FlagSpiceDBAuthz) || !reg.Enabled(FlagAgenticDelegation) {
		t.Fatal("expected configured enterprise flags enabled")
	}
	if reg.Enabled(FlagEnterpriseBrokers) {
		t.Fatal("unset enterprise flag must remain disabled")
	}
}
