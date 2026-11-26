package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

type RuntimeMode string

const (
	ModeStandaloneMIT      RuntimeMode = "standalone"
	ModeStratoIDEnterprise RuntimeMode = "enterprise"
)

type FeatureFlag string

const (
	FlagHydraOIDC         FeatureFlag = "hydra_oidc"
	FlagSpiceDBAuthz      FeatureFlag = "spicedb_authz"
	FlagEnterpriseBrokers FeatureFlag = "enterprise_brokers"
	FlagAgenticDelegation FeatureFlag = "agentic_delegation"
	FlagFAPI20Profile     FeatureFlag = "fapi20_profile"
)

var flagEnvNames = []struct {
	flag FeatureFlag
	env  string
}{
	{FlagHydraOIDC, "NVUTO_FEATURE_HYDRA_OIDC"},
	{FlagSpiceDBAuthz, "NVUTO_FEATURE_SPICEDB_AUTHZ"},
	{FlagEnterpriseBrokers, "NVUTO_FEATURE_ENTERPRISE_BROKERS"},
	{FlagAgenticDelegation, "NVUTO_FEATURE_AGENTIC_DELEGATION"},
	{FlagFAPI20Profile, "NVUTO_FEATURE_FAPI20_PROFILE"},
}

type FeatureRegistry struct {
	Mode  RuntimeMode
	flags map[FeatureFlag]bool
}

func LoadDefaultFeatureRegistry() (FeatureRegistry, error) {
	return LoadFeatureRegistry(os.Getenv)
}

func LoadFeatureRegistry(getenv func(string) string) (FeatureRegistry, error) {
	reg := FeatureRegistry{
		Mode:  ModeStandaloneMIT,
		flags: make(map[FeatureFlag]bool, len(flagEnvNames)),
	}
	if getenv == nil {
		return reg, errors.New("feature environment reader required")
	}

	rawMode := strings.TrimSpace(getenv("NVUTO_AUTH_MODE"))
	if containsControl(rawMode) {
		return reg, errors.New("invalid NVUTO_AUTH_MODE: control characters forbidden")
	}
	switch rawMode {
	case "", string(ModeStandaloneMIT):
		reg.Mode = ModeStandaloneMIT
	case string(ModeStratoIDEnterprise):
		reg.Mode = ModeStratoIDEnterprise
	default:
		return reg, fmt.Errorf("invalid NVUTO_AUTH_MODE: must be %q or %q", ModeStandaloneMIT, ModeStratoIDEnterprise)
	}

	for _, spec := range flagEnvNames {
		raw := strings.TrimSpace(getenv(spec.env))
		if containsControl(raw) {
			return reg, fmt.Errorf("invalid %s: control characters forbidden", spec.env)
		}
		if raw == "" {
			reg.flags[spec.flag] = false
			continue
		}
		enabled, err := parseStrictBool(raw)
		if err != nil {
			return reg, fmt.Errorf("invalid %s: expected boolean true/false/1/0", spec.env)
		}
		if enabled && reg.Mode == ModeStandaloneMIT {
			return reg, fmt.Errorf("standalone MIT mode forbids enterprise dependency flag %s", spec.env)
		}
		reg.flags[spec.flag] = enabled
	}

	if reg.Enabled(FlagHydraOIDC) {
		if err := validateHydraPostgreSQL18Only(getenv("HYDRA_DSN")); err != nil {
			return reg, err
		}
	}
	if reg.Enabled(FlagSpiceDBAuthz) {
		endpoint := strings.TrimSpace(getenv("SPICEDB_ENDPOINT"))
		if endpoint == "" || containsControl(endpoint) {
			return reg, errors.New("SPICEDB_ENDPOINT required when NVUTO_FEATURE_SPICEDB_AUTHZ is enabled")
		}
	}
	return reg, nil
}

func (r FeatureRegistry) Enabled(flag FeatureFlag) bool {
	return r.flags[flag]
}

func (r FeatureRegistry) RequiresExternalDependencies() bool {
	for _, enabled := range r.flags {
		if enabled {
			return true
		}
	}
	return false
}

func validateHydraPostgreSQL18Only(rawDSN string) error {
	dsn := strings.TrimSpace(rawDSN)
	if dsn == "" || containsControl(dsn) {
		return errors.New("HYDRA_DSN required when NVUTO_FEATURE_HYDRA_OIDC is enabled")
	}
	lower := strings.ToLower(dsn)
	if strings.HasPrefix(lower, "ysql://") || strings.Contains(lower, "yugabyte") || strings.Contains(lower, ":5433/") || strings.HasSuffix(lower, ":5433") {
		return errors.New("ADR-004 violation: Ory Hydra OSS must use PostgreSQL 18 and never YugabyteDB")
	}
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Host == "" {
		return errors.New("ADR-004 violation: HYDRA_DSN must be a valid PostgreSQL URL")
	}
	host := parsed.Hostname()
	local := host == "127.0.0.1" || host == "localhost" || host == "db"
	if !local && parsed.Query().Get("sslmode") != "verify-full" {
		return errors.New("remote HYDRA_DSN requires sslmode=verify-full")
	}
	return nil
}

func parseStrictBool(raw string) (bool, error) {
	switch strings.ToLower(raw) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, errors.New("not a strict boolean")
	}
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

