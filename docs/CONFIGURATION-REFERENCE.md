# Generated Runtime Environment Variable & CLI Reference (Volume 26)

| Environment Variable | Source Package | Mode / Scope |
| --- | --- | --- |
| `DATABASE_URL` | `internal/service/config.go` | Standalone & Enterprise (PostgreSQL 18) |
| `PUBLIC_URL` | `internal/service/config.go` | Origin URL (`https://` outside loopback) |
| `LISTEN_ADDR` | `internal/service/config.go` | HTTP listen address (default `127.0.0.1:8081`) |
| `AUTH_ACTIVE_KEY` | `internal/service/config.go` | Active AES-256-GCM key ID |
| `AUTH_ENCRYPTION_KEYS` | `internal/service/config.go` | Comma-separated `kid:64-hex` AES-256 keys |
| `REGISTRATION_MODE` | `internal/service/config.go` | `invite` (default) or `public` |
| `SMTP_HOST` | `internal/service/config.go` | STARTTLS SMTP hostname |
| `SMTP_PORT` | `internal/service/config.go` | STARTTLS SMTP port (default `587`) |
| `SMTP_USER` | `internal/service/config.go` | Optional SMTP username |
| `SMTP_PASSWORD` | `internal/service/config.go` | Optional SMTP password |
| `SMTP_CA_FILE` | `internal/service/config.go` | Optional PEM root CA bundle for SMTP |
| `MAIL_FROM` | `internal/service/config.go` | RFC 5322 sender mailbox |
| `TRUSTED_PROXIES` | `internal/service/config.go` | Optional CIDR allowlist for `X-Forwarded-For` |
| `RUNTIME_DATABASE_ROLE` | `main.go` | Restricted non-superuser role granted by `migrate` |
| `BOOTSTRAP_TENANT` | `main.go` | One-time initial workspace slug for `bootstrap` |
| `BOOTSTRAP_EMAIL` | `main.go` | One-time initial owner email for `bootstrap` |
| `BOOTSTRAP_NAME` | `main.go` | One-time initial owner display name for `bootstrap` |
| `NVUTO_AUTH_MODE` | `internal/config/features.go` | `standalone` (MIT default) or `enterprise` |
| `NVUTO_FEATURE_HYDRA_OIDC` | `internal/config/features.go` | Enterprise-only Ory Hydra OSS flag |
| `NVUTO_FEATURE_SPICEDB_AUTHZ` | `internal/config/features.go` | Enterprise-only SpiceDB PDP flag |
| `NVUTO_FEATURE_ENTERPRISE_BROKERS` | `internal/config/features.go` | Enterprise-only SAML/SCIM/LDAP broker flag |
| `NVUTO_FEATURE_AGENTIC_DELEGATION` | `internal/config/features.go` | Enterprise-only RFC 8693 agent delegation flag |
| `NVUTO_FEATURE_FAPI20_PROFILE` | `internal/config/features.go` | Enterprise-only FAPI 2.0 profile flag |
| `HYDRA_DSN` | `internal/config/features.go` | PostgreSQL 18 URL when `NVUTO_FEATURE_HYDRA_OIDC=true` |
| `SPICEDB_ENDPOINT` | `internal/config/features.go` | SpiceDB endpoint when `NVUTO_FEATURE_SPICEDB_AUTHZ=true` |

## Supported Binary Subcommands (`main.go`)

`serve`, `migrate`, `bootstrap`, `cleanup`, `rotate-encryption`
