# NVUTO Auth

[![Validate](https://github.com/billyronks/NVUTO-Auth/actions/workflows/ci.yml/badge.svg)](https://github.com/billyronks/NVUTO-Auth/actions/workflows/ci.yml)

NVUTO Auth is a standalone, self-hosted authentication service for one product or workspace. It manages accounts, verified email, passwords, invitations, multi-factor authentication (MFA), and sessions. Your product uses the HTTP API to establish the caller's identity and applies its own permissions to resources such as employee records, payroll, or projects.

You run the service on your infrastructure and control the database, mail provider, and encryption keys. A hosted NVUTO account or activation key is unnecessary. The source is [MIT licensed](LICENSE). Preserve the license and [third-party notices](THIRD_PARTY_NOTICES.md) when redistributing it.

## What the standalone service supports

| Capability | Behavior |
| --- | --- |
| Workspace and roles | One workspace per installation. A local bootstrap creates the first `owner`. The owner manages member invitations and account state. Public registration, when enabled, creates `member` accounts. |
| Registration and email | Invite-only by default, with optional public member registration. Email verification establishes mailbox ownership. Owners can resend or revoke pending invitations. |
| Passwords and recovery | Email/password sign-in, password changes, and password reset by email. Passwords require at least 15 Unicode characters and are capped at 72 UTF-8 bytes. Reset preserves enrolled MFA and requires the user to sign in again. |
| MFA and recovery codes | Authenticator-app TOTP with single-use recovery codes. Owners can reset another user's MFA within their workspace. That user must re-enroll before regaining general access. |
| Sessions | List sessions, revoke individual sessions or all other sessions, refresh a session, and sign out. Access credentials last up to 15 minutes and sessions expire after an absolute seven days. |
| Sensitive actions | A fresh password and an enrolled factor, when applicable, yield a session-bound, single-use step-up proof that expires after five minutes. Password and factor changes revoke active sessions and pending grants. |
| Audit and abuse controls | The standalone service records sensitive actions in PostgreSQL, applies database-backed rate limits, and resolves protected calls against current account, workspace, and session state. |

Central OAuth/OIDC identity-provider functionality, social SSO, SMS, push notifications, native mobile SDKs, custom role administration, owner transfer, and multi-region deployment are outside the standalone release.

## Runtime components

| Component | Responsibility |
| --- | --- |
| [Go service](main.go) | Runs the HTTP server, starts the mail worker, and provides maintenance commands. [Authentication handlers](internal/service) implement the [OpenAPI contract](openapi.json). |
| [Account page](internal/service/account.html) | Embedded browser UI at `/account` for sign-in and account management. Its JavaScript uses same-origin requests and keeps bearer credentials in memory. |
| [PostgreSQL schema](internal/service/schema.sql) | A dedicated PostgreSQL 18 database stores workspace and user records, credential hashes, sessions, single-use grants, audit events, rate-limit state, and the mail outbox. Run migrations with elevated database privileges and serve with the restricted runtime role. |
| [Mail outbox and worker](internal/service/mail.go) | Persists queued verification, invitation, and recovery messages in PostgreSQL. The worker runs in the auth process, sends over verified SMTP STARTTLS, and retries failures. MFA seeds and pending mail bodies are encrypted with operator-managed keys. |
| [Docker Compose](compose.yaml) | Brings up PostgreSQL, runs the migration service, and starts Auth on localhost. A separate bootstrap command creates the initial owner. |
| [HTTPS edge](compose.production.yaml) | The production Compose overlay places [Caddy](deploy/Caddyfile) in front of Auth. An existing reverse proxy is also supported. Configure the public origin and trusted proxy addresses for the actual deployment. |
| [Health and maintenance](docs/OPERATIONS.md) | `GET /health` checks process liveness. `GET /ready` checks schema/database availability and mail backlog. The binary exposes `serve`, `migrate`, `bootstrap`, `cleanup`, and `rotate-encryption`. |

## Start a local instance

Use Docker with Compose, Python 3, and an SMTP server that supports STARTTLS. Docker builds the Go binary. Native builds use the Go version pinned in [go.mod](go.mod). Use a fresh, dedicated database.

```sh
git clone https://github.com/billyronks/NVUTO-Auth.git
cd NVUTO-Auth
python3 scripts/init_env.py
```

The helper creates a private `.env` with independent database passwords and an encryption key. It refuses to overwrite an existing file. Set the SMTP and initial-owner settings described in the [self-hosting guide](docs/SELF-HOSTING.md), then run:

```sh
docker compose -p nvuto-auth config --quiet
docker compose -p nvuto-auth up -d --build auth
docker compose -p nvuto-auth run --rm bootstrap
```

This local setup listens on `127.0.0.1:8081`. Enter the initial owner password at the bootstrap prompt, verify the owner's email, then open [the account page](http://localhost:8081/account). On Windows, use `python` if that is your Python command.

For a native installation, build with `go build -trimpath -o nvuto-auth .` and inject the process environment directly. The binary does not load `.env`. Follow the [configuration guide](docs/CONFIGURATION.md) for separate migration and runtime roles and the [deployment guide](docs/DEPLOYMENT.md) for HTTPS.

## Integrate a product

1. Send the workspace slug as `tenant` alongside the user's email and password to `POST /api/v1/auth/login`. If MFA is required, send the challenge as `token` to `POST /api/v1/auth/mfa/verify` with either the authenticator `code` or a `recovery_code`. If login returns `mfa_enrollment_required`, direct the user to `/account` to re-enroll before granting product access.
2. Call `GET /api/v1/auth/me` with the access credential in the `Authorization: Bearer` header. Treat the returned user ID, tenant ID, role, and MFA state as identity data. Enforce workspace membership and product-specific resource permissions in your product backend.
3. Serialize refresh calls for each session. A successful `POST /api/v1/auth/refresh` replaces both credentials and invalidates the old access credential. Reusing an earlier refresh credential revokes the entire session family, including a newer credential issued by a concurrent refresh. If a timeout leaves the refresh result ambiguous, sign in again.
4. Use `POST /api/v1/auth/logout` with a current access credential or the stored refresh credential. The refresh option lets the client revoke the session after its access credential expires.

Access and refresh credentials are opaque 256-bit values. Validate access through the API. The standalone service uses explicit bearer headers and same-origin browser requests with `credentials: omit`. It has no authentication cookies or CORS support. For a product on a different origin, use your own same-origin backend adapter and define its browser session and CSRF protections separately.

The API returns `{data: ...}` or `{error: stable_code}`. The [OpenAPI file](openapi.json) defines the full request and response shapes. The [integration guide](docs/INTEGRATION.md) covers error handling, token storage, session lifecycle, and the product trust boundary.

| API area | Example paths under `/api/v1/auth` |
| --- | --- |
| Enrollment and email | `/register`, `/verify-email`, `/resend-verification`, `/invitations/accept` |
| Identity and sessions | `/login`, `/me`, `/refresh`, `/logout`, `/sessions`, `/sessions/revoke-others` |
| Passwords and step-up | `/forgot-password`, `/reset-password`, `/change-password`, `/step-up` |
| MFA | `/mfa/verify`, `/mfa/setup`, `/mfa/confirm`, `/mfa/disable` |
| Owner administration | `/invitations`, `/invitations/{id}/resend`, `/invitations/{id}`, `/admin/mfa-reset`, `/admin/user-state` |

## Libraries, examples, and extension code

| Location | How it fits |
| --- | --- |
| [Go client](sdk/go/nvutoauth) and [TypeScript client](sdk/typescript/nvuto-auth-client.ts) | Source clients for integrations. Consult each client alongside OpenAPI to see its current coverage. |
| [Product app](examples/product-app/README.md) and [resource server](examples/resource-server) | A runnable integration with login, MFA, and protected resources, plus a smaller server-side bearer validation example. |
| [Feature registry](internal/config/features.go) and [authorization adapters](internal/authz) | Configuration and integration contracts for optional enterprise work, including Hydra OIDC, SpiceDB authorization, brokers, agent delegation, and FAPI 2.0. Standalone mode rejects enterprise dependency flags. A flag or adapter in the repository does not establish end-to-end provider support. |
| [Federation](internal/federation), [SCIM](internal/scim), [policy](internal/policy), [risk](internal/risk), and related internal packages | Additional building blocks for integrations and engineering validation. The standalone service's registered routes define the supported HTTP surface. See [the internal package tree](internal) for audit, telemetry, privacy, metering, resilience, saga, BFF, and AI tooling code. |
| [Developer CLI](cmd/nvuto-ctl), [tools](tools), and [evaluation fixtures](evals) | Local development and assurance tooling, including claims inspection and evaluation. These tools are outside the standalone sign-in path. |
| [Infrastructure](infra) and [operations assets](ops) | Helm and Terraform definitions, monitoring assets, and disaster-recovery material. Use the deployment guide for the documented standalone setup and validate infrastructure assets in the target environment before relying on them. |

## Operate and verify

| Task | Reference |
| --- | --- |
| Install and configure a new instance | [Self-hosting](docs/SELF-HOSTING.md), [configuration](docs/CONFIGURATION.md), and [environment and CLI reference](docs/CONFIGURATION-REFERENCE.md) |
| Understand credential storage and security boundaries | [Architecture and threat model](docs/ARCHITECTURE.md), [security reporting](SECURITY.md), and [audit remediation](docs/AUDIT-REMEDIATION.md) |
| Deploy with HTTPS and verify production dependencies | [Deployment](docs/DEPLOYMENT.md) and [release evidence and remaining gates](docs/RELEASE.md) |
| Back up, restore, monitor, and rotate encryption keys | [Operations](docs/OPERATIONS.md) and [upgrades and rollback](docs/UPGRADING.md) |

Run these checks from the repository root:

| Command | Coverage |
| --- | --- |
| `python scripts/check.py --no-mutate` | Formatting verification, tests, vet, build, and API contract consistency. |
| `python scripts/integration.py` | Isolated PostgreSQL 18 acceptance tests, including restricted-role routes, concurrency, key rotation, and backup/restore. Set `PG_BIN` when PostgreSQL binaries are outside the default location. |
| `python scripts/container_check.py` | Docker-based HTTPS and SMTP acceptance checks. |
| `python scripts/image_scan.py` | Trivy scan of the application and supporting images. |
| `python scripts/package.py` then `python scripts/secret_scan.py` | Builds the allowlisted source archive and scans its contents with Gitleaks. |
| `python scripts/verify_package.py` | Verifies the archive and checks the clean extraction. |

Release evidence describes what was verified for the recorded baseline. Confirm HTTPS, real mail delivery, backups and key custody, monitoring, and capacity for your own installation before inviting production users.
