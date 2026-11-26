# Authoritative Architectural Decisions & Baseline Contradictions Register

**Baseline SHA (`NVUTO-Auth`):** `fad398872fa44404b8023f252fbb507ae772e648`  
**Audit Date:** `2026-11-26`  
**Evidence Policy:** Zero fabricated benchmarks, certifications, or GA claims.

## Non-Negotiable Architecture Decision Records (`ADR-001`..`ADR-010` & `ADR-DI-001`)

| ADR ID | Decision Summary | Enforcement Boundary |
| --- | --- | --- |
| `ADR-001` | Standalone MIT `NVUTO-Auth` remains a self-contained single-workspace bearer auth engine | `go.mod`, `openapi.json`, `scripts/verify_prd_matrix.py` |
| `ADR-002` | Dual-mode isolation via explicit feature flags; standalone defaults require zero enterprise brokers | `internal/config/features.go` |
| `ADR-003` | Immutable `subject_id` (UUID) across tenant lifecycle; email normalized lowercase | `internal/service/schema.sql` |
| `ADR-004` | **HARD LAW:** Ory Hydra OSS MUST run strictly on PostgreSQL 18 — NEVER YugabyteDB (requires commercial OEL) | `internal/config/features.go`, `scripts/verify_prd_matrix.py` |
| `ADR-005` | Fine-grained ReBAC authorization delegated to SpiceDB PDP in StratoID Enterprise Mode only | `internal/config/features.go` |
| `ADR-006` | Browser BFF uses `__Host-` cookies in Enterprise Mode while standalone `/api/v1/auth/*` remains bearer-only | `internal/service/service.go`, `openapi.json` |
| `ADR-007` | Transactional encrypted mail outbox with AES-256-GCM AAD key IDs and explicit key rotation | `internal/service/config.go`, `internal/service/mail.go` |
| `ADR-008` | Least-privilege PostgreSQL 18 runtime role (`NOSUPERUSER`, `NOBYPASSRLS`, append-only `auth_audit`) | `main.go`, `internal/service/schema.sql` |
| `ADR-009` | Provider-neutral claims normalization with 27-claim ambiguity rejection in Enterprise Mode | Track A / Wave 3 (`PROMPT-11`) |
| `ADR-010` | **HARD LAW:** Local scripts and Jenkins CI runners only; no new `.github/workflows/*` files | `scripts/verify_prd_matrix.py` |
| `ADR-DI-001` | UI Dual-Surface: StratoID Console uses Atlas + Radix/React Aria; NVUTO-Auth `/account` stays zero-dep vanilla HTML/JS | `internal/service/account.html`, `internal/service/account.js` |

## Baseline Code-vs-Docs Contradiction Register (`CONTRA-001`..`CONTRA-007`)

| ID | Repository & Target Location | Factual Contradiction Description | Target Wave / Prompt |
| --- | --- | --- | --- |
| `CONTRA-001` | `NVUTO-Auth/internal/service/sessions.go` | Refresh session expiry check uses Go `time.Now().After(expires)` instead of authoritative PostgreSQL `clock_timestamp()` | Wave 1 (`PROMPT-02`) |
| `CONTRA-002` | `NVUTO-Auth/internal/service/service.go` | `decode()` checks unknown JSON keys but omits strict OpenAPI 3.1 required-field presence and string/byte bounds | Wave 1 (`PROMPT-02`) |
| `CONTRA-003` | `NVUTO-Auth/examples/resource-server/main.go` | Upstream `/api/v1/auth/me` HTTP `503` responses are collapsed into `401 Unauthorized` instead of `503 Service Unavailable` | Wave 1 (`PROMPT-02`) |
| `CONTRA-004` | `NVUTO-Auth/internal/service/account.js` | Embedded `/account` client lacks a single-flight `Promise` mutex around `/api/v1/auth/refresh` and display-name UX controls | Wave 2 (`PROMPT-05` / `PROMPT-06`) |
| `CONTRA-005` | `NVUTO-Auth/internal/service/sessions.go` | `adminChange` executes a redundant `SELECT EXISTS(... FROM auth_sessions ...)` immediately after `activeSession()` | Wave 1 (`PROMPT-08`) |
| `CONTRA-006` | `StratoID/platform/tenancy/authentik_access.go` | Legacy Authentik claim names coupled directly into tenancy middleware without provider-neutral `ClaimsNormalizer` | Wave 3 (`PROMPT-11`) |
| `CONTRA-007` | `NVUTO-Auth/scripts/check.py` | Build/check scripts hardcode Windows `.exe` binary output paths and mutate working tree via `gofmt -w` | Wave 5 (`PROMPT-20`) |
