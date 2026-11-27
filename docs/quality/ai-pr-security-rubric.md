# 12-Point Senior Security Review Rubric for AI-Assisted PRs (Volume 34)

Every AI-assisted change touching `internal/service/`, `crypto.go`, `schema.sql`, `migrations/`, or `internal/bff/` MUST pass all 12 checks before merge:

1. **Database Clock Authority (`CONTRA-001`):** Expiry and revocation predicates use PostgreSQL `clock_timestamp()` rather than Go `time.Now()`.
2. **Strict Schema Decoding (`CONTRA-002`):** Request fields validate types, bounds, and formats matching `openapi.json` with unknown fields rejected.
3. **Outage vs Auth Error Fidelity (`CONTRA-003` / `CONTRA-004`):** Upstream/DB unavailability returns `503` without clearing client credentials or collapsing into `401`.
4. **Constant-Time Secret Comparison:** All verifier hashes, CSRF tokens, and webhook HMACs use `crypto/subtle.ConstantTimeCompare`.
5. **Key-ID AAD Binding:** AES-256-GCM ciphertexts bind explicit key version IDs in authenticated additional data.
6. **Tenant Isolation Scope:** Every SQL query and cache key scopes by `tenant_id` without cross-tenant fallback.
7. **Zero Enumeration Leakage:** Login, recovery, and registration preserve uniform timing floors and generic failure messages.
8. **Step-Up Freshness:** Admin, MFA, password, and DSAR mutations verify recent step-up assurance.
9. **Reversible SQL Migrations (`CONTRA-005`):** DDL changes provide tested `.down.sql` scripts and deduplicate session reads.
10. **Cross-Platform Determinism (`CONTRA-007`):** Tooling runs non-mutating `gofmt -l` and OS-aware binary extensions under ADR-010.
11. **ADR-004 Storage Law:** Ory Hydra OSS configurations target supported PostgreSQL 18 exclusively.
12. **Zero Suppression & Zero Secret Logging:** No unjustified `//nolint` directives and zero raw tokens, passwords, or `.env` secrets in logs or fixtures.
