# NVUTO-Auth Autonomous Engineering Instructions (`AGENTS.md`)

## 1. Authoritative Build & Verification Commands

- Fast non-mutating check (unit tests, `gofmt -l`, `go vet`, build, OpenAPI & PRD parity): `python scripts/check.py --no-mutate`
- Environment readiness check: `python scripts/doctor.py`
- Real PostgreSQL 18 isolated cluster, constraints & backup/restore: `python scripts/integration.py`
- Clean source archive & extraction verification: `python scripts/package.py` then `python scripts/verify_package.py`
- GA Release Passport honesty evaluation: `python scripts/evaluate_ga_passport.py --strict-honesty`

## 2. Non-Overridable Safety Fences (`ADR-001`..`ADR-010` & `ADR-DI-001`)

1. **Standalone MIT Preservation (`ADR-001`/`ADR-002`):** Never break `/api/v1/auth/*` opaque bearer contracts (`openapi.json`) or require Ory Hydra/SpiceDB in standalone mode (`internal/config/features.go`).
2. **`ADR-004` Hard Law:** Ory Hydra OSS MUST connect strictly to supported PostgreSQL 18 — never YugabyteDB.
3. **`ADR-010` Hard Law:** Use local scripts and Jenkins (`Jenkinsfile`) only; never add new `.github/workflows/*` files.
4. **`ADR-DI-001` UI Boundary:** Embedded `/account` (`internal/service/account.html`, `account.css`, `account.js`) remains zero-dependency vanilla HTML/CSS/JS with memory-only tokens and single-flight refresh mutex.
5. **Zero Fabrication & Zero Secret Exposure:** Never print secrets or claim `GO` / `OIDF_CERTIFIED` / `SOC2_CERTIFIED` while staging or external gates remain `NOT_RUN` or `BLOCKED_EXTERNAL`.
6. **Atomic Diff Discipline:** Keep implementation commits `<= 400` LOC with tests written before or alongside code; never add unjustified `//nolint` comments.

## 3. Baseline Contradictions Status (`00-control/decisions-and-contradictions.md`)

- `CONTRA-001`..`CONTRA-005` & `CONTRA-007`: Remediated and guarded by automated regression tests in `NVUTO-Auth`.
- `CONTRA-006`: Provider-neutral `ClaimsNormalizer` implemented in `internal/authz/claims.go`; external `StratoID` repo wiring tracked `BLOCKED_EXTERNAL` when running single-repo.
