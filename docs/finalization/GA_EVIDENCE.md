# GA Release Passport & Gate G0–G8 Evidence Ledger

**Overall Release Decision:** `NO-GO (PENDING EXTERNAL/STAGING GATES)`  
**Pinned Pre-Enhancement Baseline Commit:** `fad398872fa44404b8023f252fbb507ae772e648`  
**Evaluated Code Commit (`feat/nvuto-auth-enhancements`):** `b536db92ab4508a9c79dd7a9946e6abcc53ade7f`  
**Day 0–30 Hypercare Exit Rule:** Cumulative error-budget burn `< 50%` and `14` consecutive P0/P1-free days post-cutover.

## Commands Covered Against Evaluated Commit
- `python scripts/check.py --no-mutate` -> `exit 0`
- `python scripts/integration.py` -> `exit 0` (PostgreSQL 18.3 live binary, example smoke, `pg_dump`/`pg_restore`)
- `python scripts/package.py && python scripts/verify_package.py` -> `exit 0`
- `python scripts/verify_handoffs.py` -> `exit 0`
- `python scripts/evaluate_ga_passport.py --strict-honesty` -> `exit 0`
- `node tests/frontend/refresh_mutex_test.mjs` -> `exit 0`
- `go test -race ./...` -> `NOT_RUN` (`windows/386` Go 1.26.0 lacks `-race`; requires 64-bit `GOARCH=amd64` + `CGO_ENABLED=1` C toolchain)

## Gate Status Summary (`G0`–`G8`)

- `G0` (Archaeology, Scope & Contradiction Baseline): `PASS_LOCAL`
- `G1` (Standalone Core Crypto, DB Clock, Migrations & Non-Mutating CI): `PASS_LOCAL`
- `G2` (Track A OIDC Slice & Live OIDF OP Conformance): `NOT_RUN` (`BLK-003`)
- `G3` (Multi-Tenant Isolation, ClaimsNormalizer & Static/Mutation Security): `PARTIAL` (`go test -race` `NOT_RUN`, Snyk `BLOCKED_EXTERNAL`)
- `G4` (Cross-Repo Ecosystem & Staging Canary Cutover): `BLOCKED_EXTERNAL` (`BLK-001`, `BLK-003`)
- `G5` (ADR-DI-001 Dual-Surface UX, Single-Flight Refresh & Packaging): `PASS_LOCAL`
- `G6` (P06 Matched-Hardware Benchmark vs Authentik & PITR Soak): `NOT_RUN` (`BLK-003`)
- `G7` (External CREST/OSCP Pentest & Track B Federation): `BLOCKED_EXTERNAL` (`BLK-004`)
- `G8` (Unanimous 7-Role Sign-Off: Architect, Security, SRE, QA, DPO, Product, Executive): `PENDING`
