# Stakeholder Acceptance Checklists — Release Gates G0–G7

**Program:** NVUTO-Auth MIT Standalone Core (`v0.1.0`) & StratoID Native Identity Program  
**Canonical Evidence Link:** `StratoID/docs/finalization/GA_EVIDENCE.md`  
**Local Release Evidence Anchor:** `docs/RELEASE-EVIDENCE.json`  
**Overall Program GA Verdict:** `NO-GO (PENDING EXTERNAL/STAGING GATES)`  

> **Zero-Fabrication Mandate (PROMPT-00 / NVA-V01-REL-01):** Local unit/integration checks never substitute for staging soak, external penetration testing, or live OpenID Foundation (OIDF) certification. Unexecuted gates remain explicitly `NOT_RUN` or `BLOCKED_EXTERNAL`.

## Gate Acceptance Matrix (G0–G7)

| Gate | Scope & Exit Criteria | Evidence Anchor | Verification Command | Current Status |
| --- | --- | --- | --- | --- |
| `G0` | Baseline Archaeology, Contradiction Register & Scope Freeze (`NVA-V01-STR-01..12`) | `docs/acceptance/prd-acceptance-matrix.yaml`, `StratoID/docs/finalization/GA_EVIDENCE.md#G0` | `python scripts/verify_prd_matrix.py --strict` | `PASS_LOCAL` |
| `G1` | Standalone Core Cryptographic, Session, MFA & Outbox Invariants (`NVA-V01-CRD/MFA/SES`) | `docs/RELEASE-EVIDENCE.json`, `StratoID/docs/finalization/GA_EVIDENCE.md#G1` | `python scripts/check.py` | `PASS_LOCAL` |
| `G2` | Track A OIDC/OAuth2 Vertical Slice & Official OIDF OP Conformance (`NVA-V01-TRKA-01..12`) | `StratoID/docs/finalization/GA_EVIDENCE.md#G2` | `NOT_RUN (BLK-002: live OIDF OP suite pending)` | `NOT_RUN` |
| `G3` | Multi-Tenant Isolation, SpiceDB PDP Boundary & Claims Normalization (`NVA-V01-TEN-01..12`) | `StratoID/docs/finalization/GA_EVIDENCE.md#G3` | `go test ./...` | `PARTIAL` |
| `G4` | Staging Canary Cutover, Live Consumer Inventory & Rollback Drill (`NVA-V01-MIG-01..12`) | `StratoID/docs/finalization/GA_EVIDENCE.md#G4` | `BLOCKED_EXTERNAL (BLK-001, BLK-003)` | `BLOCKED_EXTERNAL` |
| `G5` | Section 4A Dual-Surface UX (`ADR-DI-001`) & WCAG 2.2 AA Verification (`NVA-V01-UX-01..12`) | `internal/service/account.html`, `StratoID/docs/finalization/GA_EVIDENCE.md#G5` | `go test ./internal/service -run TestStrictRequestsAndBrowserHeaders` | `PARTIAL` |
| `G6` | Fair Matched-Hardware Capacity Benchmark vs Authentik & DR PITR (`NVA-V01-REL-02,05`) | `StratoID/docs/finalization/GA_EVIDENCE.md#G6` | `NOT_RUN (BLK-004: P06 matched-hardware benchmark pending)` | `NOT_RUN` |
| `G7` | Independent Security Red-Team, Pentest & Track B Parity+ Sign-Off (`NVA-V01-FED/DIF/REL-04..06`) | `StratoID/docs/finalization/GA_EVIDENCE.md#G7` | `BLOCKED_EXTERNAL (external assessor & staging pentest pending)` | `BLOCKED_EXTERNAL` |

## Known External Blockers (`NVA-V01-UNK`)

- **`BLK-001` (`BLOCKED_EXTERNAL`):** Live production Authentik consumer/client inventory is inaccessible from the local isolated workspace.
- **`BLK-002` (`NOT_RUN`):** Official OpenID Foundation (OIDF) OP Conformance Suite has not yet been executed against the Track A vertical slice.
- **`BLK-003` (`BLOCKED_EXTERNAL`):** Production STARTTLS SMTP provider, public ACME TLS, KMS/HSM key custody, and physical WebAuthn authenticators require staging/production infrastructure.
- **`BLK-004` (`NOT_RUN`):** Fair matched-hardware capacity benchmark (`P06`: Authentik vs NVUTO-Auth/StratoID) has not yet been executed.

