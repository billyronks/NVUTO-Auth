---
name: nvuto-contradiction-audit
version: 1.0.0
owner: P01-Architecture
description: Use to verify CONTRA-001..007 contradictions and ADR fitness rules. Do not use for unverified waiver creation.
---

# nvuto-contradiction-audit

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `python3 scripts/verify_adr_fitness.py` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
