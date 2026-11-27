---
name: nvuto-contract-testing
version: 1.0.0
owner: P04-Quality
description: Use to verify OpenAPI 24 route contracts, schema fields, and check.py parity. Do not use to mutate tracked formatting silently.
---

# nvuto-contract-testing

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `python3 scripts/check.py --no-mutate` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
