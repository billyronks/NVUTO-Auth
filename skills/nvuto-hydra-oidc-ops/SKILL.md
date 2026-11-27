---
name: nvuto-hydra-oidc-ops
version: 1.0.0
owner: P03-Federation
description: Use to validate Ory Hydra OIDC conformance runner strictly on PostgreSQL 18. Do not use with unsupported distributed SQL.
---

# nvuto-hydra-oidc-ops

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `bash scripts/run_oidf_conformance.sh --dry-run` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
