---
name: nvuto-doc-factory-publish
version: 1.0.0
owner: P06-Docs
description: Use to verify configuration manual snippets, env vars, and CLI reference parity. Do not use for unverified compliance claims.
---

# nvuto-doc-factory-publish

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `python3 scripts/verify_manual_snippets.py` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
