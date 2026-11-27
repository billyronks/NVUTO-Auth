---
name: nvuto-repo-archaeology
version: 1.0.0
owner: P01-Discovery
description: Use to pin baseline git SHA and run read-only repo archaeology inventory. Do not use for production mutations.
---

# nvuto-repo-archaeology

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `python3 scripts/repo_archaeology.py` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
