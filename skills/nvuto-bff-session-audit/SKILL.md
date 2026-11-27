---
name: nvuto-bff-session-audit
version: 1.0.0
owner: P03-WebEdge
description: Use to audit BFF __Host- session cookies, SameSite attributes, and CSRF protection. Do not use to store bearer tokens in localStorage.
---

# nvuto-bff-session-audit

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `go test ./internal/bff/...` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
