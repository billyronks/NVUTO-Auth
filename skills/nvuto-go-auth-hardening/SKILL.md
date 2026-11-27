---
name: nvuto-go-auth-hardening
version: 1.0.0
owner: P02-CoreAuth
description: Use to harden Go auth handlers, PostgreSQL clock_timestamp, and AST checks. Do not use for speculative rewrites.
---

# nvuto-go-auth-hardening

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `go test ./internal/service/... ./internal/analyzer/...` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
