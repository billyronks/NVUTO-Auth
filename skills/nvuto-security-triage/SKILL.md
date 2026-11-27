---
name: nvuto-security-triage
version: 1.0.0
owner: P05-Security
description: Use to triage OAuth2 PKCE/JWT attacks, constant-time checks, and rate-limit controls. Do not use to print raw secrets.
---

# nvuto-security-triage

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `go test ./internal/security/... ./tests/security/...` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
