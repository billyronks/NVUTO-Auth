---
name: nvuto-sql-migration-guard
version: 1.0.0
owner: P02-Database
description: Use to check PostgreSQL schema migration constraints and reversible .down.sql scripts. Do not use against live production DBs.
---

# nvuto-sql-migration-guard

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `go test ./internal/service -run TestSchema` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
