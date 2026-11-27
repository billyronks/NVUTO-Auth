---
name: nvuto-ga-passport-verify
version: 1.0.0
owner: P06-Release
description: Use to evaluate G0-G8 GA release passport strict honesty verdict and 7-role vetoes. Do not use to flip NO-GO without signed gates.
---

# nvuto-ga-passport-verify

## Abstract Capability Verbs
- `read_file`, `search_code`, `write_file`, `execute_command` (vendor-neutral adapter mapping).

## Deterministic Verification & L3 Refusal Fence
- Run `python3 scripts/evaluate_ga_passport.py --strict-honesty` and require exit code `0`.
- Refuse autonomous production mutations, force-pushes, or raw secret inspection.
