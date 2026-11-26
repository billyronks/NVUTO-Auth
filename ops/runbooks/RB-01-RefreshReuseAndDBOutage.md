# Runbook RB-01: Refresh-Family Reuse Spike & PostgreSQL 18 Readiness Degradation

**Linked Alerts:** `NVUTOAuthHighErrorBurnRate`, `NVUTOAuthRefreshReuseSpike`  
**Target SLOs:** `99.95%` availability; `RPO <= 5m`, `RTO <= 30m`

## Triage & Containment

1. Probe `GET /health` (process liveness) vs `GET /ready` (PostgreSQL `auth_schema` v1 + `auth_outbox` backlog).
2. Confirm clients serialize `/api/v1/auth/refresh` (`CONTRA-004` single-flight mutex) rather than racing tabs; inspect `auth_audit` (`event = 'refresh_reuse'`) without logging tokens or emails.
3. For primary database recovery, execute `ops/dr/verify_pitr_restore.sh` against an isolated PostgreSQL 18 target before promoting traffic.
