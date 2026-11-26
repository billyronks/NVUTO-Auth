-- Forward-only migration 0002: Non-blocking hot-path index additions (run outside explicit transaction block).
-- ADR-004 & ADR-008: NVUTO-Auth tables remain strictly isolated from Ory Hydra OSS and SpiceDB databases.
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_refresh_session ON auth_refresh(session_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_outbox_pending ON auth_outbox(next_attempt) WHERE delivered_at IS NULL;
