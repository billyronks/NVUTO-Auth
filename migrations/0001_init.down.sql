-- Controlled rollback for 0001_init.sql (empty/staging drill only; prefer PITR restore in production).
-- Fail-closed guard: requires explicit session variable `SET LOCAL nvuto.allow_destructive_rollback = 'CONFIRM';`
DO $$
BEGIN
  IF current_setting('nvuto.allow_destructive_rollback', true) IS DISTINCT FROM 'CONFIRM' THEN
    RAISE EXCEPTION 'rollback blocked: set LOCAL nvuto.allow_destructive_rollback = CONFIRM after verifying backup';
  END IF;
END
$$;

DROP TABLE IF EXISTS auth_rate;
DROP TABLE IF EXISTS auth_outbox;
DROP TABLE IF EXISTS auth_audit;
DROP TABLE IF EXISTS auth_recovery;
DROP TABLE IF EXISTS auth_refresh;
DROP TABLE IF EXISTS auth_sessions;
DROP TABLE IF EXISTS auth_grants;
DROP TABLE IF EXISTS auth_users;
DROP TABLE IF EXISTS auth_tenants;
DROP TABLE IF EXISTS auth_schema;
