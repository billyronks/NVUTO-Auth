\set ON_ERROR_STOP on

-- Verify all 10 auth_* tables exist.
DO $$
DECLARE
  tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'auth_schema','auth_tenants','auth_users','auth_grants','auth_sessions',
    'auth_refresh','auth_recovery','auth_audit','auth_outbox','auth_rate'
  ] LOOP
    IF to_regclass('public.' || tbl) IS NULL THEN
      RAISE EXCEPTION 'missing required table: %', tbl;
    END IF;
  END LOOP;
END
$$;

-- Verify CHECK constraints fail closed on invalid tenant slug, uppercase email, and duplicate owner.
BEGIN;
INSERT INTO auth_tenants(id, slug) VALUES ('00000000-0000-4000-8000-000000000091', 'valid-constraint-tenant');

SAVEPOINT sp_bad_slug;
DO $$
BEGIN
  BEGIN
    INSERT INTO auth_tenants(id, slug) VALUES ('00000000-0000-4000-8000-000000000092', 'UPPER_BAD_SLUG');
    RAISE EXCEPTION 'expected slug CHECK constraint violation';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END
$$;

SAVEPOINT sp_upper_email;
DO $$
BEGIN
  BEGIN
    INSERT INTO auth_users(id, tenant_id, email, name, password_hash, role)
    VALUES ('00000000-0000-4000-8000-000000000093', '00000000-0000-4000-8000-000000000091', 'Upper@Example.test', 'Bad', '!', 'member');
    RAISE EXCEPTION 'expected lowercase email CHECK constraint violation';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END
$$;

INSERT INTO auth_users(id, tenant_id, email, name, password_hash, role)
VALUES ('00000000-0000-4000-8000-000000000094', '00000000-0000-4000-8000-000000000091', 'owner1@example.test', 'Owner 1', '!', 'owner');

DO $$
BEGIN
  BEGIN
    INSERT INTO auth_users(id, tenant_id, email, name, password_hash, role)
    VALUES ('00000000-0000-4000-8000-000000000095', '00000000-0000-4000-8000-000000000091', 'owner2@example.test', 'Owner 2', '!', 'owner');
    RAISE EXCEPTION 'expected single-owner partial unique index violation';
  EXCEPTION WHEN unique_violation THEN
    NULL;
  END;
END
$$;
ROLLBACK;

-- Verify least-privilege runtime role invariants when auth_runtime exists.
DO $$
DECLARE
  is_priv boolean;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_runtime') THEN
    SELECT rolsuper OR rolbypassrls INTO is_priv FROM pg_roles WHERE rolname = 'auth_runtime';
    IF is_priv THEN
      RAISE EXCEPTION 'auth_runtime must not have SUPERUSER or BYPASSRLS';
    END IF;
    IF has_table_privilege('auth_runtime', 'auth_audit', 'DELETE') OR has_table_privilege('auth_runtime', 'auth_audit', 'UPDATE') THEN
      RAISE EXCEPTION 'auth_runtime must not have UPDATE or DELETE privilege on WORM auth_audit';
    END IF;
    IF has_table_privilege('auth_runtime', 'auth_schema', 'INSERT') OR has_table_privilege('auth_runtime', 'auth_schema', 'UPDATE') OR has_table_privilege('auth_runtime', 'auth_schema', 'DELETE') THEN
      RAISE EXCEPTION 'auth_runtime must not have mutation privilege on auth_schema';
    END IF;
  END IF;
END
$$;
