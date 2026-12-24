-- ============================================================================
-- Request-path fail-fast timeouts — the DURABLE mechanism (PgBouncer-safe).
-- ============================================================================
-- The app sets statement_timeout / lock_timeout / idle_in_transaction_session_
-- timeout on its Django connection via libpq startup OPTIONS (core/db.py +
-- core/settings.py). That is correct on a DIRECT Postgres connection, but in
-- production the app talks to PgBouncer in TRANSACTION pooling mode, whose
-- SERVER_RESET_QUERY = `DISCARD ALL` runs `RESET ALL` between pooled
-- transactions. RESET ALL reverts session GUCs to their role/database default,
-- NOT to the startup-packet value — so startup OPTIONS do not survive pooling.
--
-- The value RESET ALL reverts TO is exactly what `ALTER ROLE ... SET` defines.
-- So to make the request-path caps stick behind PgBouncer, set them as per-role
-- defaults here and run the app as that role.
--
-- Keep these numbers in sync with the env defaults in core/settings.py:
--   DB_STATEMENT_TIMEOUT_MS = 8000   (8s)
--   DB_LOCK_TIMEOUT_MS      = 5000   (5s)
--   DB_IDLE_TX_TIMEOUT_MS   = 10000  (10s)
--
-- Separation of duties (IMPORTANT)
-- --------------------------------
-- These caps apply to the REQUEST path only. Migrations, collectstatic, the
-- weekly Audius refresh (Celery) and other maintenance MUST NOT inherit an 8s
-- cap — a migration or a bulk refresh legitimately runs longer. Keep them exempt:
--   1. Run migrations + admin + Celery as a role WITHOUT these per-role SET
--      defaults (e.g. the table owner / a `webapis2_migrate` role, or postgres).
--      core/db.py already skips the startup OPTIONS for maintenance commands AND
--      for the Celery worker/beat (IS_CELERY=1) — but the per-role defaults below
--      would still apply to whatever role those processes authenticate as, so
--      either give Celery its own un-capped role or keep its task batches short
--      (VDM00138_REFRESH_BATCH is tiny by design).
--   2. core.db.no_request_timeouts() issues `SET LOCAL statement_timeout = 0`
--      and can wrap a long data migration even if it runs as the app role.
--
-- How to apply
-- ------------
--   psql "$ADMIN_DATABASE_URL" \
--     -v app_role=webapis2_app \
--     -f deploy/sql/00-request-timeouts.sql
-- Run it as an admin/owner role (NOT through PgBouncer — connect straight to
-- Postgres on 5432 / the published DBPORT). Re-running is safe (idempotent).
-- New defaults take effect on the role's NEXT new server connection; bounce
-- PgBouncer (or `RECONNECT;` on its admin console) to roll idle servers over.
-- ============================================================================

\set app_role :app_role

-- The role the web (django) service authenticates as. Create it as a NON-super
-- user with only the privileges it needs, then point the app's DATABASE_URL user
-- at it. Example provisioning (run once, edit to taste):
--
--   CREATE ROLE webapis2_app LOGIN PASSWORD '...';
--   GRANT CONNECT ON DATABASE postgres TO webapis2_app;
--   GRANT USAGE ON SCHEMA public TO webapis2_app;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO webapis2_app;
--   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO webapis2_app;
--   ALTER DEFAULT PRIVILEGES IN SCHEMA public
--     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO webapis2_app;
--   ALTER DEFAULT PRIVILEGES IN SCHEMA public
--     GRANT USAGE, SELECT ON SEQUENCES TO webapis2_app;

ALTER ROLE :app_role SET statement_timeout = '8s';
ALTER ROLE :app_role SET lock_timeout = '5s';
ALTER ROLE :app_role SET idle_in_transaction_session_timeout = '10s';

-- Verify:
--   SELECT rolname, rolconfig FROM pg_roles WHERE rolname = 'webapis2_app';
