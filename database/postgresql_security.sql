-- =====================================================================
-- ThreatLens - Step 4: database users, roles and permissions
--   psql -U postgres -d threatlens -f database/postgresql_security.sql
--
-- Least privilege principle: every account gets ONLY the permissions it needs.
--
--   GROUP ROLES (NOLOGIN, hold permissions)
--     cs_readonly   -> SELECT on all tables (reporting / auditors)
--     cs_app_role   -> what the FastAPI backend needs, nothing more
--     cs_admin_role -> full control of the ThreatLens tables (DBA)
--
--   LOGIN USERS (can connect, inherit permissions from a group role)
--     cs_app     -> used by the backend (.env file)
--     cs_auditor -> read-only account
--     cs_dba     -> database administrator
--
-- DEVELOPMENT passwords are below. Change them for any real deployment.
-- =====================================================================

-- ---------- 1. Create group roles (DO block = one-off anonymous script) ----
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_readonly') THEN
        CREATE ROLE cs_readonly NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_app_role') THEN
        CREATE ROLE cs_app_role NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_admin_role') THEN
        CREATE ROLE cs_admin_role NOLOGIN;
    END IF;

    -- ---------- 2. Create login users ----------------------------------
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_app') THEN
        CREATE ROLE cs_app LOGIN PASSWORD 'CsApp@2025';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_auditor') THEN
        CREATE ROLE cs_auditor LOGIN PASSWORD 'CsAuditor@2025';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_dba') THEN
        CREATE ROLE cs_dba LOGIN PASSWORD 'CsDba@2025';
    END IF;
END
$$;

-- ---------- 3. Start from zero: remove default PUBLIC access -------------
REVOKE ALL ON DATABASE threatlens FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE threatlens TO cs_readonly, cs_app_role, cs_admin_role;
GRANT USAGE ON SCHEMA public TO cs_readonly, cs_app_role, cs_admin_role;

-- ---------- 4. cs_readonly: read everything, change nothing -------------
GRANT SELECT ON detection_rules, suspicious_ips, system_settings, audit_logs TO cs_readonly;

-- ---------- 5. cs_app_role: exactly what the backend uses ---------------
GRANT SELECT, UPDATE         ON detection_rules TO cs_app_role;   -- no INSERT/DELETE of rules
GRANT SELECT, INSERT, DELETE ON suspicious_ips  TO cs_app_role;
GRANT SELECT, UPDATE         ON system_settings TO cs_app_role;
GRANT SELECT, INSERT         ON audit_logs      TO cs_app_role;   -- audit logs are append-only:
                                                                 -- the app can never UPDATE/DELETE them
GRANT USAGE, SELECT ON SEQUENCE suspicious_ips_ip_id_seq TO cs_app_role;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_audit_id_seq  TO cs_app_role;

-- ---------- 6. cs_admin_role: full control of our tables ----------------
GRANT ALL PRIVILEGES ON ALL TABLES    IN SCHEMA public TO cs_admin_role;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO cs_admin_role;

-- ---------- 7. Put users into their group roles -------------------------
GRANT cs_app_role   TO cs_app;
GRANT cs_readonly   TO cs_auditor;
GRANT cs_admin_role TO cs_dba;

-- ---------------------------------------------------------------------
-- Check the result:
--   \du                                   -- list roles in psql
--   SELECT grantee, table_name, privilege_type
--   FROM information_schema.role_table_grants
--   WHERE grantee LIKE 'cs_%' ORDER BY grantee, table_name;
--
-- Test least privilege (connect as the auditor and try to change data):
--   psql -U cs_auditor -d threatlens -h localhost
--   UPDATE detection_rules SET threshold = 1;   -- ERROR: permission denied
--
-- Test append-only audit log (connect as the app user):
--   psql -U cs_app -d threatlens -h localhost
--   DELETE FROM audit_logs;                     -- ERROR: permission denied
--
-- Revoke example:
--   REVOKE DELETE ON suspicious_ips FROM cs_app_role;
-- ---------------------------------------------------------------------
