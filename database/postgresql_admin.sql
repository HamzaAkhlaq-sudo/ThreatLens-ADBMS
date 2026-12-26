-- =====================================================================
-- ThreatLens - Basic PostgreSQL administration queries
--   psql -U postgres -d threatlens -f database/postgresql_admin.sql
-- Backup / restore commands are at the bottom (run them in PowerShell).
-- =====================================================================

\echo '--- Server version ---'
SELECT version();

\echo '--- Database size ---'
SELECT pg_database.datname AS database,
       pg_size_pretty(pg_database_size(pg_database.datname)) AS size
FROM pg_database WHERE datname = 'threatlens';

\echo '--- Table sizes and row counts ---'
SELECT relname AS table_name,
       n_live_tup AS approx_rows,
       pg_size_pretty(pg_total_relation_size(relid)) AS total_size
FROM pg_stat_user_tables ORDER BY relname;

\echo '--- Active connections (who is connected right now) ---'
SELECT pid, usename, application_name, client_addr, state, query_start
FROM pg_stat_activity WHERE datname = 'threatlens';

\echo '--- Roles and their attributes ---'
SELECT rolname, rolcanlogin, rolsuper, rolcreatedb
FROM pg_roles WHERE rolname LIKE 'cs_%' OR rolname = 'postgres' ORDER BY rolname;

\echo '--- Role membership (which user belongs to which group role) ---'
SELECT r.rolname AS group_role, m.rolname AS member
FROM pg_auth_members am
JOIN pg_roles r ON r.oid = am.roleid
JOIN pg_roles m ON m.oid = am.member
WHERE r.rolname LIKE 'cs_%' ORDER BY r.rolname;

\echo '--- Table privileges ---'
SELECT grantee, table_name, STRING_AGG(privilege_type, ', ' ORDER BY privilege_type) AS privileges
FROM information_schema.role_table_grants
WHERE grantee LIKE 'cs_%'
GROUP BY grantee, table_name ORDER BY grantee, table_name;

\echo '--- Constraints on our tables ---'
SELECT conrelid::regclass AS table_name, conname AS constraint_name,
       CASE contype WHEN 'p' THEN 'PRIMARY KEY' WHEN 'u' THEN 'UNIQUE'
                    WHEN 'c' THEN 'CHECK' WHEN 'f' THEN 'FOREIGN KEY' END AS type
FROM pg_constraint
WHERE connamespace = 'public'::regnamespace
ORDER BY table_name, type;

\echo '--- Triggers ---'
SELECT event_object_table AS table_name, trigger_name, action_timing, event_manipulation
FROM information_schema.triggers ORDER BY event_object_table, trigger_name;

\echo '--- Indexes ---'
SELECT tablename, indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY tablename;

\echo '--- Maintenance: reclaim space and refresh planner statistics ---'
VACUUM ANALYZE detection_rules;
VACUUM ANALYZE audit_logs;

-- =====================================================================
-- BACKUP AND RESTORE (run in Windows PowerShell, NOT inside psql)
-- If "pg_dump is not recognized", add PostgreSQL's bin folder to PATH, e.g.
--   $env:Path += ";C:\Program Files\PostgreSQL\16\bin"
--
-- 1) Full backup in custom (compressed) format:
--   pg_dump -U postgres -h localhost -d threatlens -F c -f threatlens_backup.dump
--
-- 2) Plain SQL backup (readable text file):
--   pg_dump -U postgres -h localhost -d threatlens -f threatlens_backup.sql
--
-- 3) Back up one table only:
--   pg_dump -U postgres -h localhost -d threatlens -t audit_logs -f audit_logs_backup.sql
--
-- 4) Restore the custom backup into a NEW database:
--   createdb -U postgres -h localhost threatlens_restored
--   pg_restore -U postgres -h localhost -d threatlens_restored threatlens_backup.dump
--
-- 5) Restore a plain SQL backup:
--   psql -U postgres -h localhost -d threatlens_restored -f threatlens_backup.sql
--
-- 6) Back up the roles (users/passwords) which pg_dump does not include:
--   pg_dumpall -U postgres -h localhost --roles-only -f roles_backup.sql
--
-- MongoDB backup (needs MongoDB Database Tools):
--   mongodump --db threatlens --out .\mongo_backup
--   mongorestore --db threatlens_restored .\mongo_backup\threatlens
-- =====================================================================
