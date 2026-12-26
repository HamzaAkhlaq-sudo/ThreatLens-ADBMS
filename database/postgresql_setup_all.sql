-- =====================================================================
-- ThreatLens - run every PostgreSQL setup script in the correct order.
-- First create the database:
--   psql -U postgres -f database/postgresql_create_database.sql
-- Then (from the project root folder):
--   psql -U postgres -d threatlens -f database/postgresql_setup_all.sql
-- \ir = include a file relative to this file's folder
-- =====================================================================
\set ON_ERROR_STOP on

\echo '>>> 1/5 schema (tables + constraints)'
\ir postgresql_schema.sql
\echo '>>> 2/5 triggers'
\ir postgresql_triggers.sql
\echo '>>> 3/5 indexes'
\ir postgresql_indexes.sql
\echo '>>> 4/5 users, roles, permissions'
\ir postgresql_security.sql
\echo '>>> 5/5 default configuration'
\ir postgresql_default_config.sql
\echo '>>> PostgreSQL setup complete'
