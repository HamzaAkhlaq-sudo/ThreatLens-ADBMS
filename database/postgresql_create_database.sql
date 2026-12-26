-- =====================================================================
-- ThreatLens - Step 0: create the PostgreSQL database
-- Run this ONCE while connected to the default "postgres" database:
--   psql -U postgres -f database/postgresql_create_database.sql
-- =====================================================================

-- If you need to start again from scratch, uncomment the next line
-- (it permanently deletes the database and all its data):
-- DROP DATABASE IF EXISTS threatlens;

CREATE DATABASE threatlens
    WITH ENCODING = 'UTF8'
    TEMPLATE = template0;

COMMENT ON DATABASE threatlens IS
    'ThreatLens: detection rules, system settings and audit logs (MongoDB holds the security data)';
