-- =====================================================================
-- ThreatLens - Step 3: PostgreSQL indexes
--   psql -U postgres -d threatlens -f database/postgresql_indexes.sql
--
-- PRIMARY KEY and UNIQUE constraints already create indexes automatically:
--   detection_rules_pkey, detection_rules_rule_code_key,
--   suspicious_ips_ip_address_key, system_settings_setting_key_key, ...
--
-- The indexes below support the queries the backend actually runs.
-- =====================================================================

-- Audit Logs page: "ORDER BY changed_at DESC LIMIT 100"
CREATE INDEX IF NOT EXISTS idx_audit_logs_changed_at
    ON audit_logs (changed_at DESC);

-- Audit Logs page filter: "WHERE table_name = ? AND operation = ?"
-- (composite index: the leftmost column table_name can also be used alone)
CREATE INDEX IF NOT EXISTS idx_audit_logs_table_operation
    ON audit_logs (table_name, operation);

-- Audit Logs page filter: "WHERE source = 'BACKEND'"
CREATE INDEX IF NOT EXISTS idx_audit_logs_source
    ON audit_logs (source);

-- Detection engine: "WHERE is_enabled = TRUE"
-- Partial index: only enabled rules are stored in the index.
CREATE INDEX IF NOT EXISTS idx_detection_rules_enabled
    ON detection_rules (rule_code) WHERE is_enabled = TRUE;

-- Foreign key column (PostgreSQL does NOT index foreign keys automatically)
CREATE INDEX IF NOT EXISTS idx_suspicious_ips_rule_id
    ON suspicious_ips (rule_id);

-- List all indexes:
--   SELECT tablename, indexname, indexdef FROM pg_indexes
--   WHERE schemaname = 'public' ORDER BY tablename;
