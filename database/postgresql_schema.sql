-- =====================================================================
-- ThreatLens - Step 1: PostgreSQL schema (tables + constraints)
-- Run while connected to the threatlens database:
--   psql -U postgres -d threatlens -f database/postgresql_schema.sql
--
-- PostgreSQL stores the CONFIGURATION and AUDIT data of the system.
-- (Users, roles, security events, alerts and incidents live in MongoDB.)
--
-- Constraints used in this file:
--   PRIMARY KEY  - unique row identifier, never NULL
--   NOT NULL     - column must always have a value
--   UNIQUE       - no two rows may have the same value
--   CHECK        - value must satisfy a condition
--   FOREIGN KEY  - value must exist in another table (suspicious_ips -> detection_rules)
-- =====================================================================

-- Drop in reverse dependency order so the script can be re-run safely.
DROP TABLE IF EXISTS suspicious_ips CASCADE;
DROP TABLE IF EXISTS detection_rules CASCADE;
DROP TABLE IF EXISTS system_settings CASCADE;
DROP TABLE IF EXISTS audit_logs CASCADE;

-- ---------------------------------------------------------------------
-- 1. detection_rules : configuration of the 3 threat detection rules
-- ---------------------------------------------------------------------
CREATE TABLE detection_rules (
    rule_id             SERIAL       PRIMARY KEY,
    rule_code           VARCHAR(50)  NOT NULL UNIQUE,          -- e.g. BRUTE_FORCE
    rule_name           VARCHAR(100) NOT NULL,
    description         TEXT         NOT NULL,
    threshold           INTEGER      NOT NULL,                 -- e.g. 5 attempts
    time_window_seconds INTEGER      NOT NULL,                 -- e.g. 120 seconds
    severity            VARCHAR(10)  NOT NULL,
    is_enabled          BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    -- CHECK constraints keep the configuration valid
    CONSTRAINT chk_rules_code_format CHECK (rule_code ~ '^[A-Z_]+$'),
    CONSTRAINT chk_rules_threshold   CHECK (threshold BETWEEN 1 AND 1000),
    CONSTRAINT chk_rules_window      CHECK (time_window_seconds BETWEEN 10 AND 86400),
    CONSTRAINT chk_rules_severity    CHECK (severity IN ('low', 'medium', 'high', 'critical'))
);

-- ---------------------------------------------------------------------
-- 2. suspicious_ips : manually managed list used by the SUSPICIOUS_IP rule
--    Demonstrates a FOREIGN KEY to detection_rules.
-- ---------------------------------------------------------------------
CREATE TABLE suspicious_ips (
    ip_id      SERIAL       PRIMARY KEY,
    ip_address INET         NOT NULL UNIQUE,     -- INET type rejects invalid IP addresses
    reason     VARCHAR(255) NOT NULL,
    rule_id    INTEGER      NOT NULL,
    added_by   VARCHAR(50)  NOT NULL DEFAULT 'system',
    added_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_suspicious_ips_rule
        FOREIGN KEY (rule_id) REFERENCES detection_rules (rule_id)
        ON DELETE RESTRICT          -- cannot delete a rule that still has IPs
        ON UPDATE CASCADE,
    CONSTRAINT chk_suspicious_reason CHECK (LENGTH(TRIM(reason)) >= 3)
);

-- ---------------------------------------------------------------------
-- 3. system_settings : key/value configuration of the application
-- ---------------------------------------------------------------------
CREATE TABLE system_settings (
    setting_id    SERIAL       PRIMARY KEY,
    setting_key   VARCHAR(100) NOT NULL UNIQUE,
    setting_value TEXT         NOT NULL,
    value_type    VARCHAR(10)  NOT NULL DEFAULT 'string',
    description   TEXT,
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_settings_type CHECK (value_type IN ('string', 'integer', 'boolean')),
    -- integer settings must contain only digits, boolean settings only true/false
    CONSTRAINT chk_settings_value CHECK (
        (value_type = 'string')
        OR (value_type = 'integer' AND setting_value ~ '^[0-9]+$')
        OR (value_type = 'boolean' AND setting_value IN ('true', 'false'))
    )
);

-- ---------------------------------------------------------------------
-- 4. audit_logs : every INSERT / UPDATE / DELETE is recorded here
--    source = 'TRIGGER' -> written automatically by a PostgreSQL trigger
--    source = 'BACKEND' -> written by FastAPI for MongoDB changes
--                          (PostgreSQL triggers cannot see MongoDB)
-- ---------------------------------------------------------------------
CREATE TABLE audit_logs (
    audit_id   BIGSERIAL    PRIMARY KEY,
    table_name VARCHAR(100) NOT NULL,
    operation  VARCHAR(10)  NOT NULL,
    record_id  VARCHAR(100) NOT NULL,
    old_data   JSONB,                       -- row before the change (UPDATE/DELETE)
    new_data   JSONB,                       -- row after the change  (INSERT/UPDATE)
    changed_by VARCHAR(100) NOT NULL DEFAULT CURRENT_USER,
    source     VARCHAR(10)  NOT NULL DEFAULT 'TRIGGER',
    changed_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_audit_operation CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    CONSTRAINT chk_audit_source    CHECK (source IN ('TRIGGER', 'BACKEND'))
);

COMMENT ON TABLE detection_rules IS 'Threat detection rule configuration';
COMMENT ON TABLE suspicious_ips  IS 'Manually managed suspicious IP list (rule SUSPICIOUS_IP)';
COMMENT ON TABLE system_settings IS 'Application configuration (key/value)';
COMMENT ON TABLE audit_logs      IS 'Database activity log written by triggers and by the backend';
