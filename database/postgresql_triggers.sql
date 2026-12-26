-- =====================================================================
-- ThreatLens - Step 2: PostgreSQL triggers (automatic audit logging)
--   psql -U postgres -d threatlens -f database/postgresql_triggers.sql
--
-- How it works:
--   1. A TRIGGER is attached to a table and fires AFTER INSERT, UPDATE or DELETE.
--   2. It runs the trigger function fn_audit_log() once FOR EACH ROW.
--   3. The function writes one row into audit_logs.
--
-- Note about "no stored procedures":
--   PostgreSQL requires every trigger to call a function that RETURNS TRIGGER.
--   This is a trigger function, not a stored procedure (CREATE PROCEDURE):
--   nobody calls it directly, the database runs it automatically.
--
-- Special variables available inside a trigger function:
--   TG_OP         -> 'INSERT', 'UPDATE' or 'DELETE'
--   TG_TABLE_NAME -> name of the table that changed
--   TG_ARGV[0]    -> first argument given in CREATE TRIGGER (here: the primary key column)
--   NEW / OLD     -> the row after / before the change
-- =====================================================================

CREATE OR REPLACE FUNCTION fn_audit_log()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_record_id  TEXT;
    v_changed_by TEXT;
BEGIN
    -- Which application user made the change? The backend sets this with
    --   SET LOCAL threatlens.app_user = 'admin'
    -- If it is not set (e.g. change made in pgAdmin) we use the database user.
    v_changed_by := COALESCE(NULLIF(current_setting('threatlens.app_user', true), ''), current_user);

    IF TG_OP = 'DELETE' THEN
        v_record_id := to_jsonb(OLD) ->> TG_ARGV[0];
        INSERT INTO audit_logs (table_name, operation, record_id, old_data, new_data, changed_by, source)
        VALUES (TG_TABLE_NAME, TG_OP, v_record_id, to_jsonb(OLD), NULL, v_changed_by, 'TRIGGER');
        RETURN OLD;
    ELSIF TG_OP = 'UPDATE' THEN
        v_record_id := to_jsonb(NEW) ->> TG_ARGV[0];
        INSERT INTO audit_logs (table_name, operation, record_id, old_data, new_data, changed_by, source)
        VALUES (TG_TABLE_NAME, TG_OP, v_record_id, to_jsonb(OLD), to_jsonb(NEW), v_changed_by, 'TRIGGER');
        RETURN NEW;
    ELSE -- INSERT
        v_record_id := to_jsonb(NEW) ->> TG_ARGV[0];
        INSERT INTO audit_logs (table_name, operation, record_id, old_data, new_data, changed_by, source)
        VALUES (TG_TABLE_NAME, TG_OP, v_record_id, NULL, to_jsonb(NEW), v_changed_by, 'TRIGGER');
        RETURN NEW;
    END IF;
END;
$$;

-- Second trigger function: keep updated_at current on every UPDATE.
-- This is a BEFORE trigger because it changes the row before it is saved.
CREATE OR REPLACE FUNCTION fn_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------
-- Attach the audit trigger to every configuration table
-- ---------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_audit_detection_rules ON detection_rules;
CREATE TRIGGER trg_audit_detection_rules
    AFTER INSERT OR UPDATE OR DELETE ON detection_rules
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log('rule_id');

DROP TRIGGER IF EXISTS trg_audit_system_settings ON system_settings;
CREATE TRIGGER trg_audit_system_settings
    AFTER INSERT OR UPDATE OR DELETE ON system_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log('setting_id');

DROP TRIGGER IF EXISTS trg_audit_suspicious_ips ON suspicious_ips;
CREATE TRIGGER trg_audit_suspicious_ips
    AFTER INSERT OR UPDATE OR DELETE ON suspicious_ips
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log('ip_id');

-- updated_at triggers
DROP TRIGGER IF EXISTS trg_rules_updated_at ON detection_rules;
CREATE TRIGGER trg_rules_updated_at
    BEFORE UPDATE ON detection_rules
    FOR EACH ROW EXECUTE FUNCTION fn_set_updated_at();

DROP TRIGGER IF EXISTS trg_settings_updated_at ON system_settings;
CREATE TRIGGER trg_settings_updated_at
    BEFORE UPDATE ON system_settings
    FOR EACH ROW EXECUTE FUNCTION fn_set_updated_at();

-- ---------------------------------------------------------------------
-- See the triggers you created:
--   SELECT event_object_table, trigger_name, action_timing, event_manipulation
--   FROM information_schema.triggers ORDER BY event_object_table;
-- ---------------------------------------------------------------------
