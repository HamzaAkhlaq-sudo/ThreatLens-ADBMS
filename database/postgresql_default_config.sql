-- =====================================================================
-- ThreatLens - Step 5: PostgreSQL default configuration (no sample data)
--   psql -U postgres -d threatlens -f database/postgresql_default_config.sql
--
-- Inserts the 3 detection rules and the system settings. The application only
-- UPDATEs these rows, so they must exist. The suspicious IP list starts empty.
--
-- Every INSERT below fires the audit trigger, so after running this file
-- audit_logs already contains rows (proof that triggers run automatically):
--   SELECT * FROM audit_logs ORDER BY audit_id;
-- =====================================================================

BEGIN;

-- Tag the audit rows created by this script
SET LOCAL threatlens.app_user = 'setup_script';

-- Start clean (TRUNCATE does not fire row-level triggers)
TRUNCATE suspicious_ips, detection_rules, system_settings RESTART IDENTITY CASCADE;

-- ---------- detection_rules: the 3 rules of the detection engine --------
INSERT INTO detection_rules (rule_code, rule_name, description, threshold, time_window_seconds, severity, is_enabled)
VALUES
  ('BRUTE_FORCE',    'Brute Force Detection',
   'Alert when one IP address produces N or more failed logins within the time window', 5, 120, 'high', TRUE),
  ('MULTI_USERNAME', 'Multiple Username Detection',
   'Alert when one IP address tries N or more different usernames within the time window', 5, 120, 'medium', TRUE),
  ('SUSPICIOUS_IP',  'Suspicious IP Detection',
   'Alert when a login attempt comes from an IP address on the suspicious IP list', 1, 300, 'critical', TRUE);

-- ---------- system_settings ---------------------------------------------
INSERT INTO system_settings (setting_key, setting_value, value_type, description)
VALUES
  ('organization_name',      'ThreatLens SOC', 'string',  'Name shown in reports'),
  ('detection_enabled',      'true',              'boolean', 'Master switch for the detection engine'),
  ('max_simulated_events',   '50',                'integer', 'Maximum events one simulation request may create'),
  ('block_suspicious_ip_logins', 'true',        'boolean', 'Refuse logins to ThreatLens from IPs on the suspicious list'),
  ('demo_ip_override_enabled',   'false',       'boolean', 'DEMO ONLY: allow the login form to pretend to come from another IP'),
  ('rules_last_updated_by',  'setup_script',       'string',  'Who last changed a detection rule (written in the same transaction)'),
  ('rules_last_updated_at',  NOW()::TEXT,         'string',  'When a detection rule was last changed');

COMMIT;

-- Quick check
SELECT rule_id, rule_code, threshold, time_window_seconds, severity FROM detection_rules ORDER BY rule_id;
SELECT table_name, operation, COUNT(*) FROM audit_logs GROUP BY table_name, operation ORDER BY table_name;
