-- =====================================================================
-- ThreatLens - Transactions demo (BEGIN / COMMIT / ROLLBACK / SAVEPOINT)
-- Run statement by statement in pgAdmin Query Tool or psql:
--   psql -U postgres -d threatlens -f database/postgresql_transactions_demo.sql
--
-- ACID:
--   Atomicity   - all statements of a transaction succeed, or none do
--   Consistency - constraints (CHECK, FK, UNIQUE) are never violated
--   Isolation   - other sessions do not see uncommitted changes
--   Durability  - after COMMIT the change survives a crash/restart
-- =====================================================================

\echo '--- Demo 1: successful transaction -> COMMIT ---'
-- Update a rule AND record who changed it. Both changes are saved together.
BEGIN;
    SET LOCAL threatlens.app_user = 'viva_demo';
    UPDATE detection_rules SET threshold = 6 WHERE rule_code = 'BRUTE_FORCE';
    UPDATE system_settings SET setting_value = 'viva_demo'  WHERE setting_key = 'rules_last_updated_by';
    UPDATE system_settings SET setting_value = NOW()::TEXT WHERE setting_key = 'rules_last_updated_at';
COMMIT;
SELECT rule_code, threshold FROM detection_rules WHERE rule_code = 'BRUTE_FORCE';   -- 6

\echo '--- Demo 2: manual ROLLBACK ---'
BEGIN;
    UPDATE detection_rules SET is_enabled = FALSE;              -- disables ALL rules
    SELECT rule_code, is_enabled FROM detection_rules;          -- inside: all false
ROLLBACK;                                                       -- we changed our mind
SELECT rule_code, is_enabled FROM detection_rules;              -- all back to true

\echo '--- Demo 3: an error aborts the whole transaction (Atomicity) ---'
-- The second UPDATE breaks CHECK (threshold BETWEEN 1 AND 1000).
-- PostgreSQL marks the transaction as failed; COMMIT then performs a ROLLBACK,
-- so the FIRST update (threshold = 8) is also undone.
BEGIN;
    UPDATE detection_rules SET threshold = 8  WHERE rule_code = 'BRUTE_FORCE';
    UPDATE detection_rules SET threshold = -5 WHERE rule_code = 'MULTI_USERNAME';  -- ERROR
COMMIT;                                                          -- reports ROLLBACK
SELECT rule_code, threshold FROM detection_rules ORDER BY rule_id;  -- BRUTE_FORCE still 6

\echo '--- Demo 4: SAVEPOINT (partial rollback) ---'
BEGIN;
    UPDATE detection_rules SET severity = 'critical' WHERE rule_code = 'BRUTE_FORCE';
    SAVEPOINT before_window_change;
    UPDATE detection_rules SET time_window_seconds = 5 WHERE rule_code = 'BRUTE_FORCE'; -- ERROR (min 10)
    ROLLBACK TO SAVEPOINT before_window_change;                -- undo only the failed part
COMMIT;                                                         -- severity change is kept
SELECT rule_code, severity, time_window_seconds FROM detection_rules WHERE rule_code = 'BRUTE_FORCE';

\echo '--- Restore original values used by the application ---'
BEGIN;
    SET LOCAL threatlens.app_user = 'viva_demo';
    UPDATE detection_rules SET threshold = 5, severity = 'high' WHERE rule_code = 'BRUTE_FORCE';
COMMIT;

\echo '--- Every committed change above was written to audit_logs by the trigger ---'
SELECT audit_id, table_name, operation, record_id, changed_by, changed_at
FROM audit_logs WHERE changed_by = 'viva_demo' ORDER BY audit_id;

-- Isolation demo (needs TWO pgAdmin/psql windows):
--   Window A: BEGIN; UPDATE detection_rules SET threshold = 99 WHERE rule_id = 1;
--   Window B: SELECT threshold FROM detection_rules WHERE rule_id = 1;  -- still old value
--   Window A: COMMIT;
--   Window B: SELECT threshold FROM detection_rules WHERE rule_id = 1;  -- now 99
