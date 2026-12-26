-- =====================================================================
-- ThreatLens - Indexes & query optimization demo (EXPLAIN / EXPLAIN ANALYZE)
--   psql -U postgres -d threatlens -f database/postgresql_query_optimization.sql
--
-- Our real tables are small, so PostgreSQL would scan them quickly anyway.
-- To SEE the difference an index makes, we copy the audit_logs structure into a
-- demo table, fill it with 200,000 rows, and compare plans before/after an index.
-- The demo table is dropped at the end, the real tables are not touched.
--
-- EXPLAIN          -> shows the PLAN PostgreSQL will use (does not run the query)
-- EXPLAIN ANALYZE  -> runs the query and shows the real time of each step
--   Seq Scan   = reads every row of the table (slow on big tables)
--   Index Scan / Bitmap Index Scan = jumps directly to the matching rows
-- =====================================================================

DROP TABLE IF EXISTS audit_logs_perf_demo;
CREATE TABLE audit_logs_perf_demo (LIKE audit_logs INCLUDING DEFAULTS);

-- generate_series creates 200,000 fake audit rows quickly
INSERT INTO audit_logs_perf_demo (audit_id, table_name, operation, record_id, changed_by, source, changed_at)
SELECT g,
       (ARRAY['detection_rules','system_settings','suspicious_ips','mongo:alerts','mongo:incidents'])[1 + g % 5],
       (ARRAY['INSERT','UPDATE','DELETE'])[1 + g % 3],
       (g % 500)::TEXT,
       'user_' || (g % 40),
       CASE WHEN g % 5 >= 3 THEN 'BACKEND' ELSE 'TRIGGER' END,
       NOW() - (g || ' seconds')::INTERVAL
FROM generate_series(1, 200000) AS g;

ANALYZE audit_logs_perf_demo;   -- refresh table statistics for the planner

\echo '=== 1. BEFORE index: filter by changed_by (expect Seq Scan) ==='
EXPLAIN ANALYZE
SELECT * FROM audit_logs_perf_demo WHERE changed_by = 'user_7';

\echo '=== 2. BEFORE index: latest 50 changes (expect Seq Scan + Sort) ==='
EXPLAIN ANALYZE
SELECT * FROM audit_logs_perf_demo ORDER BY changed_at DESC LIMIT 50;

-- Create the indexes
CREATE INDEX idx_perf_changed_by ON audit_logs_perf_demo (changed_by);
CREATE INDEX idx_perf_changed_at ON audit_logs_perf_demo (changed_at DESC);
CREATE INDEX idx_perf_table_op   ON audit_logs_perf_demo (table_name, operation);
ANALYZE audit_logs_perf_demo;

\echo '=== 3. AFTER index: same filter (expect Bitmap/Index Scan, much faster) ==='
EXPLAIN ANALYZE
SELECT * FROM audit_logs_perf_demo WHERE changed_by = 'user_7';

\echo '=== 4. AFTER index: latest 50 changes (expect Index Scan, no Sort) ==='
EXPLAIN ANALYZE
SELECT * FROM audit_logs_perf_demo ORDER BY changed_at DESC LIMIT 50;

\echo '=== 5. Composite index (table_name, operation) ==='
EXPLAIN ANALYZE
SELECT COUNT(*) FROM audit_logs_perf_demo
WHERE table_name = 'detection_rules' AND operation = 'UPDATE';

\echo '=== 6. Optimization tip: a function on the column prevents index use ==='
-- BAD: LOWER(changed_by) cannot use idx_perf_changed_by -> Seq Scan
EXPLAIN SELECT * FROM audit_logs_perf_demo WHERE LOWER(changed_by) = 'user_7';
-- GOOD: compare the raw column -> index can be used
EXPLAIN SELECT * FROM audit_logs_perf_demo WHERE changed_by = 'user_7';

\echo '=== 7. Plans of the REAL application queries ==='
EXPLAIN SELECT * FROM audit_logs ORDER BY changed_at DESC LIMIT 100;
EXPLAIN SELECT * FROM detection_rules WHERE rule_code = 'BRUTE_FORCE' AND is_enabled = TRUE;
EXPLAIN SELECT * FROM suspicious_ips WHERE ip_address = '185.220.101.45';

-- Clean up
DROP TABLE audit_logs_perf_demo;
