-- =====================================================================
-- ThreatLens - unblock an IP address (e.g. if you blocked yourself)
--
-- Run in PowerShell from the project root, replacing the IP:
--   psql -U postgres -h localhost -d threatlens -v ip=127.0.0.1 -f database/unblock_ip.sql
--
-- Same thing as one-liners:
--   psql -U postgres -h localhost -d threatlens -c "DELETE FROM suspicious_ips WHERE ip_address = '127.0.0.1';"
-- Or switch login blocking off completely:
--   psql -U postgres -h localhost -d threatlens -c "UPDATE system_settings SET setting_value = 'false' WHERE setting_key = 'block_suspicious_ip_logins';"
--
-- The DELETE fires the audit trigger, so the unblock is recorded in audit_logs.
-- =====================================================================
\set ON_ERROR_STOP on
SET threatlens.app_user = 'unblock_script';

\echo 'Before:'
SELECT ip_id, ip_address, reason FROM suspicious_ips WHERE ip_address = :'ip'::inet;

DELETE FROM suspicious_ips WHERE ip_address = :'ip'::inet;

\echo 'After (should be empty):'
SELECT ip_id, ip_address, reason FROM suspicious_ips WHERE ip_address = :'ip'::inet;
