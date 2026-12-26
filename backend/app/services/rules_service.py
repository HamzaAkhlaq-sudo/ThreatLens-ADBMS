"""
Detection rules, suspicious IPs and system settings (PostgreSQL).

This file contains the TRANSACTION examples of the project:
  - update_rule(): updates a rule AND two settings rows in ONE transaction
  - transaction_rollback_demo(): shows that an error undoes the whole transaction
"""
import psycopg

from app.database.postgres import get_pg_connection, set_app_user


def _clean(row: dict) -> dict:
    """Convert PostgreSQL types (INET, timestamps) into JSON friendly values."""
    return {k: (str(v) if k == "ip_address" else v) for k, v in row.items()}


# ---------------------------------------------------------------- rules
def get_all_rules() -> list[dict]:
    with get_pg_connection() as conn:
        return conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()


def get_enabled_rules() -> dict:
    """Return enabled rules as a dictionary: {'BRUTE_FORCE': {...}, ...}"""
    with get_pg_connection() as conn:
        rows = conn.execute("SELECT * FROM detection_rules WHERE is_enabled = TRUE").fetchall()
    return {row["rule_code"]: row for row in rows}


def update_rule(rule_id: int, changes: dict, username: str) -> dict:
    """
    TRANSACTION: three statements that must succeed or fail together.
      1. UPDATE detection_rules ...
      2. UPDATE system_settings  rules_last_updated_by
      3. UPDATE system_settings  rules_last_updated_at
    If any statement fails (e.g. a CHECK constraint), ROLLBACK undoes all of them.
    """
    allowed = ["threshold", "time_window_seconds", "severity", "is_enabled"]
    changes = {k: v for k, v in changes.items() if k in allowed and v is not None}
    if not changes:
        raise ValueError("No fields to update")

    # Build "threshold = %s, severity = %s" from the allowed column names only
    set_clause = ", ".join(f"{column} = %s" for column in changes)
    values = list(changes.values()) + [rule_id]

    conn = get_pg_connection()
    try:
        cur = conn.cursor()
        # psycopg sends BEGIN automatically before the first statement
        set_app_user(cur, username)                       # used by the audit trigger
        cur.execute(f"UPDATE detection_rules SET {set_clause} WHERE rule_id = %s RETURNING *", values)
        rule = cur.fetchone()
        if rule is None:
            raise LookupError(f"Rule {rule_id} not found")
        cur.execute("UPDATE system_settings SET setting_value = %s WHERE setting_key = 'rules_last_updated_by'",
                    (username,))
        cur.execute("UPDATE system_settings SET setting_value = NOW()::TEXT WHERE setting_key = 'rules_last_updated_at'")
        conn.commit()                                     # COMMIT: all three changes saved
        return rule
    except Exception:
        conn.rollback()                                   # ROLLBACK: none of the changes saved
        raise
    finally:
        conn.close()


def transaction_rollback_demo(rule_id: int, username: str) -> dict:
    """
    Demonstrates ROLLBACK from the application:
      step 1 - valid update   (threshold + 1)
      step 2 - invalid update (threshold = -1 breaks CHECK chk_rules_threshold)
    Because step 2 fails, the transaction is rolled back and step 1 is undone too.
    """
    conn = get_pg_connection()
    try:
        before = conn.execute("SELECT threshold FROM detection_rules WHERE rule_id = %s", (rule_id,)).fetchone()
        conn.commit()
        if before is None:
            raise LookupError(f"Rule {rule_id} not found")

        steps = []
        error_message = None
        try:
            cur = conn.cursor()
            set_app_user(cur, username)
            cur.execute("UPDATE detection_rules SET threshold = threshold + 1 WHERE rule_id = %s RETURNING threshold",
                        (rule_id,))
            steps.append(f"Step 1 OK: threshold changed to {cur.fetchone()['threshold']} (not committed yet)")
            cur.execute("UPDATE detection_rules SET threshold = -1 WHERE rule_id = %s", (rule_id,))
            conn.commit()
        except psycopg.errors.CheckViolation as exc:
            error_message = str(exc).splitlines()[0]
            steps.append(f"Step 2 FAILED: {error_message}")
            conn.rollback()
            steps.append("ROLLBACK executed: step 1 was undone as well")

        after = conn.execute("SELECT threshold FROM detection_rules WHERE rule_id = %s", (rule_id,)).fetchone()
        conn.commit()
        return {
            "threshold_before": before["threshold"],
            "threshold_after": after["threshold"],
            "steps": steps,
            "error": error_message,
            "unchanged": before["threshold"] == after["threshold"],
        }
    finally:
        conn.close()


# ---------------------------------------------------------------- suspicious IPs
def get_suspicious_ips() -> list[dict]:
    with get_pg_connection() as conn:
        rows = conn.execute("SELECT * FROM suspicious_ips ORDER BY added_at DESC").fetchall()
    return [_clean(r) for r in rows]


def find_suspicious_ip(ip_address: str) -> dict | None:
    with get_pg_connection() as conn:
        row = conn.execute("SELECT * FROM suspicious_ips WHERE ip_address = %s::inet", (ip_address,)).fetchone()
    return _clean(row) if row else None


def add_suspicious_ip(ip_address: str, reason: str, username: str) -> dict:
    with get_pg_connection() as conn:
        cur = conn.cursor()
        set_app_user(cur, username)
        cur.execute(
            """
            INSERT INTO suspicious_ips (ip_address, reason, rule_id, added_by)
            VALUES (%s::inet, %s, (SELECT rule_id FROM detection_rules WHERE rule_code = 'SUSPICIOUS_IP'), %s)
            RETURNING *
            """,
            (ip_address, reason, username),
        )
        return _clean(cur.fetchone())


def delete_suspicious_ip(ip_id: int, username: str) -> bool:
    with get_pg_connection() as conn:
        cur = conn.cursor()
        set_app_user(cur, username)
        cur.execute("DELETE FROM suspicious_ips WHERE ip_id = %s", (ip_id,))
        return cur.rowcount == 1


# ---------------------------------------------------------------- settings
def get_settings() -> list[dict]:
    with get_pg_connection() as conn:
        return conn.execute("SELECT * FROM system_settings ORDER BY setting_key").fetchall()


def get_setting(key: str, default: str | None = None) -> str | None:
    with get_pg_connection() as conn:
        row = conn.execute("SELECT setting_value FROM system_settings WHERE setting_key = %s", (key,)).fetchone()
    return row["setting_value"] if row else default


def update_setting(key: str, value: str, username: str) -> dict | None:
    with get_pg_connection() as conn:
        cur = conn.cursor()
        set_app_user(cur, username)
        cur.execute("UPDATE system_settings SET setting_value = %s WHERE setting_key = %s RETURNING *", (value, key))
        return cur.fetchone()
