"""
PostgreSQL connection (psycopg 3).

PostgreSQL stores: detection_rules, suspicious_ips, system_settings, audit_logs.

psycopg starts a transaction automatically with the first statement
(autocommit is OFF by default). Nothing is saved until conn.commit().
conn.rollback() undoes everything since the transaction started.
"""
import psycopg
from psycopg.rows import dict_row

from app.config import settings


def get_pg_connection() -> psycopg.Connection:
    """Open a new connection. Rows are returned as dictionaries."""
    return psycopg.connect(
        host=settings.POSTGRES_HOST,
        port=settings.POSTGRES_PORT,
        dbname=settings.POSTGRES_DB,
        user=settings.POSTGRES_USER,
        password=settings.POSTGRES_PASSWORD,
        row_factory=dict_row,
        connect_timeout=5,
    )


def set_app_user(cursor, username: str) -> None:
    """
    Tell the audit trigger which application user is making the change.
    set_config(..., true) is the same as SET LOCAL: it lasts only until the
    current transaction ends. The trigger reads it with current_setting().
    """
    cursor.execute("SELECT set_config('threatlens.app_user', %s, true)", (username,))


def check_postgres() -> bool:
    try:
        with get_pg_connection() as conn:
            conn.execute("SELECT 1")
        return True
    except psycopg.Error as exc:
        print(f"[PostgreSQL] connection failed: {exc}")
        return False
