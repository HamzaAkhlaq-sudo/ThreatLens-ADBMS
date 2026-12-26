"""
Audit logging for MongoDB changes.

PostgreSQL triggers only see PostgreSQL tables. They cannot detect that a
document changed in MongoDB. So for MongoDB changes the BACKEND inserts the
audit row itself, with source = 'BACKEND' and table_name = 'mongo:<collection>'.
"""
import json

import psycopg

from app.database.postgres import get_pg_connection
from app.models.documents import serialize


def log_mongo_change(operation: str, collection: str, record_id, changed_by: str,
                     old_data: dict | None = None, new_data: dict | None = None) -> None:
    try:
        with get_pg_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (table_name, operation, record_id, old_data, new_data, changed_by, source)
                VALUES (%s, %s, %s, %s, %s, %s, 'BACKEND')
                """,
                (
                    f"mongo:{collection}",
                    operation,
                    str(record_id),
                    json.dumps(serialize(old_data), default=str) if old_data else None,
                    json.dumps(serialize(new_data), default=str) if new_data else None,
                    changed_by,
                ),
            )
            # leaving the "with" block without an error COMMITs the transaction
    except psycopg.Error as exc:
        # The MongoDB change already happened; do not fail the request, but report it.
        print(f"[audit] could not write audit log: {exc}")
