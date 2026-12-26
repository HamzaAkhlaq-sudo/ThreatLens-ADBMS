"""
Audit logs (PostgreSQL table audit_logs).
Rows come from two places:
  source = TRIGGER : written automatically by PostgreSQL triggers
  source = BACKEND : written by the backend for MongoDB changes
"""
from typing import Optional

from fastapi import APIRouter, Depends, Query

from app.database.postgres import get_pg_connection
from app.middleware.auth import get_current_user

router = APIRouter(prefix="/api/audit-logs", tags=["Audit Logs"])


@router.get("")
def list_audit_logs(
    table_name: Optional[str] = None,
    operation: Optional[str] = None,
    source: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: dict = Depends(get_current_user),
):
    # Build WHERE with placeholders (%s) - values are never pasted into the SQL text,
    # which prevents SQL injection.
    conditions, params = [], []
    if table_name:
        conditions.append("table_name = %s")
        params.append(table_name)
    if operation:
        conditions.append("operation = %s")
        params.append(operation.upper())
    if source:
        conditions.append("source = %s")
        params.append(source.upper())
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with get_pg_connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS n FROM audit_logs {where}", params).fetchone()["n"]
        rows = conn.execute(
            f"""SELECT audit_id, table_name, operation, record_id, old_data, new_data,
                       changed_by, source, changed_at
                FROM audit_logs {where}
                ORDER BY changed_at DESC, audit_id DESC
                LIMIT %s OFFSET %s""",
            params + [limit, offset],
        ).fetchall()
        tables = [r["table_name"] for r in conn.execute(
            "SELECT DISTINCT table_name FROM audit_logs ORDER BY table_name").fetchall()]
    return {"items": rows, "total": total, "tables": tables}
