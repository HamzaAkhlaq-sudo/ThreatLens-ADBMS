"""
Detection rules, suspicious IP list and system settings (PostgreSQL).
Reading is allowed for every logged-in user; changes require admin.
Every change is recorded automatically in audit_logs by PostgreSQL triggers.
"""
import psycopg
from fastapi import APIRouter, Depends, HTTPException

from app.middleware.auth import get_current_user, require_admin
from app.schemas.rules import RuleUpdate, SettingUpdate, SuspiciousIpCreate
from app.services import rules_service

router = APIRouter(prefix="/api", tags=["Detection Rules & Settings"])


@router.get("/rules")
def list_rules(user: dict = Depends(get_current_user)):
    return rules_service.get_all_rules()


@router.put("/rules/{rule_id}")
def update_rule(rule_id: int, data: RuleUpdate, admin: dict = Depends(require_admin)):
    try:
        return rules_service.update_rule(rule_id, data.model_dump(exclude_none=True), admin["username"])
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except psycopg.errors.CheckViolation as exc:
        # a CHECK constraint stopped the update; the transaction was rolled back
        raise HTTPException(status_code=400, detail=f"Constraint violation: {exc.diag.constraint_name}")


@router.post("/rules/{rule_id}/transaction-demo")
def transaction_demo(rule_id: int, admin: dict = Depends(require_admin)):
    """Runs a transaction that fails on purpose to show ROLLBACK."""
    try:
        return rules_service.transaction_rollback_demo(rule_id, admin["username"])
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/suspicious-ips")
def list_suspicious_ips(user: dict = Depends(get_current_user)):
    return rules_service.get_suspicious_ips()


@router.post("/suspicious-ips", status_code=201)
def add_suspicious_ip(data: SuspiciousIpCreate, admin: dict = Depends(require_admin)):
    try:
        return rules_service.add_suspicious_ip(str(data.ip_address), data.reason.strip(), admin["username"])
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="This IP is already on the list")
    except psycopg.errors.CheckViolation as exc:
        raise HTTPException(status_code=400, detail=f"Constraint violation: {exc.diag.constraint_name}")


@router.delete("/suspicious-ips/{ip_id}")
def delete_suspicious_ip(ip_id: int, admin: dict = Depends(require_admin)):
    if not rules_service.delete_suspicious_ip(ip_id, admin["username"]):
        raise HTTPException(status_code=404, detail="IP not found")
    return {"deleted": True}


@router.get("/settings")
def list_settings(user: dict = Depends(get_current_user)):
    return rules_service.get_settings()


@router.put("/settings/{setting_key}")
def update_setting(setting_key: str, data: SettingUpdate, admin: dict = Depends(require_admin)):
    try:
        row = rules_service.update_setting(setting_key, data.setting_value.strip(), admin["username"])
    except psycopg.errors.CheckViolation:
        raise HTTPException(status_code=400, detail="Invalid value for this setting type (CHECK constraint)")
    if row is None:
        raise HTTPException(status_code=404, detail="Setting not found")
    return row
