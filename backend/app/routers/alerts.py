"""
Alert management (MongoDB collection: alerts).
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import serialize, to_object_id, utc_now
from app.schemas.alerts import AlertAssign, AlertUpdate
from app.services.assignment_service import check_assign_permission, validate_assignee
from app.services.audit_service import log_mongo_change
from app.services.profile_service import refresh_risk

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])

# $lookup that brings only safe user fields (never the password hash)
ASSIGNEE_LOOKUP = {"$lookup": {
    "from": "users", "localField": "assigned_to", "foreignField": "_id", "as": "assignee",
    "pipeline": [{"$project": {"username": 1, "full_name": 1}}],
}}


@router.get("")
def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    rule_code: Optional[str] = None,
    source_ip: Optional[str] = None,
    assigned_to_me: bool = False,
    limit: int = 200,
    user: dict = Depends(get_current_user),
):
    match: dict = {}
    if status:
        match["status"] = status
    if severity:
        match["severity"] = severity
    if rule_code:
        match["rule_code"] = rule_code
    if source_ip:
        match["source_ip"] = source_ip.strip()
    if assigned_to_me:
        match["assigned_to"] = user["_id"]

    pipeline = [
        {"$match": match},
        {"$sort": {"created_at": -1}},
        {"$limit": min(max(limit, 1), 500)},
        ASSIGNEE_LOOKUP,
        {"$addFields": {"assignee": {"$first": "$assignee"}}},
        {"$project": {"event_ids": 0}},          # the list does not need all event ids
    ]
    return [serialize(a) for a in db.alerts.aggregate(pipeline)]


@router.get("/{alert_id}")
def get_alert(alert_id: str, user: dict = Depends(get_current_user)):
    oid = to_object_id(alert_id, "alert id")
    pipeline = [
        {"$match": {"_id": oid}},
        # JOIN-like 1: the security events that caused the alert
        {"$lookup": {"from": "security_events", "localField": "event_ids", "foreignField": "_id",
                     "as": "events", "pipeline": [{"$sort": {"timestamp": 1}}]}},
        # JOIN-like 2: the assigned analyst
        ASSIGNEE_LOOKUP,
        {"$addFields": {"assignee": {"$first": "$assignee"}}},
        # JOIN-like 3: incidents that include this alert
        {"$lookup": {"from": "incidents", "localField": "_id", "foreignField": "alert_ids", "as": "incidents",
                     "pipeline": [{"$project": {"title": 1, "status": 1, "severity": 1}}]}},
    ]
    found = list(db.alerts.aggregate(pipeline))
    if not found:
        raise HTTPException(status_code=404, detail="Alert not found")
    return serialize(found[0])


@router.put("/{alert_id}")
def update_alert(alert_id: str, data: AlertUpdate, user: dict = Depends(get_current_user)):
    oid = to_object_id(alert_id, "alert id")
    changes = data.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No fields to update")
    old = db.alerts.find_one({"_id": oid}, {"status": 1, "severity": 1, "source_ip": 1})
    if old is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    changes["updated_at"] = utc_now()
    db.alerts.update_one({"_id": oid}, {"$set": changes})                      # updateOne
    refresh_risk(old["source_ip"])              # severity or false_positive changes the IP's risk score
    log_mongo_change("UPDATE", "alerts", oid, user["username"],
                     old_data={k: old.get(k) for k in data.model_dump(exclude_none=True)},
                     new_data=data.model_dump(exclude_none=True))
    return get_alert(alert_id, user)


@router.post("/{alert_id}/assign")
def assign_alert(alert_id: str, data: AlertAssign, user: dict = Depends(get_current_user)):
    oid = to_object_id(alert_id, "alert id")
    old = db.alerts.find_one({"_id": oid}, {"status": 1, "assigned_to": 1})
    if old is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    assignee_id = to_object_id(data.user_id, "user id") if data.user_id else None
    # 1. RBAC: admins assign anyone, analysts may only claim an unassigned alert (403)
    check_assign_permission(user, old.get("assigned_to"), assignee_id)
    # 2. the assignee must be an active analyst (400)
    if assignee_id:
        validate_assignee(data.user_id)

    update = {"assigned_to": assignee_id, "updated_at": utc_now()}
    if assignee_id and old["status"] == "open":
        update["status"] = "investigating"          # assigning starts the investigation
    db.alerts.update_one({"_id": oid}, {"$set": update})
    log_mongo_change("UPDATE", "alerts", oid, user["username"], new_data={"assigned_to": assignee_id})
    return get_alert(alert_id, user)
