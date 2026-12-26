"""
Incident management (MongoDB collection: incidents).
An incident REFERENCES one or more alerts (alert_ids) and EMBEDS its
investigation notes and its history (arrays inside the same document).
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import serialize, to_object_id, utc_now
from app.schemas.incidents import IncidentCreate, IncidentUpdate
from app.services.assignment_service import check_assign_permission, validate_assignee
from app.services.audit_service import log_mongo_change

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])

SAFE_USER_PIPELINE = [{"$project": {"username": 1, "full_name": 1}}]


@router.get("")
def list_incidents(status: Optional[str] = None, severity: Optional[str] = None,
                   user: dict = Depends(get_current_user)):
    match: dict = {}
    if status:
        match["status"] = status
    if severity:
        match["severity"] = severity
    pipeline = [
        {"$match": match},
        {"$sort": {"created_at": -1}},
        {"$lookup": {"from": "users", "localField": "assigned_to", "foreignField": "_id",
                     "as": "assignee", "pipeline": SAFE_USER_PIPELINE}},
        {"$addFields": {"assignee": {"$first": "$assignee"},
                        "alert_count": {"$size": "$alert_ids"},
                        "note_count": {"$size": "$notes"}}},
        {"$project": {"history": 0, "notes": 0, "playbook": 0}},
    ]
    return [serialize(i) for i in db.incidents.aggregate(pipeline)]


@router.post("", status_code=201)
def create_incident(data: IncidentCreate, user: dict = Depends(get_current_user)):
    alert_ids = list(dict.fromkeys(to_object_id(a, "alert id") for a in data.alert_ids))
    # Reference validation: every alert id must exist
    if db.alerts.count_documents({"_id": {"$in": alert_ids}}) != len(alert_ids):
        raise HTTPException(status_code=400, detail="One or more alerts do not exist")

    assigned_to = None
    if data.assigned_to:
        assigned_to = to_object_id(data.assigned_to, "user id")
        check_assign_permission(user, None, assigned_to)   # analysts may only assign to themselves
        validate_assignee(data.assigned_to)
    now = utc_now()
    history = [{"action": "created", "by": user["username"], "at": now,
                "details": f"Incident created from {len(alert_ids)} alert(s)"}]
    if assigned_to:
        assignee = db.users.find_one({"_id": assigned_to}, {"username": 1})
        history.append({"action": "assigned", "by": user["username"], "at": now,
                        "details": f"Assigned to {assignee['username']}"})

    incident = {
        "title": data.title,
        "description": data.description,
        "severity": data.severity,
        "status": "open",
        "alert_ids": alert_ids,            # REFERENCES to alerts
        "assigned_to": assigned_to,        # REFERENCE to users
        "created_by": user["_id"],
        "notes": [],                       # EMBEDDED notes
        "history": history,                # EMBEDDED history
        "created_at": now,
        "updated_at": now,
    }
    result = db.incidents.insert_one(incident)
    # alerts that are still "open" are now being investigated (updateMany)
    db.alerts.update_many({"_id": {"$in": alert_ids}, "status": "open"},
                          {"$set": {"status": "investigating", "updated_at": now}})
    log_mongo_change("INSERT", "incidents", result.inserted_id, user["username"],
                     new_data={"title": data.title, "severity": data.severity, "alerts": len(alert_ids)})
    incident["_id"] = result.inserted_id
    return serialize(incident)


@router.get("/{incident_id}")
def get_incident(incident_id: str, user: dict = Depends(get_current_user)):
    oid = to_object_id(incident_id, "incident id")
    pipeline = [
        {"$match": {"_id": oid}},
        # JOIN-like: related alerts
        {"$lookup": {"from": "alerts", "localField": "alert_ids", "foreignField": "_id", "as": "alerts",
                     "pipeline": [{"$project": {"event_ids": 0}}]}},
        {"$lookup": {"from": "users", "localField": "assigned_to", "foreignField": "_id",
                     "as": "assignee", "pipeline": SAFE_USER_PIPELINE}},
        {"$lookup": {"from": "users", "localField": "created_by", "foreignField": "_id",
                     "as": "creator", "pipeline": SAFE_USER_PIPELINE}},
        {"$addFields": {"assignee": {"$first": "$assignee"}, "creator": {"$first": "$creator"}}},
    ]
    found = list(db.incidents.aggregate(pipeline))
    if not found:
        raise HTTPException(status_code=404, detail="Incident not found")
    return serialize(found[0])


@router.put("/{incident_id}")
def update_incident(incident_id: str, data: IncidentUpdate, user: dict = Depends(get_current_user)):
    oid = to_object_id(incident_id, "incident id")
    old = db.incidents.find_one({"_id": oid})
    if old is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    now = utc_now()
    set_fields: dict = {}
    history: list = []
    push: dict = {}

    if data.status and data.status != old["status"]:
        set_fields["status"] = data.status
        history.append({"action": "status_changed", "by": user["username"], "at": now,
                        "details": f"{old['status']} -> {data.status}"})
    if data.severity and data.severity != old["severity"]:
        set_fields["severity"] = data.severity
        history.append({"action": "severity_changed", "by": user["username"], "at": now,
                        "details": f"{old['severity']} -> {data.severity}"})
    if data.unassign:
        check_assign_permission(user, old.get("assigned_to"), None)       # admins only
        set_fields["assigned_to"] = None
        history.append({"action": "unassigned", "by": user["username"], "at": now, "details": "Unassigned"})
    elif data.assigned_to:
        new_id = to_object_id(data.assigned_to, "user id")
        check_assign_permission(user, old.get("assigned_to"), new_id)     # analyst: claim only
        validate_assignee(data.assigned_to)
        if new_id != old.get("assigned_to"):
            assignee = db.users.find_one({"_id": new_id}, {"username": 1})
            set_fields["assigned_to"] = new_id
            history.append({"action": "assigned", "by": user["username"], "at": now,
                            "details": f"Assigned to {assignee['username']}"})
    if data.note:
        push["notes"] = {"text": data.note.strip(), "author": user["username"], "created_at": now}
        history.append({"action": "note_added", "by": user["username"], "at": now, "details": "Investigation note added"})

    if not set_fields and not push:
        raise HTTPException(status_code=400, detail="Nothing to update")

    set_fields["updated_at"] = now
    push["history"] = {"$each": history}
    db.incidents.update_one({"_id": oid}, {"$set": set_fields, "$push": push})   # $set + $push in one update

    log_mongo_change("UPDATE", "incidents", oid, user["username"],
                     old_data={k: old.get(k) for k in set_fields if k != "updated_at"},
                     new_data={**{k: v for k, v in set_fields.items() if k != "updated_at"},
                               **({"note": data.note} if data.note else {})})
    return get_incident(incident_id, user)
