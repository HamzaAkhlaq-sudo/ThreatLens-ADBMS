"""
Response Playbooks (MongoDB collection: playbooks).  FEATURE 3

A playbook is a checklist that tells an analyst what to do for one kind of attack.

GET    /api/playbooks                           -> list, or full-text search with ?search=
GET    /api/playbooks/suggested/{incident_id}   -> playbooks that fit the alerts of an incident
POST / PUT / DELETE /api/playbooks              -> admin only
POST   /api/incidents/{id}/playbook             -> copy a playbook into the incident
PUT    /api/incidents/{id}/playbook/steps/{no}  -> tick or untick one step
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from app.database.mongodb import db
from app.middleware.auth import get_current_user, require_admin
from app.models.documents import serialize, to_object_id, utc_now
from app.routers.incidents import get_incident
from app.schemas.playbooks import PlaybookApply, PlaybookSave, StepUpdate
from app.services.audit_service import log_mongo_change

router = APIRouter(prefix="/api", tags=["Response Playbooks"])


def to_document(data: PlaybookSave) -> dict:
    doc = data.model_dump()
    doc["rule_codes"] = list(dict.fromkeys(doc["rule_codes"]))
    doc["tags"] = list(dict.fromkeys(doc["tags"]))
    doc["steps"] = [{"step_no": i, **step} for i, step in enumerate(doc["steps"], start=1)]   # EMBEDDED
    return doc


@router.get("/playbooks")
def list_playbooks(search: Optional[str] = None, tag: Optional[str] = None, rule_code: Optional[str] = None,
                   user: dict = Depends(get_current_user)):
    query: dict = {}
    if tag:
        query["tags"] = tag.strip().lower()       # one value inside the array (multikey index)
    if rule_code:
        query["rule_codes"] = rule_code
    if search and search.strip():
        # $text uses the text index: whole words, any order, "locked" also finds "lock"
        query["$text"] = {"$search": search.strip()}
        cursor = db.playbooks.find(query, {"score": {"$meta": "textScore"}}).sort([("score", {"$meta": "textScore"})])
    else:
        cursor = db.playbooks.find(query).sort("title", 1)
    return [serialize(p) for p in cursor]


@router.get("/playbooks/suggested/{incident_id}")
def suggested_playbooks(incident_id: str, user: dict = Depends(get_current_user)):
    # incident -> its alerts -> their rule codes -> playbooks with one of those codes
    rows = list(db.incidents.aggregate([
        {"$match": {"_id": to_object_id(incident_id, "incident id")}},
        {"$lookup": {"from": "alerts", "localField": "alert_ids", "foreignField": "_id", "as": "alerts"}},
        {"$lookup": {"from": "playbooks", "localField": "alerts.rule_code", "foreignField": "rule_codes",
                     "as": "playbooks", "pipeline": [{"$sort": {"times_used": -1, "title": 1}}]}},
        {"$project": {"playbooks": 1}},
    ]))
    if not rows:
        raise HTTPException(status_code=404, detail="Incident not found")
    return serialize(rows[0]["playbooks"])


@router.post("/playbooks", status_code=201)
def create_playbook(data: PlaybookSave, admin: dict = Depends(require_admin)):
    now = utc_now()
    doc = {**to_document(data), "times_used": 0, "created_by": admin["username"], "created_at": now, "updated_at": now}
    doc["_id"] = db.playbooks.insert_one(doc).inserted_id
    log_mongo_change("INSERT", "playbooks", doc["_id"], admin["username"], new_data={"title": data.title})
    return serialize(doc)


@router.put("/playbooks/{playbook_id}")
def update_playbook(playbook_id: str, data: PlaybookSave, admin: dict = Depends(require_admin)):
    oid = to_object_id(playbook_id, "playbook id")
    old = db.playbooks.find_one_and_update({"_id": oid}, {"$set": {**to_document(data), "updated_at": utc_now()}})
    if old is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    log_mongo_change("UPDATE", "playbooks", oid, admin["username"],
                     old_data={"title": old["title"], "steps": len(old["steps"])},
                     new_data={"title": data.title, "steps": len(data.steps)})
    return serialize(db.playbooks.find_one({"_id": oid}))


@router.delete("/playbooks/{playbook_id}")
def delete_playbook(playbook_id: str, admin: dict = Depends(require_admin)):
    old = db.playbooks.find_one_and_delete({"_id": to_object_id(playbook_id, "playbook id")})
    if old is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    log_mongo_change("DELETE", "playbooks", old["_id"], admin["username"], old_data={"title": old["title"]})
    return {"deleted": True}         # incidents keep their own copy of the steps


@router.post("/incidents/{incident_id}/playbook", status_code=201)
def apply_playbook(incident_id: str, data: PlaybookApply, user: dict = Depends(get_current_user)):
    oid = to_object_id(incident_id, "incident id")
    playbook = db.playbooks.find_one({"_id": to_object_id(data.playbook_id, "playbook id")})
    if playbook is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    now = utc_now()
    # SNAPSHOT: copy the steps, so later edits of the playbook do not change this investigation
    snapshot = {
        "playbook_id": playbook["_id"], "title": playbook["title"], "applied_by": user["username"], "applied_at": now,
        "steps": [{**step, "done": False, "done_by": None, "done_at": None}
                  for step in playbook["steps"]],
    }
    # The filter also checks that no step is done yet, so finished work cannot be overwritten.
    # Check and update happen together because one update_one on one document is atomic.
    result = db.incidents.update_one(
        {"_id": oid, "playbook.steps.done": {"$ne": True}},
        {"$set": {"playbook": snapshot, "updated_at": now},
         "$push": {"history": {"action": "playbook_applied", "by": user["username"], "at": now,
                               "details": playbook["title"]}}})
    if result.matched_count == 0:
        if db.incidents.count_documents({"_id": oid}) == 0:
            raise HTTPException(status_code=404, detail="Incident not found")
        raise HTTPException(status_code=409, detail="This incident already has a playbook with finished steps")
    db.playbooks.update_one({"_id": playbook["_id"]}, {"$inc": {"times_used": 1}})
    log_mongo_change("UPDATE", "incidents", oid, user["username"], new_data={"playbook": playbook["title"]})
    return get_incident(incident_id, user)


@router.put("/incidents/{incident_id}/playbook/steps/{step_no}")
def update_step(incident_id: str, step_no: int, data: StepUpdate, user: dict = Depends(get_current_user)):
    oid = to_object_id(incident_id, "incident id")
    now = utc_now()
    step = {"playbook.steps.$[s].done": data.done,
            "playbook.steps.$[s].done_by": user["username"] if data.done else None,
            "playbook.steps.$[s].done_at": now if data.done else None}
    # $[s] with array_filters changes only the array element whose step_no matches
    result = db.incidents.update_one(
        {"_id": oid, "playbook.steps.step_no": step_no},
        {"$set": {**step, "updated_at": now},
         "$push": {"history": {"action": "step_done" if data.done else "step_reopened", "by": user["username"],
                               "at": now, "details": f"Playbook step {step_no}"}}},
        array_filters=[{"s.step_no": step_no}])
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Incident or playbook step not found")
    log_mongo_change("UPDATE", "incidents", oid, user["username"],
                     new_data={"playbook_step": step_no, "done": data.done})
    return get_incident(incident_id, user)
