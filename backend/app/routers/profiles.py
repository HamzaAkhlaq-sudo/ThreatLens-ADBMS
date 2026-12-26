"""
Attacker Profiles (MongoDB collection: ip_profiles).

GET  /api/ip-profiles          -> list + totals per risk level, both from ONE query ($facet)
GET  /api/ip-profiles/{ip}     -> profile + recent events + alerts + related IPs ($lookup)
PUT  /api/ip-profiles/{ip}     -> analyst tags and note
POST /api/ip-profiles/rebuild  -> recalculate all profiles ($merge), admin only
"""
import re
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.database.mongodb import db
from app.middleware.auth import get_current_user, require_admin
from app.models.documents import SEVERITIES, serialize, utc_now
from app.schemas.profiles import ProfileUpdate
from app.services import rules_service
from app.services.audit_service import log_mongo_change
from app.services.profile_service import rebuild_profiles

router = APIRouter(prefix="/api/ip-profiles", tags=["Attacker Profiles"])


@router.get("")
def list_profiles(
    risk_level: Optional[Literal["low", "medium", "high", "critical"]] = None,
    search: Optional[str] = None,
    tag: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: dict = Depends(get_current_user),
):
    match: dict = {}
    if search and search.strip():
        match["_id"] = {"$regex": "^" + re.escape(search.strip())}     # "starts with" can use the _id index
    if tag and tag.strip():
        match["tags"] = tag.strip().lower()                            # matches one value inside the array
    level = {"risk_level": risk_level} if risk_level else {}

    # $facet runs several small pipelines on the same input documents
    result = next(db.ip_profiles.aggregate([
        {"$match": match},
        {"$facet": {
            "items": [{"$match": level}, {"$sort": {"risk_score": -1, "last_seen": -1, "_id": 1}},
                      {"$skip": (page - 1) * page_size}, {"$limit": page_size}],
            "total": [{"$match": level}, {"$count": "n"}],
            "levels": [{"$group": {"_id": "$risk_level", "count": {"$sum": 1}}}],
        }},
    ]))
    levels = {s: 0 for s in SEVERITIES}
    levels.update({row["_id"]: row["count"] for row in result["levels"]})
    return {"items": [serialize(p) for p in result["items"]],
            "total": result["total"][0]["n"] if result["total"] else 0,
            "levels": levels, "page": page, "page_size": page_size}


@router.post("/rebuild")
def rebuild(admin: dict = Depends(require_admin)):
    count = rebuild_profiles()
    log_mongo_change("UPDATE", "ip_profiles", "all", admin["username"], new_data={"rebuilt": count})
    return {"profiles": count}


@router.get("/{ip}")
def get_profile(ip: str, user: dict = Depends(get_current_user)):
    found = list(db.ip_profiles.aggregate([
        {"$match": {"_id": ip}},
        {"$lookup": {"from": "security_events", "localField": "_id", "foreignField": "ip_address",
                     "as": "recent_events",
                     "pipeline": [{"$sort": {"timestamp": -1}}, {"$limit": 10}, {"$project": {"metadata": 0}}]}},
        {"$lookup": {"from": "alerts", "localField": "_id", "foreignField": "source_ip", "as": "alerts",
                     "pipeline": [{"$sort": {"created_at": -1}}, {"$limit": 10},
                                  {"$project": {"title": 1, "severity": 1, "status": 1, "created_at": 1}}]}},
        # SELF $lookup: other risky IPs that attacked at least one of the same usernames.
        # Both sides are arrays; MongoDB matches when they share any value.
        {"$lookup": {"from": "ip_profiles", "localField": "targeted_usernames",
                     "foreignField": "targeted_usernames", "as": "related_ips",
                     "pipeline": [{"$match": {"_id": {"$ne": ip}, "risk_score": {"$gte": 25}}},
                                  {"$sort": {"risk_score": -1}}, {"$limit": 5},
                                  {"$project": {"risk_score": 1, "risk_level": 1, "targeted_usernames": 1}}]}},
        # keep only the usernames that both IPs attacked
        {"$set": {"related_ips": {"$map": {"input": "$related_ips", "as": "r", "in": {
            "_id": "$$r._id", "risk_score": "$$r.risk_score", "risk_level": "$$r.risk_level",
            "shared_usernames": {"$setIntersection": ["$$r.targeted_usernames", "$targeted_usernames"]}}}}}},
    ]))
    if not found:
        raise HTTPException(status_code=404, detail="No profile for this IP")
    profile = serialize(found[0])
    # the block list lives in PostgreSQL, so it is a second query and not a $lookup
    listed = rules_service.find_suspicious_ip(ip)
    profile["blocked"] = {"ip_id": listed["ip_id"], "reason": listed["reason"]} if listed else None
    return profile


@router.put("/{ip}")
def update_profile(ip: str, data: ProfileUpdate, user: dict = Depends(get_current_user)):
    changes = data.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No fields to update")
    if "tags" in changes:
        changes["tags"] = list(dict.fromkeys(changes["tags"]))          # remove duplicates, keep order
    old = db.ip_profiles.find_one_and_update({"_id": ip}, {"$set": {**changes, "updated_at": utc_now()}})
    if old is None:
        raise HTTPException(status_code=404, detail="No profile for this IP")
    log_mongo_change("UPDATE", "ip_profiles", ip, user["username"],
                     old_data={k: old.get(k) for k in changes}, new_data=changes)
    return get_profile(ip, user)
