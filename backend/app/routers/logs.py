"""
Security logs (MongoDB collection: security_events).

GET  /api/logs            -> searchable, paginated list
POST /api/logs            -> add one event manually (runs detection)
POST /api/logs/simulate   -> generate attack/normal events (runs detection)
GET  /api/logs/sources    -> log sources for the dropdown
GET  /api/logs/{id}       -> one event + its log source ($lookup) + related alerts
"""
import random
import re
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import serialize, to_object_id, utc_now
from app.schemas.logs import LogCreate, SimulateRequest
from app.services import rules_service
from app.services.event_service import create_event, get_source_id

router = APIRouter(prefix="/api/logs", tags=["Security Logs"])


@router.get("")
def list_logs(
    ip_address: Optional[str] = None,
    username: Optional[str] = None,
    event_type: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    user: dict = Depends(get_current_user),
):
    # Build the MongoDB filter step by step from the query parameters
    query: dict = {}
    if ip_address:
        query["ip_address"] = ip_address.strip()        # uses idx_ip_timestamp
    if username:
        query["username"] = username.strip()            # uses idx_username
    if event_type:
        query["event_type"] = event_type
    if status:
        query["status"] = status
    if start or end:
        query["timestamp"] = {}
        if start:
            query["timestamp"]["$gte"] = start
        if end:
            query["timestamp"]["$lte"] = end
    if search:
        pattern = {"$regex": re.escape(search.strip()), "$options": "i"}   # escape user input
        query["$or"] = [{"description": pattern}, {"ip_address": pattern}, {"username": pattern}]

    total = db.security_events.count_documents(query)
    cursor = (db.security_events.find(query)
              .sort("timestamp", -1)
              .skip((page - 1) * page_size)
              .limit(page_size))
    return {"items": [serialize(e) for e in cursor], "total": total, "page": page, "page_size": page_size}


@router.get("/sources")
def list_sources(user: dict = Depends(get_current_user)):
    return [serialize(s) for s in db.log_sources.find().sort("name", 1)]


@router.post("", status_code=201)
def add_log(data: LogCreate, user: dict = Depends(get_current_user)):
    source_id = None
    if data.source_id:
        source_id = to_object_id(data.source_id, "source id")
        # MongoDB does not enforce references, so we check the source exists
        if db.log_sources.count_documents({"_id": source_id}) == 0:
            raise HTTPException(status_code=400, detail="Log source does not exist")
    event, alerts = create_event(
        str(data.ip_address), data.username or None, data.event_type, data.status, data.description,
        source_id, data.timestamp, data.metadata or {"added_by": user["username"]},
    )
    return {"event": serialize(event), "alerts": alerts}


@router.post("/simulate", status_code=201)
def simulate(data: SimulateRequest, user: dict = Depends(get_current_user)):
    max_events = int(rules_service.get_setting("max_simulated_events", "50"))
    count = min(data.count, max_events)
    source_id = get_source_id("Log Simulator")
    now = utc_now()
    ip = str(data.ip_address) if data.ip_address else None
    plans = []   # list of (ip, username, event_type, status, description)

    if data.scenario == "brute_force":
        ip = ip or f"203.0.113.{random.randint(2, 254)}"
        target = random.choice(["admin", "root", "administrator"])
        plans = [(ip, target, "login_failed", "failure", f"Invalid password for {target}") for _ in range(count)]

    elif data.scenario == "multi_username":
        ip = ip or f"192.0.2.{random.randint(2, 254)}"
        names = ["root", "admin", "test", "guest", "oracle", "backup", "ubuntu", "postgres",
                 "user", "support", "ftp", "mysql", "deploy", "git", "pi"]
        plans = [(ip, names[i % len(names)] + ("" if i < len(names) else str(i)), "login_failed", "failure",
                  "Unknown user") for i in range(count)]

    elif data.scenario == "suspicious_ip":
        if not ip:
            listed = rules_service.get_suspicious_ips()
            if not listed:
                raise HTTPException(status_code=400, detail="The suspicious IP list is empty. An admin can add an IP on the Detection Rules page.")
            ip = listed[0]["ip_address"]
        plans = [(ip, "hamza", "login_failed", "failure", "Login attempt from listed IP")] * min(count, 3)

    else:  # normal traffic
        users = ["sara.khan", "ali.raza", "hamza", "fatima", "usman"]
        for _ in range(count):
            u = random.choice(users)
            ok = random.random() > 0.2
            plans.append((ip or f"10.0.0.{random.randint(10, 60)}", u,
                          "login_success" if ok else "login_failed",
                          "success" if ok else "failure",
                          "User logged in successfully" if ok else "Invalid password"))

    created, alerts = 0, {}
    for i, (p_ip, p_user, p_type, p_status, p_desc) in enumerate(plans):
        # spread events over the last few seconds, oldest first
        ts = now - timedelta(seconds=(len(plans) - i) * 2)
        _, event_alerts = create_event(p_ip, p_user, p_type, p_status, p_desc, source_id, ts,
                                       {"simulated": True, "scenario": data.scenario, "by": user["username"]})
        created += 1
        for a in event_alerts:
            # remember each alert once; keep "created" if it was created during this run
            if alerts.get(a["alert_id"], {}).get("action") != "created":
                alerts[a["alert_id"]] = a

    return {"scenario": data.scenario, "events_created": created, "alerts": list(alerts.values())}


@router.get("/{log_id}")
def get_log(log_id: str, user: dict = Depends(get_current_user)):
    oid = to_object_id(log_id, "log id")
    pipeline = [
        {"$match": {"_id": oid}},
        # JOIN-like: attach the log source document
        {"$lookup": {"from": "log_sources", "localField": "source_id", "foreignField": "_id", "as": "source"}},
        {"$addFields": {"source": {"$first": "$source"}}},
        # attach the alerts whose event_ids array contains this event
        {"$lookup": {"from": "alerts", "localField": "_id", "foreignField": "event_ids", "as": "alerts",
                     "pipeline": [{"$project": {"title": 1, "severity": 1, "status": 1}}]}},
    ]
    found = list(db.security_events.aggregate(pipeline))
    if not found:
        raise HTTPException(status_code=404, detail="Log not found")
    return serialize(found[0])
