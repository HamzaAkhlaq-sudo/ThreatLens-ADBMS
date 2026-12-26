"""
Creating security events (MongoDB collection: security_events).
Used by the Security Logs page, the simulator and the login endpoint.
Every new event is passed to the detection engine.
"""
from app.database.mongodb import db
from app.models.documents import utc_now
from app.services import profile_service
from app.services.detection_service import run_detection


def create_event(ip_address: str, username: str | None, event_type: str, status: str,
                 description: str, source_id=None, timestamp=None, metadata: dict | None = None) -> tuple[dict, list]:
    """Insert one event and run detection. Returns (event, alerts)."""
    now = utc_now()
    event = {
        "timestamp": timestamp or now,
        "ip_address": ip_address,
        "username": username,
        "event_type": event_type,
        "status": status,
        "description": description,
        "source_id": source_id,          # REFERENCE to log_sources._id (or None)
        "metadata": metadata or {},      # nested sub-document
        "created_at": now,
    }
    result = db.security_events.insert_one(event)   # insertOne
    event["_id"] = result.inserted_id
    profile_service.record_event(event)             # upsert the attacker profile of this IP
    alerts = run_detection(event)
    profile_service.refresh_risk(event["ip_address"])   # after detection, so new alerts count
    return event, alerts


def get_source_id(name: str):
    """Find a log source by name and return its _id (or None)."""
    source = db.log_sources.find_one({"name": name}, {"_id": 1})
    return source["_id"] if source else None
