"""
Helpers for MongoDB documents and shared constants.

MongoDB uses ObjectId for _id. JSON has no ObjectId type, so before sending
a document to the frontend we convert every ObjectId to a string.
"""
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

SEVERITIES = ["low", "medium", "high", "critical"]
ALERT_STATUSES = ["open", "investigating", "resolved", "false_positive"]
INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved", "closed"]
EVENT_TYPES = ["login_failed", "login_success", "logout", "password_change",
               "account_locked", "port_scan", "file_access"]
LOGIN_EVENT_TYPES = ["login_failed", "login_success"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_object_id(value: str, name: str = "id") -> ObjectId:
    """Convert a string to ObjectId, or answer 400 Bad Request if it is not valid."""
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=400, detail=f"Invalid {name}: {value}")


def serialize(value):
    """Recursively convert ObjectId -> str and rename _id -> id for the frontend."""
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, list):
        return [serialize(v) for v in value]
    if isinstance(value, dict):
        result = {}
        for key, val in value.items():
            if key == "password_hash":
                continue  # never send password hashes to the frontend
            result["id" if key == "_id" else key] = serialize(val)
        return result
    return value
