"""
MongoDB connection (PyMongo).

MongoDB stores: users, roles, security_events, alerts, incidents, log_sources,
ip_profiles, playbooks and the GridFS bucket evidence (evidence.files, evidence.chunks).

One MongoClient is created for the whole application; it keeps an
internal connection pool, so it is safe to share between requests.
tz_aware=True returns dates as timezone-aware UTC datetimes.
"""
from pymongo import ASCENDING, DESCENDING, TEXT, MongoClient
from pymongo.errors import PyMongoError

from app.config import settings

client = MongoClient(settings.MONGO_URI, tz_aware=True, serverSelectionTimeoutMS=5000)
db = client[settings.MONGO_DB_NAME]


def get_db():
    return db


def ensure_indexes() -> None:
    """
    Create the indexes used by the application's queries.
    create_index does nothing if the same index already exists.
    """
    db.users.create_index([("username", ASCENDING)], unique=True, name="uniq_username")
    db.users.create_index([("email", ASCENDING)], unique=True, name="uniq_email")
    db.roles.create_index([("name", ASCENDING)], unique=True, name="uniq_role_name")
    db.log_sources.create_index([("name", ASCENDING)], unique=True, name="uniq_source_name")

    # security_events: detection engine filters by ip + time window,
    # the Security Logs page filters by username, event type and time.
    db.security_events.create_index([("ip_address", ASCENDING), ("timestamp", DESCENDING)], name="idx_ip_timestamp")
    db.security_events.create_index([("username", ASCENDING)], name="idx_username")
    db.security_events.create_index([("timestamp", DESCENDING)], name="idx_timestamp")
    db.security_events.create_index([("event_type", ASCENDING), ("timestamp", DESCENDING)], name="idx_event_type_timestamp")

    # alerts: Alerts page filters by status and sorts by date
    db.alerts.create_index([("status", ASCENDING), ("created_at", DESCENDING)], name="idx_alert_status")
    db.alerts.create_index([("severity", ASCENDING)], name="idx_alert_severity")
    db.alerts.create_index([("source_ip", ASCENDING), ("rule_code", ASCENDING)], name="idx_alert_ip_rule")

    db.incidents.create_index([("status", ASCENDING), ("created_at", DESCENDING)], name="idx_incident_status")

    # ip_profiles: list sorted by risk; the array indexes are MULTIKEY (one entry per array value)
    db.ip_profiles.create_index([("risk_score", DESCENDING), ("last_seen", DESCENDING)], name="idx_profile_risk")
    db.ip_profiles.create_index([("targeted_usernames", ASCENDING)], name="idx_profile_usernames")

    # playbooks: a collection can have only ONE text index, but it can cover many fields.
    # weights: a word found in the title counts 10 times more than in a step's details
    db.playbooks.create_index(
        [("title", TEXT), ("tags", TEXT), ("description", TEXT), ("steps.title", TEXT), ("steps.details", TEXT)],
        weights={"title": 10, "tags": 5, "description": 3, "steps.title": 2, "steps.details": 1},
        name="txt_playbooks")
    db.playbooks.create_index([("rule_codes", ASCENDING)], name="idx_playbook_rule_codes")

    # evidence.files: files of one incident, newest first
    # (GridFS creates its own index {files_id, n} on evidence.chunks)
    db["evidence.files"].create_index([("metadata.incident_id", ASCENDING), ("uploadDate", DESCENDING)],
                                      name="idx_evidence_incident")


def check_mongo() -> bool:
    try:
        client.admin.command("ping")
        return True
    except PyMongoError as exc:
        print(f"[MongoDB] connection failed: {exc}")
        return False
