"""
Attacker Profiles (MongoDB collection: ip_profiles).  FEATURE 1

One document per IP address. The IP itself is the _id (natural key), so there
can never be two profiles for the same IP.

COMPUTED PATTERN: instead of counting thousands of events every time the page
opens, we keep the totals ready and update them when an event arrives.

  record_event()     fast path, one UPSERT per new event ($inc, $addToSet, $min, $max)
  refresh_risk()     recalculates the risk score of one IP from its alerts
  rebuild_profiles() recalculates everything with one pipeline that ends in $merge
"""
from app.database.mongodb import db
from app.models.documents import utc_now

MAX_USERNAMES = 50      # keeps the array bounded (16 MB document limit)

# Points of all alerts of this IP, for example 2 high alerts = 2 * 25 = 50
ALERT_POINTS = {"$sum": [
    {"$multiply": [{"$ifNull": ["$alerts_by_severity.critical", 0]}, 50]},
    {"$multiply": [{"$ifNull": ["$alerts_by_severity.high", 0]}, 25]},
    {"$multiply": [{"$ifNull": ["$alerts_by_severity.medium", 0]}, 15]},
    {"$multiply": [{"$ifNull": ["$alerts_by_severity.low", 0]}, 5]},
]}

# RISK SCORE (0-100) = alert points (max 60)
#                    + share of failed logins * 25
#                    + 3 points per username that failed to log in (max 15)
# The same stages work in an update pipeline and in an aggregation pipeline.
RISK_STAGES = [
    {"$set": {"targeted_usernames": {"$slice": ["$targeted_usernames", MAX_USERNAMES]}}},
    {"$set": {"risk_score": {"$toInt": {"$round": [{"$add": [
        {"$min": [60, ALERT_POINTS]},
        {"$multiply": [25, {"$cond": [
            {"$gt": [{"$add": ["$failed_logins", "$successful_logins"]}, 0]},
            {"$divide": ["$failed_logins", {"$add": ["$failed_logins", "$successful_logins"]}]},
            0]}]},
        {"$min": [15, {"$multiply": [3, {"$size": "$targeted_usernames"}]}]},
    ]}, 0]}}}},
    {"$set": {"risk_level": {"$switch": {
        "branches": [
            {"case": {"$gte": ["$risk_score", 75]}, "then": "critical"},
            {"case": {"$gte": ["$risk_score", 50]}, "then": "high"},
            {"case": {"$gte": ["$risk_score", 25]}, "then": "medium"},
        ],
        "default": "low"}}}},
]


def record_event(event: dict) -> None:
    """Add one security event to the profile of its IP. Creates the profile if it is new (UPSERT)."""
    failed = event["event_type"] == "login_failed"
    update = {
        "$inc": {"total_events": 1,
                 "failed_logins": 1 if failed else 0,
                 "successful_logins": 1 if event["event_type"] == "login_success" else 0},
        "$min": {"first_seen": event["timestamp"]},      # only changes if the new value is smaller
        "$max": {"last_seen": event["timestamp"]},       # only changes if the new value is bigger
        "$set": {"updated_at": utc_now()},
        "$setOnInsert": {"alerts_by_severity": {}, "tags": [], "note": ""},   # only for a NEW profile
    }
    if failed and event.get("username"):
        update["$addToSet"] = {"targeted_usernames": event["username"]}       # no duplicates
    else:
        update["$setOnInsert"]["targeted_usernames"] = []
    db.ip_profiles.update_one({"_id": event["ip_address"]}, update, upsert=True)


def refresh_risk(ip_address: str) -> None:
    """Count the alerts of this IP again and recalculate its score. False positives do not count."""
    rows = db.alerts.aggregate([
        {"$match": {"source_ip": ip_address, "status": {"$ne": "false_positive"}}},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ])
    counts = {row["_id"]: row["count"] for row in rows}
    # update with a PIPELINE: the new value is calculated from other fields of the same document
    # ($set merges sub-documents, so the old counts are removed first with $unset)
    db.ip_profiles.update_one({"_id": ip_address},
                              [{"$unset": "alerts_by_severity"},
                               {"$set": {"alerts_by_severity": {"$literal": counts}, "updated_at": "$$NOW"}},
                               *RISK_STAGES])


def rebuild_profiles() -> int:
    """
    Build every profile again from security_events and alerts.
    $merge writes the result into ip_profiles inside the database. Analyst fields
    (tags, note) are not part of the result, so whenMatched "merge" keeps them.
    """
    def count_type(event_type: str) -> dict:
        return {"$sum": {"$cond": [{"$eq": ["$event_type", event_type]}, 1, 0]}}

    # The pipeline only writes IPs that have events, so remove profiles of IPs that have none left
    db.ip_profiles.delete_many({"_id": {"$nin": db.security_events.distinct("ip_address")}})
    db.security_events.aggregate([
        {"$group": {
            "_id": "$ip_address",
            "total_events": {"$sum": 1},
            "failed_logins": count_type("login_failed"),
            "successful_logins": count_type("login_success"),
            "first_seen": {"$min": "$timestamp"},
            "last_seen": {"$max": "$timestamp"},
            "targeted_usernames": {"$addToSet": {"$cond": [
                {"$eq": ["$event_type", "login_failed"]}, "$username", None]}},
        }},
        {"$lookup": {"from": "alerts", "localField": "_id", "foreignField": "source_ip", "as": "alerts",
                     "pipeline": [{"$match": {"status": {"$ne": "false_positive"}}},
                                  {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
                                  {"$project": {"_id": 0, "k": "$_id", "v": "$count"}}]}},
        {"$set": {"alerts_by_severity": {"$arrayToObject": "$alerts"},      # [{k,v}] -> {k: v}
                  "targeted_usernames": {"$setDifference": ["$targeted_usernames", [None]]},
                  "updated_at": "$$NOW"}},
        {"$unset": "alerts"},
        *RISK_STAGES,
        {"$merge": {"into": "ip_profiles", "on": "_id", "whenMatched": "merge", "whenNotMatched": "insert"}},
    ])
    # profiles created by $merge do not have the analyst fields yet
    db.ip_profiles.update_many({"tags": {"$exists": False}}, {"$set": {"tags": [], "note": ""}})
    return db.ip_profiles.count_documents({})
