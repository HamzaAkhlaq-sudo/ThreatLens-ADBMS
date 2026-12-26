"""
Threat Detection Engine.

Runs after every new security event. Rule settings (threshold, time window,
severity, enabled) are read from PostgreSQL table detection_rules; the events
are counted in MongoDB with aggregation pipelines.

  Rule 1 BRUTE_FORCE    : >= threshold failed logins from one IP within the window
  Rule 2 MULTI_USERNAME : >= threshold DIFFERENT usernames from one IP within the window
  Rule 3 SUSPICIOUS_IP  : login attempt from an IP in PostgreSQL table suspicious_ips

To avoid duplicate alerts, if the same rule already has an open alert for
the same IP that was updated within the window, the new events are added
to that alert instead of creating a new one.
"""
from datetime import timedelta

from app.database.mongodb import db
from app.models.documents import LOGIN_EVENT_TYPES, utc_now
from app.services import rules_service
from app.services.audit_service import log_mongo_change


def run_detection(event: dict) -> list[dict]:
    """Check one new event against the enabled rules. Returns alerts created/updated."""
    if event["event_type"] not in LOGIN_EVENT_TYPES:
        return []
    if rules_service.get_setting("detection_enabled", "true") != "true":
        return []

    rules = rules_service.get_enabled_rules()
    ip = event["ip_address"]
    event_time = event["timestamp"]
    results = []

    # ---------------- Rule 1: Brute force ----------------
    rule = rules.get("BRUTE_FORCE")
    if rule and event["event_type"] == "login_failed":
        window_start = event_time - timedelta(seconds=rule["time_window_seconds"])
        pipeline = [
            {"$match": {
                "ip_address": ip,
                "event_type": "login_failed",
                "timestamp": {"$gte": window_start, "$lte": event_time},
            }},
            {"$group": {"_id": "$ip_address", "attempts": {"$sum": 1}, "event_ids": {"$push": "$_id"}}},
        ]
        found = list(db.security_events.aggregate(pipeline))
        if found and found[0]["attempts"] >= rule["threshold"]:
            attempts = found[0]["attempts"]
            results.append(_create_or_update_alert(
                rule, ip, found[0]["event_ids"],
                title="Brute force attack detected",
                reason=f"{attempts} failed login attempts within {rule['time_window_seconds']} seconds "
                       f"(threshold {rule['threshold']})",
            ))

    # ---------------- Rule 2: Multiple usernames ----------------
    rule = rules.get("MULTI_USERNAME")
    if rule and event.get("username"):
        window_start = event_time - timedelta(seconds=rule["time_window_seconds"])
        pipeline = [
            {"$match": {
                "ip_address": ip,
                "event_type": {"$in": LOGIN_EVENT_TYPES},
                "username": {"$ne": None},
                "timestamp": {"$gte": window_start, "$lte": event_time},
            }},
            {"$group": {"_id": "$ip_address",
                        "usernames": {"$addToSet": "$username"},   # unique usernames
                        "event_ids": {"$push": "$_id"}}},
            {"$project": {"usernames": 1, "event_ids": 1, "distinct_count": {"$size": "$usernames"}}},
        ]
        found = list(db.security_events.aggregate(pipeline))
        if found and found[0]["distinct_count"] >= rule["threshold"]:
            names = sorted(found[0]["usernames"])
            results.append(_create_or_update_alert(
                rule, ip, found[0]["event_ids"],
                title="Multiple usernames from one IP",
                reason=f"{len(names)} different usernames tried within {rule['time_window_seconds']} seconds "
                       f"(threshold {rule['threshold']}): {', '.join(names[:10])}",
            ))

    # ---------------- Rule 3: Suspicious IP ----------------
    rule = rules.get("SUSPICIOUS_IP")
    if rule:
        listed = rules_service.find_suspicious_ip(ip)
        if listed:
            results.append(_create_or_update_alert(
                rule, ip, [event["_id"]],
                title="Login attempt from suspicious IP",
                reason=f"IP is on the suspicious list: {listed['reason']}",
            ))

    return results


def _create_or_update_alert(rule: dict, ip: str, event_ids: list, title: str, reason: str) -> dict:
    now = utc_now()
    window_start = now - timedelta(seconds=rule["time_window_seconds"])

    existing = db.alerts.find_one({
        "rule_code": rule["rule_code"],
        "source_ip": ip,
        "status": {"$in": ["open", "investigating"]},
        "updated_at": {"$gte": window_start},
    })

    if existing:
        # merge event ids, keep order, no duplicates
        merged = list(dict.fromkeys(existing["event_ids"] + event_ids))
        db.alerts.update_one(                                     # updateOne
            {"_id": existing["_id"]},
            {"$set": {"event_ids": merged, "event_count": len(merged), "reason": reason, "updated_at": now}},
        )
        return {"action": "updated", "alert_id": str(existing["_id"]), "rule_code": rule["rule_code"],
                "source_ip": ip, "severity": existing["severity"]}

    alert = {
        "rule_code": rule["rule_code"],
        "title": title,
        "severity": rule["severity"],
        "status": "open",
        "source_ip": ip,
        "reason": reason,
        "event_ids": event_ids,                 # REFERENCES to security_events
        "event_count": len(event_ids),
        "assigned_to": None,                    # REFERENCE to users (set later)
        "detection": {                          # EMBEDDED snapshot of the rule used
            "rule_id": rule["rule_id"],
            "threshold": rule["threshold"],
            "time_window_seconds": rule["time_window_seconds"],
        },
        "created_at": now,
        "updated_at": now,
    }
    result = db.alerts.insert_one(alert)
    log_mongo_change("INSERT", "alerts", result.inserted_id, "detection_engine",
                     new_data={"rule_code": rule["rule_code"], "source_ip": ip, "severity": rule["severity"]})
    return {"action": "created", "alert_id": str(result.inserted_id), "rule_code": rule["rule_code"],
            "source_ip": ip, "severity": rule["severity"]}
