"""
Dashboard statistics and charts. All numbers are calculated by MongoDB
aggregation pipelines at request time (nothing is hardcoded).
"""
from datetime import timedelta

from fastapi import APIRouter, Depends

from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import SEVERITIES, serialize, utc_now
from app.services import rules_service

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def stats(user: dict = Depends(get_current_user)):
    since_24h = utc_now() - timedelta(hours=24)

    # Count alerts by severity: $group + $sum
    severity_counts = {s: 0 for s in SEVERITIES}
    for row in db.alerts.aggregate([{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]):
        severity_counts[row["_id"]] = row["count"]

    # Top attacking IPs: failed logins grouped by IP
    top_ips = list(db.security_events.aggregate([
        {"$match": {"event_type": "login_failed"}},
        {"$group": {"_id": "$ip_address", "failed_attempts": {"$sum": 1}, "last_seen": {"$max": "$timestamp"}}},
        {"$sort": {"failed_attempts": -1}},
        {"$limit": 5},
        {"$project": {"_id": 0, "ip_address": "$_id", "failed_attempts": 1, "last_seen": 1}},
    ]))

    recent = db.security_events.find({}, {"metadata": 0}).sort("timestamp", -1).limit(8)

    return {
        "total_events": db.security_events.estimated_document_count(),
        "events_last_24h": db.security_events.count_documents({"timestamp": {"$gte": since_24h}}),
        "total_alerts": db.alerts.count_documents({}),
        "open_alerts": db.alerts.count_documents({"status": {"$in": ["open", "investigating"]}}),
        "alerts_by_severity": severity_counts,
        "failed_logins": db.security_events.count_documents({"event_type": "login_failed"}),
        "failed_logins_24h": db.security_events.count_documents(
            {"event_type": "login_failed", "timestamp": {"$gte": since_24h}}),
        "suspicious_ip_list_count": len(rules_service.get_suspicious_ips()),     # from PostgreSQL
        "flagged_ips": len(db.alerts.distinct("source_ip")),                    # IPs with alerts
        "open_incidents": db.incidents.count_documents({"status": {"$in": ["open", "investigating", "contained"]}}),
        "total_incidents": db.incidents.count_documents({}),
        "top_attacking_ips": top_ips,
        "recent_events": [serialize(e) for e in recent],
    }


@router.get("/charts")
def charts(user: dict = Depends(get_current_user)):
    today = utc_now().date()
    start = utc_now() - timedelta(days=6)
    start = start.replace(hour=0, minute=0, second=0, microsecond=0)

    # Alert trend: alerts per day for the last 7 days
    per_day = {row["_id"]: row for row in db.alerts.aggregate([
        {"$match": {"created_at": {"$gte": start}}},
        {"$group": {
            "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
            "alerts": {"$sum": 1},
            "high_or_critical": {"$sum": {"$cond": [{"$in": ["$severity", ["high", "critical"]]}, 1, 0]}},
        }},
    ])}
    alert_trend = []
    for i in range(6, -1, -1):                      # fill missing days with 0
        day = (today - timedelta(days=i)).isoformat()
        row = per_day.get(day, {})
        alert_trend.append({"date": day, "alerts": row.get("alerts", 0),
                            "high_or_critical": row.get("high_or_critical", 0)})

    # Failed vs successful logins per day
    login_rows = db.security_events.aggregate([
        {"$match": {"timestamp": {"$gte": start}, "event_type": {"$in": ["login_failed", "login_success"]}}},
        {"$group": {"_id": {"day": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp"}},
                            "type": "$event_type"}, "count": {"$sum": 1}}},
    ])
    logins = {(today - timedelta(days=i)).isoformat(): {"failed": 0, "success": 0} for i in range(6, -1, -1)}
    for row in login_rows:
        key = "failed" if row["_id"]["type"] == "login_failed" else "success"
        if row["_id"]["day"] in logins:
            logins[row["_id"]["day"]][key] = row["count"]
    login_trend = [{"date": d, **v} for d, v in logins.items()]

    events_by_type = list(db.security_events.aggregate([
        {"$group": {"_id": "$event_type", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$project": {"_id": 0, "event_type": "$_id", "count": 1}},
    ]))

    severity = {s: 0 for s in SEVERITIES}
    for row in db.alerts.aggregate([{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]):
        severity[row["_id"]] = row["count"]
    alerts_by_severity = [{"severity": s, "count": c} for s, c in severity.items()]

    incident_stats = list(db.incidents.aggregate([
        {"$group": {"_id": "$status", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$project": {"_id": 0, "status": "$_id", "count": 1}},
    ]))

    alerts_by_rule = list(db.alerts.aggregate([
        {"$group": {"_id": "$rule_code", "count": {"$sum": 1}}},
        {"$project": {"_id": 0, "rule_code": "$_id", "count": 1}},
    ]))

    return {
        "alert_trend": alert_trend,
        "login_trend": login_trend,
        "events_by_type": events_by_type,
        "alerts_by_severity": alerts_by_severity,
        "incident_stats": incident_stats,
        "alerts_by_rule": alerts_by_rule,
    }
