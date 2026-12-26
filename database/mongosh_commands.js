// =====================================================================
// ThreatLens - mongosh commands for the viva
//
// Connect (interactive shell):
//   mongosh "mongodb://localhost:27017/threatlens"
// Run this whole file:
//   mongosh "mongodb://localhost:27017/threatlens" database/mongosh_commands.js
//
// Run the setup first:  database/mongodb_setup.js
// In the interactive shell you can copy/paste any single command below.
// (In a script, results are only shown when wrapped in printjson()/print().)
// All demo records created here are tagged "viva_demo" and deleted in section 13.
// =====================================================================

function title(t) { print("\n==================== " + t + " ===================="); }

// ---------------------------------------------------------------------
title("1. CONNECTING TO THE DATABASE");
// ---------------------------------------------------------------------
// Shell commands (interactive only):  show dbs   |   use threatlens   |   show collections
db = db.getSiblingDB("threatlens");
print("Current database: " + db.getName());
printjson(db.getCollectionNames());
printjson(db.stats().collections + " collections, " + db.stats().objects + " documents");

// ---------------------------------------------------------------------
title("2. CREATING DATABASES AND COLLECTIONS");
// ---------------------------------------------------------------------
// A database is created automatically the first time you write to it.
// A collection can be created explicitly (with options) or implicitly by inserting.
db.createCollection("viva_demo_collection");
db.viva_demo_collection.insertOne({ note: "collections are created on first insert too" });
printjson(db.getCollectionNames().includes("viva_demo_collection"));
db.viva_demo_collection.drop();

// Show the validator (schema rules) of a collection
printjson(db.getCollectionInfos({ name: "alerts" })[0].options.validator.$jsonSchema.required);

// ---------------------------------------------------------------------
title("3. INSERTING DOCUMENTS - insertOne() / insertMany()");
// ---------------------------------------------------------------------
// insertOne: a ROLE
const demoRole = db.roles.findOne({ name: "analyst" });   // roles are unique by name, reuse it

// insertOne: a USER (role EMBEDDED). The hash is a bcrypt hash, never a plain password.
const newUser = db.users.insertOne({
  username: "viva_demo_user",
  full_name: "Viva Demo",
  email: "viva_demo@threatlens.local",
  password_hash: "$2b$12$ezfHC0A8bPBeGL.PivnVtO2Q5eKY0yuR8Dtcelrtyuwrm2UQRGj5q",
  role: { role_id: demoRole._id, name: "analyst", permissions: demoRole.permissions },
  is_active: true,
  created_at: new Date(),
  last_login: null
});
print("Inserted user _id: " + newUser.insertedId);

// insertMany: SECURITY EVENTS (nested metadata sub-document)
const source = db.log_sources.findOne({ name: "Log Simulator" });
const demoEvents = db.security_events.insertMany([
  { timestamp: new Date(), ip_address: "198.18.0.99", username: "viva_demo",
    event_type: "login_failed", status: "failure", description: "viva_demo failed login 1",
    source_id: source._id,
    metadata: { user_agent: "curl/8.5", location: { country: "Unknown", city: "Unknown" }, port: 22, protocol: "SSH" } },
  { timestamp: new Date(), ip_address: "198.18.0.99", username: "viva_demo",
    event_type: "login_failed", status: "failure", description: "viva_demo failed login 2",
    source_id: source._id,
    metadata: { user_agent: "curl/8.5", location: { country: "Unknown", city: "Unknown" }, port: 22, protocol: "SSH" } }
]);
const demoEventIds = Object.values(demoEvents.insertedIds);
print("Inserted events: " + demoEventIds.length);

// insertOne: an ALERT that REFERENCES the events above
const demoAlert = db.alerts.insertOne({
  rule_code: "BRUTE_FORCE", title: "viva_demo alert", severity: "low", status: "open",
  source_ip: "198.18.0.99", reason: "viva_demo: manual alert",
  event_ids: demoEventIds, event_count: NumberInt(2), assigned_to: null,
  detection: { rule_id: 1, threshold: 5, time_window_seconds: 120 },
  created_at: new Date(), updated_at: new Date()
});

// insertOne: an INCIDENT that REFERENCES the alert, with EMBEDDED notes/history
const demoIncident = db.incidents.insertOne({
  title: "viva_demo incident", description: "Created in mongosh", severity: "low", status: "open",
  alert_ids: [demoAlert.insertedId], assigned_to: newUser.insertedId, created_by: newUser.insertedId,
  notes: [{ text: "First note", author: "viva_demo_user", created_at: new Date() }],
  history: [{ action: "created", by: "viva_demo_user", at: new Date(), details: "Created in mongosh" }],
  created_at: new Date(), updated_at: new Date()
});
print("Inserted alert " + demoAlert.insertedId + " and incident " + demoIncident.insertedId);

// The validator rejects invalid documents (severity must be low/medium/high/critical)
try {
  db.alerts.insertOne({ rule_code: "BRUTE_FORCE", title: "bad", severity: "extreme", status: "open",
                        source_ip: "1.1.1.1", reason: "x", event_ids: [], created_at: new Date() });
} catch (e) { print("Validator rejected invalid alert: " + e.errInfo?.details?.operatorName); }

// ---------------------------------------------------------------------
title("4. READ - find() / findOne() + projection, sort, limit, count");
// ---------------------------------------------------------------------
printjson(db.users.findOne({ username: "viva_demo_user" }, { password_hash: 0 }));          // hide the hash
printjson(db.alerts.find({ status: "open" }, { title: 1, severity: 1, source_ip: 1, _id: 0 }).toArray());
printjson(db.security_events.find({}, { timestamp: 1, ip_address: 1, event_type: 1, _id: 0 })
          .sort({ timestamp: -1 }).limit(5).toArray());
print("Open alerts: " + db.alerts.countDocuments({ status: "open" }));
// Comparison and logical operators
printjson(db.alerts.find({ severity: { $in: ["high", "critical"] }, status: { $ne: "resolved" } },
                         { title: 1, severity: 1, _id: 0 }).toArray());

// ---------------------------------------------------------------------
title("5. EMBEDDING vs REFERENCING");
// ---------------------------------------------------------------------
// EMBEDDING: the role details are stored INSIDE the user document. One read, no join.
printjson(db.users.findOne({ username: "viva_demo_user" }, { username: 1, role: 1, _id: 0 }));
// Query on an embedded field with dot notation:
print("Analysts: " + db.users.countDocuments({ "role.name": "analyst" }));
// Embedded arrays: incident notes and history live inside the incident
printjson(db.incidents.findOne({ _id: demoIncident.insertedId }, { notes: 1, history: 1, _id: 0 }));
// Query nested metadata of an event:
print("Events over SSH: " + db.security_events.countDocuments({ "metadata.protocol": "SSH" }));

// REFERENCING: the alert stores only ObjectIds of its events (event_ids).
const alertDoc = db.alerts.findOne({ _id: demoAlert.insertedId });
printjson(alertDoc.event_ids);
// To get the events we must run a second query (or use $lookup, section 6):
printjson(db.security_events.find({ _id: { $in: alertDoc.event_ids } }, { description: 1, _id: 0 }).toArray());

// ---------------------------------------------------------------------
title("6. JOIN-LIKE OPERATIONS - $lookup");
// ---------------------------------------------------------------------
// 6a. Alerts with their related security events
printjson(db.alerts.aggregate([
  { $match: { source_ip: "198.18.0.99" } },
  { $lookup: { from: "security_events", localField: "event_ids", foreignField: "_id", as: "events" } },
  { $project: { title: 1, severity: 1, event_count: { $size: "$events" },
                first_event: { $arrayElemAt: ["$events.description", 0] } } }
]).toArray());

// 6b. Incidents with their related alerts
printjson(db.incidents.aggregate([
  { $lookup: { from: "alerts", localField: "alert_ids", foreignField: "_id", as: "alerts" } },
  { $project: { title: 1, status: 1, "alerts.title": 1, "alerts.severity": 1, "alerts.source_ip": 1 } }
]).toArray());

// 6c. Alerts with assigned analyst information ($unwind turns the array into one object)
printjson(db.alerts.aggregate([
  { $match: { assigned_to: { $ne: null } } },
  { $lookup: { from: "users", localField: "assigned_to", foreignField: "_id", as: "analyst" } },
  { $unwind: "$analyst" },
  { $project: { _id: 0, title: 1, status: 1, analyst: "$analyst.username", analyst_name: "$analyst.full_name" } }
]).toArray());

// 6d. Events with their log source name
printjson(db.security_events.aggregate([
  { $sort: { timestamp: -1 } }, { $limit: 3 },
  { $lookup: { from: "log_sources", localField: "source_id", foreignField: "_id", as: "source" } },
  { $project: { _id: 0, ip_address: 1, event_type: 1, source: { $first: "$source.name" } } }
]).toArray());

// ---------------------------------------------------------------------
title("7. AGGREGATION PIPELINES");
// ---------------------------------------------------------------------
// 7a. Failed login attempts grouped by IP address
printjson(db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },                       // filter
  { $group: { _id: "$ip_address", failed_attempts: { $sum: 1 } } }, // group + count
  { $sort: { failed_attempts: -1 } },                               // order
  { $limit: 5 },
  { $project: { _id: 0, ip_address: "$_id", failed_attempts: 1 } }  // reshape
]).toArray());

// 7b. Security events grouped by event type
printjson(db.security_events.aggregate([
  { $group: { _id: "$event_type", total: { $sum: 1 } } },
  { $sort: { total: -1 } }
]).toArray());

// 7c. Alerts counted by severity
printjson(db.alerts.aggregate([
  { $group: { _id: "$severity", count: { $sum: 1 } } },
  { $sort: { count: -1 } }
]).toArray());

// 7d. Incident statistics: count per status + number of linked alerts
printjson(db.incidents.aggregate([
  { $group: { _id: "$status", incidents: { $sum: 1 }, linked_alerts: { $sum: { $size: "$alert_ids" } } } },
  { $sort: { incidents: -1 } }
]).toArray());

// 7e. Alerts per day (used by the "Alert trends" chart)
printjson(db.alerts.aggregate([
  { $group: { _id: { $dateToString: { format: "%Y-%m-%d", date: "$created_at" } }, alerts: { $sum: 1 } } },
  { $sort: { _id: 1 } }
]).toArray());

// ---------------------------------------------------------------------
title("8. CREATING AND CHECKING INDEXES");
// ---------------------------------------------------------------------
db.security_events.createIndex({ ip_address: 1, timestamp: -1 }, { name: "idx_ip_timestamp" });
db.security_events.createIndex({ username: 1 },                  { name: "idx_username" });
db.security_events.createIndex({ timestamp: -1 },                { name: "idx_timestamp" });
db.security_events.createIndex({ event_type: 1, timestamp: -1 }, { name: "idx_event_type_timestamp" });
db.alerts.createIndex({ status: 1, created_at: -1 },             { name: "idx_alert_status" });
printjson(db.security_events.getIndexes().map(function (i) { return i.name; }));
printjson(db.alerts.getIndexes().map(function (i) { return i.name; }));

// explain(): IXSCAN = index used, COLLSCAN = whole collection scanned
const plan = db.security_events.find({ ip_address: "198.18.0.99" }).explain("executionStats");
print("Winning stage : " + plan.queryPlanner.winningPlan.inputStage?.stage + " / " + plan.queryPlanner.winningPlan.stage);
print("Docs examined : " + plan.executionStats.totalDocsExamined + ", returned: " + plan.executionStats.nReturned);
// Same query forced to ignore indexes, for comparison:
const plan2 = db.security_events.find({ ip_address: "198.18.0.99" }).hint({ $natural: 1 }).explain("executionStats");
print("Without index : stage " + plan2.queryPlanner.winningPlan.stage + ", docs examined " + plan2.executionStats.totalDocsExamined);

// ---------------------------------------------------------------------
title("9. FILTERING LOGS BY IP, USERNAME AND TIMESTAMP");
// ---------------------------------------------------------------------
printjson(db.security_events.find({ ip_address: "198.18.0.99" }, { _id: 0, timestamp: 1, username: 1, event_type: 1 }).toArray());
printjson(db.security_events.find({ username: "viva_demo" }, { _id: 0, ip_address: 1, event_type: 1 }).limit(5).toArray());
// Last 24 hours
const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
print("Events in last 24h: " + db.security_events.countDocuments({ timestamp: { $gte: since } }));
// Between two dates + regular expression on username
printjson(db.security_events.find({
  timestamp: { $gte: new Date(Date.now() - 3 * 3600 * 1000), $lte: new Date() },
  username: { $regex: "^viva", $options: "i" }
}, { _id: 0, timestamp: 1, username: 1, ip_address: 1 }).toArray());

// ---------------------------------------------------------------------
title("10. COUNTING FAILED LOGIN ATTEMPTS");
// ---------------------------------------------------------------------
print("Total failed logins: " + db.security_events.countDocuments({ event_type: "login_failed" }));
print("Failed logins from 198.18.0.99: " +
      db.security_events.countDocuments({ event_type: "login_failed", ip_address: "198.18.0.99" }));
printjson(db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },
  { $group: { _id: "$username", attempts: { $sum: 1 } } },
  { $sort: { attempts: -1 } }, { $limit: 5 }
]).toArray());

// ---------------------------------------------------------------------
title("11. DETECTING SUSPICIOUS IP ADDRESSES");
// ---------------------------------------------------------------------
// 11a. Brute force rule: IPs with 5+ failed attempts within a 2-minute window.
//      The backend checks the 2 minutes before each new event. Here we bucket
//      every failed login into 2-minute slots so we can also find past attacks.
printjson(db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },
  { $group: {
      _id: { ip: "$ip_address",
             window: { $dateTrunc: { date: "$timestamp", unit: "minute", binSize: 2 } } },
      attempts: { $sum: 1 },
      usernames: { $addToSet: "$username" } } },
  { $match: { attempts: { $gte: 5 } } },
  { $sort: { attempts: -1 } },
  { $project: { _id: 0, ip_address: "$_id.ip", window_start: "$_id.window", attempts: 1, usernames: 1 } }
]).toArray());

// 11b. Exactly what the backend runs for a new event at time T (sliding window [T-120s, T])
const T = db.security_events.find({ ip_address: "198.18.0.99" }).sort({ timestamp: -1 }).limit(1).toArray()[0].timestamp;
printjson(db.security_events.aggregate([
  { $match: { ip_address: "198.18.0.99", event_type: "login_failed",
              timestamp: { $gte: new Date(T.getTime() - 120 * 1000), $lte: T } } },
  { $group: { _id: "$ip_address", failed_attempts: { $sum: 1 } } }
]).toArray());

// 11c. Multiple username rule: IPs that tried 5+ DIFFERENT usernames in a 2-minute slot
printjson(db.security_events.aggregate([
  { $match: { event_type: { $in: ["login_failed", "login_success"] } } },
  { $group: {
      _id: { ip: "$ip_address",
             window: { $dateTrunc: { date: "$timestamp", unit: "minute", binSize: 2 } } },
      usernames: { $addToSet: "$username" } } },
  { $project: { _id: 0, ip_address: "$_id.ip", window_start: "$_id.window",
                distinct_usernames: { $size: "$usernames" }, usernames: 1 } },
  { $match: { distinct_usernames: { $gte: 5 } } }
]).toArray());

// 11d. Suspicious IP list lives in PostgreSQL (table suspicious_ips).
//      Example: find events from IPs on that list (copy the list from PostgreSQL)
printjson(db.security_events.find(
  { ip_address: { $in: ["198.18.0.99"] } },
  { _id: 0, timestamp: 1, ip_address: 1, username: 1, event_type: 1 }).toArray());

// ---------------------------------------------------------------------
title("12. UPDATING ALERT STATUSES - updateOne() / updateMany()");
// ---------------------------------------------------------------------
// updateOne: change status of one alert and assign it to an analyst
const analyst = db.users.findOne({ username: "viva_demo_user" });
printjson(db.alerts.updateOne(
  { _id: demoAlert.insertedId },
  { $set: { status: "investigating", assigned_to: analyst._id, updated_at: new Date() } }
));
printjson(db.alerts.findOne({ _id: demoAlert.insertedId }, { status: 1, assigned_to: 1, _id: 0 }));

// updateOne with $push: add an investigation note to an incident (embedded array)
printjson(db.incidents.updateOne(
  { _id: demoIncident.insertedId },
  { $push: { notes: { text: "Second note from mongosh", author: "viva_demo_user", created_at: new Date() },
             history: { action: "note_added", by: "viva_demo_user", at: new Date(), details: "Note added" } },
    $set: { updated_at: new Date() } }
));

// updateMany: mark every viva_demo alert as resolved
printjson(db.alerts.updateMany(
  { title: { $regex: "^viva_demo" } },
  { $set: { status: "resolved", updated_at: new Date() } }
));

// updateMany on a nested field: mark the demo events as reviewed
printjson(db.security_events.updateMany(
  { description: { $regex: "^viva_demo" } },
  { $set: { "metadata.reviewed": true } }
));

// ---------------------------------------------------------------------
title("13. DELETING THE DEMO RECORDS - deleteOne() / deleteMany()");
// ---------------------------------------------------------------------
printjson(db.incidents.deleteOne({ _id: demoIncident.insertedId }));
printjson(db.alerts.deleteOne({ _id: demoAlert.insertedId }));
printjson(db.security_events.deleteMany({ description: { $regex: "^viva_demo" } }));
printjson(db.users.deleteOne({ username: "viva_demo_user" }));

// Reference integrity: MongoDB has no foreign keys, so deleting a user does NOT
// update alerts that reference it. The backend does this itself, for example:
//   db.alerts.updateMany({ assigned_to: deletedUserId }, { $set: { assigned_to: null } })
print("\nDone. Remaining documents:");
["users", "roles", "security_events", "alerts", "incidents", "log_sources"].forEach(function (c) {
  print("  " + c.padEnd(16) + db.getCollection(c).countDocuments());
});
