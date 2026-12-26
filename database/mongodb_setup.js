// =====================================================================
// ThreatLens - MongoDB setup (no sample data)
// Run from the project root in PowerShell:
//   mongosh "mongodb://localhost:27017/threatlens" database/mongodb_setup.js
//
// WARNING: this deletes everything already stored in the ThreatLens collections.
//
// What this script does:
//   1. Drops all ThreatLens collections (fresh start)
//   2. Creates them with $jsonSchema validators (keeps the schema consistent)
//   3. Creates indexes
//   4. Inserts only what the application itself needs: the 2 roles and the
//      2 log sources that the backend looks up by name
//   5. Runs mongodb_new_features.js (attacker profiles, playbooks, evidence)
//
// There are no users afterwards. Create the first admin from the backend folder:
//   python -m app.create_admin
// =====================================================================

db = db.getSiblingDB("threatlens");
print("Using database: " + db.getName());

// ---------------------------------------------------------------------
// 1. Drop old collections
// ---------------------------------------------------------------------
["users", "roles", "security_events", "alerts", "incidents", "log_sources",
 "ip_profiles", "playbooks", "evidence.files", "evidence.chunks"].forEach(function (name) {
  db.getCollection(name).drop();
});

// ---------------------------------------------------------------------
// 2. Create collections with validation rules
//    MongoDB is schema-flexible, but a $jsonSchema validator rejects
//    documents that miss required fields or use invalid values.
// ---------------------------------------------------------------------
db.createCollection("roles", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["name", "permissions", "created_at"],
    properties: {
      name:        { enum: ["admin", "analyst"] },
      description: { bsonType: "string" },
      permissions: { bsonType: "array", items: { bsonType: "string" } },
      created_at:  { bsonType: "date" }
    }
  } }
});

db.createCollection("users", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["username", "email", "password_hash", "role", "is_active", "created_at"],
    properties: {
      username:      { bsonType: "string", minLength: 3 },
      full_name:     { bsonType: "string" },
      email:         { bsonType: "string", pattern: "^.+@.+\\..+$" },
      password_hash: { bsonType: "string", minLength: 20 },   // never a plain password
      role: {                                                  // EMBEDDED role details
        bsonType: "object",
        required: ["role_id", "name"],
        properties: {
          role_id:     { bsonType: "objectId" },               // REFERENCE to roles._id
          name:        { enum: ["admin", "analyst"] },
          permissions: { bsonType: "array" }
        }
      },
      is_active:  { bsonType: "bool" },
      created_at: { bsonType: "date" },
      last_login: { bsonType: ["date", "null"] }
    }
  } }
});

db.createCollection("log_sources", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["name", "source_type", "is_active", "created_at"],
    properties: {
      name:        { bsonType: "string" },
      source_type: { enum: ["web_app", "ssh_server", "windows", "firewall", "simulator"] },
      host:        { bsonType: "string" },
      ip_address:  { bsonType: "string" },
      is_active:   { bsonType: "bool" },
      created_at:  { bsonType: "date" }
    }
  } }
});

db.createCollection("security_events", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["timestamp", "ip_address", "event_type", "status", "description"],
    properties: {
      timestamp:   { bsonType: "date" },
      ip_address:  { bsonType: "string" },
      username:    { bsonType: ["string", "null"] },
      event_type:  { enum: ["login_failed", "login_success", "logout", "password_change",
                            "account_locked", "port_scan", "file_access"] },
      status:      { enum: ["success", "failure"] },
      description: { bsonType: "string" },
      source_id:   { bsonType: ["objectId", "null"] },        // REFERENCE to log_sources._id
      metadata:    { bsonType: "object" }                     // NESTED sub-document
    }
  } }
});

db.createCollection("alerts", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["rule_code", "title", "severity", "status", "source_ip", "reason", "event_ids", "created_at"],
    properties: {
      rule_code:   { enum: ["BRUTE_FORCE", "MULTI_USERNAME", "SUSPICIOUS_IP"] },
      title:       { bsonType: "string" },
      severity:    { enum: ["low", "medium", "high", "critical"] },
      status:      { enum: ["open", "investigating", "resolved", "false_positive"] },
      source_ip:   { bsonType: "string" },
      reason:      { bsonType: "string" },
      event_ids:   { bsonType: "array", items: { bsonType: "objectId" } },   // REFERENCES
      event_count: { bsonType: "int" },
      assigned_to: { bsonType: ["objectId", "null"] },        // REFERENCE to users._id
      detection:   { bsonType: "object" },                    // EMBEDDED rule snapshot
      created_at:  { bsonType: "date" },
      updated_at:  { bsonType: "date" }
    }
  } }
});

db.createCollection("incidents", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["title", "severity", "status", "alert_ids", "notes", "history", "created_at"],
    properties: {
      title:       { bsonType: "string", minLength: 3 },
      description: { bsonType: "string" },
      severity:    { enum: ["low", "medium", "high", "critical"] },
      status:      { enum: ["open", "investigating", "contained", "resolved", "closed"] },
      alert_ids:   { bsonType: "array", items: { bsonType: "objectId" } },   // REFERENCES
      assigned_to: { bsonType: ["objectId", "null"] },
      created_by:  { bsonType: ["objectId", "null"] },
      notes:       { bsonType: "array" },                     // EMBEDDED array of notes
      history:     { bsonType: "array" },                     // EMBEDDED array of history entries
      created_at:  { bsonType: "date" },
      updated_at:  { bsonType: "date" }
    }
  } }
});
print("Collections created with validators");

// ---------------------------------------------------------------------
// 3. Indexes (the backend creates the same ones on startup)
// ---------------------------------------------------------------------
db.users.createIndex({ username: 1 }, { unique: true, name: "uniq_username" });
db.users.createIndex({ email: 1 },    { unique: true, name: "uniq_email" });
db.roles.createIndex({ name: 1 },     { unique: true, name: "uniq_role_name" });
db.log_sources.createIndex({ name: 1 }, { unique: true, name: "uniq_source_name" });

db.security_events.createIndex({ ip_address: 1, timestamp: -1 }, { name: "idx_ip_timestamp" });
db.security_events.createIndex({ username: 1 },                  { name: "idx_username" });
db.security_events.createIndex({ timestamp: -1 },                { name: "idx_timestamp" });
db.security_events.createIndex({ event_type: 1, timestamp: -1 }, { name: "idx_event_type_timestamp" });

db.alerts.createIndex({ status: 1, created_at: -1 },             { name: "idx_alert_status" });
db.alerts.createIndex({ severity: 1 },                           { name: "idx_alert_severity" });
db.alerts.createIndex({ source_ip: 1, rule_code: 1 },            { name: "idx_alert_ip_rule" });

db.incidents.createIndex({ status: 1, created_at: -1 },          { name: "idx_incident_status" });
print("Indexes created");

const now = new Date();

// ---------------------------------------------------------------------
// 4a. roles
// ---------------------------------------------------------------------
const adminPermissions = ["users:manage", "rules:manage", "logs:read", "logs:write",
                          "alerts:manage", "incidents:manage", "audit:read"];
const analystPermissions = ["logs:read", "logs:write", "alerts:manage", "incidents:manage", "audit:read"];

db.roles.insertMany([
  { name: "admin",   description: "Full access, manages users and detection rules",
    permissions: adminPermissions, created_at: now },
  { name: "analyst", description: "Investigates logs, alerts and incidents",
    permissions: analystPermissions, created_at: now }
]);

// ---------------------------------------------------------------------
// 4b. log_sources used by the backend (get_source_id() finds them by name)
//     Add your own servers with db.log_sources.insertOne({...})
// ---------------------------------------------------------------------
db.log_sources.insertMany([
  { name: "ThreatLens Login", source_type: "web_app",   host: "localhost", ip_address: "127.0.0.1", is_active: true, created_at: now },
  { name: "Log Simulator",       source_type: "simulator", host: "localhost", ip_address: "127.0.0.1", is_active: true, created_at: now }
]);

// ---------------------------------------------------------------------
// 5. The three newer features have their own script. It also works alone,
//    without deleting anything, on a database that already has data.
// ---------------------------------------------------------------------
load(require("path").join(__dirname, "mongodb_new_features.js"));

// ---------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------
print("----- MongoDB setup complete -----");
["roles", "users", "log_sources", "security_events", "alerts", "incidents",
 "ip_profiles", "playbooks", "evidence.files", "evidence.chunks"].forEach(function (c) {
  print(c.padEnd(16) + ": " + db.getCollection(c).countDocuments());
});
print("No users yet. Create the first admin (backend folder): python -m app.create_admin");
