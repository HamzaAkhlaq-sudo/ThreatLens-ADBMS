// =====================================================================
// ThreatLens - setup for the three newer MongoDB features
//   1. Attacker Profiles   collection ip_profiles
//   2. Evidence Locker     GridFS bucket evidence (evidence.files + evidence.chunks)
//   3. Response Playbooks  collection playbooks
//
// mongodb_setup.js runs this file automatically.
// ALREADY HAVE DATA that you want to keep? Run only this file. It deletes nothing:
//   mongosh "mongodb://localhost:27017/threatlens" database/mongodb_new_features.js
// =====================================================================
(function () {
  const cs = db.getSiblingDB("threatlens");
  const today = new Date();
  // Create the collection, or only add the validator if the backend already created it
  function createWithValidator(name, schema) {
    const validator = { $jsonSchema: schema };
    if (cs.getCollectionNames().includes(name)) {
      cs.runCommand({ collMod: name, validator: validator });
    } else {
      cs.createCollection(name, { validator: validator });
    }
  }

  // -------------------------------------------------------------------
  // Collections with validators
  // -------------------------------------------------------------------
  createWithValidator("ip_profiles", {
    bsonType: "object",
    required: ["_id", "total_events", "failed_logins", "first_seen", "last_seen"],
    properties: {
      _id:                { bsonType: "string" },              // the IP address itself (natural key)
      total_events:       { bsonType: "number", minimum: 0 },
      failed_logins:      { bsonType: "number", minimum: 0 },
      successful_logins:  { bsonType: "number", minimum: 0 },
      targeted_usernames: { bsonType: "array", items: { bsonType: "string" } },
      alerts_by_severity: { bsonType: "object" },              // { high: 2, critical: 1 }
      risk_score:         { bsonType: "number", minimum: 0, maximum: 100 },
      risk_level:         { enum: ["low", "medium", "high", "critical"] },
      tags:               { bsonType: "array", maxItems: 10 },
      note:               { bsonType: "string" }
    }
  });

  createWithValidator("playbooks", {
    bsonType: "object",
    required: ["title", "steps", "created_at"],
    properties: {
      title:       { bsonType: "string", minLength: 3 },
      description: { bsonType: "string" },
      rule_codes:  { bsonType: "array", items: { enum: ["BRUTE_FORCE", "MULTI_USERNAME", "SUSPICIOUS_IP"] } },
      tags:        { bsonType: "array", items: { bsonType: "string" } },
      steps: {                                                 // EMBEDDED array of sub-documents
        bsonType: "array", minItems: 1, maxItems: 20,
        items: { bsonType: "object", required: ["step_no", "title"],
                 properties: { step_no: { bsonType: "number" }, title: { bsonType: "string" } } }
      },
      times_used:  { bsonType: "number", minimum: 0 },
      created_at:  { bsonType: "date" }
    }
  });

  // -------------------------------------------------------------------
  // Indexes (the backend creates the same ones on startup)
  // -------------------------------------------------------------------
  cs.ip_profiles.createIndex({ risk_score: -1, last_seen: -1 }, { name: "idx_profile_risk" });
  cs.ip_profiles.createIndex({ targeted_usernames: 1 },         { name: "idx_profile_usernames" });
  cs.playbooks.createIndex(
    { title: "text", tags: "text", description: "text", "steps.title": "text", "steps.details": "text" },
    { weights: { title: 10, tags: 5, description: 3, "steps.title": 2, "steps.details": 1 }, name: "txt_playbooks" });
  cs.playbooks.createIndex({ rule_codes: 1 },                   { name: "idx_playbook_rule_codes" });
  cs.getCollection("evidence.files").createIndex(
    { "metadata.incident_id": 1, uploadDate: -1 },              { name: "idx_evidence_incident" });
  // the two standard GridFS indexes
  cs.getCollection("evidence.files").createIndex({ filename: 1, uploadDate: 1 });
  cs.getCollection("evidence.chunks").createIndex({ files_id: 1, n: 1 }, { unique: true });

  // -------------------------------------------------------------------
  // 1. Attacker profiles: calculated from events + alerts, saved with $merge
  //    (same pipeline as rebuild_profiles() in backend/app/services/profile_service.py)
  // -------------------------------------------------------------------
  function countType(type) { return { $sum: { $cond: [{ $eq: ["$event_type", type] }, 1, 0] } }; }
  function points(severity, value) {
    return { $multiply: [{ $ifNull: ["$alerts_by_severity." + severity, 0] }, value] };
  }
  const logins = { $add: ["$failed_logins", "$successful_logins"] };

  cs.security_events.aggregate([
    { $group: {
        _id: "$ip_address",
        total_events: { $sum: 1 },
        failed_logins: countType("login_failed"),
        successful_logins: countType("login_success"),
        first_seen: { $min: "$timestamp" },
        last_seen: { $max: "$timestamp" },
        targeted_usernames: { $addToSet: { $cond: [{ $eq: ["$event_type", "login_failed"] }, "$username", null] } } } },
    { $lookup: { from: "alerts", localField: "_id", foreignField: "source_ip", as: "alerts",
                 pipeline: [{ $match: { status: { $ne: "false_positive" } } },
                            { $group: { _id: "$severity", count: { $sum: 1 } } },
                            { $project: { _id: 0, k: "$_id", v: "$count" } }] } },
    { $set: { alerts_by_severity: { $arrayToObject: "$alerts" },
              targeted_usernames: { $slice: [{ $setDifference: ["$targeted_usernames", [null]] }, 50] },
              updated_at: "$$NOW" } },
    { $unset: "alerts" },
    // risk = alert points (max 60) + share of failed logins * 25 + 3 per username attacked (max 15)
    { $set: { risk_score: { $toInt: { $round: [{ $add: [
        { $min: [60, { $sum: [points("critical", 50), points("high", 25), points("medium", 15), points("low", 5)] }] },
        { $multiply: [25, { $cond: [{ $gt: [logins, 0] }, { $divide: ["$failed_logins", logins] }, 0] }] },
        { $min: [15, { $multiply: [3, { $size: "$targeted_usernames" }] }] }
      ] }, 0] } } } },
    { $set: { risk_level: { $switch: {
        branches: [{ case: { $gte: ["$risk_score", 75] }, then: "critical" },
                   { case: { $gte: ["$risk_score", 50] }, then: "high" },
                   { case: { $gte: ["$risk_score", 25] }, then: "medium" }],
        default: "low" } } } },
    { $merge: { into: "ip_profiles", on: "_id", whenMatched: "merge", whenNotMatched: "insert" } }
  ]).toArray();
  cs.ip_profiles.updateMany({ tags: { $exists: false } }, { $set: { tags: [], note: "" } });

  // -------------------------------------------------------------------
  // 2. Built-in response playbooks (only when the collection is empty)
  // -------------------------------------------------------------------
  function playbook(title, description, ruleCodes, tags, steps) {
    return { title: title, description: description, rule_codes: ruleCodes, tags: tags,
             steps: steps.map(function (s, i) { return { step_no: i + 1, title: s[0], details: s[1] }; }),
             times_used: 0, created_by: "system", created_at: today, updated_at: today };
  }
  if (cs.playbooks.countDocuments() === 0) {
    cs.playbooks.insertMany([
      playbook("Brute force login attack", "Many wrong passwords for one account from the same IP address.",
        ["BRUTE_FORCE"], ["password", "ssh", "login"], [
          ["Check if any login succeeded", "Security Logs: filter by the attacker IP and look for login_success."],
          ["Block the attacker IP", "An admin adds the IP to the suspicious list from its attacker profile."],
          ["Lock or reset the target account", "If one login succeeded, reset the password at once."],
          ["Save evidence", "Upload the server log to the incident."],
          ["Tell the account owner", "Ask if the login attempts were theirs."] ]),
      playbook("Password spraying (many usernames)", "One IP tries many different usernames, often with common passwords.",
        ["MULTI_USERNAME"], ["password", "spraying", "login"], [
          ["List the usernames that were tried", "Open the attacker profile and read the targeted usernames."],
          ["Check which usernames really exist", "Real accounts are at risk, unknown names are guesses."],
          ["Block the attacker IP", "An admin adds the IP to the suspicious list."],
          ["Look for related IPs", "The attacker profile shows other IPs that attacked the same usernames."],
          ["Reset weak passwords", "Reset the password of every real account with a successful login."] ]),
      playbook("Login from a listed or Tor IP", "A login attempt came from an address on the suspicious IP list.",
        ["SUSPICIOUS_IP"], ["tor", "blocklist", "login"], [
          ["Check if the login was blocked", "Open the event and look for metadata.blocked = true."],
          ["Contact the user by phone", "Do not use email, the mailbox may be stolen."],
          ["Disable the account if the user did not log in", "User Management, Disable."],
          ["Save evidence", "Upload screenshots and logs to the incident."] ]),
      playbook("Stolen account recovery", "Use this when an attacker already logged in with a real account.",
        ["BRUTE_FORCE", "SUSPICIOUS_IP"], ["account", "recovery"], [
          ["Disable the account", "Stop the attacker first."],
          ["Find everything the account did", "Security Logs: filter by username and time."],
          ["Reset the password and enable the account", "Give the new password to the user in person."],
          ["Write a summary note", "What happened, what was touched, how it was fixed."] ])
    ]);
  }

  print("New features ready: " + cs.ip_profiles.countDocuments() + " attacker profiles, " +
        cs.playbooks.countDocuments() + " playbooks, " + cs.getCollection("evidence.files").countDocuments() + " evidence file(s)");
})();
