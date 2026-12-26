// =====================================================================
// ThreatLens - mongosh demo of the three newer features
// Run everything:
//   mongosh "mongodb://localhost:27017/threatlens" database/mongosh_new_features.js
// Demo documents are deleted again at the end of each section.
// =====================================================================
db = db.getSiblingDB("threatlens");
function title(t) { print("\n==================== " + t + " ===================="); }

// ---------------------------------------------------------------------
title("1. ATTACKER PROFILES - upsert, computed pattern, $facet, self $lookup");
// ---------------------------------------------------------------------
// 1a. Highest risk first
printjson(db.ip_profiles.find({}, { risk_score: 1, risk_level: 1, failed_logins: 1 }).sort({ risk_score: -1 }).limit(5).toArray());

// 1b. UPSERT: the first call INSERTS the profile, the second call UPDATES it
for (let i = 1; i <= 2; i++) {
  const r = db.ip_profiles.updateOne(
    { _id: "198.18.0.99" },
    { $inc: { total_events: 1, failed_logins: 1 },
      $addToSet: { targeted_usernames: "viva_demo" },         // added only once
      $min: { first_seen: new Date() }, $max: { last_seen: new Date() },
      $setOnInsert: { tags: ["demo"], note: "" } },            // only when the document is new
    { upsert: true });
  print("call " + i + ": inserted=" + r.upsertedCount + ", modified=" + r.modifiedCount);
}
printjson(db.ip_profiles.findOne({ _id: "198.18.0.99" }));
// a second profile that attacked the same username, needed for 1d
db.ip_profiles.insertOne({ _id: "198.18.0.98", total_events: 5, failed_logins: 5, first_seen: new Date(), last_seen: new Date(),
                           targeted_usernames: ["viva_demo"], risk_score: 28, risk_level: "medium", tags: ["demo"], note: "" });

// 1c. $facet: page of results AND totals per level in one query
printjson(db.ip_profiles.aggregate([
  { $facet: {
      top3:   [{ $sort: { risk_score: -1 } }, { $limit: 3 }, { $project: { risk_score: 1 } }],
      levels: [{ $group: { _id: "$risk_level", count: { $sum: 1 } } }] } }
]).toArray());

// 1d. Self $lookup: other risky IPs that attacked the same usernames
printjson(db.ip_profiles.aggregate([
  { $match: { _id: "198.18.0.99" } },
  { $lookup: { from: "ip_profiles", localField: "targeted_usernames", foreignField: "targeted_usernames", as: "related",
               pipeline: [{ $match: { _id: { $ne: "198.18.0.99" }, risk_score: { $gte: 25 } } }] } },
  { $project: { targeted_usernames: 1, "related._id": 1, "related.risk_score": 1 } }
]).toArray());

// 1e. Multikey index: an index on an array field has one entry per value
const mk = db.ip_profiles.find({ targeted_usernames: "viva_demo" }).hint("idx_profile_usernames").explain().queryPlanner.winningPlan.inputStage;
print("Index " + mk.indexName + ", isMultiKey: " + mk.isMultiKey);
db.ip_profiles.deleteMany({ _id: { $in: ["198.18.0.98", "198.18.0.99"] } });

// ---------------------------------------------------------------------
title("2. EVIDENCE LOCKER - GridFS");
// ---------------------------------------------------------------------
// A small demo file, written by hand to show what GridFS does.
// (The backend uses the PyMongo GridFSBucket class instead.)
const demoBytes = Buffer.from("sshd[4121]: Failed password for viva_demo from 198.18.0.99 port 50100 ssh2\n", "utf8");
const demoFileId = new ObjectId();
db.getCollection("evidence.chunks").insertOne({ files_id: demoFileId, n: 0, data: BinData(0, demoBytes.toString("base64")) });
db.getCollection("evidence.files").insertOne({
  _id: demoFileId, filename: "viva_demo.log", length: NumberLong(String(demoBytes.length)), chunkSize: 261120, uploadDate: new Date(),
  metadata: { incident_id: null, content_type: "text/plain", description: "viva_demo file", uploaded_by: "viva_demo",
              sha256: require("crypto").createHash("sha256").update(demoBytes).digest("hex"),
              custody: [{ action: "uploaded", by: "viva_demo", at: new Date() }] }
});
// 2a. One document per file, without the bytes
const file = db.getCollection("evidence.files").findOne({ _id: demoFileId });
printjson(file);
// 2b. The bytes are in evidence.chunks, connected by files_id and ordered by n
printjson(db.getCollection("evidence.chunks").find({ files_id: file._id }, { n: 1, size: { $binarySize: "$data" } }).sort({ n: 1 }).toArray());
// 2c. Read the file: join the chunks. Then check the SHA-256 fingerprint.
const parts = db.getCollection("evidence.chunks").find({ files_id: file._id }).sort({ n: 1 }).toArray()
  .map(function (c) { return Buffer.from(c.data.toString("base64"), "base64"); });
const content = Buffer.concat(parts);
print(content.toString("utf8").slice(0, 160) + "...");
print("Fingerprint matches: " + (require("crypto").createHash("sha256").update(content).digest("hex") === file.metadata.sha256));
// 2d. Files and total size per incident
printjson(db.getCollection("evidence.files").aggregate([
  { $group: { _id: "$metadata.incident_id", files: { $sum: 1 }, bytes: { $sum: "$length" } } },
  { $lookup: { from: "incidents", localField: "_id", foreignField: "_id", as: "incident" } },
  { $project: { _id: 0, incident: { $first: "$incident.title" }, files: 1, bytes: 1 } }
]).toArray());
db.getCollection("evidence.chunks").deleteMany({ files_id: demoFileId });
db.getCollection("evidence.files").deleteOne({ _id: demoFileId });

// ---------------------------------------------------------------------
title("3. RESPONSE PLAYBOOKS - text index, embedded arrays, arrayFilters");
// ---------------------------------------------------------------------
// 3a. Full-text search, best match first
printjson(db.playbooks.find({ $text: { $search: "block password" } }, { _id: 0, title: 1, score: { $meta: "textScore" } })
  .sort({ score: { $meta: "textScore" } }).toArray());
// 3b. Exact phrase, and a word that must NOT appear
printjson(db.playbooks.find({ $text: { $search: "\"attacker IP\" -spraying" } }, { _id: 0, title: 1 }).toArray());
// 3c. The search uses the text index
print("Uses text index: " + JSON.stringify(db.playbooks.find({ $text: { $search: "tor" } }).explain().queryPlanner).includes("txt_playbooks"));

// 3d. $unwind: one row per step
printjson(db.playbooks.aggregate([
  { $match: { rule_codes: "BRUTE_FORCE" } }, { $unwind: "$steps" },
  { $project: { _id: 0, title: 1, step: "$steps.step_no", todo: "$steps.title" } }, { $limit: 5 }
]).toArray());

// 3e. arrayFilters: change ONE element of an embedded array (on a demo incident)
const demo = db.incidents.insertOne({
  title: "viva_demo playbook", severity: "low", status: "open", alert_ids: [], notes: [], history: [], created_at: new Date(),
  playbook: { title: "demo", steps: [{ step_no: 1, title: "A", done: false }, { step_no: 2, title: "B", done: false }] }
}).insertedId;
db.incidents.updateOne({ _id: demo }, { $set: { "playbook.steps.$[s].done": true } }, { arrayFilters: [{ "s.step_no": 2 }] });
printjson(db.incidents.findOne({ _id: demo }).playbook.steps);
// 3f. Progress, calculated from the array with $filter and $size
printjson(db.incidents.aggregate([
  { $match: { _id: demo } },
  { $project: { _id: 0, total: { $size: "$playbook.steps" },
                done: { $size: { $filter: { input: "$playbook.steps", as: "s", cond: "$$s.done" } } } } }
]).toArray());
db.incidents.deleteOne({ _id: demo });
print("\nDone.");
