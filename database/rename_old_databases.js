// =====================================================================
// ThreatLens - move the MongoDB data of an older installation
// The project used to be called CyberSentinel. This script moves every
// collection from the old database "cybersentinel" to "threatlens".
// Documents, indexes and validators are kept. A new installation does not need it.
//   mongosh "mongodb://localhost:27017/threatlens" database/rename_old_databases.js
// =====================================================================
const oldDb = db.getSiblingDB("cybersentinel");
const newDb = db.getSiblingDB("threatlens");
const names = oldDb.getCollectionNames();

if (names.length === 0) {
  print("No old database found. Nothing to move.");
} else if (newDb.getCollectionNames().length > 0) {
  print("The threatlens database already has collections. Nothing was moved.");
} else {
  names.forEach(function (name) {
    db.adminCommand({ renameCollection: "cybersentinel." + name, to: "threatlens." + name });
  });
  // The backend finds this log source by its name
  newDb.log_sources.updateOne({ name: "CyberSentinel Login" }, { $set: { name: "ThreatLens Login" } });
  print("Moved " + names.length + " collections to threatlens.");
}
