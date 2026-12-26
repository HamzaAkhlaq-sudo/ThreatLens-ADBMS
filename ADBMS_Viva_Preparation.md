# ThreatLens – ADBMS Viva Preparation

Simple explanations of every database concept used in the project, each with the **exact place
in the project** where it is implemented and a **query you can write by hand**.

> Tip: to start again from an empty system, run these:
> `psql -U postgres -h localhost -d threatlens -f database/postgresql_setup_all.sql`
> `mongosh "mongodb://localhost:27017/threatlens" database/mongodb_setup.js`
> (Both commands delete all stored data. Then create an admin: `python -m app.create_admin` in the `backend` folder.)
>
> A new installation has no events. Before the viva, log in and press the simulator buttons on the
> **Security Logs** page, so the queries below have something to return. The IPs and names in the
> examples (`203.0.113.50`, `192.0.2.77`, `analyst1`) are placeholders: use the ones from your own data.

**Contents:** Part A SQL · Part B NoSQL (B10 to B12 are the three newer features) · Part C questions ·
Part D queries to write · Part E code to rewrite · **Part F: what each of the 3 members must know**

---

## Part A – SQL (PostgreSQL)

### A1. SQL vs NoSQL

| | SQL (PostgreSQL) | NoSQL (MongoDB) |
|---|---|---|
| Data model | Tables with rows and fixed columns | Collections of JSON-like documents (BSON) |
| Schema | Defined before inserting (`CREATE TABLE`) | Flexible; we add a `$jsonSchema` validator for consistency |
| Relationships | Foreign keys + JOIN, enforced by the database | Embedding, or ObjectId references + `$lookup`; not enforced |
| Integrity | Strong: PK, FK, UNIQUE, CHECK, NOT NULL | Weaker: unique indexes + validators; references checked by the app |
| Transactions | Core feature, ACID for every statement | Single-document operations are atomic (multi-document transactions exist but we do not need them) |
| Best for | Small, critical, structured data | Large, fast-growing, nested, varied data |

**In ThreatLens**: detection rules, suspicious IPs, settings and audit logs must be correct and
consistent → PostgreSQL. Security events arrive in large numbers with nested metadata, and alerts
and incidents are naturally documents → MongoDB. This is called **polyglot persistence**.

### A2. Tables and relationships

Four tables (`database/postgresql_schema.sql`):

- `detection_rules` – the 3 rules (threshold, time window, severity, enabled)
- `suspicious_ips` – manual IP blacklist; each row belongs to a rule (**one-to-many**: one rule → many IPs)
- `system_settings` – key/value configuration
- `audit_logs` – history of every change

Relationship: `suspicious_ips.rule_id` → `detection_rules.rule_id` (foreign key).

### A3. Primary keys

A primary key uniquely identifies each row and can never be NULL. PostgreSQL automatically creates
a unique index for it.

```sql
rule_id SERIAL PRIMARY KEY   -- SERIAL = auto-increment integer (uses a sequence)
```

`audit_logs` uses `BIGSERIAL` because it can grow very large.

### A4. Constraints and integrity (with project examples)

| Constraint | Example in project | What it prevents |
|-----------|--------------------|------------------|
| PRIMARY KEY | `rule_id SERIAL PRIMARY KEY` | duplicate / missing row ids |
| NOT NULL | `threshold INTEGER NOT NULL` | a rule without a threshold |
| UNIQUE | `rule_code ... UNIQUE`, `ip_address INET NOT NULL UNIQUE` | two BRUTE_FORCE rules; the same IP listed twice |
| CHECK | `CHECK (threshold BETWEEN 1 AND 1000)`, `CHECK (severity IN ('low','medium','high','critical'))` | threshold 0 or -5; severity "extreme" |
| CHECK (multi-column) | `system_settings`: integer settings must contain only digits | `max_simulated_events = 'abc'` |
| FOREIGN KEY | `suspicious_ips.rule_id REFERENCES detection_rules(rule_id) ON DELETE RESTRICT` | an IP pointing to a rule that doesn't exist; deleting a rule that still has IPs |
| Data type | `ip_address INET` | invalid IP like `999.1.1.1` |
| DEFAULT | `is_enabled BOOLEAN NOT NULL DEFAULT TRUE` | (fills a value automatically) |

Try them (each one fails with an ERROR):

```sql
UPDATE detection_rules SET threshold = 0 WHERE rule_id = 1;                 -- CHECK
INSERT INTO detection_rules (rule_code, rule_name, description, threshold, time_window_seconds, severity)
VALUES ('BRUTE_FORCE', 'x', 'x', 5, 60, 'high');                            -- UNIQUE
INSERT INTO suspicious_ips (ip_address, reason, rule_id) VALUES ('1.2.3.4', 'test', 99);   -- FOREIGN KEY
INSERT INTO suspicious_ips (ip_address, reason, rule_id) VALUES ('999.1.1.1', 'test', 3);  -- INET type
DELETE FROM detection_rules WHERE rule_id = 3;                              -- FK RESTRICT
UPDATE system_settings SET setting_value = 'abc' WHERE setting_key = 'max_simulated_events'; -- CHECK
```

The backend also validates with **Pydantic** (e.g. `threshold: int = Field(ge=1, le=1000)`), so
bad input is rejected before it reaches the database. The database constraint is the last line of
defence: it protects the data even if someone uses pgAdmin directly.

### A5. ACID properties

- **Atomicity** – all statements of a transaction happen, or none. *Example*: updating a rule also
  updates `rules_last_updated_by` and `rules_last_updated_at`; if one fails, none is saved.
- **Consistency** – a transaction moves the database from one valid state to another; constraints
  are never broken. *Example*: CHECK stops threshold -1, so the transaction fails instead.
- **Isolation** – other users don't see uncommitted changes. *Example*: two pgAdmin windows (see the end of
  `postgresql_transactions_demo.sql`).
- **Durability** – after COMMIT the data survives a crash (PostgreSQL writes it to the WAL, write-ahead log, first).

### A6. Transactions, COMMIT and ROLLBACK

A transaction groups statements into one unit of work.

```sql
BEGIN;
  UPDATE detection_rules SET threshold = 6 WHERE rule_code = 'BRUTE_FORCE';
  UPDATE system_settings SET setting_value = 'admin' WHERE setting_key = 'rules_last_updated_by';
COMMIT;      -- both saved

BEGIN;
  UPDATE detection_rules SET is_enabled = FALSE;
ROLLBACK;    -- nothing saved
```

**SAVEPOINT** = partial rollback inside a transaction:

```sql
BEGIN;
  UPDATE detection_rules SET severity = 'critical' WHERE rule_id = 1;
  SAVEPOINT s1;
  UPDATE detection_rules SET time_window_seconds = 5 WHERE rule_id = 1;  -- ERROR (CHECK)
  ROLLBACK TO SAVEPOINT s1;
COMMIT;      -- severity change kept
```

**In the backend** (`backend/app/services/rules_service.py`, function `update_rule`):

```python
conn = get_pg_connection()
try:
    cur = conn.cursor()                       # psycopg sends BEGIN automatically
    set_app_user(cur, username)
    cur.execute("UPDATE detection_rules SET ... WHERE rule_id = %s RETURNING *", values)
    cur.execute("UPDATE system_settings SET setting_value = %s WHERE setting_key = 'rules_last_updated_by'", (username,))
    cur.execute("UPDATE system_settings SET setting_value = NOW()::TEXT WHERE setting_key = 'rules_last_updated_at'")
    conn.commit()                             # COMMIT
except Exception:
    conn.rollback()                           # ROLLBACK
    raise
finally:
    conn.close()
```

`transaction_rollback_demo()` does a valid update, then an invalid one (threshold = -1). The
CHECK fails, `conn.rollback()` runs, and the first update is undone too. Button: **Detection Rules →
Run rollback demo**.

Interesting detail you might be asked: after the rollback demo, the `audit_logs.audit_id` numbers
have a gap. The trigger's INSERT was rolled back, but **sequences are not transactional**: the
number taken from the sequence is never given back. Gaps in SERIAL columns are normal.

### A7. Triggers

A trigger runs a function **automatically** when a row is inserted, updated or deleted.
File: `database/postgresql_triggers.sql`.

```sql
CREATE TRIGGER trg_audit_detection_rules
    AFTER INSERT OR UPDATE OR DELETE ON detection_rules
    FOR EACH ROW EXECUTE FUNCTION fn_audit_log('rule_id');
```

- `AFTER` – runs after the change succeeds (BEFORE would run before it and can modify `NEW`).
- `FOR EACH ROW` – once per changed row (`FOR EACH STATEMENT` would run once per SQL statement).
- `fn_audit_log` uses `TG_OP` (INSERT/UPDATE/DELETE), `TG_TABLE_NAME`, `OLD`, `NEW` and
  `TG_ARGV[0]` (the primary key column) to insert into `audit_logs`.
- A second trigger, `fn_set_updated_at`, is a **BEFORE UPDATE** trigger that sets `NEW.updated_at := NOW()`.

**Who made the change?** The backend runs `SELECT set_config('threatlens.app_user', 'admin', true)`
inside the transaction. The trigger reads it with `current_setting('threatlens.app_user', true)`.
If it is empty (change made in pgAdmin), the trigger uses `current_user` (the database user).

**"You said no stored procedures – isn't this a function?"** PostgreSQL requires a trigger to call
a function that `RETURNS TRIGGER`. It is a *trigger function*: nobody calls it, the database runs it
automatically. A stored procedure (`CREATE PROCEDURE ... CALL`) is something the application calls,
and the project has none.

Prove triggers run automatically:

```sql
SELECT COUNT(*) FROM audit_logs;
UPDATE detection_rules SET threshold = 7 WHERE rule_id = 1;   -- no INSERT into audit_logs written by us
SELECT audit_id, table_name, operation, record_id, changed_by, old_data->>'threshold' AS old_t,
       new_data->>'threshold' AS new_t
FROM audit_logs ORDER BY audit_id DESC LIMIT 1;               -- the trigger wrote it
UPDATE detection_rules SET threshold = 5 WHERE rule_id = 1;
```

List triggers: `SELECT event_object_table, trigger_name, action_timing, event_manipulation FROM information_schema.triggers;`

**Triggers cannot see MongoDB.** A PostgreSQL trigger only fires on PostgreSQL tables. When a
user, alert or incident changes in MongoDB, the backend itself inserts an audit row
(`backend/app/services/audit_service.py`) with `source = 'BACKEND'` and `table_name = 'mongo:alerts'`.
The Audit Logs page shows both kinds.

### A8. Indexes

An index is a separate sorted structure (B-tree by default) that lets the database find rows
without reading the whole table, like the index at the back of a book.

Automatic indexes: every PRIMARY KEY and UNIQUE constraint.
Our indexes (`database/postgresql_indexes.sql`):

```sql
CREATE INDEX idx_audit_logs_changed_at     ON audit_logs (changed_at DESC);        -- ORDER BY changed_at DESC
CREATE INDEX idx_audit_logs_table_operation ON audit_logs (table_name, operation); -- composite
CREATE INDEX idx_audit_logs_source         ON audit_logs (source);
CREATE INDEX idx_detection_rules_enabled   ON detection_rules (rule_code) WHERE is_enabled = TRUE;  -- partial
CREATE INDEX idx_suspicious_ips_rule_id    ON suspicious_ips (rule_id);            -- FK column
```

- **Composite index** `(table_name, operation)`: usable for `WHERE table_name = ?` and for
  `WHERE table_name = ? AND operation = ?`, but not for `WHERE operation = ?` alone (leftmost-prefix rule).
- **Partial index**: indexes only the rows that match `WHERE is_enabled = TRUE`, so it is smaller.
- PostgreSQL does **not** index foreign-key columns automatically, so we add one.
- Cost of indexes: they use disk space and slow down INSERT/UPDATE/DELETE slightly, because every
  index must be updated too. So we index only columns that queries actually filter or sort on.

### A9. Query optimization and EXPLAIN ANALYZE

- `EXPLAIN query` – shows the **plan** (estimated cost), does not run the query.
- `EXPLAIN ANALYZE query` – **runs** the query and shows real times and row counts.

Run `database/postgresql_query_optimization.sql`. It builds a 200,000-row copy of `audit_logs` and
compares (real output from testing):

| Query | Before index | After index |
|-------|--------------|-------------|
| `WHERE changed_by = 'user_7'` | Seq Scan, ~11.9 ms | Bitmap Index Scan, ~3.0 ms |
| `ORDER BY changed_at DESC LIMIT 50` | Parallel Seq Scan + Sort, ~16 ms | Index Scan, ~0.05 ms |

How to read a plan: `Seq Scan` = reads every row; `Index Scan` = follows the index to each row;
`Bitmap Index Scan` + `Bitmap Heap Scan` = collects matching row locations first, then reads them in
order (used when many rows match). `cost=0.00..4919.00` = estimated startup..total cost;
`actual time` and `rows` = real numbers (ANALYZE only).

Optimization tips shown in the script:

1. Don't wrap an indexed column in a function: `WHERE LOWER(changed_by) = 'user_7'` cannot use the index.
2. Run `ANALYZE` so the planner has up-to-date statistics.
3. Select only the columns you need, and use `LIMIT` for pages.
4. On small tables PostgreSQL may still choose Seq Scan. That is correct, because reading 3 rows directly is cheaper.

### A10. Database security (users, roles, least privilege)

File: `database/postgresql_security.sql`.

- A **role** is a named set of permissions. A **user** is a role with `LOGIN`.
- **Least privilege**: give each account only what it needs.

| Account | Member of | Can do |
|---------|-----------|--------|
| `cs_app` (backend) | `cs_app_role` | SELECT/UPDATE rules and settings; SELECT/INSERT/DELETE suspicious IPs; **only SELECT/INSERT on audit_logs** |
| `cs_auditor` | `cs_readonly` | SELECT only |
| `cs_dba` | `cs_admin_role` | everything on our tables |

Because `cs_app` cannot UPDATE or DELETE `audit_logs`, even a hacked backend cannot erase the audit
trail (**append-only audit log**). The backend never connects as the superuser `postgres`.

```sql
CREATE ROLE cs_readonly NOLOGIN;
CREATE ROLE cs_auditor LOGIN PASSWORD 'CsAuditor@2025';
GRANT SELECT ON detection_rules, suspicious_ips, system_settings, audit_logs TO cs_readonly;
GRANT cs_readonly TO cs_auditor;
REVOKE DELETE ON suspicious_ips FROM cs_app_role;      -- example of taking a permission away
```

Demonstrate:

```powershell
psql -U cs_auditor -h localhost -d threatlens -c "UPDATE detection_rules SET threshold = 1;"
# ERROR: permission denied for table detection_rules
psql -U cs_app -h localhost -d threatlens -c "DELETE FROM audit_logs;"
# ERROR: permission denied for table audit_logs
```

Other security measures in the project: passwords hashed with **bcrypt**; **JWT** tokens;
role-based access (admin vs analyst); credentials in `.env` (never in code, never in the frontend);
all SQL uses **parameters** (`%s`) so user input cannot change the SQL (no **SQL injection**);
MongoDB search text is escaped with `re.escape` before being used in `$regex`.

### A11. Database administration

`database/postgresql_admin.sql` shows: server version, database and table sizes
(`pg_database_size`, `pg_total_relation_size`), active connections (`pg_stat_activity`), roles and
memberships (`pg_roles`, `pg_auth_members`), privileges (`information_schema.role_table_grants`),
constraints (`pg_constraint`), triggers, indexes, and maintenance with `VACUUM ANALYZE`
(VACUUM reclaims space from deleted/updated rows; ANALYZE refreshes planner statistics).

### A12. Backup and restore

Run in PowerShell (not inside psql):

```powershell
# backup (custom compressed format)
pg_dump -U postgres -h localhost -d threatlens -F c -f threatlens_backup.dump
# backup as readable SQL
pg_dump -U postgres -h localhost -d threatlens -f threatlens_backup.sql
# restore into a new database
createdb -U postgres -h localhost threatlens_restored
pg_restore -U postgres -h localhost -d threatlens_restored threatlens_backup.dump
# roles are global, pg_dump does not include them:
pg_dumpall -U postgres -h localhost --roles-only -f roles_backup.sql
```

`pg_dump` is a **logical backup** (SQL/archive of the data) taken while the database is running, and
it is consistent (it uses a snapshot). A *physical* backup (`pg_basebackup`) copies the data files.

MongoDB equivalent: `mongodump --db threatlens --out .\mongo_backup` and
`mongorestore --db threatlens_restored .\mongo_backup\threatlens` (MongoDB Database Tools).

### A13. Audit logging (summary)

- PostgreSQL changes → **trigger** → `audit_logs` (`source = 'TRIGGER'`), automatic, cannot be skipped by the app.
- MongoDB changes → **backend code** → `audit_logs` (`source = 'BACKEND'`), because triggers cannot
  watch another database. (MongoDB has its own "change streams", but they require a replica set and are
  not part of this project.)
- `old_data` / `new_data` are `JSONB` columns, so a whole row is stored as JSON, and you can query
  inside it: `SELECT new_data->>'threshold' FROM audit_logs WHERE table_name = 'detection_rules';`

---

## Part B – NoSQL (MongoDB)

### B1. Collections and documents

- **Database** `threatlens` → **collections** (like tables) → **documents** (like rows, but JSON-like).
- Documents are stored as **BSON** (Binary JSON), which adds types JSON lacks: `ObjectId`, `Date`, `Int32`/`Int64`, `Decimal128`.
- Documents in one collection can differ, but we keep a consistent schema with a **`$jsonSchema`
  validator** (`mongodb_setup.js`), e.g. `severity` must be one of `low/medium/high/critical`.

Example `security_events` document (nested `metadata`):

```js
{
  _id: ObjectId("..."),
  timestamp: ISODate("2026-12-20T14:22:10Z"),
  ip_address: "203.0.113.50",
  username: "admin",
  event_type: "login_failed",
  status: "failure",
  description: "Invalid password for admin",
  source_id: ObjectId("..."),                 // reference to log_sources
  metadata: {                                 // nested sub-document
    user_agent: "OpenSSH_8.2",
    location: { country: "Unknown", city: "Unknown" },
    port: 22, protocol: "SSH"
  }
}
```

### B2. ObjectId

The default `_id`: 12 bytes = 4-byte **timestamp** + 5-byte random value + 3-byte counter. It is
unique without a central counter, and roughly sorted by creation time.
`ObjectId("...").getTimestamp()` returns when it was created. In the API we convert it to a string
because JSON has no ObjectId type (`serialize()` in `backend/app/models/documents.py`).

### B3. Embedding vs referencing

**Embedding**: put related data inside the same document.

- `users.role = { role_id, name, permissions }` → login needs one read to know the role.
- `incidents.notes[]` and `incidents.history[]` → always read together with the incident, only
  belong to it, and grow slowly.
- `alerts.detection = { rule_id, threshold, time_window_seconds }` → a **snapshot** of the rule
  at detection time (if the rule changes later, the alert still shows why it fired).

**Referencing**: store the other document's `_id`.

- `alerts.event_ids: [ObjectId]` → security_events (events exist on their own and are many)
- `incidents.alert_ids: [ObjectId]` → alerts (one alert can be in several incidents; many-to-many)
- `alerts.assigned_to`, `incidents.assigned_to` → users
- `security_events.source_id` → log_sources

**When to use which**

| Embed when | Reference when |
|------------|----------------|
| data is always read together | data is also used on its own |
| one-to-one or one-to-few | one-to-many (large) or many-to-many |
| child belongs only to this parent | the same data is shared by many documents |
| it doesn't grow without limit (16 MB document limit) | it can grow without limit |

**Referential integrity is the application's job.** MongoDB accepts any ObjectId in `assigned_to`
even if no such user exists. So the backend checks:

```python
# backend/app/routers/alerts.py  (assign_alert)
# the user must exist, be active AND have the analyst role (query on the embedded role)
if db.users.count_documents({"_id": assignee_id, "is_active": True, "role.name": "analyst"}) == 0:
    raise HTTPException(400, "Alerts can only be assigned to an active analyst")
```

and when a user is deleted it cleans up references itself:

```python
db.alerts.update_many({"assigned_to": oid}, {"$set": {"assigned_to": None}})
```

Trade-off of embedding the role in users: if a role's permissions change, every user document must be
updated (`updateMany`). Roles change rarely, and logins happen often, so the trade-off is worth it.

### B4. CRUD operations

mongosh (section numbers refer to `mongosh_commands.js`):

```js
// CREATE (section 3)
db.log_sources.insertOne({ name: "Windows DC", source_type: "windows", host: "dc01", ip_address: "10.0.0.5", is_active: true, created_at: new Date() })
db.security_events.insertMany([ {...}, {...} ])

// READ (section 4)
db.users.findOne({ username: "admin" }, { password_hash: 0 })          // projection hides a field
db.alerts.find({ status: "open" }).sort({ created_at: -1 }).limit(5)
db.alerts.find({ severity: { $in: ["high", "critical"] }, status: { $ne: "resolved" } })
db.alerts.countDocuments({ status: "open" })

// UPDATE (section 12)
db.alerts.updateOne({ _id: ObjectId("...") }, { $set: { status: "investigating", updated_at: new Date() } })
db.alerts.updateMany({ status: "open", severity: "low" }, { $set: { status: "false_positive" } })
db.incidents.updateOne({ _id: ObjectId("...") }, { $push: { notes: { text: "...", author: "analyst1", created_at: new Date() } } })

// DELETE (section 13)
db.security_events.deleteOne({ _id: ObjectId("...") })
db.security_events.deleteMany({ description: /^viva_demo/ })
```

PyMongo uses the same operations with snake_case names: `insert_one`, `insert_many`, `find`,
`find_one`, `update_one`, `update_many`, `delete_one`, `delete_many`.
Examples in the backend: `users.py` (create/update/delete user), `event_service.py` (`insert_one` event),
`detection_service.py` (`insert_one` / `update_one` alert), `incidents.py` (`update_many` alerts).

Update operators: `$set` (set fields), `$push` (append to an array), `$addToSet` (append if not present),
`$inc` (increase a number), `$unset` (remove a field).

### B5. `$lookup` (JOIN-like)

```js
{ $lookup: {
    from: "security_events",     // other collection
    localField: "event_ids",     // field in this document (can be an array)
    foreignField: "_id",         // field in the other collection
    as: "events"                 // name of the new array field
} }
```

Project examples:

```js
// alerts with their events                       (backend: GET /api/alerts/{id})
db.alerts.aggregate([
  { $match: { source_ip: "203.0.113.50" } },
  { $lookup: { from: "security_events", localField: "event_ids", foreignField: "_id", as: "events" } }
])

// incidents with their alerts                    (backend: GET /api/incidents/{id})
db.incidents.aggregate([
  { $lookup: { from: "alerts", localField: "alert_ids", foreignField: "_id", as: "alerts" } }
])

// alerts with the assigned analyst               (backend: GET /api/alerts)
db.alerts.aggregate([
  { $match: { assigned_to: { $ne: null } } },
  { $lookup: { from: "users", localField: "assigned_to", foreignField: "_id", as: "analyst",
               pipeline: [ { $project: { username: 1, full_name: 1 } } ] } },   // never return password_hash
  { $unwind: "$analyst" }
])
```

**$lookup vs SQL JOIN**

- `$lookup` is a **left outer join**: documents without a match are kept, with an empty array.
- The result is an **array** inside each document, not flat rows. Use `$unwind` to flatten.
- It runs inside an aggregation pipeline, one collection at a time.
- No foreign key is checked; it just matches values.
- Joins are more expensive in MongoDB, so data that is always read together is usually embedded instead.

### B6. Aggregation pipeline

Documents flow through **stages**, each stage transforms them and passes them on.

| Stage | Meaning | SQL equivalent |
|-------|---------|----------------|
| `$match` | filter | WHERE |
| `$group` | group and calculate (`$sum`, `$avg`, `$max`, `$addToSet`, `$push`) | GROUP BY |
| `$sort` | order | ORDER BY |
| `$project` | choose/rename/compute fields | SELECT list |
| `$limit` / `$skip` | paging | LIMIT / OFFSET |
| `$lookup` | join another collection | LEFT JOIN |
| `$unwind` | one document per array element | – |

Put `$match` **first** so fewer documents go through the rest, and so it can use an index.

**Mandatory examples**

```js
// 1. Failed login attempts grouped by IP
db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },
  { $group: { _id: "$ip_address", failed_attempts: { $sum: 1 } } },
  { $sort: { failed_attempts: -1 } },
  { $project: { _id: 0, ip_address: "$_id", failed_attempts: 1 } }
])

// 2. IPs with 5 or more failed attempts within 2 minutes
//    a) what the detection engine runs for a new event at time T (backend detection_service.py):
const T = new Date();
db.security_events.aggregate([
  { $match: { ip_address: "203.0.113.50", event_type: "login_failed",
              timestamp: { $gte: new Date(T.getTime() - 120 * 1000), $lte: T } } },
  { $group: { _id: "$ip_address", attempts: { $sum: 1 } } },
  { $match: { attempts: { $gte: 5 } } }
])
//    b) searching all history in 2-minute buckets:
db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },
  { $group: { _id: { ip: "$ip_address",
                     window: { $dateTrunc: { date: "$timestamp", unit: "minute", binSize: 2 } } },
              attempts: { $sum: 1 } } },
  { $match: { attempts: { $gte: 5 } } },
  { $sort: { attempts: -1 } }
])

// 3. Security events by type
db.security_events.aggregate([ { $group: { _id: "$event_type", total: { $sum: 1 } } }, { $sort: { total: -1 } } ])

// 4. Alerts by severity
db.alerts.aggregate([ { $group: { _id: "$severity", count: { $sum: 1 } } } ])

// 5. Incident statistics
db.incidents.aggregate([
  { $group: { _id: "$status", incidents: { $sum: 1 }, linked_alerts: { $sum: { $size: "$alert_ids" } } } }
])
```

Multiple-username rule (`$addToSet` keeps unique values, `$size` counts them):

```js
db.security_events.aggregate([
  { $match: { ip_address: "192.0.2.77", event_type: { $in: ["login_failed", "login_success"] } } },
  { $group: { _id: "$ip_address", usernames: { $addToSet: "$username" } } },
  { $project: { distinct_usernames: { $size: "$usernames" }, usernames: 1 } }
])
```

### B7. Indexing in MongoDB

Created in `backend/app/database/mongodb.py` (`ensure_indexes`, runs at startup) and in
`mongodb_setup.js`:

| Index | Used by |
|-------|---------|
| `security_events {ip_address: 1, timestamp: -1}` | detection engine (IP + time window), filter by IP |
| `security_events {username: 1}` | filter by username |
| `security_events {timestamp: -1}` | newest-first log list, dashboard |
| `security_events {event_type: 1, timestamp: -1}` | failed-login counts, filter by type |
| `alerts {status: 1, created_at: -1}` | Alerts page filter by status |
| `alerts {severity: 1}`, `alerts {source_ip: 1, rule_code: 1}` | severity filter, duplicate-alert check |
| `users {username: 1}` unique, `users {email: 1}` unique | login, prevents duplicates |
| `ip_profiles {risk_score: -1, last_seen: -1}` | Attacker Profiles page, highest risk first |
| `ip_profiles {targeted_usernames: 1}` (**multikey**) | related IPs that attacked the same usernames |
| `playbooks` **text** index `txt_playbooks` | word search |
| `playbooks {rule_codes: 1}` (**multikey**) | suggested playbooks |
| `evidence.files {metadata.incident_id: 1, uploadDate: -1}` | files of one incident |
| `evidence.chunks {files_id: 1, n: 1}` unique | GridFS reads the chunks in order |

Without an index MongoDB does a **COLLSCAN** (reads every document); with one, an **IXSCAN**.
Check with `explain`:

```js
db.security_events.find({ ip_address: "203.0.113.50" }).explain("executionStats")
// winningPlan: FETCH <- IXSCAN (idx_ip_timestamp), totalDocsExamined: 7
db.security_events.find({ ip_address: "203.0.113.50" }).hint({ $natural: 1 }).explain("executionStats")
// COLLSCAN, totalDocsExamined: all documents
db.security_events.getIndexes()
db.security_events.createIndex({ username: 1 }, { name: "idx_username" })
db.security_events.dropIndex("idx_username")
```

The compound index `{ip_address: 1, timestamp: -1}` serves both "events of this IP" and "events of
this IP in this time range, newest first" (prefix rule, same as SQL composite indexes).
A unique index is also how MongoDB enforces UNIQUE (`DuplicateKeyError` → API returns 409).

### B8. MongoDB vs PostgreSQL in this project (one-minute answer)

"PostgreSQL holds the small, critical configuration (rules, suspicious IPs, settings) and the audit
trail, where I need constraints, foreign keys, transactions and triggers. MongoDB holds the
high-volume security data (events, alerts, incidents, users) where documents with nested metadata,
embedded notes and fast aggregation fit better. Detection reads the rule from PostgreSQL and counts
events in MongoDB with an aggregation pipeline."

### B9. mongosh vs PyMongo

| mongosh | PyMongo |
|---------|---------|
| Interactive JavaScript shell | Python driver library |
| Used by a person: testing, admin, viva demos | Used by the FastAPI backend at runtime |
| camelCase: `insertOne`, `updateMany` | snake_case: `insert_one`, `update_many` |
| `mongosh "mongodb://localhost:27017/threatlens"` | `MongoClient("mongodb://localhost:27017")["threatlens"]` |

Both send the same commands to the same server.

### B10. Attacker Profiles: upsert, computed pattern, `$merge`, `$facet`

Code: `services/profile_service.py`, `routers/profiles.py`. Collection: `ip_profiles`.

**Computed pattern**: counting all events each time the page opens is slow when there are many events.
We keep the totals ready in one document per IP and update them when an event arrives. Writing costs a bit
more, reading is fast.

**Upsert** = update the document, or insert it if it does not exist. One atomic command:

```js
db.ip_profiles.updateOne(
  { _id: "203.0.113.50" },                          // the IP is the _id (natural key)
  { $inc: { total_events: 1, failed_logins: 1 },     // add 1
    $addToSet: { targeted_usernames: "admin" },      // add only if it is not in the array yet
    $min: { first_seen: new Date() },                // change only if smaller
    $max: { last_seen: new Date() },                 // change only if bigger
    $setOnInsert: { tags: [], note: "" } },          // only when the document is new
  { upsert: true })
```

**Update with a pipeline**: the risk score depends on other fields of the same document, so the update is a list of
stages (`[{ $set: ... }]`) instead of a normal update document.

**`$merge`** writes the result of an aggregation into a collection. "Rebuild all" groups all events, joins the alerts,
calculates the score and merges into `ip_profiles`. It is similar to refreshing a materialized view.
`whenMatched: "merge"` keeps the analyst's tags and note, because they are not in the result.

**`$facet`** runs several pipelines on the same input. The page needs the rows, the total and the number of IPs per risk
level, and gets all three from one query. The sub-pipelines cannot use indexes, only the `$match` before `$facet` can.

**Self `$lookup`**: `ip_profiles` is joined with itself. When both fields are arrays, two documents match if they share at
least one value. This finds IPs that attacked the same usernames.

**Risk score** = alerts (critical 50, high 25, medium 15, low 5, max 60) + failed share × 25 + 3 per username (max 15).

### B11. Evidence Locker: GridFS

Code: `services/evidence_service.py`, `routers/evidence.py`. Bucket name: `evidence`.

A document can be at most **16 MB**. GridFS stores a file in two collections:

| Collection | Content |
|---|---|
| `evidence.files` | one document per file: `filename`, `length`, `chunkSize`, `uploadDate`, `metadata` |
| `evidence.chunks` | the bytes in pieces of 255 KB: `files_id`, `n` (0, 1, 2...), `data` |

`files_id` is a **reference** to `evidence.files._id`. To read a file: find the chunks, sort by `n`, join the bytes.
PyMongo's `GridFSBucket` does this for us:

```python
bucket = gridfs.GridFSBucket(db, bucket_name="evidence")
file_id = bucket.upload_from_stream(filename, content, metadata={...})
content = bucket.open_download_stream(file_id).read()
bucket.delete(file_id)                 # deletes the file document and its chunks
```

**SHA-256** is a fingerprint of the bytes. We save it at upload and calculate it again on verify and download. If one bit
changes, the fingerprint is different. It detects a change of the stored bytes. It does not stop a database admin
who changes both the bytes and the saved fingerprint.

**Chain of custody** = who touched the evidence and when. It is an embedded array. `$push` with `$slice: -100` keeps
only the newest 100 entries, so the document cannot grow without limit:

```js
db.getCollection("evidence.files").updateOne({ _id: id }, { $push: { "metadata.custody": {
  $each: [{ action: "verified", by: "analyst1", at: new Date() }], $slice: -100 } } })
```

### B12. Response Playbooks: text index and embedded arrays

Code: `routers/playbooks.py`. Collection: `playbooks`, and the field `incidents.playbook`.

**Text index**: splits text into words, ignores common words (the, and) and uses the word stem ("locks" finds "lock").
A collection can have only **one** text index, but it can cover many fields. `weights` make the title more important:

```js
db.playbooks.createIndex(
  { title: "text", tags: "text", description: "text", "steps.title": "text", "steps.details": "text" },
  { weights: { title: 10, tags: 5, description: 3, "steps.title": 2, "steps.details": 1 }, name: "txt_playbooks" })

db.playbooks.find({ $text: { $search: "block password" } }, { score: { $meta: "textScore" } })
            .sort({ score: { $meta: "textScore" } })        // best match first
```

Two words mean OR. `"\"attacker IP\""` searches the exact phrase, and `-word` excludes a word.

**Snapshot**: when an analyst uses a playbook, the steps are **copied** into the incident. If an admin edits the playbook
later, old investigations do not change. (Same idea as `alerts.detection`.)

**Update one element of an array** with `arrayFilters`:

```js
db.incidents.updateOne(
  { _id: id },
  { $set: { "playbook.steps.$[s].done": true, "playbook.steps.$[s].done_by": "analyst1" } },
  { arrayFilters: [{ "s.step_no": 2 }] })               // s = the element with step_no 2
```

**Condition inside the filter**: `{ _id: id, "playbook.steps.done": { $ne: true } }` replaces a playbook only if no step is done.
The check and the update are one atomic operation, so two analysts cannot overwrite each other's finished work.

---

## Part C – Practical viva questions and answers

**Q1. Why did you use two databases?**
Different data has different needs (see B8). This is called polyglot persistence.

**Q2. Show that a trigger works.** Run an UPDATE on `detection_rules`, then `SELECT * FROM audit_logs ORDER BY audit_id DESC LIMIT 1;` (A7). Or change a rule in the app and open Audit Logs.

**Q3. What happens if one statement of your rule update fails?** The whole transaction is rolled back (`conn.rollback()`); the rule and both settings stay unchanged. Demo: Rules page → Run rollback demo.

**Q4. Difference between DELETE, TRUNCATE and DROP?** DELETE removes chosen rows, fires row triggers, can be rolled back. TRUNCATE empties the whole table quickly and does not fire row-level triggers (our default-configuration script uses it). DROP removes the table itself.

**Q5. Difference between WHERE and HAVING?** WHERE filters rows before grouping; HAVING filters groups after GROUP BY. MongoDB: `$match` before `$group` = WHERE, `$match` after `$group` = HAVING.

**Q6. Why is `audit_logs` safe from tampering?** The app user `cs_app` only has SELECT and INSERT on it (A10).

**Q7. Why not a foreign key from alerts to detection_rules?** They are in different databases. A foreign key only works inside one PostgreSQL database. The alert stores a snapshot (`detection.rule_id`) instead.

**Q8. Can a PostgreSQL trigger audit MongoDB?** No. The backend writes those audit rows (A13).

**Q9. Why embed role in user but reference events in alerts?** The role is small, read at every login, and rarely changes. Events are many, exist independently and are queried on their own (B3).

**Q10. How do you prevent duplicate alerts?** Before inserting, the engine looks for an open/investigating alert with the same `rule_code` and `source_ip` updated within the window; if found it adds the new event ids with `update_one` instead of inserting.

**Q10a. Why can't an analyst assign work to another analyst?** Least privilege and separation of duties. Distributing work is a manager's job, so only the admin can assign, reassign or unassign. An analyst can only **claim** an unassigned item for themselves, then work on it (status, notes). The check lives in `services/assignment_service.py` → `check_assign_permission()`: admin → allowed; analyst → only if the new assignee is themselves and nobody else already has the item; otherwise **403 Forbidden**. 403 means "I know who you are, but you are not allowed", while 401 means "I don't know who you are".

**Q10b. Who can be assigned an alert or incident?** Only active users whose embedded `role.name` is `"analyst"`. The backend checks it with one query on the embedded field, `{"_id": id, "is_active": True, "role.name": "analyst"}`, and answers 400 otherwise. The frontend dropdown also lists analysts only, but the backend check is the real protection, because anyone can call the API directly.

**Q10c. Show me a real attack being stopped.** Follow "Viva demo: block logins from a suspicious IP" in the README. The admin adds an IP to `suspicious_ips` (PostgreSQL, the INSERT is audited by the trigger). A login from that IP gets 403 before the password is checked, the attempt is stored in MongoDB `security_events`, and the SUSPICIOUS_IP rule raises a critical alert. Both databases work together in one request: PostgreSQL answers "is this IP listed?" with `SELECT ... WHERE ip_address = %s::inet` (it uses the UNIQUE index `suspicious_ips_ip_address_key`), and MongoDB stores the event and the alert.

**Q10d. Why check the IP before the password?** So an attacker from a blocked IP learns nothing, not even whether the password was right, and cannot keep guessing.

**Q10e. What is the demo IP field?** A viva-only switch (`demo_ip_override_enabled`, false by default) that lets the login form pretend to come from another IP, because on your own PC every login comes from 127.0.0.1. In production it must stay off, otherwise attackers could fake their IP. The real IP is still stored in the event as `metadata.real_client_ip`.

**Q11. How are passwords stored?** As bcrypt hashes (`auth_service.hash_password`) with a random salt and 12 rounds. Login uses `bcrypt.checkpw`. The hash is removed from every API response (`serialize`) and from `$lookup` results (`$project`).

**Q12. What is a JWT and how does logout work?** A signed token with user id, role and expiry. The server verifies the signature on every request (`middleware/auth.py`). Logout deletes the token in the browser. The server keeps no session (stateless). The token also expires after `JWT_EXPIRE_MINUTES`.

**Q13. How do you stop SQL injection?** Values are passed as parameters (`cur.execute("... WHERE rule_id = %s", (rule_id,))`), never concatenated into SQL. For the dynamic column list in `update_rule` only whitelisted column names are used.

**Q14. Why doesn't PostgreSQL use your index on a 3-row table?** Reading 3 rows directly is cheaper than going through the index. The planner chooses by cost.

**Q15. What is `$unwind`?** It turns one document with an array of N elements into N documents, one per element (used after `$lookup` to get a single object).

**Q16. What is the 16 MB limit?** Maximum BSON document size. This is a reason not to embed unbounded data (like all events of an alert) inside one document, and the reason why evidence files use GridFS.

**Q17. Is a MongoDB single update atomic?** Yes. One `update_one` that does `$set` + `$push` on an incident is atomic for that document (used in `update_incident`).

**Q18. What does `ON DELETE RESTRICT` do?** It blocks deleting a rule while suspicious IPs reference it. (`CASCADE` would delete the IPs too; `SET NULL` would set `rule_id` to NULL.)

**Q19. What is normalization here?** PostgreSQL tables have no repeating groups, every column depends on the key, and the suspicious IP list is its own table linked by FK instead of a comma-separated string. In MongoDB we deliberately **denormalize** (embedded role, rule snapshot) for read speed.

**Q20. What is the difference between `SERIAL` and `ObjectId`?** SERIAL is a sequence number generated by the database server (1, 2, 3...). ObjectId is generated by the client/driver, globally unique, and contains a timestamp.

**Q21. What is an upsert?** Update the document if it exists, otherwise insert it. We use it for `ip_profiles`: the first event of an IP creates the profile, later events update it (B10).

**Q22. Profiles repeat data that is already in the events. Is that not bad?** It is planned denormalization (computed pattern). Reading is fast, and if the numbers are ever wrong, "Rebuild all" calculates them again from the events, which stay the source of truth.

**Q23. Two events from the same IP arrive at the same time. Is a count lost?** No. `$inc` is atomic, so both are added. Reading the number in Python, adding 1 and writing it back could lose one.

**Q24. `$addToSet` or `$push`?** `$push` always adds, `$addToSet` adds only if the value is not there yet.

**Q25. `$merge` or `$out`?** `$out` replaces the whole collection. `$merge` can update, keep or insert single documents. We need `$merge` to keep the analyst's tags.

**Q26. Why GridFS and not a normal folder on the server?** The files, their metadata and the incidents are in one database, with one backup. For very many or very big files, a file system or object storage (such as S3) is usually faster and cheaper.

**Q27. Why GridFS when your limit is 10 MB, below 16 MB?** The file would fit in one document, but then its binary data would be loaded with every query on that document. GridFS separates the information from the bytes, and the limit can grow later.

**Q28. Text index or `$regex`?** `$regex` in the middle of a text checks every document or index entry and has no ranking. A text index looks up whole words fast and gives a score. But it does not find parts of words: "pass" does not find "password". Security Logs uses `$regex` because we search parts of an IP there.

**Q29. What is a multikey index?** An index on an array field. MongoDB stores one index entry for each value of the array. It becomes multikey automatically.

**Q30. Why are playbook steps embedded and not a separate collection?** They belong to one playbook, are always read with it, and there are at most 20.

**Q31. Who can do what in the new features?** Every logged-in user can read, tag, upload and tick steps. Only the admin can rebuild profiles, change playbooks, delete evidence and change the suspicious list.

---

## Part D – Queries the professor may ask you to write

### SQL

```sql
-- 1. Create the detection_rules table with constraints
CREATE TABLE detection_rules (
    rule_id SERIAL PRIMARY KEY,
    rule_code VARCHAR(50) NOT NULL UNIQUE,
    rule_name VARCHAR(100) NOT NULL,
    description TEXT NOT NULL,
    threshold INTEGER NOT NULL CHECK (threshold BETWEEN 1 AND 1000),
    time_window_seconds INTEGER NOT NULL CHECK (time_window_seconds BETWEEN 10 AND 86400),
    severity VARCHAR(10) NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Table with a foreign key
CREATE TABLE suspicious_ips (
    ip_id SERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reason VARCHAR(255) NOT NULL,
    rule_id INTEGER NOT NULL REFERENCES detection_rules(rule_id) ON DELETE RESTRICT,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Audit trigger (short version)
CREATE OR REPLACE FUNCTION fn_audit_log() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        INSERT INTO audit_logs (table_name, operation, record_id, old_data)
        VALUES (TG_TABLE_NAME, TG_OP, to_jsonb(OLD) ->> TG_ARGV[0], to_jsonb(OLD));
        RETURN OLD;
    END IF;
    INSERT INTO audit_logs (table_name, operation, record_id, old_data, new_data)
    VALUES (TG_TABLE_NAME, TG_OP, to_jsonb(NEW) ->> TG_ARGV[0],
            CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(OLD) END, to_jsonb(NEW));
    RETURN NEW;
END; $$;

CREATE TRIGGER trg_audit_detection_rules
AFTER INSERT OR UPDATE OR DELETE ON detection_rules
FOR EACH ROW EXECUTE FUNCTION fn_audit_log('rule_id');

-- 4. Transaction
BEGIN;
UPDATE detection_rules SET threshold = 10 WHERE rule_code = 'BRUTE_FORCE';
UPDATE system_settings SET setting_value = 'admin' WHERE setting_key = 'rules_last_updated_by';
COMMIT;   -- or ROLLBACK;

-- 5. Index + check it is used
CREATE INDEX idx_audit_logs_changed_at ON audit_logs (changed_at DESC);
EXPLAIN ANALYZE SELECT * FROM audit_logs ORDER BY changed_at DESC LIMIT 20;

-- 6. Count audit records per table and operation
SELECT table_name, operation, COUNT(*) AS total
FROM audit_logs GROUP BY table_name, operation ORDER BY total DESC;

-- 7. Tables with more than 5 changes (HAVING)
SELECT table_name, COUNT(*) FROM audit_logs GROUP BY table_name HAVING COUNT(*) > 5;

-- 8. JOIN: suspicious IPs with their rule name and severity
SELECT s.ip_address, s.reason, r.rule_name, r.severity
FROM suspicious_ips s
JOIN detection_rules r ON r.rule_id = s.rule_id;

-- 9. Enabled rules with a threshold lower than 6
SELECT rule_code, threshold FROM detection_rules WHERE is_enabled AND threshold < 6;

-- 10. Changes made today by 'admin'
SELECT * FROM audit_logs WHERE changed_by = 'admin' AND changed_at >= CURRENT_DATE;

-- 11. Old value vs new value of threshold changes (JSONB)
SELECT changed_at, old_data->>'threshold' AS old_threshold, new_data->>'threshold' AS new_threshold
FROM audit_logs WHERE table_name = 'detection_rules' AND operation = 'UPDATE';

-- 12. Users, roles, permissions
CREATE ROLE cs_readonly NOLOGIN;
CREATE ROLE report_user LOGIN PASSWORD 'Report@2025';
GRANT CONNECT ON DATABASE threatlens TO cs_readonly;
GRANT USAGE ON SCHEMA public TO cs_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO cs_readonly;
GRANT cs_readonly TO report_user;
REVOKE SELECT ON audit_logs FROM cs_readonly;

-- 13. Add a constraint to an existing table
ALTER TABLE system_settings ADD CONSTRAINT chk_key_lowercase CHECK (setting_key = LOWER(setting_key));
```

### MongoDB (mongosh)

```js
use threatlens

// 1. Insert one failed login event
db.security_events.insertOne({
  timestamp: new Date(), ip_address: "203.0.113.99", username: "admin",
  event_type: "login_failed", status: "failure", description: "Invalid password",
  source_id: null, metadata: { protocol: "SSH", port: 22 }
})

// 2. All failed logins from one IP, newest first
db.security_events.find({ ip_address: "203.0.113.50", event_type: "login_failed" }).sort({ timestamp: -1 })

// 3. Events in the last hour
db.security_events.find({ timestamp: { $gte: new Date(Date.now() - 60 * 60 * 1000) } })

// 4. Count failed logins per IP (aggregation)
db.security_events.aggregate([
  { $match: { event_type: "login_failed" } },
  { $group: { _id: "$ip_address", total: { $sum: 1 } } },
  { $sort: { total: -1 } }
])

// 5. IPs with >= 5 failed logins in the last 2 minutes
db.security_events.aggregate([
  { $match: { event_type: "login_failed", timestamp: { $gte: new Date(Date.now() - 2 * 60 * 1000) } } },
  { $group: { _id: "$ip_address", attempts: { $sum: 1 } } },
  { $match: { attempts: { $gte: 5 } } }
])

// 6. Alerts with their events ($lookup)
db.alerts.aggregate([
  { $lookup: { from: "security_events", localField: "event_ids", foreignField: "_id", as: "events" } },
  { $project: { title: 1, source_ip: 1, events: { $size: "$events" } } }
])

// 7. Incidents with alerts and analyst name
db.incidents.aggregate([
  { $lookup: { from: "alerts", localField: "alert_ids", foreignField: "_id", as: "alerts" } },
  { $lookup: { from: "users", localField: "assigned_to", foreignField: "_id", as: "analyst" } },
  { $project: { title: 1, status: 1, "alerts.title": 1, analyst: { $first: "$analyst.username" } } }
])

// 8. Update an alert status / assign it
const a = db.alerts.findOne({ status: "open" })
const u = db.users.findOne({ username: "analyst1" })
db.alerts.updateOne({ _id: a._id }, { $set: { status: "investigating", assigned_to: u._id, updated_at: new Date() } })

// 9. Close all low alerts
db.alerts.updateMany({ severity: "low", status: "open" }, { $set: { status: "resolved" } })

// 10. Add a note to an incident (embedded array)
db.incidents.updateOne({ title: /SSH brute force/ }, { $push: { notes: { text: "IP blocked", author: "analyst1", created_at: new Date() } } })

// 11. Users who are analysts (query embedded field)
db.users.find({ "role.name": "analyst" }, { username: 1, email: 1, _id: 0 })

// 12. Indexes
db.security_events.createIndex({ ip_address: 1, timestamp: -1 })
db.security_events.getIndexes()
db.security_events.find({ ip_address: "203.0.113.50" }).explain("executionStats")

// 13. Delete
db.security_events.deleteOne({ ip_address: "203.0.113.99" })
db.security_events.deleteMany({ timestamp: { $lt: new Date(Date.now() - 90 * 24 * 3600 * 1000) } })  // older than 90 days

// 14. Alerts per severity + per status in one pipeline
db.alerts.aggregate([ { $group: { _id: { severity: "$severity", status: "$status" }, n: { $sum: 1 } } }, { $sort: { "_id.severity": 1 } } ])

// 15. The 5 most dangerous IPs
db.ip_profiles.find({}, { risk_score: 1, risk_level: 1 }).sort({ risk_score: -1 }).limit(5)

// 16. IPs that attacked the username "root" (value inside an array)
db.ip_profiles.find({ targeted_usernames: "root" }, { risk_score: 1 })

// 17. Upsert: count one more event for an IP
db.ip_profiles.updateOne({ _id: "203.0.113.50" }, { $inc: { total_events: 1 } }, { upsert: true })

// 18. Number of IPs and average risk per level
db.ip_profiles.aggregate([ { $group: { _id: "$risk_level", ips: { $sum: 1 }, avg_risk: { $avg: "$risk_score" } } } ])

// 19. Text search in playbooks, best match first
db.playbooks.find({ $text: { $search: "block password" } }, { title: 1, score: { $meta: "textScore" } }).sort({ score: { $meta: "textScore" } })

// 20. Evidence files with the title of their incident
db.getCollection("evidence.files").aggregate([
  { $lookup: { from: "incidents", localField: "metadata.incident_id", foreignField: "_id", as: "incident" } },
  { $project: { filename: 1, length: 1, incident: { $first: "$incident.title" } } }
])

// 21. Chunks per evidence file
db.getCollection("evidence.chunks").aggregate([ { $group: { _id: "$files_id", chunks: { $sum: 1 } } } ])

// 22. Tick step 1 of the playbook of an incident
db.incidents.updateOne({ title: /SSH brute force/ }, { $set: { "playbook.steps.$[s].done": true } }, { arrayFilters: [{ "s.step_no": 1 }] })
// (first choose a playbook for this incident in the app, otherwise MongoDB answers "path must exist")
```

---

## Part E – If the professor deletes code and asks you to rewrite it

The smallest pieces to practise rewriting from memory:

1. **PostgreSQL connection** (`database/postgres.py`): `psycopg.connect(host=..., dbname=..., user=..., password=..., row_factory=dict_row)`.
2. **MongoDB connection** (`database/mongodb.py`): `client = MongoClient(uri); db = client["threatlens"]`.
3. **Brute force check** (`services/detection_service.py`): `$match` (ip, login_failed, timestamp window) → `$group` count → compare with threshold → `insert_one` alert.
4. **Transaction** (`services/rules_service.py` `update_rule`): `try: execute...; conn.commit() except: conn.rollback()`.
5. **A route** (`routers/alerts.py` `update_alert`): `@router.put("/{alert_id}")`, convert id with `ObjectId`, `update_one({"_id": oid}, {"$set": changes})`, return the document.
6. **Login** (`routers/auth.py`): `find_one({"username": ...})` → `bcrypt.checkpw` → `jwt.encode(...)`.
7. **Trigger** (Part D, query 3).
8. **Upsert of a profile** (`services/profile_service.py` `record_event`): `update_one({"_id": ip}, {"$inc": ..., "$addToSet": ...}, upsert=True)`.
9. **GridFS upload and download** (`services/evidence_service.py`): the 4 lines in B11.
10. **Text search** (`routers/playbooks.py` `list_playbooks`): `find({"$text": {"$search": text}}, {"score": {"$meta": "textScore"}})`.
11. **Tick a step** (`routers/playbooks.py` `update_step`): `update_one(..., array_filters=[{"s.step_no": step_no}])`.

A minimal route you should be able to write in 2 minutes:

```python
from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import serialize

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])

@router.get("/{alert_id}")
def get_alert(alert_id: str, user: dict = Depends(get_current_user)):
    alert = db.alerts.find_one({"_id": ObjectId(alert_id)})
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return serialize(alert)
```

---

## Part F – What each group member must know

The split is a suggestion (README section 20). Everybody should know A1, A5, B3, B4 and B8, because the
professor can ask any member about the whole project.

### Member 1: Detection and Attacker Profiles

**Your sentence:** "I made the detection part and the attacker profiles. Every event updates one MongoDB
document for its IP, and the system calculates a risk score."

**Read:** A4, A5, A6 (constraints, transactions), B6 (aggregation), B10. Questions Q3, Q10, Q14, Q21 to Q25.

**Show:** Security Logs → Brute force → Attacker Profiles → open the IP → explain the score. Then Detection Rules → Run rollback demo.

- *Explain a score of 53.* One high alert = 25, all logins failed = 25, one username = 3. Total 53, so high.
- *Why is the IP the `_id`?* It is already unique, MongoDB always has an index on `_id`, and two profiles for one IP are impossible.
- *When is the score updated?* After each new event, and when an alert changes its status or severity.
- *Why does a normal office IP have some points?* People mistype passwords. Without alerts the maximum is 40, so it can never be high.
- *Where do the two databases work together here?* The profile is in MongoDB, the suspicious list is in PostgreSQL. The backend asks both.

### Member 2: Security and Evidence Locker

**Your sentence:** "I made login, users and permissions, and the evidence locker. Files are stored in GridFS with a
SHA-256 fingerprint and a chain of custody."

**Read:** A10, A11, A12 (security, backup), B1, B2, B11. Questions Q6, Q10c to Q13, Q16, Q26, Q27.

**Show:** Incident → upload a file → Verify → Custody. Then in mongosh: `db.getCollection("evidence.files").findOne()`.
Then log in as `cs_auditor` in psql and try an UPDATE → permission denied.

- *Upload a 1 MB file. How many chunks?* 1,000,000 / 261,120 = 3.8, so 4 chunks.
- *How do you know that evidence was not changed?* Verify calculates the SHA-256 again and compares it with the saved one.
- *Why can't users upload an .exe?* Only listed file types are allowed, and the server decides the type from the extension. This check looks at the name, not at the content, so evidence should still be opened with care.
- *What happens to the chunks when a file is deleted?* `bucket.delete()` deletes the file document and all its chunks.
- *Why does the code read 10 MB + 1 byte?* If the extra byte exists, the file is too big, and we do not need to load the rest.

### Member 3: Investigation and Response Playbooks

**Your sentence:** "I made alerts, incidents and the dashboard, and the response playbooks. A playbook is a
checklist with embedded steps, and we find it with full-text search."

**Read:** A7, A8, A9, A13 (triggers, indexes, audit), B3, B5, B7, B12. Questions Q2, Q8, Q9, Q15, Q17, Q28 to Q30.

**Show:** Playbooks → search `block password` → Incident → use the suggested playbook → tick a step. Then Audit Logs.

- *How does the app suggest a playbook?* `$lookup` from the incident to its alerts, then `$lookup` from `alerts.rule_code` to `playbooks.rule_codes`.
- *Why copy the steps and not store only the id?* The incident must keep the steps that were really used, also if the playbook changes or is deleted.
- *What does `$[s]` mean?* The array elements that match the `arrayFilters` condition for `s`.
- *What if a user ticks the wrong step?* They can untick it. The history keeps both actions.
- *Can a collection have two text indexes?* No, only one. That is why ours covers five fields.
