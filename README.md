# ThreatLens – Security Monitoring & Threat Detection System

An ADBMS semester project: a web dashboard that collects security logs, detects attacks
(brute force, username spraying, logins from suspicious IPs), raises alerts and lets analysts
manage incidents. It uses **two databases on purpose** (polyglot persistence):
**PostgreSQL** for configuration and audit data, **MongoDB** for security data.

**GitHub repository:** https://github.com/HamzaAkhlaq-sudo/ThreatLens-ADBMS

![ThreatLens dashboard](docs/images/dashboard.png)

> **For local learning and demos only.** The passwords in this repository are public sample values,
> and a new installation starts without users, events, alerts or incidents. Before using this anywhere other than your own computer,
> change every sample password, set a random `JWT_SECRET_KEY` and keep `demo_ip_override_enabled` off.

---

## Contents

1. [Introduction and objectives](#1-introduction-and-objectives)
2. [Architecture](#2-architecture)
3. [Technologies](#3-technologies)
4. [Software to install (Windows 11)](#4-software-to-install-windows-11)
5. [Start and verify the databases](#5-start-and-verify-the-databases)
6. [PostgreSQL setup](#6-postgresql-setup)
7. [MongoDB setup](#7-mongodb-setup)
8. [Backend setup](#8-backend-setup)
9. [Frontend setup](#9-frontend-setup)
10. [Running the application](#10-running-the-application)
11. [Accounts and the first admin](#11-accounts-and-the-first-admin)
12. [Using mongosh](#12-using-mongosh)
13. [Database schemas](#13-database-schemas)
14. [API endpoints](#14-api-endpoints)
15. [Where each ADBMS requirement is implemented](#15-where-each-adbms-requirement-is-implemented)
    - [Viva demo: block logins from a suspicious IP](#viva-demo-block-logins-from-a-suspicious-ip)
16. [Testing checklist](#16-testing-checklist)
17. [Troubleshooting](#17-troubleshooting)
18. [What was tested](#18-what-was-tested)
19. [The three newer NoSQL features](#19-the-three-newer-nosql-features)
20. [Work split for a group of 3](#20-work-split-for-a-group-of-3)
21. [Update from the first version](#21-update-from-the-first-version)

---

## 1. Introduction and objectives

ThreatLens reads security events (login attempts, logouts, port scans, ...), checks them
against detection rules and creates alerts. Analysts investigate alerts, group them into
incidents, write notes and close them. Every database change is audited.

Version 2 adds three MongoDB features, one for each group member: **Attacker Profiles**,
**Evidence Locker** and **Response Playbooks** ([section 19](#19-the-three-newer-nosql-features)).
**Already have the first version installed?** Follow [section 21](#21-update-from-the-first-version).

**Objectives**

- Demonstrate every SQL topic: transactions, triggers, indexes and query optimization,
  constraints, users/roles/permissions, backup and restore.
- Demonstrate every NoSQL topic: document storage, embedding vs referencing, CRUD,
  `$lookup`, aggregation pipelines, indexes, and manual work in `mongosh`. Also upsert, `$merge`,
  `$facet`, GridFS, text search and updates inside embedded arrays.
- Build a working full-stack app (React + FastAPI) on top of both databases.

The input is **simulated security logs** (a simulator page + manual entry). Every login
to ThreatLens itself is also logged, so you can attack your own login page in the viva.

---

## 2. Architecture

```
┌──────────────────────────┐     HTTP + JSON (JWT in header)    ┌──────────────────────────────┐
│  React + Vite + Tailwind │ ─────────────────────────────────▶ │  FastAPI (Python 3.12)        │
│  http://localhost:5173   │ ◀───────────────────────────────── │  http://localhost:8000        │
└──────────────────────────┘                                     │  routers → services           │
                                                                 │  detection engine             │
                                                                 └──────┬──────────────┬─────────┘
                                                            PyMongo     │              │  psycopg 3
                                                                        ▼              ▼
                                              ┌───────────────────────────┐   ┌───────────────────────────┐
                                              │ MongoDB  (threatlens)     │   │ PostgreSQL (threatlens)   │
                                              │ users, roles,             │   │ detection_rules           │
                                              │ security_events, alerts,  │   │ suspicious_ips            │
                                              │ incidents, log_sources,   │   │ system_settings           │
                                              │ ip_profiles, playbooks,   │   │ audit_logs  (+ triggers)  │
                                              │ evidence (GridFS files)   │   │                           │
                                              └───────────────────────────┘   └───────────────────────────┘
                                                   ▲  mongosh / Compass             ▲  psql / pgAdmin 4
```

### SQL vs NoSQL responsibility mapping

| Data | Database | Why |
|------|----------|-----|
| `detection_rules` | PostgreSQL | Small, fixed structure, must always be valid (CHECK), changed inside transactions |
| `suspicious_ips` | PostgreSQL | Needs UNIQUE + valid IP type (`INET`) + FOREIGN KEY to the rule that uses it |
| `system_settings` | PostgreSQL | Key/value configuration protected by CHECK constraints |
| `audit_logs` | PostgreSQL | Written by triggers, append-only for the app user (no UPDATE/DELETE permission) |
| `users`, `roles` | MongoDB | User document embeds its role details (one read at login) |
| `security_events` | MongoDB | High volume, flexible nested `metadata`, fast inserts, aggregation for detection |
| `alerts` | MongoDB | References events by ObjectId, embeds a snapshot of the rule that fired |
| `incidents` | MongoDB | References alerts; embeds notes and history arrays |
| `log_sources` | MongoDB | Referenced by events (`source_id`) |
| `ip_profiles` | MongoDB | One ready-made summary document per IP, updated with atomic upserts |
| `playbooks` | MongoDB | Steps are an embedded array; full-text search with a text index |
| `evidence.files`, `evidence.chunks` | MongoDB GridFS | Files (images, logs, PCAP) with their own metadata |

No record is stored in both databases. (`ip_profiles` is a summary calculated from events and alerts, both in MongoDB.) The only link between them is logical: an alert stores
`detection.rule_id` (the PostgreSQL `rule_id`) as a snapshot, and audit rows for MongoDB changes
store the MongoDB `_id` as text in `audit_logs.record_id`.

### How detection works (one new event)

1. `POST /api/logs` (or the simulator, or a login attempt) inserts a document into `security_events`.
2. `detection_service.run_detection()` reads the enabled rules from PostgreSQL.
3. For **BRUTE_FORCE** it runs a MongoDB aggregation: `$match` failed logins from this IP in the last
   `time_window_seconds` → `$group` and count. If count ≥ `threshold` → alert.
4. For **MULTI_USERNAME** it `$group`s with `$addToSet` usernames and checks `$size` ≥ threshold.
5. For **SUSPICIOUS_IP** it looks up the IP in the PostgreSQL table `suspicious_ips`.
6. If an open alert for the same rule + IP already exists, the new events are added to it
   (no duplicate alerts). Otherwise a new alert is inserted and an audit row is written.
7. The attacker profile of the IP is updated: counters before detection, risk score after it.

### Folder structure

```
ThreatLens/
├── backend/
│   ├── app/
│   │   ├── main.py              FastAPI app, CORS, error handlers, router registration
│   │   ├── config.py            reads .env
│   │   ├── create_admin.py      command that creates the first admin account
│   │   ├── database/            mongodb.py (PyMongo + indexes), postgres.py (psycopg)
│   │   ├── middleware/auth.py   JWT check + admin role check (FastAPI dependencies)
│   │   ├── models/documents.py  ObjectId helpers, constants
│   │   ├── schemas/             Pydantic input validation
│   │   ├── services/            auth, detection engine, events, rules (transactions), audit, assignment (who may assign), profile_service (risk score), evidence_service (GridFS)
│   │   └── routers/             auth, users, logs, alerts, incidents, dashboard, rules, audit_logs, profiles, evidence, playbooks
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── components/          Sidebar, Topbar, badges, loading/error/empty states
│   │   ├── layouts/MainLayout.jsx
│   │   ├── pages/               13 pages (Login ... Audit Logs)
│   │   ├── services/api.js      every API call (Axios)
│   │   ├── hooks/               useAuth (login state), useFetch (loading/error)
│   │   └── App.jsx              routes
│   ├── package.json
│   └── .env.example
├── database/
│   ├── postgresql_create_database.sql
│   ├── postgresql_setup_all.sql        runs the 5 scripts below in order
│   ├── postgresql_schema.sql           tables + constraints
│   ├── postgresql_triggers.sql         audit triggers
│   ├── postgresql_indexes.sql
│   ├── postgresql_security.sql         users, roles, permissions
│   ├── postgresql_default_config.sql   3 detection rules + system settings
│   ├── postgresql_transactions_demo.sql   BEGIN/COMMIT/ROLLBACK/SAVEPOINT
│   ├── postgresql_query_optimization.sql  EXPLAIN ANALYZE before/after index
│   ├── postgresql_admin.sql            admin queries + backup/restore commands
│   ├── unblock_ip.sql                  removes an IP from the suspicious list (if you lock yourself out)
│   ├── mongodb_setup.js                collections, validators, indexes, roles (deletes old data)
│   ├── mongodb_new_features.js         setup of the 3 newer features only (deletes nothing)
│   ├── rename_old_databases.js         only for old installations: moves the data to the new name
│   ├── mongosh_new_features.js         viva demo of the 3 newer features
│   └── mongosh_commands.js             all viva mongosh demonstrations
├── docs/images/                 screenshots
├── README.md
├── ADBMS_Viva_Preparation.md
└── .gitignore
```

---

## 3. Technologies

| Layer | Technology |
|-------|-----------|
| Frontend | React 19, Vite 8, Tailwind CSS 4, React Router 7, Axios, Recharts 3 |
| Backend | Python 3.12, FastAPI, Uvicorn, Pydantic 2, PyMongo 4, psycopg 3, bcrypt, PyJWT, python-multipart, python-dotenv |
| Databases | PostgreSQL (14 or newer), MongoDB Community Server (6.0 or newer) |
| Tools | mongosh, MongoDB Compass, pgAdmin 4, psql |

---

## 4. Software to install (Windows 11)

| # | Software | Needed? | Official download |
|---|----------|---------|-------------------|
| 1 | Python 3.12 | **Mandatory** | https://www.python.org/downloads/windows/ (choose the latest 3.12.x "Windows installer (64-bit)") |
| 2 | Node.js LTS | **Mandatory** | https://nodejs.org/en/download |
| 3 | PostgreSQL Community Server | **Mandatory** | https://www.postgresql.org/download/windows/ |
| 4 | MongoDB Community Server | **Mandatory** | https://www.mongodb.com/try/download/community |
| 5 | MongoDB Shell (mongosh) | **Mandatory** (not included in the server installer) | https://www.mongodb.com/try/download/shell |
| 6 | MongoDB Compass | Recommended (GUI) | https://www.mongodb.com/try/download/compass |
| 7 | pgAdmin 4 | Recommended (GUI) | Included in the PostgreSQL installer; standalone: https://www.pgadmin.org/download/pgadmin-4-windows/ |
| 8 | Visual Studio Code | Recommended (editor) | https://code.visualstudio.com/ |
| 9 | Git | Optional (to clone the repository) | https://git-scm.com/download/win |
| 10 | MongoDB Database Tools | Optional (mongodump/mongorestore) | https://www.mongodb.com/try/download/database-tools |

**Installation tips**

- **Python**: tick **"Add python.exe to PATH"** on the first installer screen.
- **PostgreSQL**: keep all components ticked (Server, pgAdmin 4, Command Line Tools). Remember the
  password you set for the `postgres` user. Keep port **5432**.
- **MongoDB**: choose "Complete", keep **"Install MongoD as a Service"** ticked. You can tick "Install
  MongoDB Compass" here too.
- **mongosh**: use the MSI installer so it is added to PATH.

**Add PostgreSQL tools to PATH** (so `psql` and `pg_dump` work in PowerShell). Replace `17` with your version:

```powershell
# for the current window only:
$env:Path += ";C:\Program Files\PostgreSQL\17\bin"
# permanently (then open a new PowerShell window):
[Environment]::SetEnvironmentVariable("Path", $env:Path + ";C:\Program Files\PostgreSQL\17\bin", "User")
```

**Check everything** (new PowerShell window):

```powershell
py -3.12 --version      # Python 3.12.x
node --version          # v22.x or v24.x
npm --version
psql --version          # psql (PostgreSQL) 17.x
mongosh --version       # 2.x
```

---

## 5. Start and verify the databases

Both databases are installed as Windows services and normally start automatically.

```powershell
# See the services and their state (run PowerShell as Administrator to start/stop)
Get-Service *postgres*, MongoDB

# Start them if they are stopped (use the exact name shown, e.g. postgresql-x64-17)
Start-Service postgresql-x64-17
Start-Service MongoDB
```

You can also use `services.msc` → find "postgresql-x64-17" / "MongoDB Server" → Start.

**Verify PostgreSQL**

```powershell
psql -U postgres -h localhost -c "SELECT version();"
```

**Verify MongoDB / open mongosh**

```powershell
mongosh "mongodb://localhost:27017" --eval "db.runCommand({ ping: 1 })"   # { ok: 1 }
mongosh "mongodb://localhost:27017/threatlens"                       # interactive shell
```

**Open MongoDB Compass**: Start menu → "MongoDB Compass" → connection string
`mongodb://localhost:27017` → Connect → database `threatlens`.

**Open pgAdmin 4**: Start menu → "pgAdmin 4" → Servers → PostgreSQL → enter the `postgres`
password → Databases → `threatlens` → right-click → **Query Tool**.

---

## 6. PostgreSQL setup

Clone the [GitHub repository](https://github.com/HamzaAkhlaq-sudo/ThreatLens-ADBMS), or use **Code → Download ZIP** there and extract it:

```powershell
git clone https://github.com/HamzaAkhlaq-sudo/ThreatLens-ADBMS.git ThreatLens
cd ThreatLens
```

Then open PowerShell **in the project root folder** (the one with the `database` folder):

```powershell
# 1. Create the database (asks for the postgres password)
psql -U postgres -h localhost -f database/postgresql_create_database.sql

# 2. Tables, triggers, indexes, users/roles, default configuration (in this order)
psql -U postgres -h localhost -d threatlens -f database/postgresql_setup_all.sql
```

The last lines of the output show the 3 rules and the audit rows the triggers already wrote.
Step 2 can be run again at any time to reset PostgreSQL. **It deletes the audit logs and the suspicious IP list.**

Prefer pgAdmin? Open each file in the Query Tool and run them in this order: schema → triggers →
indexes → security → default_config (`postgresql_setup_all.sql` uses psql's `\ir` command, which
pgAdmin does not understand).

Optional demo scripts (safe to run any time):

```powershell
psql -U postgres -h localhost -d threatlens -f database/postgresql_transactions_demo.sql
psql -U postgres -h localhost -d threatlens -f database/postgresql_query_optimization.sql
psql -U postgres -h localhost -d threatlens -f database/postgresql_admin.sql
```

---

## 7. MongoDB setup

From the project root:

```powershell
mongosh "mongodb://localhost:27017/threatlens" database/mongodb_setup.js
```

It drops and recreates all collections (also `ip_profiles`, `playbooks` and the evidence files) with validators and indexes, then prints the number of
documents in each collection.
It inserts no users, events, alerts or incidents. It only adds what the application needs: the 2 roles,
the 2 log sources used by the login page and the simulator, and 4 built-in response playbooks.
**Running it again deletes everything you stored in MongoDB.**

To fill the dashboard, log in and use **Security Logs** → **Add log** or the simulator buttons.
To add one of your own servers to the log source list:

```js
db.log_sources.insertOne({ name: "My SSH server", source_type: "ssh_server", host: "ssh01", ip_address: "10.0.0.22", is_active: true, created_at: new Date() })
```

---

## 8. Backend setup

```powershell
cd backend
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1          # prompt now starts with (venv)
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

If `Activate.ps1` is blocked ("running scripts is disabled"), run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` and try again.

Open `backend\.env` and set a random `JWT_SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

The other defaults already match the database scripts (PostgreSQL user `cs_app` / `CsApp@2025`,
MongoDB on `localhost:27017`).

---

## 9. Frontend setup

New PowerShell window:

```powershell
cd frontend
npm install
Copy-Item .env.example .env       # VITE_API_URL=http://localhost:8000
```

---

## 10. Running the application

Two terminals:

```powershell
# Terminal 1 - backend
cd backend
.\venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000
```

You should see `[startup] MongoDB: OK | PostgreSQL: OK`.
API docs (try every endpoint in the browser): http://localhost:8000/docs
Health check: http://localhost:8000/api/health

```powershell
# Terminal 2 - frontend
cd frontend
npm run dev
```

Open **http://localhost:5173**.

---

## 11. Accounts and the first admin

A new installation has **no users**. Create the first admin once, after the MongoDB setup (section 7)
and the backend setup (section 8). From the `backend` folder with the virtual environment active:

```powershell
python -m app.create_admin
```

It asks for a username, full name, email and password. The password is not shown and only its bcrypt
hash is stored. Then log in and create the analysts on the **User Management** page. The examples in
this README call them `analyst1` and `analyst2`.

PostgreSQL accounts created by `postgresql_security.sql` (development only):

| User | Password | Purpose |
|------|----------|---------|
| `cs_app` | `CsApp@2025` | used by the backend (least privilege) |
| `cs_auditor` | `CsAuditor@2025` | read-only |
| `cs_dba` | `CsDba@2025` | full control of ThreatLens tables |

---

## 12. Using mongosh

```powershell
# interactive shell
mongosh "mongodb://localhost:27017/threatlens"

# run every viva demonstration in one go
mongosh "mongodb://localhost:27017/threatlens" database/mongosh_commands.js
```

`mongosh_commands.js` is split into 13 numbered sections (connect, create, insert, find,
embedding/referencing, `$lookup`, aggregation, indexes, filtering, counting failed logins,
detecting suspicious IPs, updating alerts, deleting). In the interactive shell you can copy any single
command. Useful shell commands: `show dbs`, `use threatlens`, `show collections`,
`db.alerts.find().pretty()`, `it` (next page of results), `exit`.

The three newer features have their own demo file:

```powershell
mongosh "mongodb://localhost:27017/threatlens" database/mongosh_new_features.js
```

**PyMongo vs mongosh**: the FastAPI backend uses PyMongo (Python driver). mongosh is for you:
manual queries, testing and the viva. Both talk to the same database.

---

## 13. Database schemas

### PostgreSQL

**detection_rules**

| Column | Type | Constraints |
|--------|------|-------------|
| rule_id | SERIAL | PRIMARY KEY |
| rule_code | VARCHAR(50) | NOT NULL, UNIQUE, CHECK upper-case letters/underscore |
| rule_name | VARCHAR(100) | NOT NULL |
| description | TEXT | NOT NULL |
| threshold | INTEGER | NOT NULL, CHECK 1–1000 |
| time_window_seconds | INTEGER | NOT NULL, CHECK 10–86400 |
| severity | VARCHAR(10) | NOT NULL, CHECK in (low, medium, high, critical) |
| is_enabled | BOOLEAN | NOT NULL DEFAULT TRUE |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL DEFAULT NOW() (updated_at maintained by trigger) |

**suspicious_ips**: `ip_id` SERIAL PK · `ip_address` INET NOT NULL UNIQUE · `reason` VARCHAR(255)
NOT NULL CHECK length ≥ 3 · `rule_id` INTEGER NOT NULL **FOREIGN KEY → detection_rules(rule_id)
ON DELETE RESTRICT** · `added_by` · `added_at`

**system_settings**: `setting_id` SERIAL PK · `setting_key` UNIQUE NOT NULL · `setting_value` NOT NULL ·
`value_type` CHECK in (string, integer, boolean) · CHECK that the value matches its type · `description` · `updated_at`

**audit_logs**: `audit_id` BIGSERIAL PK · `table_name` · `operation` CHECK in (INSERT, UPDATE, DELETE) ·
`record_id` · `old_data` JSONB · `new_data` JSONB · `changed_by` · `source` CHECK in (TRIGGER, BACKEND) · `changed_at`

### MongoDB (database `threatlens`)

```js
// roles
{ _id, name: "admin" | "analyst", description, permissions: ["logs:read", ...], created_at }

// users  (role EMBEDDED + role_id REFERENCE)
{ _id, username, full_name, email, password_hash,
  role: { role_id: ObjectId, name: "analyst", permissions: [...] },
  is_active: true, created_at, last_login }

// log_sources
{ _id, name, source_type: "web_app"|"ssh_server"|"windows"|"firewall"|"simulator", host, ip_address, is_active, created_at }

// security_events  (source_id REFERENCE, metadata NESTED)
{ _id, timestamp, ip_address, username, event_type, status: "success"|"failure", description,
  source_id: ObjectId,
  metadata: { user_agent, location: { country, city }, port, protocol }, created_at }

// alerts  (event_ids + assigned_to REFERENCES, detection EMBEDDED)
{ _id, rule_code, title, severity, status: "open"|"investigating"|"resolved"|"false_positive",
  source_ip, reason, event_ids: [ObjectId], event_count, assigned_to: ObjectId|null,
  detection: { rule_id, threshold, time_window_seconds }, created_at, updated_at }

// incidents  (alert_ids REFERENCES, notes + history EMBEDDED)
{ _id, title, description, severity, status: "open"|"investigating"|"contained"|"resolved"|"closed",
  alert_ids: [ObjectId], assigned_to, created_by,
  notes: [{ text, author, created_at }], history: [{ action, by, at, details }], created_at, updated_at,
  playbook: { playbook_id, title, applied_by, applied_at,                     // optional, EMBEDDED copy
              steps: [{ step_no, title, details, done, done_by, done_at }] } }

// ip_profiles  (the IP address is the _id)
{ _id: "203.0.113.50", total_events, failed_logins, successful_logins, first_seen, last_seen,
  targeted_usernames: ["admin"], alerts_by_severity: { high: 1 }, risk_score: 53, risk_level: "high",
  tags: ["botnet"], note, updated_at }

// playbooks  (steps EMBEDDED)
{ _id, title, description, rule_codes: ["BRUTE_FORCE"], tags: ["ssh"],
  steps: [{ step_no: 1, title, details }], times_used, created_by, created_at, updated_at }

// evidence.files  (GridFS, incident_id REFERENCE, custody EMBEDDED)
{ _id, filename, length, chunkSize: 261120, uploadDate,
  metadata: { incident_id: ObjectId, content_type, description, uploaded_by, sha256,
              custody: [{ action: "uploaded", by, at }] } }

// evidence.chunks  (GridFS, the bytes of the files)
{ _id, files_id: ObjectId, n: 0, data: BinData }
```

Every collection except the two GridFS ones has a `$jsonSchema` validator (see `mongodb_setup.js`
and `mongodb_new_features.js`) so documents keep a consistent shape.

---

## 14. API endpoints

All endpoints except login need the header `Authorization: Bearer <token>`.
Full interactive list: http://localhost:8000/docs

| Method | Path | Who | Purpose |
|--------|------|-----|---------|
| POST | /api/auth/login | anyone | username + password → JWT (also logs a security event). Refused with 403 if the client IP is on the suspicious list. Optional `demo_ip` field (demo only, see below) |
| GET | /api/auth/me | logged in | current user |
| GET | /api/users | logged in | list users (no password hashes) |
| GET | /api/users/roles | logged in | list roles |
| POST | /api/users | admin | create user (bcrypt hash) |
| PUT | /api/users/{id} | admin | update user / role / active / password |
| DELETE | /api/users/{id} | admin | delete user and unassign their alerts/incidents |
| GET | /api/logs | logged in | search events: `ip_address, username, event_type, status, search, start, end, page, page_size` |
| POST | /api/logs | logged in | add event (runs detection) |
| POST | /api/logs/simulate | logged in | `scenario`: brute_force, multi_username, suspicious_ip, normal |
| GET | /api/logs/sources | logged in | log sources |
| GET | /api/logs/{id} | logged in | event + source ($lookup) + alerts that reference it |
| GET | /api/alerts | logged in | filters: `status, severity, rule_code, source_ip, assigned_to_me` |
| GET | /api/alerts/{id} | logged in | alert + events + assignee + incidents ($lookup) |
| PUT | /api/alerts/{id} | logged in | change status / severity |
| POST | /api/alerts/{id}/assign | admin: any analyst · analyst: claim only | `{ "user_id": "..." }` (must be an active **analyst**) or `null` to unassign (admin only) |
| GET | /api/incidents | logged in | list (filter `status`, `severity`) |
| POST | /api/incidents | logged in | create from alert ids (an analyst may only assign it to themselves) |
| GET | /api/incidents/{id} | logged in | incident + alerts + users ($lookup) |
| PUT | /api/incidents/{id} | logged in | status, severity, note (everyone); assigned_to / unassign (admin: any analyst; analyst: claim an unassigned incident only) |
| GET | /api/ip-profiles | logged in | attacker profiles, filters: `risk_level, search, tag, page, page_size` |
| GET | /api/ip-profiles/{ip} | logged in | profile + newest events + alerts + related IPs ($lookup) |
| PUT | /api/ip-profiles/{ip} | logged in | tags and note |
| POST | /api/ip-profiles/rebuild | admin | recalculate all profiles ($merge) |
| GET / POST | /api/incidents/{id}/evidence | logged in | list / upload evidence files (max 10 MB) |
| GET | /api/evidence/{id}/download | logged in | download, refused with 409 if the file was changed |
| POST | /api/evidence/{id}/verify | logged in | compare the SHA-256 fingerprint |
| DELETE | /api/evidence/{id} | admin | delete a file and its chunks |
| GET | /api/playbooks | logged in | list, filters: `search` (text index), `tag, rule_code` |
| GET | /api/playbooks/suggested/{incident_id} | logged in | playbooks that fit the alerts of the incident |
| POST / PUT / DELETE | /api/playbooks, /api/playbooks/{id} | admin | manage playbooks |
| POST | /api/incidents/{id}/playbook | logged in | copy a playbook into the incident |
| PUT | /api/incidents/{id}/playbook/steps/{no} | logged in | `{ "done": true }` or `false` |
| GET | /api/dashboard/stats | logged in | counters, top IPs, recent events |
| GET | /api/dashboard/charts | logged in | chart data (aggregations) |
| GET | /api/rules | logged in | detection rules |
| PUT | /api/rules/{id} | admin | update rule (transaction) |
| POST | /api/rules/{id}/transaction-demo | admin | forced error → ROLLBACK demo |
| GET / POST | /api/suspicious-ips | logged in / admin | list / add suspicious IP |
| DELETE | /api/suspicious-ips/{ip_id} | admin | remove suspicious IP |
| GET | /api/settings | logged in | system settings |
| PUT | /api/settings/{key} | admin | change a setting |
| GET | /api/audit-logs | logged in | filters: `table_name, operation, source, limit, offset` |
| GET | /api/health | anyone | database connection status |

---

## 15. Where each ADBMS requirement is implemented

| Requirement | Implementation | Live demonstration |
|-------------|----------------|--------------------|
| Transactions | `backend/app/services/rules_service.py` → `update_rule()` (3 statements, commit/rollback), `transaction_rollback_demo()` | Detection Rules page: Save, "Run rollback demo"; `postgresql_transactions_demo.sql` |
| Triggers | `postgresql_triggers.sql` (`fn_audit_log`, `fn_set_updated_at`) | Change a rule → Audit Logs page shows a TRIGGER row |
| Indexes & optimization | `postgresql_indexes.sql`, `postgresql_query_optimization.sql` | EXPLAIN ANALYZE before/after |
| Constraints | `postgresql_schema.sql` | Save threshold 0 / setting "abc" → rejected |
| Security & admin | `postgresql_security.sql`, `postgresql_admin.sql` | Log in as `cs_auditor`, try UPDATE → permission denied; pg_dump/pg_restore |
| Document storage | `mongodb_setup.js` (validators), all routers | Compass / mongosh |
| Embedding & referencing | users.role (embedded), alerts.event_ids (references), incidents.notes (embedded) | mongosh section 5, Alert detail page |
| CRUD | routers + `mongosh_commands.js` sections 3, 4, 12, 13 | mongosh |
| `$lookup` | `alerts.py`, `incidents.py`, `logs.py` | Alert detail page "joined with $lookup" |
| Aggregation | `detection_service.py`, `dashboard.py` | Dashboard, simulator |
| MongoDB indexes | `database/mongodb.py` `ensure_indexes()`, `mongodb_setup.js` | mongosh section 8 (`explain`) |
| Upsert, atomic operators | `profile_service.py` `record_event()` | Simulator, then Attacker Profiles |
| `$merge`, `$facet`, self `$lookup` | `profile_service.py` `rebuild_profiles()`, `routers/profiles.py` | "Rebuild all" button, profile page |
| GridFS (files) | `evidence_service.py`, `routers/evidence.py` | Incident page → Evidence files |
| Text index and search | `mongodb.py` `txt_playbooks`, `routers/playbooks.py` | Playbooks page → search |
| Update inside an array (`arrayFilters`) | `routers/playbooks.py` `update_step()` | Tick a playbook step on an incident |
| MongoDB audit in PostgreSQL | `services/audit_service.py` | Audit Logs page, source = BACKEND |

### Who can assign work (role-based access control)

| Action | Admin | Analyst |
|--------|-------|---------|
| Assign / reassign an alert or incident to any active analyst | yes | no (403) |
| Unassign | yes | no (403) |
| Claim an **unassigned** alert or incident for themselves | (not an assignee) | yes |
| Take an item already assigned to another analyst | yes (reassign) | no (403) |
| Change status / severity, add incident notes, create incidents | yes | yes |

Only active users with the analyst role can ever be assignees. Rules are enforced in
`backend/app/services/assignment_service.py` (the frontend only hides the controls).

### Viva demo: block logins from a suspicious IP

**What happens**: when someone tries to log in to ThreatLens from an IP that is in the PostgreSQL
table `suspicious_ips`, the backend refuses the login with **403 "Login blocked"** *before* checking
the password. The attempt is still saved in MongoDB `security_events`, so the detection engine raises a
**SUSPICIOUS_IP** alert. Two settings in `system_settings` control it:

| Setting | Default | Meaning |
|---------|---------|---------|
| `block_suspicious_ip_logins` | `true` | refuse logins from listed IPs |
| `demo_ip_override_enabled` | `false` | **demo only**: lets the login form pretend to come from another IP |

**Why the demo override exists**: on your PC every login comes from `127.0.0.1`. If you block that,
you lock yourself out. With the override you can show the attack with any other IP and stay safe.
Turn it off again after the viva: in a real system it would let anyone fake their IP.

![Login blocked for a suspicious IP](docs/images/login-blocked.png)

**Step-by-step (about 2 minutes)**

1. Log in as your admin.
2. **Detection Rules** page → *System settings* → set `demo_ip_override_enabled` to **true** (saves immediately;
   the Audit Logs page now shows a TRIGGER row for `system_settings`).
3. Same page → *Suspicious IP list* → add `198.51.100.23` with reason `Viva demo attacker` → **Add**
   (a TRIGGER row `suspicious_ips INSERT` appears in Audit Logs).
4. **Logout**. On the login page enter the login of any user, click **Demo options**, type
   `198.51.100.23` in "Pretend to log in from IP", click **Sign in**.
   → Red message: *"Login blocked: your IP address 198.51.100.23 is on the suspicious IP list (reason: Viva demo attacker)"*.
5. Clear the demo IP box and sign in again → it works (the real IP 127.0.0.1 is not listed).
6. Show the evidence:
   - **Alerts** → new *critical* "Login attempt from suspicious IP" alert for `198.51.100.23`.
   - **Security Logs** → filter IP `198.51.100.23` → event "Login blocked: IP is on the suspicious list";
     click it: `metadata.blocked = true`, `metadata.real_client_ip = 127.0.0.1`.
   - mongosh: `db.security_events.find({ ip_address: "198.51.100.23" })`
   - psql: `SELECT * FROM suspicious_ips WHERE ip_address = '198.51.100.23';`
7. Remove the IP (Remove button) and log in from it again → allowed.
8. Set `demo_ip_override_enabled` back to **false**.

**The "real" version (blocks yourself)**: add `127.0.0.1` to the list, log out, log in → blocked.
Sessions that are already logged in keep working until their token expires; only new logins are refused.
To get back in, run **one** of these in PowerShell from the project folder:

```powershell
# remove the IP (recorded in audit_logs by the trigger, changed_by = unblock_script)
psql -U postgres -h localhost -d threatlens -v ip=127.0.0.1 -f database/unblock_ip.sql

# same as a one-liner
psql -U postgres -h localhost -d threatlens -c "DELETE FROM suspicious_ips WHERE ip_address = '127.0.0.1';"

# or switch blocking off completely
psql -U postgres -h localhost -d threatlens -c "UPDATE system_settings SET setting_value = 'false' WHERE setting_key = 'block_suspicious_ip_logins';"
```

The blocked login page also shows the exact unblock command. If your browser connects over IPv6, the
blocked IP shown on the login page may be `::1` instead of `127.0.0.1`; use whatever IP it shows.

---

## 16. Testing checklist

- [ ] `http://localhost:8000/api/health` → `"mongodb": true, "postgresql": true`
- [ ] `python -m app.create_admin` → log in as that admin; wrong password shows an error
- [ ] Dashboard opens with zeros and empty lists on a new installation
- [ ] User Management → create `analyst1` and `analyst2` (role analyst); the steps below use them
- [ ] Security Logs → **Brute force** button → message "BRUTE_FORCE alert created"
- [ ] Detection Rules → add any IP to the suspicious list → Security Logs → **Login from suspicious IP** → "SUSPICIOUS_IP alert"
- [ ] Security Logs → filters by IP / username / date; click a row → details with log source
- [ ] As **admin**: Alerts → open an alert → events listed → assign to analyst1 → status becomes investigating (the dropdown lists analysts only; the API rejects admins as assignees with 400)
- [ ] As **analyst1**: open an unassigned alert → no dropdown, only **Claim this alert** → after claiming it shows "(you)"
- [ ] As **analyst2**: open the alert analyst1 claimed → no Claim button; the API answers 403 if analyst2 tries to take or reassign it
- [ ] Create incident from the alert → add a note → change status → history grows
- [ ] Detection Rules → change threshold to 6 → Save → Audit Logs shows `detection_rules UPDATE` (TRIGGER) and 2 `system_settings UPDATE`
- [ ] Detection Rules → threshold 2000 → Save → rejected; **Run rollback demo** → "unchanged"
- [ ] Add then remove a suspicious IP; adding the same IP twice is rejected
- [ ] User Management → create, edit, disable, delete a user; Audit Logs shows `mongo:users` rows
- [ ] Log in as `analyst1` → no User Management link; `/users` shows "Access denied"
- [ ] Log out and enter a wrong password 5 times → an alert for `127.0.0.1` appears
- [ ] Suspicious IP login demo (section 15): login with demo IP `198.51.100.23` after adding it → "Login blocked" + SUSPICIOUS_IP alert; without the demo IP → login works
- [ ] With `demo_ip_override_enabled = false`, a demo IP is rejected with "Demo IP override is disabled"
- [ ] Add `127.0.0.1`, log out, log in → blocked; run `database/unblock_ip.sql` → login works again
- [ ] Security Logs → **Multiple usernames** twice → Attacker Profiles → open one of the new `192.0.2.x` IPs → the other is listed as related → save a tag
- [ ] Security Logs → **Brute force** → Attacker Profiles shows the new IP with a high risk score
- [ ] Mark that alert as *false positive* → the risk score of the IP goes down
- [ ] Incident → Evidence files → upload a file → Download, Verify, Custody work; a `.exe` file is rejected
- [ ] Incident → choose a suggested playbook → tick steps → progress and history change
- [ ] Playbooks → search `block password` → results with a match score
- [ ] `mongosh ... database/mongosh_commands.js` and `database/mongosh_new_features.js` run to the end
- [ ] `psql ... postgresql_query_optimization.sql` shows Seq Scan before and Index Scan after

---

## 17. Troubleshooting

| Problem | Fix |
|---------|-----|
| `psql` / `pg_dump` not recognized | Add `C:\Program Files\PostgreSQL\<version>\bin` to PATH (section 4) |
| `mongosh` not recognized | Install mongosh MSI separately, open a new PowerShell |
| `password authentication failed for user "cs_app"` | You did not run `postgresql_setup_all.sql` (it creates cs_app), or `.env` password differs |
| `permission denied for table ...` in the backend | Re-run `postgresql_setup_all.sql` (it re-applies GRANTs after recreating tables) |
| `database "threatlens" already exists` | Fine, skip step 1. To start over: `DROP DATABASE threatlens;` in psql |
| Startup shows `MongoDB: NOT CONNECTED` | `Start-Service MongoDB` (Admin PowerShell) or services.msc |
| Startup shows `PostgreSQL: NOT CONNECTED` | `Get-Service *postgres*` then `Start-Service <name>` |
| Login says "Invalid username or password" for admin | No admin exists yet: run `python -m app.create_admin` in the `backend` folder (section 11) |
| "The suspicious IP list is empty" in the simulator | Add an IP on the Detection Rules page first |
| Frontend: "Cannot reach the backend" | Start uvicorn on port 8000; check `frontend/.env` |
| CORS error in the browser console | Open the site as `http://localhost:5173` (that origin is in `CORS_ORIGINS`) |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `pip install` fails building a package | Make sure the venv uses Python 3.12: `python --version` inside the venv |
| psql warning "Console code page differs..." | Harmless. Optional: run `chcp 1252` first |
| `Form data requires "python-multipart"` | `pip install -r requirements.txt` again inside the venv |
| Playbooks page is empty, or profiles show too few events | Run `database/mongodb_new_features.js` (section 21) |
| Port 8000 or 5173 busy | `uvicorn app.main:app --port 8001` and set `VITE_API_URL=http://localhost:8001`, or close the other program |
| Every page redirects to login | Token expired; log in again |
| "Login blocked: your IP address 127.0.0.1 ..." | You added your own IP to the suspicious list. Run `psql -U postgres -h localhost -d threatlens -v ip=127.0.0.1 -f database/unblock_ip.sql` |
| "Demo IP override is disabled" | Admin → Detection Rules → set `demo_ip_override_enabled` to true (or leave the demo IP box empty) |

---

## 18. What was tested

Tested on Linux (Ubuntu 24.04) with Python 3.12, Node 22, PostgreSQL 16 and MongoDB 9.0.

**Without sample data** (this version, with Python 3.13 and MongoDB 8.0): a new installation starts empty,
`create_admin` creates the first admin, every page opens on the empty databases, the simulator raises all 3
kinds of alerts, and all SQL and mongosh demo scripts run to the end. The two lists below were run on the
earlier versions, which still loaded sample data. The screenshots in this README also show that older data.

**Version 2** (the three newer features):

- 89 automated API checks: the new endpoints, permissions, wrong input, a changed and an incomplete evidence
  file, the risk score after live events compared with a full rebuild, and one check for each older page;
- the new pages clicked through in Chrome as admin, and opened as analyst;
- both mongosh setup scripts and both demo scripts, and the update from version 1 data (section 21).

**Version 1** (older features, tested when they were built):

- all PostgreSQL scripts, the transaction demo, EXPLAIN ANALYZE demo, permission denials
  for `cs_app`/`cs_auditor`, and `pg_dump` → `pg_restore` into a new database;
- the MongoDB setup script and `mongosh_commands.js` (ran to the end with no errors);
- 74 automated API checks (login, RBAC, validation, CRUD, all 3 detection rules, duplicate-alert
  merge, incidents, assignment rules (admins assign, analysts only claim, assignees must be analysts),
  transactions + rollback, audit rows from triggers and backend);
- 16 checks for suspicious-IP login blocking: demo override off/on, 403 before the password check, event
  logged + SUSPICIOUS_IP alert, newly added IP blocked, blocking 127.0.0.1, `unblock_ip.sql` restoring access
  (audited), and the `block_suspicious_ip_logins` switch; plus the full demo clicked through in Chrome;
- the React app in Chrome: every page opened and the main actions clicked (simulate, assign,
  create incident, add note, change status, save rule, rollback demo, create user, analyst access denied).

**Not tested**: running on Windows 11 itself. The commands in this README are standard
PowerShell/psql/mongosh commands, but if anything fails on your PC, open a [GitHub issue](https://github.com/HamzaAkhlaq-sudo/ThreatLens-ADBMS/issues) with the exact error text.
`mongodump`/`mongorestore` were not tested (separate download).

---

## 19. The three newer NoSQL features

### Feature 1: Attacker Profiles

**What it does:** every IP address gets one document with its totals, the usernames it attacked and a
**risk score from 0 to 100**. Analysts see the most dangerous IPs first, add tags and notes, and an admin
can put the IP on the suspicious list with one click.

![Attacker profile](docs/images/attacker-profile.png)

| Part of the score | Points |
|---|---|
| Alerts of this IP (critical 50, high 25, medium 15, low 5; false positives do not count) | max 60 |
| Share of logins that failed × 25 | max 25 |
| 3 points for each username that failed to log in | max 15 |

Levels: 75+ critical, 50+ high, 25+ medium, below 25 low.
Example: 1 high alert (25) + all logins failed (25) + 1 username (3) = **53, high**.

**Why MongoDB:** one `update_one(..., upsert=True)` creates or updates the document atomically. Reading
one ready document is faster than counting all events every time.

### Feature 2: Evidence Locker

**What it does:** analysts attach files (screenshots, logs, PCAP) to an incident. The system saves a
**SHA-256 fingerprint** and a **chain of custody** (who uploaded, downloaded or verified the file). If the
stored bytes change, "Verify" shows it and the download is refused.

**Why MongoDB:** a document can be at most 16 MB. **GridFS** splits a file into 255 KB chunks and keeps the
file information in `evidence.files`, where we can query it like any collection.

### Feature 3: Response Playbooks

**What it does:** a playbook is a checklist for one kind of attack. The incident page suggests playbooks
that fit its alerts. The analyst ticks the steps, and the system saves who did each step and when.
The Playbooks page has a word search with the best match first.

![Incident with playbook and evidence](docs/images/incident-playbook-evidence.png)

**Why MongoDB:** the steps are an embedded array, so a playbook is one document and one read. A text index
searches the title, tags, description and all steps together.

### Demo in 4 minutes (all three together)

1. Log in as your admin. **Security Logs** → **Brute force**.
2. **Attacker Profiles** → the new IP is near the top → open it → explain the score.
3. Open its alert → **Create incident from this alert**.
4. On the incident: choose the suggested playbook **Brute force login attack** → **Use** → tick step 1.
5. Upload any `.txt` file as evidence → **Verify** → open **Custody**.
6. Go back to the profile → **Add to suspicious list** → tick step 2 on the incident.
7. **Audit Logs** shows the changes from both databases.

---

## 20. Work split for a group of 3

Each member has one new feature and a part of the older project, so everyone has SQL **and** NoSQL to explain.
This is a suggestion; swap parts if you like.

| | Member 1: Detection | Member 2: Security and evidence | Member 3: Investigation |
|---|---|---|---|
| **New feature** | Attacker Profiles | Evidence Locker | Response Playbooks |
| **New NoSQL topics** | upsert, `$merge`, `$facet`, self `$lookup` | GridFS, metadata queries, `$push` + `$slice` | text index, embedded arrays, `arrayFilters` |
| **Older NoSQL part** | `security_events`, detection aggregations | `users`, `roles`, validators | `alerts`, `incidents`, `$lookup`, dashboard |
| **SQL part** | `detection_rules`, transactions, constraints | database users and permissions, backup, suspicious IPs | triggers, `audit_logs`, indexes and EXPLAIN |
| **Backend files** | `detection_service.py`, `profile_service.py`, `rules_service.py`, `routers/profiles.py`, `routers/logs.py` | `auth_service.py`, `evidence_service.py`, `routers/evidence.py`, `routers/auth.py`, `routers/users.py` | `routers/playbooks.py`, `routers/incidents.py`, `routers/alerts.py`, `routers/dashboard.py`, `audit_service.py` |
| **Pages** | Security Logs, Detection Rules, Attacker Profiles | Login, Users, evidence part of Incident | Dashboard, Alerts, Incidents, Playbooks, Audit Logs |

Every member should also be able to explain why the project uses two databases, embedding vs referencing,
and the demo in section 19. Questions for each member are in `ADBMS_Viva_Preparation.md`, Part F.

---

## 21. Update from the first version

Extract the new project into a **new folder**. Copy your old `backend\.env` and `frontend\.env` into it. Then,
from the new project folder:

```powershell
cd backend
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt        # python-multipart is new (needed for file uploads)
cd ..\frontend
npm install
cd ..
# the project was renamed: move the old databases to the name "threatlens" (keeps your data)
# stop the old backend and close pgAdmin first, the rename needs a database nobody is using
psql -U postgres -h localhost -c "ALTER DATABASE cybersentinel RENAME TO threatlens;"
psql -U postgres -h localhost -d threatlens -f database/postgresql_triggers.sql
mongosh "mongodb://localhost:27017/threatlens" database/rename_old_databases.js
# adds the new collections, 4 playbooks and the profiles; it deletes nothing
mongosh "mongodb://localhost:27017/threatlens" database/mongodb_new_features.js
```

In `backend\.env`, set `MONGO_DB_NAME=threatlens` and `POSTGRES_DB=threatlens`.

The PostgreSQL tables did not change, so you do not need to run any other SQL script again.
