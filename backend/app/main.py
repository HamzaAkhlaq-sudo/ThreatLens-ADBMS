"""
ThreatLens backend - FastAPI entry point.

Run (from the backend folder, virtual environment active):
    uvicorn app.main:app --reload --port 8000
Interactive API documentation: http://localhost:8000/docs
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from psycopg import Error as PostgresError
from pymongo.errors import PyMongoError

from app.config import settings
from app.database.mongodb import check_mongo, ensure_indexes
from app.database.postgres import check_postgres
from app.routers import (alerts, audit_logs, auth, dashboard, evidence, incidents, logs,
                         playbooks, profiles, rules, users)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Runs once when the server starts
    mongo_ok = check_mongo()
    pg_ok = check_postgres()
    print(f"[startup] MongoDB: {'OK' if mongo_ok else 'NOT CONNECTED'} | "
          f"PostgreSQL: {'OK' if pg_ok else 'NOT CONNECTED'}")
    if mongo_ok:
        ensure_indexes()
    yield


app = FastAPI(title="ThreatLens API", version="2.0.0",
              description="Security Monitoring & Threat Detection System", lifespan=lifespan)

# CORS: allow the React dev server (another origin/port) to call this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Database errors -> clear JSON message instead of a crash page
@app.exception_handler(PyMongoError)
async def mongo_error_handler(request: Request, exc: PyMongoError):
    return JSONResponse(status_code=503, content={"detail": f"MongoDB error: {exc}"})


@app.exception_handler(PostgresError)
async def postgres_error_handler(request: Request, exc: PostgresError):
    return JSONResponse(status_code=503, content={"detail": f"PostgreSQL error: {str(exc).splitlines()[0]}"})


app.include_router(auth.router)
app.include_router(users.router)
app.include_router(logs.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(profiles.router)
app.include_router(evidence.router)
app.include_router(playbooks.router)
app.include_router(dashboard.router)
app.include_router(rules.router)
app.include_router(audit_logs.router)


@app.get("/api/health", tags=["Health"])
def health():
    return {"status": "ok", "mongodb": check_mongo(), "postgresql": check_postgres()}
