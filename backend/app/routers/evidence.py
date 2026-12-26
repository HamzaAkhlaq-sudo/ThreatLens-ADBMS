"""
Evidence files of incidents (GridFS: evidence.files + evidence.chunks).

GET    /api/incidents/{id}/evidence   -> files of one incident
POST   /api/incidents/{id}/evidence   -> upload a file (multipart/form-data)
GET    /api/evidence/{id}/download    -> download (refused if the file was changed)
POST   /api/evidence/{id}/verify      -> compare the SHA-256 fingerprint
DELETE /api/evidence/{id}             -> admin only
"""
from urllib.parse import quote

from bson import ObjectId
from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile

from app.database.mongodb import db
from app.middleware.auth import get_current_user, require_admin
from app.models.documents import serialize, to_object_id, utc_now
from app.services import evidence_service
from app.services.audit_service import log_mongo_change
from app.services.evidence_service import ALLOWED_TYPES, MAX_FILE_SIZE

router = APIRouter(prefix="/api", tags=["Evidence Locker"])


def find_file(file_id: str) -> dict:
    doc = evidence_service.files.find_one({"_id": to_object_id(file_id, "evidence id")})
    if doc is None:
        raise HTTPException(status_code=404, detail="Evidence file not found")
    return doc


def add_history(incident_id: ObjectId, action: str, username: str, details: str) -> None:
    now = utc_now()
    db.incidents.update_one({"_id": incident_id}, {
        "$push": {"history": {"action": action, "by": username, "at": now, "details": details}},
        "$set": {"updated_at": now}})


@router.get("/incidents/{incident_id}/evidence")
def list_evidence(incident_id: str, user: dict = Depends(get_current_user)):
    # evidence.files is a normal collection, so find() works. The chunks are not read here.
    cursor = evidence_service.files.find(
        {"metadata.incident_id": to_object_id(incident_id, "incident id")}).sort("uploadDate", -1)
    return [serialize(f) for f in cursor]


@router.post("/incidents/{incident_id}/evidence", status_code=201)
def upload_evidence(incident_id: str, file: UploadFile = File(...),
                    description: str = Form(default="", max_length=300),
                    user: dict = Depends(get_current_user)):
    oid = to_object_id(incident_id, "incident id")
    if db.incidents.count_documents({"_id": oid}) == 0:
        raise HTTPException(status_code=404, detail="Incident not found")

    filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1][-150:]   # name only, no path
    if "." not in filename or filename.rsplit(".", 1)[-1].lower() not in ALLOWED_TYPES:
        raise HTTPException(status_code=400, detail=f"File type not allowed. Use: {', '.join(ALLOWED_TYPES)}")
    content = file.file.read(MAX_FILE_SIZE + 1)
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File is larger than 10 MB")
    if not content:
        raise HTTPException(status_code=400, detail="File is empty")

    file_id = evidence_service.store(oid, filename, content, description.strip(), user["username"])
    add_history(oid, "evidence_added", user["username"], f"File {filename}")
    log_mongo_change("INSERT", "evidence.files", file_id, user["username"],
                     new_data={"filename": filename, "bytes": len(content), "incident_id": oid})
    return serialize(find_file(str(file_id)))


@router.get("/evidence/{file_id}/download")
def download_evidence(file_id: str, user: dict = Depends(get_current_user)):
    doc = find_file(file_id)
    content, intact = evidence_service.read_and_check(doc)
    if not intact:
        raise HTTPException(status_code=409, detail="Integrity check failed: this file was changed after upload")
    evidence_service.add_custody(doc["_id"], "downloaded", user["username"])
    return Response(content, media_type=doc["metadata"]["content_type"], headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc['filename'], safe='')}",
        "X-Content-Type-Options": "nosniff"})


@router.post("/evidence/{file_id}/verify")
def verify_evidence(file_id: str, user: dict = Depends(get_current_user)):
    doc = find_file(file_id)
    _, intact = evidence_service.read_and_check(doc)
    evidence_service.add_custody(doc["_id"], "verified" if intact else "integrity_failed", user["username"])
    return {"intact": intact, "sha256": doc["metadata"]["sha256"], "file": serialize(find_file(file_id))}


@router.delete("/evidence/{file_id}")
def delete_evidence(file_id: str, admin: dict = Depends(require_admin)):
    doc = find_file(file_id)
    evidence_service.bucket.delete(doc["_id"])          # removes the file document AND its chunks
    add_history(doc["metadata"]["incident_id"], "evidence_deleted", admin["username"], f"File {doc['filename']}")
    log_mongo_change("DELETE", "evidence.files", doc["_id"], admin["username"],
                     old_data={"filename": doc["filename"], "sha256": doc["metadata"]["sha256"]})
    return {"deleted": True}
