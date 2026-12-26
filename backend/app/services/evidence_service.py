"""
Evidence Locker (GridFS bucket "evidence").  FEATURE 2

A MongoDB document can be at most 16 MB, and big binary data does not belong
in an incident document. GridFS splits a file into 255 KB pieces:

  evidence.files   one document per file  (filename, length, uploadDate, metadata)
  evidence.chunks  the bytes              (files_id, n, data)

metadata holds our own fields: the incident it belongs to, the SHA-256
fingerprint and the chain of custody (who touched the file and when).
"""
import hashlib

import gridfs
from bson import ObjectId

from app.database.mongodb import db
from app.models.documents import utc_now

bucket = gridfs.GridFSBucket(db, bucket_name="evidence")
files = db["evidence.files"]

MAX_FILE_SIZE = 10 * 1024 * 1024      # 10 MB
MAX_CUSTODY_ENTRIES = 100

# The server decides the content type from the extension; the browser's claim is not trusted
ALLOWED_TYPES = {
    "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "pdf": "application/pdf",
    "txt": "text/plain", "log": "text/plain", "csv": "text/csv", "json": "application/json",
    "pcap": "application/vnd.tcpdump.pcap", "pcapng": "application/octet-stream", "zip": "application/zip",
}


def store(incident_id: ObjectId, filename: str, content: bytes, description: str, username: str) -> ObjectId:
    extension = filename.rsplit(".", 1)[-1].lower()
    now = utc_now()
    # upload_from_stream writes the chunks first and the evidence.files document last
    return bucket.upload_from_stream(filename, content, metadata={
        "incident_id": incident_id,                               # REFERENCE to incidents
        "content_type": ALLOWED_TYPES[extension],
        "description": description,
        "uploaded_by": username,
        "sha256": hashlib.sha256(content).hexdigest(),
        "custody": [{"action": "uploaded", "by": username, "at": now}],   # EMBEDDED array
    })


def add_custody(file_id: ObjectId, action: str, username: str) -> None:
    """$push + $slice keeps only the newest entries, so the array cannot grow forever."""
    files.update_one({"_id": file_id}, {"$push": {"metadata.custody": {
        "$each": [{"action": action, "by": username, "at": utc_now()}],
        "$slice": -MAX_CUSTODY_ENTRIES,
    }}})


def read_and_check(file_doc: dict) -> tuple[bytes | None, bool]:
    """Join the chunks again and compare the SHA-256 with the one saved at upload."""
    try:
        content = bucket.open_download_stream(file_doc["_id"]).read()
    except gridfs.errors.CorruptGridFile:       # a chunk is missing or has the wrong size
        return None, False
    return content, hashlib.sha256(content).hexdigest() == file_doc["metadata"]["sha256"]
