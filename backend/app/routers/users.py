"""
User management (MongoDB collection: users).
Reading the list is allowed for every logged-in user (needed to assign alerts);
create / update / delete require the admin role.
"""
from fastapi import APIRouter, Depends, HTTPException
from pymongo.errors import DuplicateKeyError

from app.database.mongodb import db
from app.middleware.auth import get_current_user, require_admin
from app.models.documents import serialize, to_object_id, utc_now
from app.schemas.users import UserCreate, UserUpdate
from app.services.audit_service import log_mongo_change
from app.services.auth_service import hash_password

router = APIRouter(prefix="/api/users", tags=["Users"])


def _embedded_role(role_name: str) -> dict:
    """Read the role document and return the part we EMBED inside the user."""
    role = db.roles.find_one({"name": role_name})
    if role is None:
        raise HTTPException(status_code=400, detail=f"Role '{role_name}' does not exist. Run database/mongodb_setup.js.")
    return {"role_id": role["_id"], "name": role["name"], "permissions": role["permissions"]}


@router.get("")
def list_users(user: dict = Depends(get_current_user)):
    users = db.users.find({}, {"password_hash": 0}).sort("username", 1)   # find + projection
    return [serialize(u) for u in users]


@router.get("/roles")
def list_roles(user: dict = Depends(get_current_user)):
    return [serialize(r) for r in db.roles.find().sort("name", 1)]


@router.post("", status_code=201)
def create_user(data: UserCreate, admin: dict = Depends(require_admin)):
    new_user = {
        "username": data.username,
        "full_name": data.full_name,
        "email": data.email.lower(),
        "password_hash": hash_password(data.password),     # never store the plain password
        "role": _embedded_role(data.role),
        "is_active": True,
        "created_at": utc_now(),
        "last_login": None,
    }
    try:
        result = db.users.insert_one(new_user)              # insertOne
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Username or email already exists")
    new_user["_id"] = result.inserted_id
    log_mongo_change("INSERT", "users", result.inserted_id, admin["username"],
                     new_data={"username": data.username, "role": data.role})
    return serialize(new_user)


@router.put("/{user_id}")
def update_user(user_id: str, data: UserUpdate, admin: dict = Depends(require_admin)):
    oid = to_object_id(user_id, "user id")
    old = db.users.find_one({"_id": oid}, {"password_hash": 0})
    if old is None:
        raise HTTPException(status_code=404, detail="User not found")

    changes = {}
    if data.full_name is not None:
        changes["full_name"] = data.full_name
    if data.email is not None:
        changes["email"] = data.email.lower()
    if data.password:
        changes["password_hash"] = hash_password(data.password)
    if data.role is not None:
        changes["role"] = _embedded_role(data.role)
    if data.is_active is not None:
        if oid == admin["_id"] and data.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot disable your own account")
        changes["is_active"] = data.is_active
    if not changes:
        raise HTTPException(status_code=400, detail="No fields to update")

    try:
        db.users.update_one({"_id": oid}, {"$set": changes})   # updateOne with $set
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Email already exists")

    updated = db.users.find_one({"_id": oid}, {"password_hash": 0})
    log_mongo_change("UPDATE", "users", oid, admin["username"],
                     old_data={k: old.get(k) for k in changes if k != "password_hash"},
                     new_data={k: (v if k != "password_hash" else "***changed***") for k, v in changes.items()})
    return serialize(updated)


@router.delete("/{user_id}")
def delete_user(user_id: str, admin: dict = Depends(require_admin)):
    oid = to_object_id(user_id, "user id")
    if oid == admin["_id"]:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
    old = db.users.find_one({"_id": oid}, {"password_hash": 0})
    if old is None:
        raise HTTPException(status_code=404, detail="User not found")

    db.users.delete_one({"_id": oid})                                          # deleteOne
    # MongoDB has no foreign keys: clean up references to this user ourselves
    alerts = db.alerts.update_many({"assigned_to": oid}, {"$set": {"assigned_to": None}})        # updateMany
    incidents = db.incidents.update_many({"assigned_to": oid}, {"$set": {"assigned_to": None}})  # updateMany

    log_mongo_change("DELETE", "users", oid, admin["username"],
                     old_data={"username": old["username"], "role": old["role"]["name"]})
    return {"deleted": True, "alerts_unassigned": alerts.modified_count,
            "incidents_unassigned": incidents.modified_count}
