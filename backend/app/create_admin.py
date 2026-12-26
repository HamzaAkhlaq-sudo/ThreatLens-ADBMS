"""
Create an admin account from the command line.

A new installation has no users, and only an admin can create users in the
dashboard, so the first admin is created here.

Run (from the backend folder, virtual environment active):
    python -m app.create_admin
"""
import getpass
import sys

from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.database.mongodb import db, ensure_indexes
from app.models.documents import utc_now
from app.schemas.users import UserCreate
from app.services.audit_service import log_mongo_change
from app.services.auth_service import hash_password


def main() -> None:
    role = db.roles.find_one({"name": "admin"})
    if role is None:
        sys.exit("The admin role does not exist. Run database/mongodb_setup.js first.")

    username = input("Username [admin]: ").strip() or "admin"
    full_name = input("Full name: ").strip()
    email = input("Email: ").strip()
    password = getpass.getpass("Password (min 8 characters, not shown): ")
    if password != getpass.getpass("Repeat password: "):
        sys.exit("The passwords do not match.")

    try:
        # same validation as POST /api/users
        data = UserCreate(username=username, full_name=full_name, email=email, password=password, role="admin")
    except ValidationError as exc:
        # print field + message only, never the typed values
        sys.exit("\n".join(f"{e['loc'][0]}: {e['msg']}" for e in exc.errors()))

    ensure_indexes()   # the unique indexes must exist before the insert
    try:
        result = db.users.insert_one({
            "username": data.username,
            "full_name": data.full_name,
            "email": data.email.lower(),
            "password_hash": hash_password(data.password),
            "role": {"role_id": role["_id"], "name": role["name"], "permissions": role["permissions"]},
            "is_active": True,
            "created_at": utc_now(),
            "last_login": None,
        })
    except DuplicateKeyError:
        sys.exit("Username or email already exists.")
    log_mongo_change("INSERT", "users", result.inserted_id, "create_admin",
                     new_data={"username": data.username, "role": "admin"})
    print(f"Admin '{data.username}' created. You can now log in.")


if __name__ == "__main__":
    try:
        main()
    except PyMongoError as exc:
        sys.exit(f"MongoDB error: {exc}")
