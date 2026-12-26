"""
Who may assign alerts and incidents, and to whom (role-based access control).

  Admin   : may assign or reassign any alert/incident to any ACTIVE ANALYST,
            and may unassign it.
  Analyst : may only CLAIM an unassigned item for themselves.
            They cannot assign it to someone else, unassign it,
            or take an item that another analyst already has.

Only analysts can ever be assignees (admins manage the system, analysts investigate).
"""
from bson import ObjectId
from fastapi import HTTPException

from app.database.mongodb import db
from app.models.documents import to_object_id


def is_admin(user: dict) -> bool:
    return user["role"]["name"] == "admin"


def check_assign_permission(actor: dict, current_assignee: ObjectId | None, new_assignee: ObjectId | None) -> None:
    """Raise 403 if the logged-in user (actor) is not allowed to make this assignment."""
    if is_admin(actor):
        return                                            # admins may assign/reassign/unassign
    if new_assignee is None:
        raise HTTPException(status_code=403, detail="Analysts cannot unassign items. Ask an admin.")
    if new_assignee != actor["_id"]:
        raise HTTPException(status_code=403,
                            detail="Analysts can only claim items for themselves. Only an admin can assign work to other analysts.")
    if current_assignee is not None and current_assignee != actor["_id"]:
        raise HTTPException(status_code=403,
                            detail="This item is already assigned to another analyst. Only an admin can reassign it.")


def validate_assignee(user_id: str) -> ObjectId:
    """
    Reference validation: MongoDB would accept ANY ObjectId, so we check that it
    points to an existing, active user whose embedded role is "analyst".
    """
    oid = to_object_id(user_id, "user id")
    if db.users.count_documents({"_id": oid, "is_active": True, "role.name": "analyst"}) == 0:
        raise HTTPException(status_code=400, detail="Items can only be assigned to an active analyst")
    return oid
