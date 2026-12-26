"""
Authentication and role-based authorization (FastAPI dependencies).

Every protected route adds  user = Depends(get_current_user)  or
Depends(require_admin). FastAPI runs these functions BEFORE the route:
  1. read the "Authorization: Bearer <token>" header
  2. verify the JWT signature and expiry
  3. load the user from MongoDB and check it is still active
  4. (require_admin) check the embedded role name is "admin"
"""
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.database.mongodb import db
from app.models.documents import to_object_id
from app.services.auth_service import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired, please log in again")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.users.find_one({"_id": to_object_id(payload["sub"])}, {"password_hash": 0})
    if user is None or not user.get("is_active", False):
        raise HTTPException(status_code=401, detail="User not found or disabled")
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"]["name"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    return user
