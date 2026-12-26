"""
Password hashing (bcrypt) and JWT tokens.

bcrypt: one-way hash with a random salt. The same password gives a
different hash every time, and the hash cannot be turned back into the
password. To check a login we hash the typed password with the stored salt
and compare (bcrypt.checkpw does this).

JWT: a signed token  header.payload.signature . The server signs it with
JWT_SECRET_KEY; if anyone changes the payload the signature no longer matches.
"""
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import settings


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: dict) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user["_id"]),            # subject = user id
        "username": user["username"],
        "role": user["role"]["name"],
        "exp": expire,                      # PyJWT rejects the token after this time
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Raises jwt.InvalidTokenError if the token is invalid or expired."""
    return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
