from typing import Literal, Optional

from pydantic import BaseModel, Field

# Simple email format check: something@something.something
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class UserCreate(BaseModel):
    # pattern: letters, digits, dot, underscore, hyphen only
    username: str = Field(min_length=3, max_length=30, pattern=r"^[a-zA-Z0-9._-]+$")
    full_name: str = Field(min_length=2, max_length=100)
    email: str = Field(max_length=120, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["admin", "analyst"]


class UserUpdate(BaseModel):
    # every field is optional: only the fields sent are changed
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    email: Optional[str] = Field(default=None, max_length=120, pattern=EMAIL_PATTERN)
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    role: Optional[Literal["admin", "analyst"]] = None
    is_active: Optional[bool] = None
