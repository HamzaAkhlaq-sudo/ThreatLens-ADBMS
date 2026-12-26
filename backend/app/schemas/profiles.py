from typing import Annotated, Optional

from pydantic import BaseModel, Field, StringConstraints

# "Tor Exit" -> "tor exit"
Tag = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=2, max_length=30)]


class ProfileUpdate(BaseModel):
    tags: Optional[list[Tag]] = Field(default=None, max_length=10)
    note: Optional[str] = Field(default=None, max_length=1000)
