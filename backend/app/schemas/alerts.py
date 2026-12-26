from typing import Literal, Optional

from pydantic import BaseModel


class AlertUpdate(BaseModel):
    status: Optional[Literal["open", "investigating", "resolved", "false_positive"]] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None


class AlertAssign(BaseModel):
    user_id: Optional[str] = None   # null = unassign
