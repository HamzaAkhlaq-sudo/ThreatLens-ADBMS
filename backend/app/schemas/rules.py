from ipaddress import IPv4Address, IPv6Address
from typing import Literal, Optional, Union

from pydantic import BaseModel, Field


class RuleUpdate(BaseModel):
    # same limits as the CHECK constraints in PostgreSQL
    threshold: Optional[int] = Field(default=None, ge=1, le=1000)
    time_window_seconds: Optional[int] = Field(default=None, ge=10, le=86400)
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    is_enabled: Optional[bool] = None


class SuspiciousIpCreate(BaseModel):
    ip_address: Union[IPv4Address, IPv6Address]
    reason: str = Field(min_length=3, max_length=255)


class SettingUpdate(BaseModel):
    setting_value: str = Field(min_length=1, max_length=500)
