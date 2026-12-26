from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Literal, Optional, Union

from pydantic import BaseModel, Field

EventType = Literal["login_failed", "login_success", "logout", "password_change",
                    "account_locked", "port_scan", "file_access"]


class LogCreate(BaseModel):
    # Pydantic rejects anything that is not a valid IPv4/IPv6 address
    ip_address: Union[IPv4Address, IPv6Address]
    username: Optional[str] = Field(default=None, max_length=50)
    event_type: EventType
    status: Literal["success", "failure"]
    description: str = Field(min_length=3, max_length=500)
    source_id: Optional[str] = None
    timestamp: Optional[datetime] = None          # default: now
    metadata: Optional[dict] = None


class SimulateRequest(BaseModel):
    scenario: Literal["brute_force", "multi_username", "suspicious_ip", "normal"]
    ip_address: Optional[Union[IPv4Address, IPv6Address]] = None
    count: int = Field(default=6, ge=1, le=50)
