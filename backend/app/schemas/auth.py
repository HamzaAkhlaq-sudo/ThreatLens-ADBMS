from ipaddress import IPv4Address, IPv6Address
from typing import Optional, Union

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)
    # DEMO ONLY: pretend the login comes from this IP. Rejected unless the
    # setting demo_ip_override_enabled is 'true' (it is 'false' by default).
    demo_ip: Optional[Union[IPv4Address, IPv6Address]] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict
