"""
Authentication routes.

POST /api/auth/login  -> check username/password, return a JWT
GET  /api/auth/me     -> return the logged-in user

Logout: JWTs are stateless, so logout happens in the frontend by deleting
the token from localStorage. The token also expires after JWT_EXPIRE_MINUTES.

Every login attempt is also stored as a security event, so brute-forcing
the ThreatLens login page triggers the detection engine.

Suspicious IP blocking: if the client IP is in the PostgreSQL table
suspicious_ips (and the setting block_suspicious_ip_logins is 'true'), the
login is refused with 403 BEFORE the password is checked. The attempt is still
stored as a security event, so the SUSPICIOUS_IP rule raises an alert.

Demo IP override (for the viva, OFF by default): when the setting
demo_ip_override_enabled is 'true', the login form may send "demo_ip" and the
backend treats the request as if it came from that IP. Never enable it in a
real deployment, because a client could pretend to be any IP.
"""
from fastapi import APIRouter, Depends, HTTPException, Request

from app.database.mongodb import db
from app.middleware.auth import get_current_user
from app.models.documents import serialize, utc_now
from app.schemas.auth import LoginRequest, TokenResponse
from app.services import rules_service
from app.services.auth_service import create_access_token, verify_password
from app.services.event_service import create_event, get_source_id

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(data: LoginRequest, request: Request):
    client_ip = request.client.host if request.client else "127.0.0.1"
    source_id = get_source_id("ThreatLens Login")
    metadata = {"user_agent": request.headers.get("user-agent", ""), "protocol": "HTTPS", "port": 443}

    # ---- demo-only IP override (disabled unless the admin turns it on) ----
    if data.demo_ip is not None:
        if rules_service.get_setting("demo_ip_override_enabled", "false") != "true":
            raise HTTPException(status_code=400,
                                detail="Demo IP override is disabled. An admin can enable the setting "
                                       "demo_ip_override_enabled on the Detection Rules page.")
        metadata["real_client_ip"] = client_ip
        metadata["demo_ip_override"] = True
        client_ip = str(data.demo_ip)

    # ---- block logins from IPs on the suspicious list (PostgreSQL) ----
    if rules_service.get_setting("block_suspicious_ip_logins", "true") == "true":
        listed = rules_service.find_suspicious_ip(client_ip)
        if listed:
            # log the attempt -> detection engine raises a SUSPICIOUS_IP alert
            create_event(client_ip, data.username, "login_failed", "failure",
                         f"Login blocked: IP is on the suspicious list ({listed['reason']})",
                         source_id, metadata={**metadata, "blocked": True})
            raise HTTPException(status_code=403,
                                detail=f"Login blocked: your IP address {client_ip} is on the suspicious IP list "
                                       f"(reason: {listed['reason']}). Contact an administrator.")

    user = db.users.find_one({"username": data.username})          # findOne

    if user is None or not verify_password(data.password, user["password_hash"]):
        create_event(client_ip, data.username, "login_failed", "failure",
                     "Failed login to ThreatLens dashboard", source_id, metadata=metadata)
        # same message for wrong username and wrong password (do not reveal which)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not user.get("is_active", False):
        raise HTTPException(status_code=403, detail="Account is disabled")

    db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login": utc_now()}})   # updateOne
    create_event(client_ip, user["username"], "login_success", "success",
                 "Successful login to ThreatLens dashboard", source_id, metadata=metadata)

    return TokenResponse(access_token=create_access_token(user), user=serialize(user))


@router.get("/me")
def me(user: dict = Depends(get_current_user)):
    return serialize(user)
