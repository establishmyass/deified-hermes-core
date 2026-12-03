"""WebAuthn ES256 + RFC 6238 TOTP authentication, HttpOnly sessions, CSRF guard, and RBAC dependencies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from core.storage.models import UserRecord
from core.storage.workspaces import authorize_workspace_action

from .config import ServerConfig, normalize_origin

_TOTP_LOCKOUT_FAILURES = 5
_TOTP_LOCKOUT_WINDOW_SEC = 15 * 60
_WEBAUTHN_CHALLENGE_TTL_SEC = 120


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(raw: str) -> bytes:
    if not isinstance(raw, str) or not raw:
        raise ValueError("Empty base64url input")
    padded = raw + "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def compute_totp(secret: bytes, step: int) -> str:
    counter = struct.pack(">Q", step)
    digest = hmac.new(secret, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def encrypt_totp_secret(master_key: bytes, secret_b32: str) -> str:
    """Encrypt a base32 TOTP secret for storage in users.totp_secret_enc."""
    raw = secret_b32.strip().upper().replace(" ", "")
    padded = raw + "=" * (-len(raw) % 8)
    decoded = base64.b32decode(padded, casefold=False)
    if len(decoded) < 16:
        raise ValueError("TOTP secret must be at least 128 bits")
    return Fernet(master_key).encrypt(raw.encode("ascii")).decode("ascii")


def decrypt_totp_secret(master_key: bytes, encrypted: str) -> bytes:
    try:
        raw_b32 = Fernet(master_key).decrypt(encrypted.encode("ascii")).decode("ascii")
        padded = raw_b32 + "=" * (-len(raw_b32) % 8)
        return base64.b32decode(padded, casefold=False)
    except (InvalidToken, ValueError) as exc:
        raise ValueError("Invalid stored TOTP secret") from exc


@dataclass
class _SessionEntry:
    user_id: str
    expires_at: float


@dataclass
class _TicketEntry:
    user_id: str
    workspace_id: str
    session_id: str
    expires_at: float


@dataclass
class _DownloadTicket:
    user_id: str
    workspace_id: str
    rel_path: str
    expires_at: float


@dataclass
class _WebAuthnChallenge:
    user_id: str
    challenge: str
    expires_at: float


class AuthService:
    """Thread-safe server-side sessions, TOTP/WebAuthn verification, and single-use tickets."""

    def __init__(self, config: ServerConfig, *, clock: Callable[[], float] = time.time):
        self.config = config
        self._clock = clock
        self._lock = threading.RLock()
        # shortcut: sessions, tickets and lockouts live in this process only; a restart logs everyone out and
        # more than one server worker breaks login. Move them to SQLite before running several workers.
        self._sessions: dict[str, _SessionEntry] = {}
        self._ws_tickets: dict[str, _TicketEntry] = {}
        self._download_tickets: dict[str, _DownloadTicket] = {}
        self._webauthn_challenges: dict[str, _WebAuthnChallenge] = {}
        # Anti-replay + brute-force lockout state keyed by user_id
        self._last_totp_step: dict[str, int] = {}
        self._totp_failures: dict[str, list[float]] = {}
        self._totp_locked_until: dict[str, float] = {}
        self._webauthn_sign_counts: dict[tuple[str, str], int] = {}

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create_session(self, user_id: str) -> str:
        token = secrets.token_urlsafe(32)
        digest = self._hash_token(token)
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            self._sessions[digest] = _SessionEntry(
                user_id=user_id,
                expires_at=now + self.config.session_ttl_sec,
            )
        return token

    def resolve_session_user_id(self, token: str | None) -> str | None:
        if not token or len(token) < 32:
            return None
        digest = self._hash_token(token)
        now = self._clock()
        with self._lock:
            entry = self._sessions.get(digest)
            if entry is None:
                return None
            if now >= entry.expires_at:
                self._sessions.pop(digest, None)
                return None
            return entry.user_id

    def revoke_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(self._hash_token(token), None)

    def revoke_user_sessions(self, user_id: str) -> None:
        with self._lock:
            for digest in [k for k, v in self._sessions.items() if v.user_id == user_id]:
                self._sessions.pop(digest, None)

    def mint_ws_ticket(self, *, user_id: str, workspace_id: str, session_id: str) -> tuple[str, float]:
        ticket = secrets.token_urlsafe(32)
        now = self._clock()
        expires_at = now + self.config.ws_ticket_ttl_sec
        with self._lock:
            self._prune_locked(now)
            self._ws_tickets[self._hash_token(ticket)] = _TicketEntry(
                user_id=user_id,
                workspace_id=workspace_id,
                session_id=session_id,
                expires_at=expires_at,
            )
        return ticket, expires_at

    def consume_ws_ticket(self, ticket: str | None) -> _TicketEntry | None:
        if not ticket or len(ticket) < 32:
            return None
        now = self._clock()
        with self._lock:
            entry = self._ws_tickets.pop(self._hash_token(ticket), None)
        if entry is None or now >= entry.expires_at:
            return None
        return entry

    def mint_download_ticket(self, *, user_id: str, workspace_id: str, rel_path: str) -> tuple[str, float]:
        ticket = secrets.token_urlsafe(32)
        now = self._clock()
        expires_at = now + self.config.download_ticket_ttl_sec
        with self._lock:
            self._prune_locked(now)
            self._download_tickets[self._hash_token(ticket)] = _DownloadTicket(
                user_id=user_id,
                workspace_id=workspace_id,
                rel_path=rel_path,
                expires_at=expires_at,
            )
        return ticket, expires_at

    def consume_download_ticket(self, ticket: str | None) -> _DownloadTicket | None:
        if not ticket or len(ticket) < 32:
            return None
        now = self._clock()
        with self._lock:
            entry = self._download_tickets.pop(self._hash_token(ticket), None)
        if entry is None or now >= entry.expires_at:
            return None
        return entry

    def verify_totp(self, user: UserRecord, code: str, client: str = "") -> None:
        """Verify RFC 6238 TOTP with replay prevention and 5/15m brute-force lockout per user and client."""
        now = self._clock()
        # Keyed by client too, so someone guessing codes cannot lock the real user out from elsewhere.
        lock_key = f"{user.id}|{client}"
        with self._lock:
            locked_until = self._totp_locked_until.get(lock_key, 0.0)
            if now < locked_until:
                raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many failed attempts")
            if not user.totp_secret_enc or len(code) != 6 or not code.isdigit():
                self._record_totp_failure_locked(lock_key, now)
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
            try:
                secret = decrypt_totp_secret(self.config.master_key, user.totp_secret_enc)
            except ValueError:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
            step = int(now) // 30
            last_step = self._last_totp_step.get(user.id, -1)
            # Accept current step (or -1 step skew) strictly monotonically > last_step
            matched_step: int | None = None
            for candidate in (step, step - 1):
                if candidate > last_step and hmac.compare_digest(code, compute_totp(secret, candidate)):
                    matched_step = candidate
                    break
            if matched_step is None:
                self._record_totp_failure_locked(lock_key, now)
                if now < self._totp_locked_until.get(lock_key, 0.0):
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many failed attempts"
                    )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
            self._last_totp_step[user.id] = matched_step
            self._totp_failures.pop(lock_key, None)

    def _record_totp_failure_locked(self, lock_key: str, now: float) -> None:
        cutoff = now - _TOTP_LOCKOUT_WINDOW_SEC
        history = [t for t in self._totp_failures.get(lock_key, []) if t > cutoff]
        history.append(now)
        self._totp_failures[lock_key] = history
        if len(history) >= _TOTP_LOCKOUT_FAILURES:
            self._totp_locked_until[lock_key] = now + _TOTP_LOCKOUT_WINDOW_SEC
        self._prune_locked(now)

    def begin_webauthn(self, user: UserRecord) -> dict[str, Any]:
        creds = _parse_webauthn_creds(user.auth_credentials_json)
        if not creds:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No WebAuthn passkeys enrolled")
        challenge = b64url_encode(secrets.token_bytes(32))
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            self._webauthn_challenges[challenge] = _WebAuthnChallenge(
                user_id=user.id,
                challenge=challenge,
                expires_at=now + _WEBAUTHN_CHALLENGE_TTL_SEC,
            )
        return {
            "challenge": challenge,
            "rpId": self.config.rp_id,
            "timeout": _WEBAUTHN_CHALLENGE_TTL_SEC * 1000,
            "userVerification": "preferred",
            "allowCredentials": [{"type": "public-key", "id": c["credential_id"]} for c in creds],
        }

    def verify_webauthn(self, user: UserRecord, payload: dict[str, Any]) -> None:
        now = self._clock()
        cred_id = str(payload.get("id") or "")
        resp = payload.get("response") or {}
        try:
            client_bytes = b64url_decode(str(resp.get("clientDataJSON") or ""))
            auth_data = b64url_decode(str(resp.get("authenticatorData") or ""))
            signature = b64url_decode(str(resp.get("signature") or ""))
            client_data = json.loads(client_bytes.decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid WebAuthn assertion")

        challenge = str(client_data.get("challenge") or "")
        with self._lock:
            pending = self._webauthn_challenges.pop(challenge, None)
        if pending is None or pending.user_id != user.id or now >= pending.expires_at:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired challenge")

        origin = str(client_data.get("origin") or "")
        if (
            client_data.get("type") != "webauthn.get"
            or client_data.get("crossOrigin") is True
            or origin not in self.config.allowed_origins
        ):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="WebAuthn origin mismatch")

        rp_hash = hashlib.sha256(self.config.rp_id.encode("utf-8")).digest()
        if len(auth_data) < 37 or not hmac.compare_digest(auth_data[:32], rp_hash) or (auth_data[32] & 0x01) == 0:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticatorData")

        creds = _parse_webauthn_creds(user.auth_credentials_json)
        match = next((c for c in creds if c["credential_id"] == cred_id), None)
        if match is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown credential")

        try:
            pub_der = base64.b64decode(match["public_key"])
            pub_key = serialization.load_der_public_key(pub_der)
            if not isinstance(pub_key, ec.EllipticCurvePublicKey):
                raise ValueError("Unsupported key algorithm")
            signed_payload = auth_data + hashlib.sha256(client_bytes).digest()
            pub_key.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, TypeError):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature")

        sign_count = struct.unpack(">I", auth_data[33:37])[0]
        key_pair = (user.id, cred_id)
        with self._lock:
            prev = self._webauthn_sign_counts.get(key_pair, int(match.get("sign_count", 0)))
            if sign_count != 0 and prev != 0 and sign_count <= prev:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authenticator counter rollback")
            if sign_count > prev:
                self._webauthn_sign_counts[key_pair] = sign_count

    def _prune_locked(self, now: float) -> None:
        if len(self._sessions) > 4096:
            self._sessions = {k: v for k, v in self._sessions.items() if now < v.expires_at}
        if len(self._ws_tickets) > 2048:
            self._ws_tickets = {k: v for k, v in self._ws_tickets.items() if now < v.expires_at}
        if len(self._download_tickets) > 2048:
            self._download_tickets = {k: v for k, v in self._download_tickets.items() if now < v.expires_at}
        if len(self._totp_failures) > 4096:
            cutoff = now - _TOTP_LOCKOUT_WINDOW_SEC
            self._totp_failures = {k: v for k, v in self._totp_failures.items() if v and v[-1] > cutoff}
        if len(self._totp_locked_until) > 4096:
            self._totp_locked_until = {k: v for k, v in self._totp_locked_until.items() if now < v}
        if len(self._webauthn_challenges) > 1024:
            self._webauthn_challenges = {
                k: v for k, v in self._webauthn_challenges.items() if now < v.expires_at
            }


def _parse_webauthn_creds(raw_json: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(raw_json or "{}")
    except json.JSONDecodeError:
        return []
    items = parsed.get("webauthn") if isinstance(parsed, dict) else None
    if not isinstance(items, list):
        return []
    return [
        c
        for c in items
        if isinstance(c, dict) and isinstance(c.get("credential_id"), str) and isinstance(c.get("public_key"), str)
    ]


def validate_csrf_origin(request: Request, config: ServerConfig) -> None:
    """Enforce strict Origin (or Referer fallback) checking on state-changing HTTP methods."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-site request blocked")

    origin = request.headers.get("origin")
    if origin is not None:
        try:
            normalized = normalize_origin(origin)
        except ValueError:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Origin header")
        if normalized not in config.allowed_origins:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Origin not allowed")
        return

    referer = request.headers.get("referer")
    if referer:
        try:
            from urllib.parse import urlsplit

            parts = urlsplit(referer)
            ref_origin = normalize_origin(f"{parts.scheme}://{parts.netloc}")
        except ValueError:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Referer header")
        if ref_origin in config.allowed_origins:
            return
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing or untrusted Origin")


def set_session_cookie(response: Response, token: str, config: ServerConfig) -> None:
    response.set_cookie(
        key=config.session_cookie_name,
        value=token,
        max_age=config.session_ttl_sec,
        path="/",
        httponly=True,
        secure=config.secure_cookies,
        samesite="strict",
    )


def clear_session_cookie(response: Response, config: ServerConfig) -> None:
    response.delete_cookie(
        key=config.session_cookie_name,
        path="/",
        httponly=True,
        secure=config.secure_cookies,
        samesite="strict",
    )


def get_state(request: Request):
    return request.app.state.server


def require_user(request: Request) -> UserRecord:
    """Resolve authenticated active user from HttpOnly session cookie (DB-authoritative)."""
    state = get_state(request)
    token = request.cookies.get(state.config.session_cookie_name)
    user_id = state.auth_service.resolve_session_user_id(token)
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    with state.db_lock:
        user = state.users.get_user(user_id)
    if user is None or user.disabled_at is not None:
        state.auth_service.revoke_session(token)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled or unknown")
    return user


def require_owner(user: UserRecord = Depends(require_user)) -> UserRecord:
    if user.role != "owner":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Owner role required")
    return user


def require_non_viewer(user: UserRecord = Depends(require_user)) -> UserRecord:
    if user.role == "viewer":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Viewer role is read-only")
    return user


def assert_workspace_permission(state, user: UserRecord, workspace_id: str, action: str) -> None:
    with state.db_lock:
        allowed = authorize_workspace_action(state.conn, user.id, workspace_id, action)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Forbidden: {action}")


def serialize_user(user: UserRecord) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "has_totp": bool(user.totp_secret_enc),
        "has_webauthn": bool(_parse_webauthn_creds(user.auth_credentials_json)),
        "token_budget_monthly": user.token_budget_monthly,
        "usd_budget_monthly": user.usd_budget_monthly,
        "disabled_at": user.disabled_at,
        "created_at": user.created_at,
    }


# --- Auth Router ---

router = APIRouter(prefix="/api/auth", tags=["auth"])


class TOTPVerifyBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class WebAuthnBeginBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)


class WebAuthnFinishBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    assertion: dict[str, Any]


@router.post("/totp/verify")
def totp_verify(body: TOTPVerifyBody, request: Request, response: Response) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        user = state.users.get_user_by_username(body.username.strip())
    if user is None or user.disabled_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    try:
        state.auth_service.verify_totp(user, body.code.strip(), request.client.host if request.client else "")
    except HTTPException as exc:
        with state.db_lock:
            state.audit.log_event(
                category="auth",
                action="totp_login",
                decision="deny",
                actor_user_id=user.id,
                target=user.username,
                metadata={"status": exc.status_code},
            )
        raise
    # Rotate any old cookie before issuing a fresh session
    state.auth_service.revoke_session(request.cookies.get(state.config.session_cookie_name))
    token = state.auth_service.create_session(user.id)
    set_session_cookie(response, token, state.config)
    with state.db_lock:
        state.audit.log_event(
            category="auth",
            action="totp_login",
            decision="allow",
            actor_user_id=user.id,
            target=user.username,
        )
    return {"user": serialize_user(user)}


@router.post("/webauthn/begin")
def webauthn_begin(body: WebAuthnBeginBody, request: Request) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        user = state.users.get_user_by_username(body.username.strip())
    if user is None or user.disabled_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    return state.auth_service.begin_webauthn(user)


@router.post("/webauthn/finish")
def webauthn_finish(body: WebAuthnFinishBody, request: Request, response: Response) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        user = state.users.get_user_by_username(body.username.strip())
    if user is None or user.disabled_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    try:
        state.auth_service.verify_webauthn(user, body.assertion)
    except HTTPException as exc:
        with state.db_lock:
            state.audit.log_event(
                category="auth",
                action="webauthn_login",
                decision="deny",
                actor_user_id=user.id,
                target=user.username,
                metadata={"status": exc.status_code},
            )
        raise
    state.auth_service.revoke_session(request.cookies.get(state.config.session_cookie_name))
    token = state.auth_service.create_session(user.id)
    set_session_cookie(response, token, state.config)
    with state.db_lock:
        state.audit.log_event(
            category="auth",
            action="webauthn_login",
            decision="allow",
            actor_user_id=user.id,
            target=user.username,
        )
    return {"user": serialize_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response, user: UserRecord = Depends(require_user)) -> dict[str, Any]:
    state = get_state(request)
    state.auth_service.revoke_session(request.cookies.get(state.config.session_cookie_name))
    clear_session_cookie(response, state.config)
    with state.db_lock:
        state.audit.log_event(category="auth", action="logout", decision="allow", actor_user_id=user.id)
    return {"ok": True}


@router.get("/me")
def me(request: Request, user: UserRecord = Depends(require_user)) -> dict[str, Any]:
    state = get_state(request)
    return {
        "user": serialize_user(user),
        "broker_approval_origin": state.config.broker_approval_origin,
    }
