import threading
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from . import auth
from .context import Context
from .guards import SESSION_COOKIE, Guards, client_ip
from .models import AdminUser, AuditLog, SessionRow, Setting, setting

SETUP_TOTP_SECRET = "setup.totp_pending"


class SetupTotpIn(BaseModel):
    setup_token: str = Field(min_length=1, max_length=200)


class SetupCompleteIn(BaseModel):
    setup_token: str = Field(min_length=1, max_length=200)
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=auth.MIN_PASSWORD_LEN, max_length=256)
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=auth.MIN_PASSWORD_LEN, max_length=256)


class TotpPrepareIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)


class TotpConfirmIn(BaseModel):
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class UserCreateIn(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=auth.MIN_PASSWORD_LEN, max_length=256)
    role: Literal["admin", "viewer"] = "viewer"


class UserRoleIn(BaseModel):
    role: Literal["admin", "viewer"]


def open_session(ctx: Context, s, user: AdminUser, request: Request, how: str = "") -> tuple[str, dict]:
    """Legt nach erfolgreicher Anmeldung (TOTP oder Passkey) eine Sitzung an und protokolliert sie."""
    raw = auth.new_token()
    csrf = auth.new_token()
    now = ctx.clock()
    s.add(SessionRow(
        token_hash=auth.sha256_hex(raw), user_id=user.id, csrf_token=csrf,
        expires_at=now + ctx.settings.session_ttl, created_at=now,
        ip=client_ip(request), user_agent=(request.headers.get("user-agent") or "")[:200],
    ))
    ctx.audit(s, user.username, "login", f"from {client_ip(request)}{how}")
    s.commit()
    return raw, {"username": user.username, "role": user.role, "csrf_token": csrf}


def set_session_cookie(ctx: Context, response: Response, raw: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, raw, max_age=ctx.settings.session_ttl, httponly=True,
        secure=ctx.settings.secure_cookies, samesite="strict", path="/",
    )


def build_router(ctx: Context, guards: Guards) -> APIRouter:
    router = APIRouter()
    setup_lock = threading.Lock()
    current_session = guards.current_session
    require_csrf = guards.require_csrf

    def setup_complete() -> bool:
        with ctx.session_factory() as s:
            return s.scalar(select(AdminUser.id).limit(1)) is not None

    def check_setup_token(request: Request, token: str) -> None:
        key = f"setup:{client_ip(request)}"
        if ctx.setup_limiter.blocked(key):
            raise HTTPException(
                429, "Too many failed attempts",
                headers={"Retry-After": str(ctx.setup_limiter.retry_after(key))},
            )
        if setup_complete():
            raise HTTPException(409, "Setup is already complete")
        with ctx.session_factory() as s:
            token_hash = setting(s, "setup.token_hash", raw=True)
        if token_hash is None or not auth.tokens_equal(auth.sha256_hex(token), token_hash):
            ctx.setup_limiter.fail(key)
            raise HTTPException(403, "Invalid setup token")

    @router.get("/state")
    def state(request: Request):
        found = current_session(request)
        body = {"setup_complete": setup_complete(), "authenticated": found is not None}
        if found:
            user, row = found
            body.update(username=user.username, role=user.role, csrf_token=row.csrf_token)
        return body

    @router.post("/setup/totp")
    def setup_totp(body: SetupTotpIn, request: Request):
        check_setup_token(request, body.setup_token)
        secret = auth.new_totp_secret()
        ctx.secrets.set(SETUP_TOTP_SECRET, secret)
        uri = auth.totp_uri(secret, "admin")
        return {"totp_secret": secret, "otpauth_uri": uri, "qr_svg": auth.totp_qr_svg(uri)}

    @router.post("/setup/complete")
    def setup_complete_route(body: SetupCompleteIn, request: Request):
        with setup_lock:
            check_setup_token(request, body.setup_token)
            key = f"setup:{client_ip(request)}"
            secret = ctx.secrets.get(SETUP_TOTP_SECRET)
            step = auth.match_totp_step(secret, body.totp_code, ctx.clock()) if secret else None
            if step is None:
                ctx.setup_limiter.fail(key)
                raise HTTPException(400, "Invalid TOTP code or second factor not set up")
            with ctx.session_factory() as s:
                if s.scalar(select(AdminUser.id).limit(1)) is not None:
                    raise HTTPException(409, "Setup is already complete")
                user = AdminUser(
                    username=body.username,
                    password_hash=auth.hash_password(body.password),
                    role="admin",
                    totp_last_step=step,
                )
                s.add(user)
                s.flush()
                token_row = s.get(Setting, "setup.token_hash")
                if token_row is not None:
                    s.delete(token_row)
                ctx.secrets.set(f"totp.{user.id}", secret, session=s)
                ctx.secrets.delete(SETUP_TOTP_SECRET, session=s)
                ctx.audit(s, body.username, "setup.completed")
                s.commit()
            ctx.setup_limiter.reset(key)
        return {"ok": True}

    @router.post("/login")
    def login(body: LoginIn, request: Request, response: Response):
        ip_key = f"ip:{client_ip(request)}"
        # Sperre je Benutzer *und* Adresse: Sonst könnte jeder im LAN den Admin mit fünf Fehlversuchen aussperren.
        user_key = f"user:{body.username.lower()}@{client_ip(request)}"
        for limiter, key in ((ctx.login_ip_limiter, ip_key), (ctx.login_limiter, user_key)):
            if limiter.blocked(key):
                raise HTTPException(
                    429, "Too many failed attempts",
                    headers={"Retry-After": str(limiter.retry_after(key))},
                )

        with ctx.session_factory() as s:
            user = s.scalar(select(AdminUser).where(AdminUser.username == body.username))
            password_ok = auth.verify_password(user.password_hash if user else None, body.password)
            totp_secret = ctx.secrets.get(f"totp.{user.id}") if user else None
            step = auth.match_totp_step(totp_secret, body.totp_code, ctx.clock()) if totp_secret else None
            if user and password_ok and step is not None and step > user.totp_last_step:
                user.totp_last_step = step
                raw, result = open_session(ctx, s, user, request)
            else:
                ctx.audit(s, body.username[:64], "login.failed", f"from {client_ip(request)}")
                s.commit()
                result = None
        if result is None:
            ctx.login_ip_limiter.fail(ip_key)
            ctx.login_limiter.fail(user_key)
            raise HTTPException(401, "Login failed")
        ctx.login_limiter.reset(user_key)
        set_session_cookie(ctx, response, raw)
        return result

    @router.post("/logout")
    def logout(response: Response, found=Depends(require_csrf)):
        user, row = found
        with ctx.session_factory() as s:
            db_row = s.get(SessionRow, row.token_hash)
            if db_row:
                s.delete(db_row)
            ctx.audit(s, user.username, "logout")
            s.commit()
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"ok": True}

    # --- Account security: sessions, password, TOTP ---

    @router.get("/account/sessions")
    def list_sessions(all_users: bool = Query(False, alias="all"), found=Depends(guards.require_session)):
        user, current = found
        now = ctx.clock()
        with ctx.session_factory() as s:
            stmt = select(SessionRow, AdminUser.username, AdminUser.role).join(
                AdminUser, SessionRow.user_id == AdminUser.id
            ).where(SessionRow.expires_at > now)
            if not (all_users and user.role == "admin"):
                stmt = stmt.where(SessionRow.user_id == user.id)
            rows = s.execute(stmt.order_by(SessionRow.created_at.desc())).all()
            return [
                {
                    "id": r.token_hash[:12],
                    "current": r.token_hash == current.token_hash,
                    "username": uname,
                    "role": role,
                    "ip": r.ip or "",
                    "user_agent": r.user_agent or "",
                    "created_at": r.created_at or None,
                    "expires_at": r.expires_at,
                }
                for r, uname, role in rows
            ]

    @router.delete("/account/sessions/{session_prefix}")
    def revoke_session(session_prefix: str, found=Depends(require_csrf)):
        user, _current = found
        if len(session_prefix) < 8 or not all(c in "0123456789abcdef" for c in session_prefix.lower()):
            raise HTTPException(422, "Invalid session identifier")
        with ctx.session_factory() as s:
            stmt = select(SessionRow).where(SessionRow.token_hash.like(f"{session_prefix.lower()}%"))
            if user.role != "admin":
                stmt = stmt.where(SessionRow.user_id == user.id)
            matches = list(s.scalars(stmt))
            if not matches:
                raise HTTPException(404, "Session not found")
            if len(matches) > 1:
                raise HTTPException(409, "Ambiguous session identifier")
            target = matches[0]
            s.delete(target)
            ctx.audit(s, user.username, "session.revoked", f"session {target.token_hash[:12]}")
            s.commit()
        return {"ok": True}

    @router.post("/account/sessions/revoke-others")
    def revoke_other_sessions(found=Depends(require_csrf)):
        user, current = found
        with ctx.session_factory() as s:
            res = s.execute(delete(SessionRow).where(
                SessionRow.user_id == user.id, SessionRow.token_hash != current.token_hash
            ))
            ctx.audit(s, user.username, "session.revoked_others", f"{res.rowcount} session(s) ended")
            s.commit()
        return {"ok": True, "revoked": res.rowcount}

    @router.post("/account/password")
    def change_password(body: PasswordChangeIn, found=Depends(require_csrf)):
        user, current = found
        with ctx.session_factory() as s:
            db_user = s.get(AdminUser, user.id)
            if not db_user or not auth.verify_password(db_user.password_hash, body.current_password):
                ctx.audit(s, user.username, "account.password_failed", "wrong current password")
                s.commit()
                raise HTTPException(401, "Current password is wrong")
            db_user.password_hash = auth.hash_password(body.new_password)
            # Andere Sitzungen dieses Benutzers beenden
            s.execute(delete(SessionRow).where(
                SessionRow.user_id == db_user.id, SessionRow.token_hash != current.token_hash
            ))
            ctx.audit(s, user.username, "account.password_changed")
            s.commit()
        return {"ok": True}

    @router.post("/account/totp/prepare")
    def prepare_totp_rotation(body: TotpPrepareIn, found=Depends(require_csrf)):
        user, _ = found
        with ctx.session_factory() as s:
            db_user = s.get(AdminUser, user.id)
            if not db_user or not auth.verify_password(db_user.password_hash, body.current_password):
                raise HTTPException(401, "Current password is wrong")
        secret = auth.new_totp_secret()
        ctx.secrets.set(f"totp.pending.{user.id}", secret)
        uri = auth.totp_uri(secret, user.username)
        return {"totp_secret": secret, "otpauth_uri": uri, "qr_svg": auth.totp_qr_svg(uri)}

    @router.post("/account/totp/confirm")
    def confirm_totp_rotation(body: TotpConfirmIn, found=Depends(require_csrf)):
        user, _ = found
        secret = ctx.secrets.get(f"totp.pending.{user.id}")
        step = auth.match_totp_step(secret, body.totp_code, ctx.clock()) if secret else None
        if step is None:
            raise HTTPException(400, "Invalid TOTP code or rotation not started")
        with ctx.session_factory() as s:
            db_user = s.get(AdminUser, user.id)
            if db_user is None:
                raise HTTPException(404, "User not found")
            db_user.totp_last_step = step
            ctx.secrets.set(f"totp.{db_user.id}", secret, session=s)
            ctx.secrets.delete(f"totp.pending.{db_user.id}", session=s)
            ctx.audit(s, user.username, "account.totp_rotated")
            s.commit()
        return {"ok": True}

    # --- Audit log (admin only) ---

    @router.get("/audit")
    def list_audit(
        response: Response,
        actor: str | None = Query(None, max_length=64),
        action: str | None = Query(None, max_length=64),
        q: str | None = Query(None, max_length=100),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        found=Depends(guards.require_session),
    ):
        if found[0].role != "admin":
            raise HTTPException(403, "Administrators only")
        with ctx.session_factory() as s:
            stmt = select(AuditLog)
            if actor and actor.strip():
                stmt = stmt.where(AuditLog.actor == actor.strip())
            if action and action.strip():
                stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
            if q and q.strip():
                esc = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                like = f"%{esc}%"
                stmt = stmt.where(
                    AuditLog.actor.ilike(like, escape="\\")
                    | AuditLog.action.ilike(like, escape="\\")
                    | AuditLog.detail.ilike(like, escape="\\")
                )
            total = s.scalar(select(func.count()).select_from(stmt.subquery()))
            response.headers["X-Total-Count"] = str(total)
            rows = s.scalars(stmt.order_by(AuditLog.ts.desc(), AuditLog.id.desc()).limit(limit).offset(offset)).all()
            return [
                {"id": r.id, "ts": r.ts, "actor": r.actor, "action": r.action, "detail": r.detail}
                for r in rows
            ]

    # --- Users & Read-Only Viewer Role (admin only) ---

    @router.get("/users")
    def list_users(found=Depends(guards.require_session)):
        if found[0].role != "admin":
            raise HTTPException(403, "Administrators only")
        with ctx.session_factory() as s:
            users = s.scalars(select(AdminUser).order_by(AdminUser.username)).all()
            return [
                {
                    "id": u.id, "username": u.username, "role": u.role,
                    "created_at": u.created_at.isoformat() if u.created_at else None,
                    "self": u.id == found[0].id,
                }
                for u in users
            ]

    @router.post("/users")
    def create_user(body: UserCreateIn, found=Depends(guards.require_admin)):
        secret = auth.new_totp_secret()
        with ctx.session_factory() as s:
            if s.scalar(select(AdminUser.id).where(AdminUser.username == body.username)):
                raise HTTPException(409, "Username already exists")
            u = AdminUser(
                username=body.username,
                password_hash=auth.hash_password(body.password),
                role=body.role,
                totp_last_step=0,
            )
            s.add(u)
            s.flush()
            ctx.secrets.set(f"totp.{u.id}", secret, session=s)
            ctx.audit(s, found[0].username, "user.created", f"{u.username} ({u.role})")
            s.commit()
            uid = u.id
        uri = auth.totp_uri(secret, body.username)
        return {
            "id": uid, "username": body.username, "role": body.role,
            "totp_secret": secret, "otpauth_uri": uri, "qr_svg": auth.totp_qr_svg(uri),
        }

    @router.patch("/users/{user_id}")
    def update_user_role(user_id: int, body: UserRoleIn, found=Depends(guards.require_admin)):
        with ctx.session_factory() as s:
            u = s.get(AdminUser, user_id)
            if u is None:
                raise HTTPException(404, "User not found")
            if u.role == "admin" and body.role != "admin":
                admins = s.scalar(select(func.count(AdminUser.id)).where(AdminUser.role == "admin"))
                if (admins or 0) <= 1:
                    raise HTTPException(409, "Cannot demote the last administrator")
            u.role = body.role
            ctx.audit(s, found[0].username, "user.role_changed", f"{u.username} -> {body.role}")
            s.commit()
        return {"ok": True}

    @router.delete("/users/{user_id}")
    def delete_user(user_id: int, found=Depends(guards.require_admin)):
        if user_id == found[0].id:
            raise HTTPException(409, "Cannot delete your own account")
        with ctx.session_factory() as s:
            u = s.get(AdminUser, user_id)
            if u is None:
                raise HTTPException(404, "User not found")
            if u.role == "admin":
                admins = s.scalar(select(func.count(AdminUser.id)).where(AdminUser.role == "admin"))
                if (admins or 0) <= 1:
                    raise HTTPException(409, "Cannot delete the last administrator")
            uname = u.username
            ctx.secrets.delete(f"totp.{u.id}", session=s)
            ctx.secrets.delete(f"totp.pending.{u.id}", session=s)
            s.delete(u)
            ctx.audit(s, found[0].username, "user.deleted", uname)
            s.commit()
        return {"ok": True}

    return router
