"""Server-side session management, CSRF validation, and RBAC dependencies."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.auth.passwords import generate_token, hash_token, verify_password
from sentinel.store.db import get_db
from sentinel.store.models import ServiceToken, User, UserSession

ROLE_HIERARCHY: dict[str, int] = {
    "viewer": 10,
    "analyst": 20,
    "lead": 30,
    "admin": 40,
    "service": 25,
}

SESSION_COOKIE_NAME = "sentinel_session"
SESSION_TTL_HOURS = 12


def authenticate_user(session: Session, username: str, password: str) -> User:
    now = datetime.now(UTC)
    user = session.scalar(select(User).where(User.username == username))
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.locked_until is not None and user.locked_until > now:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Account temporarily locked")

    if not user.password_hash or not verify_password(user.password_hash, password):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = now + timedelta(minutes=5)
        session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user.failed_login_attempts = 0
    user.locked_until = None
    session.commit()
    return user


def create_user_session(db: Session, user: User) -> UserSession:
    now = datetime.now(UTC)
    sess = UserSession(
        id=generate_token(32),
        user_id=user.id,
        csrf_token=generate_token(24),
        expires_at=now + timedelta(hours=SESSION_TTL_HOURS),
    )
    db.add(sess)
    db.commit()
    return sess


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    sentinel_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    authorization: str | None = Header(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> User:
    now = datetime.now(UTC)

    # 1. Bearer service token (stateless, no CSRF needed) - single joined query
    if authorization and authorization.startswith("Bearer "):
        raw_tok = authorization[7:].strip()
        tok_hash = hash_token(raw_tok)
        tok_row = db.execute(
            select(ServiceToken, User)
            .join(User, User.id == ServiceToken.created_by)
            .where(ServiceToken.token_hash == tok_hash)
        ).first()
        if tok_row is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked service token")
        svc, user = tok_row
        if svc.revoked_at is not None or (svc.expires_at and svc.expires_at <= now):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked service token")
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive token owner")
        return user

    # 2. Cookie server-side session - single joined query
    if not sentinel_session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    sess_row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.id == sentinel_session)
    ).first()
    if sess_row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid")
    sess, user = sess_row
    if sess.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid")

    # CSRF check on mutating methods
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not x_csrf_token or not hmac.compare_digest(sess.csrf_token, x_csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive")
    return user


def require_role(min_role: str):
    def _dep(user: User = Depends(get_current_user)) -> User:
        if ROLE_HIERARCHY.get(user.role, 0) < ROLE_HIERARCHY.get(min_role, 999):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role >= {min_role}")
        return user

    return _dep
