from fastapi import APIRouter, Depends, HTTPException, Request, status
from jwt import PyJWTError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, oauth2_scheme
from app.core.rate_limit import get_client_ip, login_attempt_tracker
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.db.session import get_db
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.auth import (
    AuthActivityRead,
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
)
from app.schemas.user import UserRead
from app.services.audit_service import record_audit
from app.services.token_service import is_token_revoked, revoke_token_claims

router = APIRouter()


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> User:
    normalized_email = payload.email.lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.")

    user = User(
        email=normalized_email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, user.id, "user.registered", "user", user.email)
    return user


@router.post("/login", response_model=TokenPair)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenPair:
    normalized_email = payload.email.lower()
    throttle_key = f"{get_client_ip(request)}:{normalized_email}"

    wait_seconds = login_attempt_tracker.remaining_lockout(throttle_key)
    if wait_seconds > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {wait_seconds}s.",
            headers={"Retry-After": str(wait_seconds)},
        )

    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not verify_password(payload.password, user.password_hash):
        lockout = login_attempt_tracker.record_failure(throttle_key)
        if user is not None:
            record_audit(db, user.id, "user.login_failed", "auth", f"ip={get_client_ip(request)}")
        if lockout > 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many failed login attempts. Account locked for {lockout}s.",
                headers={"Retry-After": str(lockout)},
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account is disabled.")

    login_attempt_tracker.reset(throttle_key)
    record_audit(db, user.id, "user.login", "auth", f"ip={get_client_ip(request)}")
    return TokenPair(
        access_token=create_access_token(str(user.id)),
        refresh_token=create_refresh_token(str(user.id)),
    )


@router.post("/refresh", response_model=TokenPair)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)) -> TokenPair:
    try:
        claims = decode_token(payload.refresh_token)
    except PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.") from exc

    if claims.get("type") != "refresh" or is_token_revoked(db, claims.get("jti")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is invalid or revoked.")

    user = db.get(User, int(claims["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User is inactive.")

    # Rotate refresh token so stolen/replayed refresh tokens fail
    revoke_token_claims(db, claims)
    return TokenPair(
        access_token=create_access_token(str(user.id)),
        refresh_token=create_refresh_token(str(user.id)),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    payload: LogoutRequest | None = None,
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    try:
        access_claims = decode_token(token)
        revoke_token_claims(db, access_claims)
    except PyJWTError:
        pass

    if payload and payload.refresh_token:
        try:
            refresh_claims = decode_token(payload.refresh_token)
            if refresh_claims.get("type") == "refresh":
                revoke_token_claims(db, refresh_claims)
        except PyJWTError:
            pass

    record_audit(db, current_user.id, "user.logout", "auth", current_user.email)


@router.post("/change-password", response_model=TokenPair)
def change_password(
    payload: ChangePasswordRequest,
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TokenPair:
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from your current password.",
        )

    current_user.password_hash = hash_password(payload.new_password)
    db.commit()

    # Revoke the previous access token and issue a fresh token pair
    try:
        revoke_token_claims(db, decode_token(token))
    except PyJWTError:
        pass

    record_audit(db, current_user.id, "user.password_changed", "auth", current_user.email)
    return TokenPair(
        access_token=create_access_token(str(current_user.id)),
        refresh_token=create_refresh_token(str(current_user.id)),
    )


@router.get("/me", response_model=UserRead)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user


@router.get("/activity", response_model=list[AuthActivityRead])
def auth_activity(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[AuditLog]:
    statement = (
        select(AuditLog)
        .where(
            AuditLog.actor_id == current_user.id,
            AuditLog.action.in_(
                [
                    "user.registered",
                    "user.login",
                    "user.login_failed",
                    "user.logout",
                    "user.password_changed",
                    "profile.updated",
                ]
            ),
        )
        .order_by(AuditLog.created_at.desc())
        .limit(15)
    )
    return list(db.scalars(statement).all())
