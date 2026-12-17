from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.user import UserRead
from app.services.audit_service import record_audit

router = APIRouter()


class AdminUserUpdate(BaseModel):
    role: Literal["admin", "user"] | None = None
    is_active: bool | None = None


@router.get("", response_model=list[UserRead])
def list_users(_: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.created_at.desc())).all())


@router.patch("/{user_id}", response_model=UserRead)
def update_user_status(
    user_id: int,
    payload: AdminUserUpdate,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> User:
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target_user.id == admin_user.id:
        if payload.is_active is False:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot disable your own account.")
        if payload.role is not None and payload.role != admin_user.role:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot change your own role.")

    changes: list[str] = []
    if payload.role is not None and payload.role != target_user.role:
        target_user.role = payload.role
        changes.append(f"role={payload.role}")
    if payload.is_active is not None and payload.is_active != target_user.is_active:
        target_user.is_active = payload.is_active
        changes.append(f"is_active={payload.is_active}")

    if changes:
        db.commit()
        db.refresh(target_user)
        record_audit(db, admin_user.id, "user.updated", "user", f"{target_user.email} ({', '.join(changes)})")

    return target_user
