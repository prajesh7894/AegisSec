from datetime import datetime
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User, UserRole
from app.services.audit_service import record_audit
from app.services.target_validation import TargetValidationError, classify_target

router = APIRouter()


class TargetCreate(BaseModel):
    value: str


class TargetRead(BaseModel):
    id: int
    value: str
    target_type: str
    created_at: datetime
    scan_count: int = 0
    latest_scan_id: int | None = None
    latest_risk_score: int | None = None
    latest_scan_status: str | None = None
    model_config = ConfigDict(from_attributes=True)


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cleaned = payload.value.strip()
    try:
        target_type = classify_target(cleaned)
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    existing = db.scalar(
        select(Target).where(Target.owner_id == current_user.id, Target.value == cleaned)
    )
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="This target asset is already registered.")

    target = Target(owner_id=current_user.id, value=cleaned, target_type=target_type)
    db.add(target)
    db.commit()
    db.refresh(target)
    record_audit(db, current_user.id, "target.created", "target", cleaned)
    return TargetRead(
        id=target.id,
        value=target.value,
        target_type=target.target_type,
        created_at=target.created_at,
    )


@router.get("", response_model=List[TargetRead])
def list_targets(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.role == UserRole.admin.value:
        statement = select(Target).order_by(Target.created_at.desc())
        scan_stmt = select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc())
    else:
        statement = select(Target).where(Target.owner_id == current_user.id).order_by(Target.created_at.desc())
        scan_stmt = (
            select(Scan)
            .where(Scan.owner_id == current_user.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        )

    targets = list(db.scalars(statement).all())
    scans = list(db.scalars(scan_stmt).all())

    counts: dict[int, int] = {}
    latest: dict[int, Scan] = {}
    for scan in scans:
        counts[scan.target_id] = counts.get(scan.target_id, 0) + 1
        if scan.target_id not in latest:
            latest[scan.target_id] = scan

    return [
        TargetRead(
            id=t.id,
            value=t.value,
            target_type=t.target_type,
            created_at=t.created_at,
            scan_count=counts.get(t.id, 0),
            latest_scan_id=latest[t.id].id if t.id in latest else None,
            latest_risk_score=latest[t.id].risk_score if t.id in latest and latest[t.id].status == "completed" else None,
            latest_scan_status=latest[t.id].status if t.id in latest else None,
        )
        for t in targets
    ]


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    statement = select(Target).where(Target.id == target_id)
    if current_user.role != UserRole.admin.value:
        statement = statement.where(Target.owner_id == current_user.id)

    target = db.scalar(statement)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    linked_scans = int(db.scalar(select(func.count()).select_from(Scan).where(Scan.target_id == target.id)) or 0)
    if linked_scans > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot delete asset with {linked_scans} linked scan report(s). Delete those scans first.",
        )

    value = target.value
    db.delete(target)
    db.commit()
    record_audit(db, current_user.id, "target.deleted", "target", value)
