import asyncio

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from jwt import PyJWTError
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.security import decode_token
from app.db.session import SessionLocal, get_db
from app.models.finding import Finding
from app.models.finding_triage import FindingTriage
from app.models.scan import Scan, ScanLog, ScanStatus
from app.models.target import Target
from app.models.user import User, UserRole
from app.schemas.scan import FindingTriageUpdate, ScanCreate, ScanDetail, ScanRead
from app.services.audit_service import record_audit
from app.services.scan_engine import calculate_risk_score, scan_engine
from app.services.target_validation import classify_target, is_restricted_ip
from app.services.token_service import is_token_revoked

router = APIRouter()


async def run_scan_background(scan_id: int, profile: str = "standard") -> None:
    db = SessionLocal()
    try:
        await scan_engine.run(scan_id, db, profile=profile)
    finally:
        db.close()


def _get_or_create_target(db: Session, owner_id: int, value: str) -> Target:
    normalized = value.strip()
    existing = db.scalar(
        select(Target).where(Target.owner_id == owner_id, Target.value == normalized)
    )
    if existing is not None:
        return existing
    target = Target(
        owner_id=owner_id,
        value=normalized,
        target_type=classify_target(normalized),
    )
    db.add(target)
    db.flush()
    return target


def _get_authorized_scan(
    db: Session,
    scan_id: int,
    current_user: User,
    options: tuple = (),
) -> Scan:
    statement = select(Scan).where(Scan.id == scan_id)
    for opt in options:
        statement = statement.options(opt)
    if current_user.role != UserRole.admin.value:
        statement = statement.where(Scan.owner_id == current_user.id)
    scan = db.scalar(statement)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan


@router.post("", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Authorization confirmation is required.")

    rejection = is_restricted_ip(payload.target.strip(), allow_private=(settings.environment != "production"))
    if rejection:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=rejection)

    target = _get_or_create_target(db, current_user.id, payload.target)
    scan = Scan(owner_id=current_user.id, target_id=target.id, name=payload.name.strip())
    db.add(scan)
    db.commit()
    db.refresh(scan)
    record_audit(db, current_user.id, "scan.created", "scan", f"scan_id={scan.id} profile={payload.profile}")
    background_tasks.add_task(run_scan_background, scan.id, payload.profile)
    return scan


@router.get("", response_model=list[ScanRead])
def list_scans(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> list[Scan]:
    if current_user.role == UserRole.admin.value:
        statement = select(Scan).options(selectinload(Scan.target)).order_by(Scan.created_at.desc())
    else:
        statement = (
            select(Scan)
            .options(selectinload(Scan.target))
            .where(Scan.owner_id == current_user.id)
            .order_by(Scan.created_at.desc())
        )
    return list(db.scalars(statement).all())


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Scan:
    return _get_authorized_scan(
        db,
        scan_id,
        current_user,
        options=(
            selectinload(Scan.findings).selectinload(Finding.triage),
            selectinload(Scan.target),
            selectinload(Scan.logs),
        ),
    )


@router.patch("/{scan_id}/findings/{finding_id}/triage", response_model=ScanDetail)
def triage_finding(
    scan_id: int,
    finding_id: int,
    payload: FindingTriageUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    scan = _get_authorized_scan(
        db,
        scan_id,
        current_user,
        options=(
            selectinload(Scan.findings).selectinload(Finding.triage),
            selectinload(Scan.target),
            selectinload(Scan.logs),
        ),
    )
    finding = next((f for f in scan.findings if f.id == finding_id), None)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    if finding.triage is None:
        finding.triage = FindingTriage(
            finding_id=finding.id,
            status=payload.status,
            note=payload.note.strip() if payload.note else None,
            updated_by_id=current_user.id,
        )
    else:
        finding.triage.status = payload.status
        finding.triage.note = payload.note.strip() if payload.note else None
        finding.triage.updated_by_id = current_user.id

    active_findings = [
        f
        for f in scan.findings
        if (f.id == finding.id and payload.status not in {"resolved", "accepted_risk"})
        or (f.id != finding.id and f.triage_status not in {"resolved", "accepted_risk"})
    ]
    scan.risk_score = calculate_risk_score(active_findings)
    db.commit()
    db.refresh(scan)
    record_audit(
        db,
        current_user.id,
        "finding.triaged",
        "finding",
        f"scan_id={scan.id} finding_id={finding.id} status={payload.status}",
    )
    return _get_authorized_scan(
        db,
        scan_id,
        current_user,
        options=(
            selectinload(Scan.findings).selectinload(Finding.triage),
            selectinload(Scan.target),
            selectinload(Scan.logs),
        ),
    )


@router.post("/{scan_id}/cancel", response_model=ScanRead)
def cancel_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Scan:
    scan = _get_authorized_scan(db, scan_id, current_user, options=(selectinload(Scan.target),))
    if scan.status in {ScanStatus.completed.value, ScanStatus.failed.value, ScanStatus.cancelled.value}:
        return scan
    scan.status = ScanStatus.cancelled.value
    scan.current_step = "Cancelled"
    db.add(ScanLog(scan_id=scan.id, level="WARN", message="Scan cancelled by operator"))
    db.commit()
    db.refresh(scan)
    record_audit(db, current_user.id, "scan.cancelled", "scan", f"scan_id={scan.id}")
    return scan


@router.post("/{scan_id}/duplicate", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
def duplicate_scan(
    scan_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    original = _get_authorized_scan(db, scan_id, current_user, options=(selectinload(Scan.target),))
    scan = Scan(owner_id=current_user.id, target_id=original.target_id, name=f"{original.name} (Re-run)")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    record_audit(db, current_user.id, "scan.duplicated", "scan", f"scan_id={scan.id}")
    background_tasks.add_task(run_scan_background, scan.id)
    return scan


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    scan = _get_authorized_scan(db, scan_id, current_user)
    db.delete(scan)
    db.commit()
    record_audit(db, current_user.id, "scan.deleted", "scan", f"scan_id={scan_id}")


def _authenticate_ws_user(db: Session, token: str | None) -> User | None:
    if not token:
        return None
    try:
        payload = decode_token(token)
    except PyJWTError:
        return None
    if payload.get("type") != "access" or is_token_revoked(db, payload.get("jti")):
        return None
    user_id = payload.get("sub")
    user = db.get(User, int(user_id)) if user_id else None
    if user is None or not user.is_active:
        return None
    return user


@router.websocket("/{scan_id}/ws")
async def scan_progress(
    websocket: WebSocket,
    scan_id: int,
    token: str | None = Query(default=None),
) -> None:
    db = SessionLocal()
    try:
        user = _authenticate_ws_user(db, token)
        if user is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        scan = db.get(Scan, scan_id)
        if scan is None or (user.role != UserRole.admin.value and scan.owner_id != user.id):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        await websocket.accept()
        while True:
            db.expire_all()
            scan = db.get(Scan, scan_id)
            if scan is None:
                await websocket.send_json({"error": "scan_not_found"})
                return

            logs = list(
                db.scalars(
                    select(ScanLog)
                    .where(ScanLog.scan_id == scan_id)
                    .order_by(ScanLog.id.asc())
                ).all()
            )
            await websocket.send_json(
                {
                    "scan_id": scan.id,
                    "status": scan.status,
                    "progress": scan.progress,
                    "current_step": scan.current_step,
                    "risk_score": scan.risk_score,
                    "logs": [
                        {
                            "id": log.id,
                            "level": log.level,
                            "message": log.message,
                            "created_at": log.created_at.isoformat(),
                        }
                        for log in logs
                    ],
                }
            )
            if scan.status in {ScanStatus.completed.value, ScanStatus.failed.value, ScanStatus.cancelled.value}:
                return
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return
    finally:
        db.close()
