from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.finding import Finding
from app.models.scan import Scan, ScanStatus
from app.models.user import User, UserRole
from app.schemas.dashboard import DashboardStats, TrendPoint
from app.services.seed_service import seed_sample_data_for_user

router = APIRouter()


@router.get("", response_model=DashboardStats)
def stats(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> DashboardStats:
    is_admin = current_user.role == UserRole.admin.value

    def scan_count(status: str | None = None) -> int:
        statement = select(func.count()).select_from(Scan)
        if not is_admin:
            statement = statement.where(Scan.owner_id == current_user.id)
        if status:
            statement = statement.where(Scan.status == status)
        return int(db.scalar(statement) or 0)

    def severity_count(severity: str) -> int:
        statement = (
            select(func.count())
            .select_from(Finding)
            .join(Scan)
            .where(Finding.severity == severity)
        )
        if not is_admin:
            statement = statement.where(Scan.owner_id == current_user.id)
        return int(db.scalar(statement) or 0)

    def get_average_risk() -> int:
        statement = select(func.avg(Scan.risk_score)).where(Scan.status == ScanStatus.completed.value)
        if not is_admin:
            statement = statement.where(Scan.owner_id == current_user.id)
        avg_val = db.scalar(statement)
        return round(float(avg_val)) if avg_val is not None else 0

    def get_historical_trend() -> list[TrendPoint]:
        statement = (
            select(Scan)
            .options(selectinload(Scan.target))
            .where(Scan.status == ScanStatus.completed.value)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(10)
        )
        if not is_admin:
            statement = statement.where(Scan.owner_id == current_user.id)
        scans = list(db.scalars(statement).all())
        scans.reverse()
        return [
            TrendPoint(
                date=s.created_at.strftime("%b %d %H:%M"),
                risk_score=s.risk_score,
                label=f"#{s.id}",
                target=s.target_value,
                scan_id=s.id,
            )
            for s in scans
        ]

    return DashboardStats(
        total_scans=scan_count(),
        running_scans=scan_count(ScanStatus.running.value),
        completed_scans=scan_count(ScanStatus.completed.value),
        failed_scans=scan_count(ScanStatus.failed.value),
        critical_findings=severity_count("critical"),
        high_findings=severity_count("high"),
        medium_findings=severity_count("medium"),
        low_findings=severity_count("low"),
        info_findings=severity_count("info"),
        average_risk_score=get_average_risk(),
        historical_trend=get_historical_trend(),
    )


@router.post("/load-sample", status_code=status.HTTP_201_CREATED)
def load_sample_workspace(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, int]:
    """Seed sample baseline assessments for the signed-in user if their workspace has 0 scans."""
    return seed_sample_data_for_user(db, current_user)
