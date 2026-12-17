from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.finding import Finding
from app.models.report import Report, ReportFormat
from app.models.scan import Scan, ScanStatus
from app.models.user import User, UserRole
from app.services.pdf_service import generate_pdf_report
from app.services.report_service import build_html_report, build_json_report

router = APIRouter()


def _get_authorized_scan_for_report(db: Session, scan_id: int, current_user: User) -> Scan:
    statement = (
        select(Scan)
        .options(selectinload(Scan.findings).selectinload(Finding.triage), selectinload(Scan.target))
        .where(Scan.id == scan_id)
    )
    if current_user.role != UserRole.admin.value:
        statement = statement.where(Scan.owner_id == current_user.id)
    scan = db.scalar(statement)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.status != ScanStatus.completed.value:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reports require a completed scan.")
    return scan


@router.get("/{scan_id}/pdf", response_class=Response)
def download_pdf(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_authorized_scan_for_report(db, scan_id, current_user)
    pdf_bytes = generate_pdf_report(scan)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="aegissec_report_{scan_id}.pdf"'},
    )


@router.post("/{scan_id}/{report_format}", response_model=dict[str, int | str])
def generate_report(
    scan_id: int,
    report_format: ReportFormat,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int | str]:
    scan = _get_authorized_scan_for_report(db, scan_id, current_user)
    content = build_json_report(scan) if report_format == ReportFormat.json else build_html_report(scan)
    report = Report(scan_id=scan.id, format=report_format.value, content=content)
    db.add(report)
    db.commit()
    db.refresh(report)
    return {"id": report.id, "format": report.format, "content": report.content}


@router.get("/{report_id}", response_model=dict[str, int | str])
def get_report(report_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, int | str]:
    statement = select(Report).join(Scan).where(Report.id == report_id)
    if current_user.role != UserRole.admin.value:
        statement = statement.where(Scan.owner_id == current_user.id)
    report = db.scalar(statement)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return {"id": report.id, "format": report.format, "content": report.content}
