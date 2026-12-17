from pydantic import BaseModel


class TrendPoint(BaseModel):
    date: str
    risk_score: int
    label: str = ""
    target: str = ""
    scan_id: int | None = None


class DashboardStats(BaseModel):
    total_scans: int
    running_scans: int
    completed_scans: int
    failed_scans: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    info_findings: int = 0
    average_risk_score: int = 0
    historical_trend: list[TrendPoint] = []
