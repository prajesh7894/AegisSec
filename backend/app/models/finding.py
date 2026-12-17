from datetime import UTC, datetime
from enum import Enum

from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(32), index=True)
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    description: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    
    # Enterprise Metadata Fields
    owasp: Mapped[str | None] = mapped_column(String(100), nullable=True)
    mitre_attack: Mapped[str | None] = mapped_column(String(100), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(50), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_priority: Mapped[str | None] = mapped_column(String(50), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))

    scan = relationship("Scan", back_populates="findings")
    triage = relationship("FindingTriage", back_populates="finding", uselist=False, cascade="all, delete-orphan")

    @property
    def triage_status(self) -> str:
        return self.triage.status if self.triage else "open"

    @property
    def triage_note(self) -> str | None:
        return self.triage.note if self.triage else None

