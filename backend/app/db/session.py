from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import settings


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def ensure_schema_columns(target_engine: Engine) -> None:
    """Idempotently add newer Finding metadata columns on existing SQLite/Postgres databases."""
    inspector = inspect(target_engine)
    if "findings" not in inspector.get_table_names():
        return
    existing_cols = {col["name"] for col in inspector.get_columns("findings")}
    migrations = {
        "owasp": "VARCHAR(128) DEFAULT 'A05:2021 Security Misconfiguration'",
        "mitre_attack": "VARCHAR(128) DEFAULT 'T1595 Active Scanning'",
        "cwe": "VARCHAR(32) DEFAULT 'CWE-16'",
        "evidence": "TEXT",
        "remediation_priority": "VARCHAR(32) DEFAULT 'Medium'",
    }
    with target_engine.begin() as conn:
        for col_name, col_def in migrations.items():
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

