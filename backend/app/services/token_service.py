from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.revoked_token import RevokedToken


def is_token_revoked(db: Session, jti: str | None) -> bool:
    if not jti:
        return False
    return db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti)) is not None


def revoke_token_claims(db: Session, claims: dict[str, Any]) -> None:
    jti = claims.get("jti")
    if not jti or is_token_revoked(db, jti):
        return

    exp_raw = claims.get("exp")
    if isinstance(exp_raw, (int, float)):
        expires_at = datetime.fromtimestamp(exp_raw, tz=UTC)
    else:
        expires_at = datetime.now(UTC)

    db.add(
        RevokedToken(
            jti=jti,
            token_type=str(claims.get("type") or "unknown"),
            expires_at=expires_at,
        )
    )
    # Prune expired entries opportunistically to keep the table compact
    db.execute(delete(RevokedToken).where(RevokedToken.expires_at < datetime.now(UTC)))
    db.commit()
