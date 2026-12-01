"""Audit trail: one row per security decision. Used for the demo and the admin dashboard."""
from sqlalchemy.orm import Session

from models import AuditLog, User


def log(
    db: Session,
    user: User,
    tool: str,
    decision: str,
    detail: str = "",
    prompt: str | None = None,
    risk_score: float | None = None,
) -> None:
    """decision is "ALLOW" or "BLOCK". `prompt` and `risk_score` are filled by the Input Guard."""
    db.add(
        AuditLog(
            user_id=user.id,
            tool_called=tool,
            decision=decision,
            detail=detail[:500],
            prompt=prompt[:500] if prompt else None,
            risk_score=risk_score,
        )
    )
    db.commit()