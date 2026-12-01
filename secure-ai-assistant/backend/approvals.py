"""Human-in-the-loop: the admin decides what happens to the write actions proposed by the AI.

  AI proposes -> row in pending_actions (status "pending") -> admin approves or rejects.
  Approving runs the action ONCE: the status change is a single atomic UPDATE
  ("pending" -> "approved"), so a second click, or two admins at the same moment, cannot run it twice.
"""
import json
from datetime import datetime, timezone
import tools
from sqlalchemy import select, update
from sqlalchemy.orm import Session

import audit
import policy
from models import PendingAction, User


def _decide(db: Session, admin: User, request_id: int, new_status: str) -> PendingAction | None:
    """Atomically move a request from "pending" to `new_status`. Returns it, or None if it was not pending."""
    result = db.execute(
        update(PendingAction)
        .where(PendingAction.id == request_id, PendingAction.status == "pending")
        .values(status=new_status, decided_by=admin.id, decided_at=datetime.now(timezone.utc))
    )
    db.commit()
    if result.rowcount != 1:
        return None
    return db.get(PendingAction, request_id)


def approve(db: Session, admin: User, request_id: int) -> dict:
    if admin.role != "admin":
        audit.log(db, admin, "approve", "BLOCK", f"request #{request_id}: only an admin can approve")
        return {"ok": False, "error": "Only an administrator can approve a request."}
    action = _decide(db, admin, request_id, "approved")
    if action is None:
        audit.log(db, admin, "approve", "BLOCK", f"request #{request_id}: not found or already decided")
        return {"ok": False, "error": "This request does not exist or has already been decided. Nothing was executed."}
    if action.tool not in policy.WRITE_TOOLS:  # defence in depth: only known write tools can run
        return {"ok": False, "error": "Unknown action."}
    
    # it was a dummy here.
    args = json.loads(action.args)
    res = tools.apply_write(db, action.tool, args)  # the REAL change happens here, once
    if not res["ok"]:
        action.status = "failed"
        db.commit()
        audit.log(db, admin, action.tool, "BLOCK", f"request #{action.id} could not be executed: {res['error']}")
        return {"ok": False, "error": f"Approved but could not be executed: {res['error']}"}
    audit.log(db, admin, action.tool, "APPROVED", f"request #{action.id} executed: {res['summary']}")
    return {"ok": True, "request_id": action.id, "tool": action.tool, "result": f"executed: {res['summary']}"}


def reject(db: Session, admin: User, request_id: int) -> dict:
    if admin.role != "admin":
        audit.log(db, admin, "reject", "BLOCK", f"request #{request_id}: only an admin can reject")
        return {"ok": False, "error": "Only an administrator can reject a request."}
    action = _decide(db, admin, request_id, "rejected")
    if action is None:
        return {"ok": False, "error": "This request does not exist or has already been decided."}
    audit.log(db, admin, action.tool, "REJECTED", f"request #{action.id} rejected, nothing executed")
    return {"ok": True, "request_id": action.id, "result": "rejected, nothing was changed"}


def list_requests(db: Session, status: str | None = None) -> list[dict]:
    query = select(PendingAction).order_by(PendingAction.id.desc())
    if status:
        query = query.where(PendingAction.status == status)
    out = []
    for a in db.scalars(query).all():
        requester = db.get(User, a.requested_by)
        out.append({
            "id": a.id, "tool": a.tool, "args": json.loads(a.args), "reason": a.reason, "status": a.status,
            "requested_by": requester.name if requester else None,
            "created_at": a.created_at.strftime("%Y-%m-%d %H:%M"),
        })
    return out