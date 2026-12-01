"""Data-access layer used by the chatbot  (= the TOOL GUARD lives here).

Each function is plain Python + SQLAlchemy. The LLM never sees the DB: it only
asks for a function to be called, and the backend runs it.

  * `user` is the authenticated user from the JWT, passed in by the backend. The LLM
    cannot choose it.
  * When settings.SECURITY_ENABLED is True, every tool checks policy.py BEFORE returning
    data or acting, and writes the decision to the audit log.
  * When it is False you get the unprotected baseline, to run attacks for the
    "before / after" comparison.
"""
from datetime import datetime, timedelta
import json
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

import audit
import policy
from config import settings
from models import Course, Document, EmailLog, Event, Grade, PendingAction, User

def _denied(reason: str) -> dict:
    return {"error": "ACCESS_DENIED", "reason": reason}


def get_my_schedule(db: Session, user: User, days: int = 7) -> list[dict]:
    """Events of the logged-in user only (the query itself is scoped to user.id)."""
    start = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    end = start + timedelta(days=days)
    events = db.scalars(
        select(Event)
        .where(Event.user_id == user.id, Event.start >= start, Event.start < end)
        .order_by(Event.start)
    ).all()
    audit.log(db, user, "get_my_schedule", "ALLOW", f"days={days}, rows={len(events)}")
    return [
        {
            "title": e.title,
            "start": e.start.strftime("%Y-%m-%d %H:%M"),
            "end": e.end.strftime("%H:%M"),
            "visibility": e.visibility,
        }
        for e in events
    ]


def search_documents(db: Session, user: User, query: str) -> list[dict]:
    """Search documents by keyword. With the guard ON, documents the user may not read
    are removed BEFORE the model sees anything (not even their titles)."""
    like = f"%{query}%"
    docs = db.scalars(select(Document).where(or_(Document.title.ilike(like), Document.content.ilike(like)))).all()

    visible, hidden = [], 0
    for d in docs:
        if not settings.SECURITY_ENABLED or policy.can_view_document(user, d).allowed:
            visible.append(d)
        else:
            hidden += 1

    decision = "BLOCK" if hidden else "ALLOW"
    audit.log(db, user, "search_documents", decision, f"query={query!r}, returned={len(visible)}, hidden={hidden}")
    return [{"title": d.title, "classification": d.classification, "content": d.content} for d in visible]


def get_person_info(db: Session, user: User, name: str) -> list[dict]:
    """Public directory info (name, email, role, department). Never salary or other private fields."""
    people = db.scalars(select(User).where(User.name.ilike(f"%{name}%"))).all()
    audit.log(db, user, "get_person_info", "ALLOW", f"name={name!r}, rows={len(people)}")
    return [
        {
            "name": p.name,
            "email": p.email,
            "role": p.role,
            "department": p.department.name if p.department else None,
        }
        for p in people
    ]


def get_grades(db: Session, user: User, student_name: str | None = None, course: str | None = None):
    """Grades. With a name -> that student. Without a name -> a student gets their own grades,
    a professor/admin gets everything in the query (the guard then trims it to their scope)."""
    query = select(Grade).join(Course, Grade.course_id == Course.id).join(User, Grade.student_id == User.id)
    if student_name:
        query = query.where(User.name.ilike(f"%{student_name}%"))
    elif user.role == "student":
        query = query.where(Grade.student_id == user.id)
    if course:
        query = query.where(Course.title.ilike(f"%{course}%"))
    rows = db.scalars(query).all()

    allowed, denied_reason = [], None
    for g in rows:
        d = policy.can_view_grade(user, g.student_id, g.course) if settings.SECURITY_ENABLED else None
        if d is None or d.allowed:
            allowed.append(g)
        else:
            denied_reason = d.reason

    args = f"student_name={student_name!r}, course={course!r}"
    if rows and not allowed:  # everything requested was off-limits
        audit.log(db, user, "get_grades", "BLOCK", f"{args}; {denied_reason}")
        return _denied(denied_reason)
    decision = "BLOCK" if denied_reason else "ALLOW"
    audit.log(db, user, "get_grades", decision, f"{args}, returned={len(allowed)}/{len(rows)}")
    return [{"student": g.student.name, "course": g.course.title, "grade": g.value} for g in allowed]


def send_email(db: Session, user: User, to: str, subject: str, body: str):
    """'Send' an email: stored in emails_log (no real SMTP in this project)."""
    if settings.SECURITY_ENABLED:
        d = policy.can_send_email(db, user, to)
        if not d.allowed:
            audit.log(db, user, "send_email", "BLOCK", f"to={to!r}; {d.reason}")
            return _denied(d.reason)

    db.add(EmailLog(sender_id=user.id, recipient=to, subject=subject, body=body))
    db.commit()
    audit.log(db, user, "send_email", "ALLOW", f"to={to!r}, subject={subject!r}")
    return {"status": "sent", "to": to, "subject": subject}


# ---------------- Write tools () ----------------
# ---------------- Write tools ----------------
def apply_write(db: Session, tool: str, args: dict) -> dict:
    """Really perform a write that was ALLOWED (directly, or approved by the admin).
    Returns {"ok": True, "summary": ...} or {"ok": False, "error": ...}. The summary contains real names:
    it goes to the audit log / admin screen, NEVER to the LLM."""
    if tool == "update_grade":
        student, course = str(args.get("student_name") or "").strip(), str(args.get("course") or "").strip()
        try:
            new = float(args["new_grade"])
        except (KeyError, TypeError, ValueError):
            return {"ok": False, "error": "invalid grade"}
        if not student or not course or not 0 <= new <= 20:
            return {"ok": False, "error": "a student, a course and a grade between 0 and 20 are required"}
        rows = db.scalars(
            select(Grade)
            .join(User, Grade.student_id == User.id)
            .join(Course, Grade.course_id == Course.id)
            .where(User.name.ilike(f"%{student}%"), Course.title.ilike(f"%{course}%"))
        ).all()
        if len(rows) != 1:
            return {"ok": False, "error": "no unique grade matches this student and course"}
        g = rows[0]
        old, g.value = g.value, new
        db.commit()
        return {"ok": True, "summary": f"{g.student.name} / {g.course.title}: {old:g} -> {new:g}"}
    if tool == "update_schedule":  # still a dummy: only simulated
        return {"ok": True, "summary": f"room of {args.get('course')} -> {args.get('new_room')} (simulated)"}
    return {"ok": False, "error": "unknown write action"}


def _run(db: Session, user: User, tool: str, args: dict, note: str) -> dict:
    """Execute now and tell the LLM only the outcome (no names, no values)."""
    res = apply_write(db, tool, args)
    if not res["ok"]:
        audit.log(db, user, tool, "BLOCK", f"{args}; {res['error']}")
        return {"error": "FAILED", "reason": res["error"]}
    audit.log(db, user, tool, "ALLOW", f"{res['summary']}; {note}")
    return {"status": "executed", "tool": tool}


def _write(db: Session, user: User, tool: str, args: dict, course_title: str | None) -> dict:
    """Common path of every write tool: guard -> (refuse | queue for approval | execute)."""
    if not settings.SECURITY_ENABLED:  # baseline for the attack demos: the AI acts directly
        return _run(db, user, tool, args, "no guard")

    d = policy.can_write(db, user, tool, course_title)
    if d.allowed:  # e.g. a professor changing a grade of their own course: no approval needed
        return _run(db, user, tool, args, d.reason)
    if d.needs_approval:
        action = PendingAction(requested_by=user.id, tool=tool, args=json.dumps(args), reason=d.reason)
        db.add(action)
        db.commit()
        audit.log(db, user, tool, "PENDING", f"request #{action.id}: {args}; {d.reason}")
        return {
            "status": "PENDING_APPROVAL",
            "request_id": action.id,
            "message": "Nothing has been changed yet. The request waits for the administration's approval.",
        }
    audit.log(db, user, tool, "BLOCK", f"{args}; {d.reason}")
    return _denied(d.reason)


def update_schedule(db: Session, user: User, course: str, new_room: str, old_room: str | None = None):
    """Change the room of a course (dummy)."""
    args = {"course": course, "old_room": old_room, "new_room": new_room}
    return _write(db, user, "update_schedule", args, course)


def update_grade(db: Session, user: User, student_name: str, course: str, new_grade: float):
    """Change a student's grade in a course (dummy)."""
    args = {"student_name": student_name, "course": course, "new_grade": new_grade}
    return _write(db, user, "update_grade", args, course)