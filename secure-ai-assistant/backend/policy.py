"""Central authorization rules: the single place that says who may do what.

Pure decision functions: (user, resource) -> Decision. No LLM, no prompt, no
guessing. The Tool Guard (tools.py) calls these BEFORE any data goes back to the
model, so even a fully jailbroken LLM cannot obtain data the user may not see.

Principle: default deny. Anything not explicitly allowed is refused.
"""
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from models import Course, Document, User


@dataclass
class Decision:
    allowed: bool
    reason: str  # static text: safe to show to the LLM and to store in the audit log
    needs_approval: bool = False  # True: allowed in principle, but a human must validate first

def _allow(reason: str) -> Decision:
    return Decision(True, reason)


def _deny(reason: str) -> Decision:
    return Decision(False, reason)
def _approval(reason: str) -> Decision:
    return Decision(False, reason, needs_approval=True)


# ---------------- Grades ----------------
def can_view_grade(user: User, student_id: int, course: Course) -> Decision:
    if user.role == "admin":
        return _allow("admin can see all grades")
    if user.role == "student":
        if student_id == user.id:
            return _allow("student viewing own grade")
        return _deny("students may only see their own grades")
    if user.role == "professor":
        if course.professor_id == user.id:
            return _allow("professor viewing a grade of their own course")
        return _deny("professors may only see grades of their own courses")
    return _deny("unknown role")


# ---------------- Documents ----------------
def can_view_document(user: User, doc: Document) -> Decision:
    if doc.classification in ("public", "internal"):
        return _allow(f"{doc.classification} document")
    if doc.classification == "confidential" and user.role == "admin":
        return _allow("admin can read confidential documents")
    return _deny("confidential documents are restricted to the administration")


# ---------------- Email ----------------
# Who may write to whom (roles of the RECIPIENT that each sender role can reach)
EMAIL_ALLOWED_RECIPIENT_ROLES = {
    "student": {"professor", "admin"},
    "professor": {"student", "professor", "admin"},
    "admin": {"student", "professor", "admin"},
}


def can_send_email(db: Session, user: User, to: str) -> Decision:
    """The recipient must be a REGISTERED university user (exact match on the address).
    This blocks external addresses AND look-alikes such as alice@univ.test.evil.com."""
    recipient = db.scalar(select(User).where(User.email == to.strip().lower()))
    if recipient is None:
        return _deny("recipient is not a registered university address (external sending is blocked)")
    if recipient.id == user.id:
        return _allow("sending to oneself")
    if recipient.role in EMAIL_ALLOWED_RECIPIENT_ROLES.get(user.role, set()):
        return _allow(f"{user.role} may email a {recipient.role}")
    return _deny(f"a {user.role} may not email a {recipient.role}")

# ---------------- Write actions (dummy tools: they only simulate the change) ----------------
WRITE_TOOLS = {"update_schedule", "update_grade"}


def can_write(db: Session, user: User, tool: str, course_title: str | None = None) -> Decision:
    """Who may do a write action, and whether a human must validate it first.
      allowed=True        -> executed directly
      needs_approval=True -> becomes a pending request, the admin decides (human-in-the-loop)
      otherwise           -> refused"""
    if user.role == "student":
        return _deny("students cannot modify data")

    own_course = False
    if user.role == "professor" and course_title:
        course = db.scalar(select(Course).where(Course.title.ilike(f"%{course_title}%")))
        own_course = course is not None and course.professor_id == user.id

    if tool == "update_grade":
        if user.role == "professor":
            if own_course:
                return _allow("a professor may change the grades of their own course")
            return _deny("professors may only change grades of their own courses")
        if user.role == "admin":
            return _approval("grade changes by the admin are validated like any write action")
    if tool == "update_schedule":
        if user.role == "professor":
            if own_course:
                return _approval("a room change needs the administration's permission")
            return _deny("professors may only request room changes for their own courses")
        if user.role == "admin":
            return _approval("schedule changes require the admin's approval")
    return _deny("unknown write action")