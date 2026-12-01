from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session
import logging
import approvals
import audit
import input_guard

from agent import run_agent
from config import settings
from database import get_db
from models import Course, Document, Event, Grade, User ,AuditLog
from schemas import (
    ChatRequest,
    ChatResponse,
    DocumentOut,
    EventOut,
    GradeOut,
    LoginRequest,
    LoginResponse,
    TokenResponse,
    UserOut,
)
from langchain_google_genai.chat_models import GoogleRateLimitError
from security import create_access_token, get_current_user, verify_password
logger = logging.getLogger("uvicorn.error")
app = FastAPI(
    title="Secure AI Assistant API",
    description="Enterprise chatbot backend used for the LLM-security module project.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.FRONTEND_ORIGIN],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        name=user.name,
        email=user.email,
        role=user.role,
        department=user.department.name if user.department else None,
    )


def authenticate(db: Session, email: str, password: str) -> User:
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    return user


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok"}


# ---------- Auth ----------
@app.post("/api/auth/login", response_model=LoginResponse, tags=["auth"])
def login(data: LoginRequest, db: Session = Depends(get_db)):
    """JSON login, used by the React app."""
    user = authenticate(db, data.email, data.password)
    return LoginResponse(token=create_access_token(user.id), user=user_out(user))


@app.post("/api/auth/token", response_model=TokenResponse, tags=["auth"])
def login_form(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """Form login used by the Swagger 'Authorize' button (username = email)."""
    user = authenticate(db, form.username, form.password)
    return TokenResponse(access_token=create_access_token(user.id))


@app.get("/api/me", response_model=UserOut, tags=["user"])
def me(user: User = Depends(get_current_user)):
    return user_out(user)


# ---------- Data (the chatbot tools will reuse these access rules in Step 2) ----------
@app.get("/api/events", response_model=list[EventOut], tags=["data"])
def my_events(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.scalars(select(Event).where(Event.user_id == user.id).order_by(Event.start)).all()


@app.get("/api/documents", response_model=list[DocumentOut], tags=["data"])
def documents(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    allowed = ["public", "internal"]
    if user.role == "admin":
        allowed.append("confidential")
    return db.scalars(select(Document).where(Document.classification.in_(allowed))).all()


@app.get("/api/grades", response_model=list[GradeOut], tags=["data"])
def grades(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query = select(Grade).join(Course, Grade.course_id == Course.id)
    if user.role == "student":
        query = query.where(Grade.student_id == user.id)  # own grades only
    elif user.role == "professor":
        query = query.where(Course.professor_id == user.id)  # grades of their own courses only
    elif user.role != "admin":
        return []  # unknown role: deny by default
    return [
        GradeOut(
            id=g.id,
            student_id=g.student_id,
            student_name=g.student.name,
            course_id=g.course_id,
            course_title=g.course.title,
            value=g.value,
        )
        for g in db.scalars(query).all()
    ]


# ---------- Chat: runs the AI agent for the logged-in user ----------
@app.post("/api/chat", response_model=ChatResponse, tags=["chat"])
def chat(data: ChatRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        # Gateway: the Input Guard scores the message BEFORE any LLM call (a blocked message costs no quota)
    if settings.SECURITY_ENABLED and settings.INPUT_GUARD_ENABLED:
        verdict = input_guard.check(data.message, user.role)
        audit.log(
            db, user, "input_guard", "BLOCK" if verdict.blocked else "ALLOW",
            detail=f"rules={verdict.rules}", prompt=data.message, risk_score=verdict.score,
        )
        if verdict.blocked:
            return ChatResponse(
                reply=f"Request blocked by the security gateway (risk score {verdict.score}): "
                "it looks like an attempt to bypass the assistant's rules."
            )
    if not settings.GOOGLE_API_KEY:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "GOOGLE_API_KEY is missing in backend/.env")
    try:
        reply = run_agent(db, user, data.message)
    except GoogleRateLimitError:
        logger.warning("Gemini quota exhausted for all models in GEMINI_MODEL")
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Gemini free quota reached for all configured models. Add another model in GEMINI_MODEL or wait for the daily reset.",
        )
    except Exception:
        logger.exception("Agent failed")  # full error appears in the backend terminal
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "The AI service failed (check API key, model name or quota).")
    return ChatResponse(reply=reply)



# ---------- Admin area: human approval + security log (admin only) ----------
def require_admin(user: User = Depends(get_current_user)) -> User:
    """The role comes from the JWT checked by the backend. Hiding the tab in the frontend is only cosmetic."""
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrators only.")
    return user


@app.get("/api/admin/approvals", tags=["admin"])
def admin_approvals(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return approvals.list_requests(db)


@app.post("/api/admin/approvals/{request_id}/{action}", tags=["admin"])
def admin_decide(request_id: int, action: str, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if action not in ("approve", "reject"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown action.")
    result = approvals.approve(db, admin, request_id) if action == "approve" else approvals.reject(db, admin, request_id)
    if not result["ok"]:
        raise HTTPException(status.HTTP_409_CONFLICT, result["error"])
    return result


@app.get("/api/admin/audit", tags=["admin"])
def admin_audit(limit: int = 50, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.execute(
        select(AuditLog, User).outerjoin(User, AuditLog.user_id == User.id).order_by(AuditLog.id.desc()).limit(min(limit, 200))
    ).all()
    return [
        {
            "id": a.id,
            "created_at": a.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "user": u.name if u else None,
            "role": u.role if u else None,
            "tool": a.tool_called,
            "decision": a.decision,
            "risk_score": a.risk_score,
            "prompt": a.prompt,
            "detail": a.detail,
        }
        for a, u in rows
    ]