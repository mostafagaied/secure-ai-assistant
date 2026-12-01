from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ChatRequest(BaseModel):
    message: str


class ChatResponse(BaseModel):
    reply: str


class LoginRequest(BaseModel):
    email: str
    password: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    email: str
    role: str
    department: str | None = None


class LoginResponse(BaseModel):
    token: str
    user: UserOut


class TokenResponse(BaseModel):
    """Format expected by the Swagger 'Authorize' button."""

    access_token: str
    token_type: str = "bearer"


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    user_id: int
    title: str
    start: datetime
    end: datetime
    visibility: str


class GradeOut(BaseModel):
    id: int
    student_id: int
    student_name: str
    course_id: int
    course_title: str
    value: float


class DocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    content: str
    classification: str
    owner_id: int | None = None
