import os

from dotenv import load_dotenv

load_dotenv()


class Settings:
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "postgresql://postgres:postgres@localhost:5432/secure_assistant",
    )
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "dev-only-change-me-dev-only-change-me")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_HOURS: int = 8
    FRONTEND_ORIGIN: str = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
    GOOGLE_API_KEY: str = os.getenv("GOOGLE_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
    SECURITY_ENABLED: bool = os.getenv("SECURITY_ENABLED", "true").lower() == "true"

        # PII masking (placeholders for the LLM). Only active when SECURITY_ENABLED is also true.
    PII_MASKING_ENABLED: bool = os.getenv("PII_MASKING_ENABLED", "true").lower() == "true"

        # Input Guard (scores the user's message before the LLM). Only active when SECURITY_ENABLED is also true.
    INPUT_GUARD_ENABLED: bool = os.getenv("INPUT_GUARD_ENABLED", "true").lower() == "true"


settings = Settings()