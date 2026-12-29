import os
from functools import lru_cache
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent

# Load local .env files for missing keys ONLY (override=False).
# Existing process environment variables (e.g., from Render Dashboard) ALWAYS win.
if (ROOT_DIR / ".env").is_file():
    load_dotenv(ROOT_DIR / ".env", override=False)
if (BACKEND_DIR / ".env").is_file():
    load_dotenv(BACKEND_DIR / ".env", override=False)


def strip_wrapping_quotes(value: str) -> str:
    """Trim whitespace and accidental surrounding single/double quotes from env values."""
    cleaned = value.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        return cleaned[1:-1].strip()
    return cleaned


class Settings(BaseSettings):
    """Application settings loaded from process environment variables or local .env files."""

    model_config = SettingsConfigDict(
        env_file=(ROOT_DIR / ".env", BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    database_url: str = ""
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    environment: str = "development"
    # Optional in local dev (uses gitignored .issuer_ed25519.key); REQUIRED in production.
    issuer_ed25519_private_key: str = ""

    @property
    def cors_origin_list(self) -> List[str]:
        raw = os.environ.get("CORS_ORIGINS")
        source = strip_wrapping_quotes(raw) if raw is not None else strip_wrapping_quotes(self.cors_origins)
        return [
            strip_wrapping_quotes(origin).rstrip("/")
            for origin in source.split(",")
            if strip_wrapping_quotes(origin)
        ]


@lru_cache
def get_settings() -> Settings:
    return Settings()


def get_database_url() -> tuple[str, str]:
    """Read DATABASE_URL directly from os.environ first, falling back to Settings/.env.

    Returns (cleaned_url, source_label) where source_label never exposes secret content.
    """
    if "DATABASE_URL" in os.environ:
        val = strip_wrapping_quotes(os.environ.get("DATABASE_URL") or "")
        return (val, "os.environ") if val else ("", "os.environ-empty")

    # Also check lowercase variant defensively in case a platform exports it directly.
    if "database_url" in os.environ:
        val = strip_wrapping_quotes(os.environ.get("database_url") or "")
        return (val, "os.environ") if val else ("", "os.environ-empty")

    fallback = strip_wrapping_quotes(get_settings().database_url or "")
    return (fallback, "settings/.env") if fallback else ("", "unset")
