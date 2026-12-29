import logging
import os
from collections.abc import Generator
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

if __package__:
    from .config import get_database_url, strip_wrapping_quotes
else:
    from config import get_database_url, strip_wrapping_quotes

logger = logging.getLogger("privkyc.database")

REQUIRED_TABLES = (
    "users",
    "credentials",
    "verification_requests",
    "consent_records",
    "proof_records",
    "audit_logs",
)


class Base(DeclarativeBase):
    """Declarative base for all PrivKYC SQLAlchemy models."""


def normalize_database_url(raw_url: str) -> str:
    """Normalize Neon / Render PostgreSQL URLs for SQLAlchemy 2.0 + psycopg2-binary."""
    url = strip_wrapping_quotes(raw_url)
    if not url:
        return ""

    if url.startswith("postgres://"):
        url = "postgresql+psycopg2://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://") :]

    if url.startswith("postgresql"):
        parts = urlsplit(url)
        query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
        # Ensure TLS for Neon hosts if sslmode wasn't specified.
        if parts.hostname and "neon.tech" in parts.hostname and "sslmode" not in query_items:
            query_items["sslmode"] = "require"
        if query_items:
            url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
            )

    return url


def describe_database_url_safe(raw_url: str) -> str:
    """Return a non-sensitive summary of a database URL for logs (no user/password/tokens)."""
    normalized = normalize_database_url(raw_url)
    if not normalized:
        return "unset"
    try:
        parts = urlsplit(normalized)
        scheme = parts.scheme or "unknown"
        if scheme.startswith("sqlite"):
            return f"scheme={scheme}"
        host = parts.hostname or "unknown"
        db_name = parts.path.lstrip("/") or "default"
        query_map = dict(parse_qsl(parts.query, keep_blank_values=True))
        sslmode = query_map.get("sslmode", "unspecified")
        return f"scheme={scheme} host={host} db={db_name} sslmode={sslmode}"
    except Exception:
        return "scheme=unparseable"


def _build_engine(database_url: str) -> Engine:
    normalized = normalize_database_url(database_url)
    kwargs: dict[str, Any] = {"future": True}

    if normalized.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        # Neon serverless PostgreSQL closes idle connections when scaling to zero.
        kwargs["pool_pre_ping"] = True
        kwargs["pool_recycle"] = 300
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 10
        # Avoid hanging indefinitely on cold start or unreachable hosts.
        kwargs["connect_args"] = {"connect_timeout": 15}

    return create_engine(normalized, **kwargs)


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker[Session]] = None
_configured_url: Optional[str] = None
_last_source: str = "unset"


def get_database_config_status() -> dict[str, Any]:
    """Return secret-safe configuration metadata about DATABASE_URL detection."""
    raw_url, source = get_database_url()
    return {
        "configured": bool(raw_url),
        "source": source,
        "env_key_present": "DATABASE_URL" in os.environ,
    }


def get_engine() -> Optional[Engine]:
    """Return the lazily initialized SQLAlchemy engine, or None if DATABASE_URL is unset."""
    global _engine, _session_factory, _configured_url, _last_source

    raw_url, source = get_database_url()
    _last_source = source
    if not raw_url:
        if _engine is not None:
            _engine.dispose()
            _engine = None
            _session_factory = None
            _configured_url = None
        return None

    normalized = normalize_database_url(raw_url)
    if _engine is None or _configured_url != normalized:
        if _engine is not None:
            _engine.dispose()
        logger.info(
            "Initializing SQLAlchemy engine (source=%s, %s)",
            source,
            describe_database_url_safe(normalized),
        )
        _engine = _build_engine(normalized)
        _session_factory = sessionmaker(
            bind=_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        _configured_url = normalized

    return _engine


def reset_engine() -> None:
    """Dispose and reset cached engine state (used by tests when switching DATABASE_URL)."""
    global _engine, _session_factory, _configured_url, _last_source
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _configured_url = None
    _last_source = "unset"


def _apply_safe_credential_column_upgrades(engine: Engine) -> None:
    """Idempotently add Phase 2 columns if an existing Phase 1 `credentials` table is present."""
    ts_type = "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"
    new_columns = (
        ("credential_id", "VARCHAR(64)"),
        ("signature_ed25519", "TEXT"),
        ("issuer_public_key", "VARCHAR(128)"),
        ("signature_algorithm", "VARCHAR(32) DEFAULT 'Ed25519'"),
        ("poseidon_version", "VARCHAR(64) DEFAULT 'circomlib-bn254-poseidon-v1'"),
        ("revoked_at", ts_type),
        ("revocation_reason", "TEXT"),
        ("updated_at", ts_type),
    )
    inspector = inspect(engine)
    if "credentials" not in inspector.get_table_names():
        return
    existing_cols = {col["name"] for col in inspector.get_columns("credentials")}
    with engine.begin() as conn:
        for col_name, col_type in new_columns:
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE credentials ADD COLUMN {col_name} {col_type}"))

    if "verification_requests" in inspector.get_table_names():
        vr_cols = {col["name"] for col in inspector.get_columns("verification_requests")}
        bool_default = "BOOLEAN DEFAULT FALSE" if engine.dialect.name == "postgresql" else "BOOLEAN DEFAULT 0"
        vr_upgrades = (
            ("nonce", "VARCHAR(120)"),
            ("nonce_expires_at", ts_type),
            ("nonce_consumed", bool_default),
            ("nonce_consumed_at", ts_type),
            ("verification_result", "VARCHAR(32)"),
        )
        with engine.begin() as conn:
            for col_name, col_type in vr_upgrades:
                if col_name not in vr_cols:
                    conn.execute(
                        text(f"ALTER TABLE verification_requests ADD COLUMN {col_name} {col_type}")
                    )


def init_db() -> bool:
    """Create database tables if DATABASE_URL is configured and reachable."""
    # Ensure all ORM models are registered on Base.metadata before create_all.
    if __package__:
        from . import models  # noqa: F401
    else:
        import models  # noqa: F401

    cfg = get_database_config_status()
    if not cfg["configured"]:
        logger.warning(
            "DATABASE_URL is not configured (source=%s, env_key_present=%s). "
            "Set DATABASE_URL in Render Environment Variables or backend/.env.",
            cfg["source"],
            cfg["env_key_present"],
        )
        return False

    try:
        engine = get_engine()
        if engine is None:
            return False
        Base.metadata.create_all(bind=engine)
        _apply_safe_credential_column_upgrades(engine)
        logger.info("Database schema verified successfully (dialect=%s).", engine.dialect.name)
        return True
    except Exception as exc:
        logger.error("Failed to initialize database schema (%s). Check DATABASE_URL and Neon status.", type(exc).__name__)
        return False


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a SQLAlchemy session."""
    from fastapi import HTTPException, status

    engine = get_engine()
    if engine is None or _session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured. Set DATABASE_URL in Render Environment Variables or backend/.env.",
        )

    db = _session_factory()
    try:
        yield db
    finally:
        db.close()


def check_db_connection() -> dict[str, Any]:
    """Run a live SQLAlchemy SELECT 1 check and report required table presence."""
    cfg = get_database_config_status()
    engine = get_engine()
    if engine is None:
        return {
            "connected": False,
            "dialect": None,
            "driver": None,
            "select_one": None,
            "config_source": cfg["source"],
            "missing_tables": list(REQUIRED_TABLES),
            "existing_tables": [],
            "error": "DATABASE_URL is not configured.",
        }

    with engine.connect() as conn:
        select_one_result = conn.execute(text("SELECT 1")).scalar()
        inspector = inspect(conn)
        existing = sorted(inspector.get_table_names())
        missing = [table for table in REQUIRED_TABLES if table not in existing]
        return {
            "connected": select_one_result == 1,
            "dialect": engine.dialect.name,
            "driver": engine.dialect.driver,
            "select_one": int(select_one_result) if select_one_result is not None else None,
            "config_source": cfg["source"],
            "existing_tables": existing,
            "missing_tables": missing,
            "error": None if select_one_result == 1 else "SELECT 1 returned an unexpected result.",
        }
