import logging
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import desc, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

if __package__:
    from .auth import (
        create_access_token,
        get_current_user,
        hash_password,
        require_roles,
        verify_password,
    )
    from .config import get_settings
    from .crypto_utils import get_active_issuer_public_key_info
    from .database import check_db_connection, get_database_config_status, get_db, init_db
    from .issuer_routes import (
        _sync_expiry_status,
        router as issuer_router,
        serialize_credential_summary,
    )
    from .bank_routes import router as bank_router
    from .wallet_routes import wallet_router
    from .zk_routes import router as zk_router
    from .models import (
        AuditLog,
        ConsentDecision,
        ConsentRecord,
        Credential,
        CredentialStatus,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
    )
    from .schemas import (
        AuditLogSummary,
        AuthResponse,
        BankDashboardResponse,
        DatabaseHealthResponse,
        IssuerDashboardResponse,
        LoginRequest,
        RegisterRequest,
        UserDashboardResponse,
        UserResponse,
    )
else:
    from auth import (
        create_access_token,
        get_current_user,
        hash_password,
        require_roles,
        verify_password,
    )
    from config import get_settings
    from crypto_utils import get_active_issuer_public_key_info
    from database import check_db_connection, get_database_config_status, get_db, init_db
    from issuer_routes import (
        _sync_expiry_status,
        router as issuer_router,
        serialize_credential_summary,
    )
    from bank_routes import router as bank_router
    from wallet_routes import wallet_router
    from zk_routes import router as zk_router
    from models import (
        AuditLog,
        ConsentDecision,
        ConsentRecord,
        Credential,
        CredentialStatus,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
    )
    from schemas import (
        AuditLogSummary,
        AuthResponse,
        BankDashboardResponse,
        DatabaseHealthResponse,
        IssuerDashboardResponse,
        LoginRequest,
        RegisterRequest,
        UserDashboardResponse,
        UserResponse,
    )

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("privkyc.api")


def _record_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    actor: Optional[User] = None,
    resource_id: Optional[str] = None,
    request: Optional[Request] = None,
    details: Optional[dict] = None,
) -> None:
    ip_address = None
    if request is not None:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            ip_address = forwarded.split(",")[0].strip()
        elif request.client:
            ip_address = request.client.host

    log = AuditLog(
        actor_id=actor.id if actor else None,
        actor_role=actor.role.value if actor else None,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details_json=details,
    )
    db.add(log)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    current_settings = get_settings()
    db_status = get_database_config_status()
    origins = current_settings.cors_origin_list
    logger.info(
        "Starting PrivKYC API (env=%s, database_configured=%s, db_source=%s, cors_origins_count=%d)",
        current_settings.environment,
        db_status["configured"],
        db_status["source"],
        len(origins),
    )
    if current_settings.environment.lower() == "production" and all(
        "localhost" in o or "127.0.0.1" in o for o in origins
    ):
        logger.warning(
            "CORS_ORIGINS only allows localhost in production! "
            "Set CORS_ORIGINS to your Render frontend URL in Render Dashboard."
        )
    init_db()
    yield


settings = get_settings()

app = FastAPI(
    title="PrivKYC API",
    description="Your Identity. Your Privacy. Your Control. — PrivKYC API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(issuer_router)
app.include_router(wallet_router)
app.include_router(bank_router)
app.include_router(zk_router)


@app.get("/", tags=["Health"])
def root():
    return {
        "name": "PrivKYC API",
        "tagline": "Your Identity. Your Privacy. Your Control.",
        "phase": 1,
        "status": "running",
    }


@app.api_route("/health", methods=["GET", "HEAD"], tags=["Health"])
def health_check():
    db_cfg = get_database_config_status()
    return {
        "status": "ok",
        "service": "privkyc-backend",
        "environment": get_settings().environment,
        "database_configured": db_cfg["configured"],
    }


def _safe_db_error_message(exc: Exception) -> str:
    """Map database/driver exceptions to safe messages without leaking credentials or URLs."""
    name = type(exc).__name__
    msg = str(exc).lower()
    if "no module named" in msg or "modulenotfounderror" in name.lower():
        return "PostgreSQL driver is missing or incompatible. Verify psycopg2-binary installation."
    if "password authentication failed" in msg:
        return "Database authentication failed. Verify DATABASE_URL credentials in Render."
    if "could not translate host" in msg or "name or service not known" in msg:
        return "Database host could not be resolved. Verify DATABASE_URL hostname."
    if "timeout" in msg or "timed out" in msg:
        return "Database connection timed out. Neon may be waking up or unreachable."
    if "ssl" in msg or "channel_binding" in msg:
        return "Database SSL configuration error. Ensure sslmode=require and psycopg2-binary>=2.9.10."
    if "could not parse" in msg or "invalid dsn" in msg or "valueerror" in name.lower():
        return "DATABASE_URL format is invalid. Check for extra spaces, quotes, or missing scheme."
    return f"Database connection failed ({name}). Verify DATABASE_URL and Neon availability."


@app.get("/health/db", response_model=DatabaseHealthResponse, tags=["Health"])
def database_health_check():
    started = time.perf_counter()
    db_cfg = get_database_config_status()
    try:
        result = check_db_connection()
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
    except (SQLAlchemyError, ImportError, ValueError, OSError) as exc:
        logger.error("Database health check failed (%s).", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=DatabaseHealthResponse(
                status="unhealthy",
                connected=False,
                config_source=db_cfg["source"],
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
                error=_safe_db_error_message(exc),
            ).model_dump(),
        )
    except Exception as exc:
        logger.error("Unexpected database health check error (%s).", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=DatabaseHealthResponse(
                status="unhealthy",
                connected=False,
                config_source=db_cfg["source"],
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
                error=_safe_db_error_message(exc),
            ).model_dump(),
        )

    if not result["connected"]:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=DatabaseHealthResponse(
                status="unhealthy",
                connected=False,
                dialect=result["dialect"],
                driver=result.get("driver"),
                select_one=result.get("select_one"),
                config_source=result.get("config_source"),
                existing_tables=result["existing_tables"],
                missing_tables=result["missing_tables"],
                error=result["error"],
            ).model_dump(),
        )

    is_healthy = len(result["missing_tables"]) == 0
    payload = DatabaseHealthResponse(
        status="ok" if is_healthy else "degraded",
        connected=True,
        dialect=result["dialect"],
        driver=result.get("driver"),
        select_one=result.get("select_one"),
        config_source=result.get("config_source"),
        latency_ms=latency_ms,
        existing_tables=result["existing_tables"],
        missing_tables=result["missing_tables"],
        error=None if is_healthy else "Connected, but some required tables are missing.",
    )
    if not is_healthy:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return payload


@app.post(
    "/api/auth/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Authentication"],
)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    if payload.role in (UserRole.IDENTITY_ISSUER, UserRole.BANK) and not payload.organization_name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Organization name is required for IDENTITY_ISSUER and BANK accounts.",
        )

    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    try:
        pw_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        organization_name=payload.organization_name,
        password_hash=pw_hash,
        role=payload.role,
        is_active=True,
    )
    db.add(user)

    try:
        db.flush()
        _record_audit_log(
            db,
            action="USER_REGISTERED",
            resource_type="user",
            actor=user,
            resource_id=str(user.id),
            request=request,
            details={"role": user.role.value, "email": user.email},
        )
        token, expires_in = create_access_token(user)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    except HTTPException:
        db.rollback()
        raise

    db.refresh(user)
    return AuthResponse(
        access_token=token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@app.post("/api/auth/login", response_model=AuthResponse, tags=["Authentication"])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email))
    if user is None or not verify_password(payload.password, user.password_hash):
        if user is not None:
            _record_audit_log(
                db,
                action="LOGIN_FAILED",
                resource_type="user",
                actor=user,
                resource_id=str(user.id),
                request=request,
                details={"reason": "invalid_password"},
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated.",
        )

    token, expires_in = create_access_token(user)
    _record_audit_log(
        db,
        action="USER_LOGIN",
        resource_type="user",
        actor=user,
        resource_id=str(user.id),
        request=request,
        details={"role": user.role.value},
    )
    db.commit()

    return AuthResponse(
        access_token=token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@app.get("/api/auth/me", response_model=UserResponse, tags=["Authentication"])
def get_me(current_user: User = Depends(get_current_user)):
    return UserResponse.model_validate(current_user)


@app.post("/api/auth/logout", tags=["Authentication"])
def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _record_audit_log(
        db,
        action="USER_LOGOUT",
        resource_type="user",
        actor=current_user,
        resource_id=str(current_user.id),
        request=request,
    )
    db.commit()
    return {"message": "Signed out successfully."}


@app.get("/api/dashboard/user", response_model=UserDashboardResponse, tags=["Dashboards"])
def user_dashboard(
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    credentials = db.scalars(
        select(Credential)
        .where(Credential.user_id == current_user.id)
        .order_by(desc(Credential.created_at))
        .limit(20)
    ).all()

    requests = db.scalars(
        select(VerificationRequest)
        .where(VerificationRequest.user_id == current_user.id)
        .order_by(desc(VerificationRequest.created_at))
        .limit(20)
    ).all()

    consents = db.scalars(
        select(ConsentRecord)
        .where(ConsentRecord.user_id == current_user.id)
        .order_by(desc(ConsentRecord.created_at))
        .limit(20)
    ).all()

    proofs = db.scalars(
        select(ProofRecord)
        .where(ProofRecord.user_id == current_user.id)
        .order_by(desc(ProofRecord.created_at))
        .limit(20)
    ).all()

    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == current_user.id)
        .order_by(desc(AuditLog.created_at))
        .limit(20)
    ).all()

    active_credentials = db.scalar(
        select(func.count(Credential.id)).where(
            Credential.user_id == current_user.id,
            Credential.status == CredentialStatus.ACTIVE,
        )
    ) or 0
    pending_requests = db.scalar(
        select(func.count(VerificationRequest.id)).where(
            VerificationRequest.user_id == current_user.id,
            VerificationRequest.status == VerificationStatus.PENDING,
        )
    ) or 0
    granted_consents = db.scalar(
        select(func.count(ConsentRecord.id)).where(
            ConsentRecord.user_id == current_user.id,
            ConsentRecord.decision == ConsentDecision.GRANTED,
        )
    ) or 0
    verified_proofs = db.scalar(
        select(func.count(ProofRecord.id)).where(
            ProofRecord.user_id == current_user.id,
            ProofRecord.verification_status == ProofVerificationStatus.VERIFIED,
        )
    ) or 0

    return UserDashboardResponse(
        user=UserResponse.model_validate(current_user),
        stats={
            "active_credentials": sum(1 for c in credentials if c.effective_status == "ACTIVE"),
            "pending_requests": pending_requests,
            "consents_granted": granted_consents,
            "verified_proofs": verified_proofs,
        },
        credentials=[serialize_credential_summary(c, current_user) for c in credentials],
        verification_requests=requests,
        consent_records=consents,
        proof_records=proofs,
        audit_logs=logs,
    )


@app.get("/api/dashboard/issuer", response_model=IssuerDashboardResponse, tags=["Dashboards"])
def issuer_dashboard(
    current_user: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    all_issued = db.scalars(
        select(Credential)
        .where(Credential.issuer_id == current_user.id)
        .order_by(desc(Credential.created_at))
    ).all()

    dirty = False
    for cred in all_issued:
        if _sync_expiry_status(cred):
            dirty = True
    if dirty:
        db.commit()

    holders_map = {}
    holder_ids = {c.user_id for c in all_issued}
    if holder_ids:
        holders = db.scalars(select(User).where(User.id.in_(holder_ids))).all()
        holders_map = {h.id: h for h in holders}

    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == current_user.id)
        .order_by(desc(AuditLog.created_at))
        .limit(20)
    ).all()

    active_count = sum(1 for c in all_issued if c.effective_status == "ACTIVE")
    expired_count = sum(1 for c in all_issued if c.effective_status == "EXPIRED")
    revoked_count = sum(1 for c in all_issued if c.effective_status == "REVOKED")
    distinct_holders = len(holder_ids)

    pub_info = None
    try:
        pub_info = get_active_issuer_public_key_info()
    except RuntimeError:
        pub_info = None

    return IssuerDashboardResponse(
        user=UserResponse.model_validate(current_user),
        stats={
            "total_issued": len(all_issued),
            "active_credentials": active_count,
            "expired_credentials": expired_count,
            "revoked_credentials": revoked_count,
            "active_holders": distinct_holders,
        },
        issued_credentials=[
            serialize_credential_summary(c, holders_map.get(c.user_id)) for c in all_issued[:25]
        ],
        audit_logs=logs,
        issuer_key_id=pub_info["key_id"] if pub_info else None,
        issuer_public_key=pub_info["public_key_b64"] if pub_info else None,
    )


@app.get("/api/dashboard/bank", response_model=BankDashboardResponse, tags=["Dashboards"])
def bank_dashboard(
    current_user: User = Depends(require_roles(UserRole.BANK)),
    db: Session = Depends(get_db),
):
    requests = db.scalars(
        select(VerificationRequest)
        .where(VerificationRequest.bank_id == current_user.id)
        .order_by(desc(VerificationRequest.created_at))
        .limit(25)
    ).all()

    proofs = db.scalars(
        select(ProofRecord)
        .join(
            VerificationRequest,
            ProofRecord.verification_request_id == VerificationRequest.id,
        )
        .where(VerificationRequest.bank_id == current_user.id)
        .order_by(desc(ProofRecord.created_at))
        .limit(25)
    ).all()

    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == current_user.id)
        .order_by(desc(AuditLog.created_at))
        .limit(20)
    ).all()

    total_requests = db.scalar(
        select(func.count(VerificationRequest.id)).where(
            VerificationRequest.bank_id == current_user.id
        )
    ) or 0
    pending_requests = db.scalar(
        select(func.count(VerificationRequest.id)).where(
            VerificationRequest.bank_id == current_user.id,
            VerificationRequest.status == VerificationStatus.PENDING,
        )
    ) or 0
    verified_proofs = db.scalar(
        select(func.count(ProofRecord.id))
        .join(
            VerificationRequest,
            ProofRecord.verification_request_id == VerificationRequest.id,
        )
        .where(
            VerificationRequest.bank_id == current_user.id,
            ProofRecord.verification_status == ProofVerificationStatus.VERIFIED,
        )
    ) or 0
    audit_events = db.scalar(
        select(func.count(AuditLog.id)).where(AuditLog.actor_id == current_user.id)
    ) or 0

    return BankDashboardResponse(
        user=UserResponse.model_validate(current_user),
        stats={
            "total_requests": total_requests,
            "pending_requests": pending_requests,
            "verified_proofs": verified_proofs,
            "audit_events": audit_events,
        },
        verification_requests=requests,
        proof_records=proofs,
        audit_logs=logs,
    )


@app.get("/api/audit-logs", response_model=list[AuditLogSummary], tags=["Audit"])
def my_audit_logs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == current_user.id)
        .order_by(desc(AuditLog.created_at))
        .limit(50)
    ).all()
