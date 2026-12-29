"""Phase 5: Bank Verifier API routes.

Implements the complete Bank Verifier lifecycle purely in Python FastAPI + SQLAlchemy:
  - Select registered customers (NEVER exposing DOB, address, mock ID, citizenship, or salt).
  - Create AGE >= 18 verification requests with unique CSPRNG nonces (`secrets`) and expiry.
  - Receive & verify real Groth16 BN254 proofs (`py_ecc` optimal Ate pairing).
  - Validate issuer authenticity via Baby Jubjub public key inside public signals.
  - Check holder credential expiry and revocation status (`ACTIVE` required).
  - Enforce replay protection via atomic conditional `UPDATE ... WHERE nonce_consumed = FALSE`.
  - Persist proof hashes, `VERIFIED`/`REJECTED` verdicts, and full audit trails.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

if __package__:
    from .auth import require_roles
    from .crypto_utils import BN254_PRIME
    from .database import get_db
    from .eddsa_poseidon import get_issuer_bjj_public_key
    from .groth16_verifier import verify_groth16_proof
    from .issuer_routes import _sync_expiry_status
    from .models import (
        AuditLog,
        Credential,
        CredentialStatus,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
        utcnow,
    )
    from .schemas import AuditLogSummary, UserResponse
    from .zk_routes import GROTH16_CIRCUIT_NAME
else:
    from auth import require_roles
    from crypto_utils import BN254_PRIME
    from database import get_db
    from eddsa_poseidon import get_issuer_bjj_public_key
    from groth16_verifier import verify_groth16_proof
    from issuer_routes import _sync_expiry_status
    from models import (
        AuditLog,
        Credential,
        CredentialStatus,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
        utcnow,
    )
    from schemas import AuditLogSummary, UserResponse
    from zk_routes import GROTH16_CIRCUIT_NAME

router = APIRouter(prefix="/api/bank", tags=["Bank Verifier (Phase 5)"])


class CreateBankAgeRequest(BaseModel):
    holder_email: EmailStr
    requested_attribute: str = Field(default="AGE", max_length=32)
    condition: str = Field(default=">= 18", min_length=2, max_length=32)
    purpose: str = Field(..., min_length=5, max_length=300)
    nonce_ttl_minutes: int = Field(default=60, ge=1, le=1440)
    validity_days: int = Field(default=14, ge=1, le=90)

    @field_validator("holder_email")
    @classmethod
    def norm_email(cls, v: EmailStr) -> str:
        return v.lower().strip()

    @field_validator("purpose", "condition")
    @classmethod
    def strip_val(cls, v: str) -> str:
        return v.strip()


class BankVerifyProofPayload(BaseModel):
    proof: dict[str, Any]
    publicSignals: list[str] = Field(..., min_length=7, max_length=7)
    credential_id: Optional[str] = None


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _log_bank_event(
    db: Session,
    *,
    actor: User,
    action: str,
    resource_type: str,
    resource_id: str,
    request: Optional[Request],
    details: dict[str, Any],
) -> None:
    ip = None
    if request is not None:
        fwd = request.headers.get("x-forwarded-for")
        ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else None)
    db.add(
        AuditLog(
            actor_id=actor.id,
            actor_role=actor.role.value,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip,
            details_json=details,
        )
    )


def _generate_secure_nonce() -> str:
    """Generate a cryptographically secure BN254 field element nonce using `secrets`."""
    return str(secrets.randbelow(BN254_PRIME - 1) + 1)


def _serialize_bank_request(
    req: VerificationRequest,
    holder: Optional[User],
    proof: Optional[ProofRecord],
    bank: Optional[User] = None,
) -> dict[str, Any]:
    now = utcnow()
    nonce_exp = _ensure_utc(req.nonce_expires_at)
    nonce_expired = bool(nonce_exp is not None and nonce_exp <= now and not req.nonce_consumed)

    # Privacy-preserving summary — NEVER includes DOB, address, mock ID, or salt.
    claims = req.required_claims_json or []
    attr, cond = ("AGE", ">= 18")
    if claims and ":" in claims[0]:
        attr, cond = claims[0].split(":", 1)

    return {
        "id": str(req.id),
        "bank_id": str(req.bank_id),
        "bank_name": bank.full_name if bank else None,
        "bank_organization": bank.organization_name if bank else None,
        "holder_id": str(req.user_id),
        "holder_name": holder.full_name if holder else "Registered User",
        "holder_email": holder.email if holder else "",
        "request_type": req.request_type,
        "requested_attribute": attr.strip().upper(),
        "condition": cond.strip(),
        "purpose": req.purpose,
        "required_claims_json": claims,
        "nonce": req.nonce,
        "nonce_expires_at": req.nonce_expires_at.isoformat() if req.nonce_expires_at else None,
        "nonce_expired": nonce_expired,
        "nonce_consumed": bool(req.nonce_consumed),
        "nonce_consumed_at": req.nonce_consumed_at.isoformat() if req.nonce_consumed_at else None,
        "status": req.status.value,
        "verification_result": req.verification_result
        or (
            "VERIFIED"
            if proof and proof.verification_status == ProofVerificationStatus.VERIFIED
            else ("REJECTED" if proof and proof.verification_status == ProofVerificationStatus.INVALID else None)
        ),
        "proof": (
            {
                "id": str(proof.id),
                "circuit_name": proof.circuit_name,
                "proof_hash": proof.proof_hash,
                "verification_status": proof.verification_status.value,
                "nullifier_hash": (proof.public_signals_json or {}).get("nullifier_hash"),
                "verification_date": (proof.public_signals_json or {}).get("verification_date"),
                "predicate": (proof.public_signals_json or {}).get("predicate", "AGE >= 18"),
                "satisfied": (proof.public_signals_json or {}).get("satisfied"),
                "verified_at": proof.verified_at.isoformat() if proof.verified_at else None,
            }
            if proof
            else None
        ),
        "created_at": req.created_at.isoformat() if req.created_at else None,
        "expires_at": req.expires_at.isoformat() if req.expires_at else None,
    }


@router.get("/users")
def list_registered_users_for_bank(
    _bank: User = Depends(require_roles(UserRole.BANK)),
    db: Session = Depends(get_db),
):
    """Return selectable registered USER accounts with NO raw identity details."""
    users = db.scalars(
        select(User).where(User.role == UserRole.USER, User.is_active == True).order_by(User.full_name)  # noqa: E712
    ).all()

    user_ids = [u.id for u in users]
    creds = (
        db.scalars(select(Credential).where(Credential.user_id.in_(user_ids))).all()
        if user_ids
        else []
    )
    now = utcnow()
    dirty = False
    for c in creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.commit()

    active_counts: dict[UUID, int] = {}
    revoked_counts: dict[UUID, int] = {}
    for c in creds:
        eff = c.effective_status
        if eff == CredentialStatus.ACTIVE.value:
            active_counts[c.user_id] = active_counts.get(c.user_id, 0) + 1
        elif eff == CredentialStatus.REVOKED.value:
            revoked_counts[c.user_id] = revoked_counts.get(c.user_id, 0) + 1

    return {
        "users": [
            {
                "id": str(u.id),
                "full_name": u.full_name,
                "email": u.email,
                "has_active_credential": active_counts.get(u.id, 0) > 0,
                "active_credentials": active_counts.get(u.id, 0),
                "revoked_credentials": revoked_counts.get(u.id, 0),
            }
            for u in users
        ]
    }


@router.get("/overview")
def bank_overview(
    bank: User = Depends(require_roles(UserRole.BANK)),
    db: Session = Depends(get_db),
):
    reqs = db.scalars(
        select(VerificationRequest)
        .where(VerificationRequest.bank_id == bank.id)
        .order_by(desc(VerificationRequest.created_at))
    ).all()

    holder_ids = {r.user_id for r in reqs}
    holders_map = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(holder_ids))).all()}
        if holder_ids
        else {}
    )
    req_ids = [r.id for r in reqs]
    proofs_map: dict[UUID, ProofRecord] = {}
    if req_ids:
        for p in db.scalars(
            select(ProofRecord)
            .where(ProofRecord.verification_request_id.in_(req_ids))
            .order_by(desc(ProofRecord.created_at))
        ).all():
            proofs_map.setdefault(p.verification_request_id, p)

    serialized = [
        _serialize_bank_request(r, holders_map.get(r.user_id), proofs_map.get(r.id), bank)
        for r in reqs
    ]

    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == bank.id)
        .order_by(desc(AuditLog.created_at))
        .limit(40)
    ).all()

    stats = {
        "total_requests": len(serialized),
        "pending_requests": sum(1 for r in serialized if r["status"] == "PENDING"),
        "verified_count": sum(1 for r in serialized if r["verification_result"] == "VERIFIED"),
        "rejected_count": sum(1 for r in serialized if r["verification_result"] == "REJECTED"),
        "rejected_events": sum(1 for log in logs if log.action == "BANK_PROOF_REJECTED"),
        "consumed_nonces": sum(1 for r in serialized if r["nonce_consumed"]),
        "expired_nonces": sum(1 for r in serialized if r["nonce_expired"]),
        "audit_events": len(logs),
    }

    return {
        "user": UserResponse.model_validate(bank),
        "stats": stats,
        "requests": serialized,
        "audit_logs": [AuditLogSummary.model_validate(log) for log in logs],
    }


@router.post("/requests", status_code=status.HTTP_201_CREATED)
def create_bank_verification_request(
    payload: CreateBankAgeRequest,
    request: Request,
    bank: User = Depends(require_roles(UserRole.BANK)),
    db: Session = Depends(get_db),
):
    holder = db.scalar(
        select(User).where(User.email == payload.holder_email, User.role == UserRole.USER)
    )
    if holder is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registered USER account found with that email.",
        )

    now = utcnow()
    nonce = _generate_secure_nonce()
    nonce_expires_at = now + timedelta(minutes=payload.nonce_ttl_minutes)
    expires_at = now + timedelta(days=payload.validity_days)

    ver_req = VerificationRequest(
        bank_id=bank.id,
        user_id=holder.id,
        request_type=f"{payload.requested_attribute.upper()}_VERIFICATION",
        purpose=payload.purpose,
        required_claims_json=[f"{payload.requested_attribute.upper()}:{payload.condition}"],
        nonce=nonce,
        nonce_expires_at=nonce_expires_at,
        nonce_consumed=False,
        status=VerificationStatus.PENDING,
        expires_at=expires_at,
    )
    db.add(ver_req)
    db.flush()

    _log_bank_event(
        db,
        actor=bank,
        action="VERIFICATION_REQUEST_CREATED",
        resource_type="verification_request",
        resource_id=str(ver_req.id),
        request=request,
        details={
            "requested_attribute": payload.requested_attribute.upper(),
            "condition": payload.condition,
            "nonce_ttl_minutes": payload.nonce_ttl_minutes,
            "holder_id": str(holder.id),
        },
    )
    db.commit()
    db.refresh(ver_req)
    return _serialize_bank_request(ver_req, holder, None, bank)


@router.post("/requests/{request_id}/verify")
def verify_proof_for_bank_request(
    request_id: UUID,
    payload: BankVerifyProofPayload,
    request: Request,
    bank: User = Depends(require_roles(UserRole.BANK)),
    db: Session = Depends(get_db),
):
    """Verify a customer's Groth16 proof with atomic nonce consumption & replay protection."""
    ver_req = db.scalar(
        select(VerificationRequest).where(
            VerificationRequest.id == request_id,
            VerificationRequest.bank_id == bank.id,
        )
    )
    if ver_req is None:
        raise HTTPException(status_code=404, detail="Verification request not found for this bank.")

    holder = db.get(User, ver_req.user_id)
    now = utcnow()

    def _reject(
        reason: str,
        http_status: int = status.HTTP_400_BAD_REQUEST,
        code: str = "REJECTED",
        preserve_verified: bool = False,
    ):
        # Never let a replay attempt overwrite an already-VERIFIED verdict!
        if not (preserve_verified and ver_req.verification_result == "VERIFIED"):
            ver_req.verification_result = "REJECTED"
        _log_bank_event(
            db,
            actor=bank,
            action="BANK_PROOF_REJECTED",
            resource_type="verification_request",
            resource_id=str(ver_req.id),
            request=request,
            details={"reason": reason, "code": code},
        )
        db.commit()
        raise HTTPException(
            status_code=http_status,
            detail={"result": "REJECTED", "code": code, "reason": reason},
        )

    # 1. Check nonce already consumed (fast-path replay check)
    if ver_req.nonce_consumed:
        _reject(
            "Challenge nonce has already been consumed (replay attack prevented).",
            http_status=status.HTTP_409_CONFLICT,
            code="REUSED_NONCE",
            preserve_verified=True,
        )

    # 2. Check nonce expiry
    nonce_exp = _ensure_utc(ver_req.nonce_expires_at)
    if not ver_req.nonce or (nonce_exp is not None and nonce_exp <= now):
        _reject(
            "Challenge nonce has expired. Create a new verification request.",
            http_status=status.HTTP_400_BAD_REQUEST,
            code="EXPIRED_NONCE",
        )

    # 3. Validate public signals format & nonce / date / trusted issuer association
    try:
        nullifier_hash = str(int(payload.publicSignals[0]))
        pub_year = int(payload.publicSignals[1])
        pub_month = int(payload.publicSignals[2])
        pub_day = int(payload.publicSignals[3])
        pub_ax = str(int(payload.publicSignals[4]))
        pub_ay = str(int(payload.publicSignals[5]))
        pub_nonce = str(int(payload.publicSignals[6]))
    except (ValueError, TypeError):
        _reject("Malformed public signals.", code="MALFORMED_SIGNALS")

    if pub_nonce != str(int(ver_req.nonce)):
        _reject(
            "Proof nonce does not match this verification request's challenge nonce.",
            code="NONCE_MISMATCH",
        )

    today = now.date()
    if (pub_year, pub_month, pub_day) != (today.year, today.month, today.day):
        _reject(
            f"Verification date mismatch: expected {today.isoformat()}, got {pub_year:04d}-{pub_month:02d}-{pub_day:02d}.",
            code="DATE_MISMATCH",
        )

    trusted_pub = get_issuer_bjj_public_key()
    if pub_ax != trusted_pub["Ax"] or pub_ay != trusted_pub["Ay"]:
        _reject(
            "Untrusted credential: issuer Baby Jubjub public key is not trusted.",
            code="UNTRUSTED_ISSUER",
        )

    # 4. Check holder credential expiry & revocation status (NO raw PII read or returned!)
    holder_creds = db.scalars(
        select(Credential)
        .where(Credential.user_id == ver_req.user_id)
        .order_by(desc(Credential.created_at))
    ).all()
    dirty = False
    for c in holder_creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.flush()

    matched_cred: Optional[Credential] = None
    if payload.credential_id:
        matched_cred = next(
            (
                c
                for c in holder_creds
                if c.credential_id == payload.credential_id or str(c.id) == payload.credential_id
            ),
            None,
        )
    else:
        matched_cred = holder_creds[0] if holder_creds else None

    if matched_cred is None:
        _reject("No issuer credential found for this customer.", code="CREDENTIAL_NOT_FOUND")

    eff_status = matched_cred.effective_status
    if eff_status == CredentialStatus.REVOKED.value:
        _reject(
            "Customer credential has been REVOKED by the Identity Issuer.",
            code="CREDENTIAL_REVOKED",
        )
    if eff_status == CredentialStatus.EXPIRED.value:
        _reject(
            "Customer credential has EXPIRED and cannot be verified.",
            code="CREDENTIAL_EXPIRED",
        )

    # 5. Cryptographically verify the REAL Groth16 BN254 proof in pure Python (`py_ecc`)
    groth_ok, groth_msg = verify_groth16_proof(payload.proof, payload.publicSignals)
    if not groth_ok:
        _reject(f"Groth16 proof rejected: {groth_msg}", code="INVALID_PROOF")

    # 6. ATOMIC CONDITIONAL UPDATE to prevent concurrent replay attacks!
    atomic_stmt = (
        update(VerificationRequest)
        .where(
            VerificationRequest.id == ver_req.id,
            VerificationRequest.nonce_consumed == False,  # noqa: E712
        )
        .values(
            nonce_consumed=True,
            nonce_consumed_at=now,
            verification_result="VERIFIED",
            status=VerificationStatus.COMPLETED,
        )
    )
    upd_res = db.execute(atomic_stmt)
    if upd_res.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "result": "REJECTED",
                "code": "REUSED_NONCE",
                "reason": "Challenge nonce was concurrently consumed (replay blocked).",
            },
        )

    proof_hash_hex = "0x" + hashlib.sha256(
        json.dumps(
            {"proof": payload.proof, "publicSignals": payload.publicSignals},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    # Check duplicate proof hash replay across requests
    dup_proof = db.scalar(select(ProofRecord).where(ProofRecord.proof_hash == proof_hash_hex))
    if dup_proof is not None:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "result": "REJECTED",
                "code": "REPLAYED_PROOF",
                "reason": "This proof hash has already been submitted previously.",
            },
        )

    proof_row = ProofRecord(
        verification_request_id=ver_req.id,
        credential_id=matched_cred.id,
        user_id=ver_req.user_id,
        circuit_name=GROTH16_CIRCUIT_NAME,
        proof_hash=proof_hash_hex,
        public_signals_json={
            "protocol": "groth16",
            "curve": "bn128",
            "circuit_name": GROTH16_CIRCUIT_NAME,
            "predicate": "AGE >= 18",
            "satisfied": True,
            "nullifier_hash": nullifier_hash,
            "verification_date": today.isoformat(),
            "request_nonce": ver_req.nonce,
            "issuer_pub_key_x": trusted_pub["Ax"],
            "issuer_pub_key_y": trusted_pub["Ay"],
            "proof_verified_by": "python-py_ecc-bn128-pairing",
        },
        verification_status=ProofVerificationStatus.VERIFIED,
        verified_at=now,
    )
    db.add(proof_row)

    _log_bank_event(
        db,
        actor=bank,
        action="BANK_PROOF_VERIFIED",
        resource_type="verification_request",
        resource_id=str(ver_req.id),
        request=request,
        details={
            "result": "VERIFIED",
            "proof_hash": proof_hash_hex[:20] + "...",
            "nullifier_hash": nullifier_hash[:20] + "...",
            "verification_date": today.isoformat(),
            "nonce_consumed": True,
        },
    )
    db.commit()
    db.refresh(ver_req)
    db.refresh(proof_row)

    return {
        "result": "VERIFIED",
        "message": "Groth16 proof verified cryptographically. Nonce atomically consumed. Zero raw PII exposed.",
        "request": _serialize_bank_request(ver_req, holder, proof_row, bank),
    }
