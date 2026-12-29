"""Phase 3: User Digital Wallet, Consent & Proof-After-Approval API routes.

All `/api/wallet/*` routes strictly require `USER` role and only return records
belonging to the authenticated holder.
`POST /api/bank/requests` strictly requires `BANK` role so authenticated banks
can submit real privacy-preserving verification requests (e.g. AGE >= 18).

PRIVACY GUARANTEE:
Raw date_of_birth, address, mock_id_number, and commitment_salt are NEVER
disclosed in consent records, public signals, proof payloads, or bank responses.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

if __package__:
    from .auth import require_roles
    from .crypto_utils import POSEIDON_VERSION, get_key_fingerprint
    from .database import get_db
    from .issuer_routes import _canonical_bytes_for_credential, _sync_expiry_status
    from .models import (
        AuditLog,
        ConsentDecision,
        ConsentRecord,
        Credential,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
        utcnow,
    )
    from .schemas import (
        AuditLogSummary,
        ConsentActionRequest,
        CreateBankVerificationRequest,
        GenerateProofRequest,
        UserResponse,
        WalletConsentInfo,
        WalletCredentialItem,
        WalletOverviewResponse,
        WalletProofInfo,
        WalletVerificationRequestItem,
    )
    from .zk_proofs import compute_is_age_at_least, generate_age_predicate_proof
else:
    from auth import require_roles
    from crypto_utils import POSEIDON_VERSION, get_key_fingerprint
    from database import get_db
    from issuer_routes import _canonical_bytes_for_credential, _sync_expiry_status
    from models import (
        AuditLog,
        ConsentDecision,
        ConsentRecord,
        Credential,
        ProofRecord,
        ProofVerificationStatus,
        User,
        UserRole,
        VerificationRequest,
        VerificationStatus,
        utcnow,
    )
    from schemas import (
        AuditLogSummary,
        ConsentActionRequest,
        CreateBankVerificationRequest,
        GenerateProofRequest,
        UserResponse,
        WalletConsentInfo,
        WalletCredentialItem,
        WalletOverviewResponse,
        WalletProofInfo,
        WalletVerificationRequestItem,
    )
    from zk_proofs import compute_is_age_at_least, generate_age_predicate_proof

wallet_router = APIRouter(prefix="/api/wallet", tags=["User Wallet & Consent (Phase 3)"])
bank_requests_router = APIRouter(prefix="/api/bank", tags=["Bank Verification Requests"])


def _log_wallet_event(
    db: Session,
    *,
    actor: User,
    action: str,
    resource_type: str,
    resource_id: str,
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

    db.add(
        AuditLog(
            actor_id=actor.id,
            actor_role=actor.role.value,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            details_json=details,
        )
    )


def _parse_request_predicate(req: VerificationRequest) -> tuple[str, str]:
    """Derive human-readable (attribute, condition) from VerificationRequest."""
    req_type = (req.request_type or "").upper()
    claims = req.required_claims_json or []
    if claims and ":" in claims[0]:
        attr, cond = claims[0].split(":", 1)
        return attr.strip().upper(), cond.strip()
    if "AGE" in req_type:
        return "AGE", ">= 18"
    return req.request_type, "VERIFIED"


def _serialize_wallet_credential(cred: Credential, issuer: Optional[User]) -> WalletCredentialItem:
    meta = cred.metadata_json or {}
    dob = meta.get("date_of_birth")
    age_18_plus: Optional[bool] = None
    if dob:
        try:
            age_18_plus = compute_is_age_at_least(dob, min_age=18)
        except Exception:
            age_18_plus = None

    return WalletCredentialItem(
        id=cred.id,
        credential_id=cred.credential_id or str(cred.id),
        issuer_id=cred.issuer_id,
        issuer_name=issuer.full_name if issuer else "Verified Issuer",
        issuer_organization=issuer.organization_name if issuer else None,
        credential_type=cred.credential_type,
        kyc_tier=meta.get("kyc_tier"),
        schema_version=cred.schema_version,
        status=cred.effective_status,
        commitment_hash=cred.commitment_hash,
        signature_algorithm=cred.signature_algorithm or "Ed25519",
        poseidon_version=cred.poseidon_version or POSEIDON_VERSION,
        issuer_key_id=get_key_fingerprint(cred.issuer_public_key) if cred.issuer_public_key else None,
        has_valid_signature_record=bool(cred.signature_ed25519 and cred.issuer_public_key),
        is_age_18_plus=age_18_plus,
        issued_at=cred.issued_at,
        expires_at=cred.expires_at,
        revoked_at=cred.revoked_at,
        revocation_reason=cred.revocation_reason,
    )


def _serialize_wallet_request(
    req: VerificationRequest,
    bank: Optional[User],
    consent: Optional[ConsentRecord],
    proof: Optional[ProofRecord],
) -> WalletVerificationRequestItem:
    attr, cond = _parse_request_predicate(req)
    return WalletVerificationRequestItem(
        id=req.id,
        bank_id=req.bank_id,
        bank_name=bank.full_name if bank else "Verified Bank",
        bank_organization=bank.organization_name if bank else None,
        request_type=req.request_type,
        requested_attribute=attr,
        condition=cond,
        purpose=req.purpose,
        required_claims_json=req.required_claims_json or [],
        status=req.status.value,
        created_at=req.created_at,
        expires_at=req.expires_at,
        consent=WalletConsentInfo.model_validate(consent) if consent else None,
        proof=WalletProofInfo.model_validate(proof) if proof else None,
    )


def _pick_holder_credential(
    db: Session,
    holder: User,
    credential_identifier: Optional[str] = None,
) -> Credential:
    """Resolve and validate an ACTIVE credential belonging to this holder."""
    creds = db.scalars(
        select(Credential)
        .where(Credential.user_id == holder.id)
        .order_by(desc(Credential.created_at))
    ).all()

    now = utcnow()
    dirty = False
    for c in creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.commit()

    chosen: Optional[Credential] = None
    if credential_identifier:
        for c in creds:
            if c.credential_id == credential_identifier or str(c.id) == credential_identifier:
                chosen = c
                break
        if chosen is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Selected credential was not found in your wallet.",
            )
    else:
        for c in creds:
            if c.effective_status == "ACTIVE":
                chosen = c
                break
        if chosen is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="No active identity credential found in your wallet. Request one from an Identity Issuer first.",
            )

    if chosen.effective_status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Selected credential is {chosen.effective_status} and cannot be used to generate a proof.",
        )
    if not chosen.signature_ed25519 or not chosen.issuer_public_key:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Selected credential is missing its issuer Ed25519 signature.",
        )
    return chosen


def _build_and_save_proof(
    db: Session,
    *,
    holder: User,
    ver_req: VerificationRequest,
    cred: Credential,
    request: Optional[Request],
) -> ProofRecord:
    """Generate and persist a privacy-preserving AGE proof strictly after approval."""
    attr, cond = _parse_request_predicate(ver_req)
    if attr != "AGE":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unsupported verification attribute '{attr}' in Phase 3. Supported: AGE >= 18.",
        )

    canonical_bytes = _canonical_bytes_for_credential(cred)
    try:
        proof_data = generate_age_predicate_proof(
            credential_id=cred.credential_id or str(cred.id),
            commitment_hash=cred.commitment_hash,
            issuer_signature_b64=cred.signature_ed25519 or "",
            issuer_public_key_b64=cred.issuer_public_key or "",
            canonical_credential_bytes=canonical_bytes,
            metadata=cred.metadata_json or {},
            request_id=str(ver_req.id),
            condition=cond,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    now = utcnow()
    proof_status = (
        ProofVerificationStatus.VERIFIED
        if proof_data["satisfied"]
        else ProofVerificationStatus.INVALID
    )

    proof = ProofRecord(
        verification_request_id=ver_req.id,
        credential_id=cred.id,
        user_id=holder.id,
        circuit_name=proof_data["circuit_name"],
        proof_hash=proof_data["proof_hash"],
        public_signals_json=proof_data["public_signals"],
        verification_status=proof_status,
        verified_at=now,
    )
    db.add(proof)
    ver_req.status = VerificationStatus.COMPLETED

    _log_wallet_event(
        db,
        actor=holder,
        action="PROOF_GENERATED",
        resource_type="proof",
        resource_id=str(ver_req.id),
        request=request,
        details={
            "circuit_name": proof_data["circuit_name"],
            "predicate": f"{attr} {cond}",
            "satisfied": proof_data["satisfied"],
            "credential_id": cred.credential_id or str(cred.id),
        },
    )
    return proof


def _load_wallet_requests(
    db: Session,
    holder: User,
    status_filter: str = "ALL",
) -> tuple[list[WalletVerificationRequestItem], dict[str, int]]:
    reqs = db.scalars(
        select(VerificationRequest)
        .where(VerificationRequest.user_id == holder.id)
        .order_by(desc(VerificationRequest.created_at))
    ).all()

    counts = {
        "ALL": len(reqs),
        "PENDING": 0,
        "APPROVED": 0,
        "DENIED": 0,
        "COMPLETED": 0,
    }
    for r in reqs:
        key = r.status.value
        counts[key] = counts.get(key, 0) + 1

    bank_ids = {r.bank_id for r in reqs}
    banks_map = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(bank_ids))).all()}
        if bank_ids
        else {}
    )

    req_ids = [r.id for r in reqs]
    consents_map: dict[UUID, ConsentRecord] = {}
    proofs_map: dict[UUID, ProofRecord] = {}
    if req_ids:
        for c in db.scalars(
            select(ConsentRecord)
            .where(ConsentRecord.verification_request_id.in_(req_ids))
            .order_by(desc(ConsentRecord.created_at))
        ).all():
            consents_map.setdefault(c.verification_request_id, c)
        for p in db.scalars(
            select(ProofRecord)
            .where(ProofRecord.verification_request_id.in_(req_ids))
            .order_by(desc(ProofRecord.created_at))
        ).all():
            proofs_map.setdefault(p.verification_request_id, p)

    norm = (status_filter or "ALL").upper()
    items: list[WalletVerificationRequestItem] = []
    for r in reqs:
        if norm != "ALL" and r.status.value != norm:
            continue
        items.append(
            _serialize_wallet_request(
                r,
                banks_map.get(r.bank_id),
                consents_map.get(r.id),
                proofs_map.get(r.id),
            )
        )
    return items, counts


@wallet_router.get("/overview", response_model=WalletOverviewResponse)
def wallet_overview(
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    creds = db.scalars(
        select(Credential)
        .where(Credential.user_id == current_user.id)
        .order_by(desc(Credential.created_at))
    ).all()

    now = utcnow()
    dirty = False
    for c in creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.commit()

    issuer_ids = {c.issuer_id for c in creds}
    issuers_map = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(issuer_ids))).all()}
        if issuer_ids
        else {}
    )
    wallet_creds = [_serialize_wallet_credential(c, issuers_map.get(c.issuer_id)) for c in creds]

    wallet_reqs, req_counts = _load_wallet_requests(db, current_user, "ALL")

    consents = db.scalars(
        select(ConsentRecord)
        .where(ConsentRecord.user_id == current_user.id)
        .order_by(desc(ConsentRecord.created_at))
        .limit(50)
    ).all()
    proofs = db.scalars(
        select(ProofRecord)
        .where(ProofRecord.user_id == current_user.id)
        .order_by(desc(ProofRecord.created_at))
        .limit(50)
    ).all()
    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == current_user.id)
        .order_by(desc(AuditLog.created_at))
        .limit(50)
    ).all()

    stats = {
        "total_credentials": len(wallet_creds),
        "active_credentials": sum(1 for c in wallet_creds if c.status == "ACTIVE"),
        "pending_requests": req_counts.get("PENDING", 0),
        "approved_requests": req_counts.get("APPROVED", 0),
        "denied_requests": req_counts.get("DENIED", 0),
        "completed_requests": req_counts.get("COMPLETED", 0),
        "consents_granted": sum(1 for c in consents if c.decision == ConsentDecision.GRANTED),
        "verified_proofs": sum(
            1 for p in proofs if p.verification_status == ProofVerificationStatus.VERIFIED
        ),
    }

    return WalletOverviewResponse(
        user=UserResponse.model_validate(current_user),
        stats=stats,
        request_counts=req_counts,
        credentials=wallet_creds,
        requests=wallet_reqs,
        consents=[WalletConsentInfo.model_validate(c) for c in consents],
        proofs=[WalletProofInfo.model_validate(p) for p in proofs],
        audit_logs=[AuditLogSummary.model_validate(log) for log in logs],
    )


@wallet_router.get("/credentials", response_model=list[WalletCredentialItem])
def wallet_credentials(
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    creds = db.scalars(
        select(Credential)
        .where(Credential.user_id == current_user.id)
        .order_by(desc(Credential.created_at))
    ).all()

    now = utcnow()
    dirty = False
    for c in creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.commit()

    issuer_ids = {c.issuer_id for c in creds}
    issuers_map = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(issuer_ids))).all()}
        if issuer_ids
        else {}
    )
    return [_serialize_wallet_credential(c, issuers_map.get(c.issuer_id)) for c in creds]


@wallet_router.get("/requests")
def wallet_requests(
    status_filter: str = Query(default="ALL", alias="status"),
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    items, counts = _load_wallet_requests(db, current_user, status_filter)
    return {"items": items, "total": len(items), "counts": counts}


@wallet_router.post(
    "/requests/{request_id}/consent",
    response_model=WalletVerificationRequestItem,
)
def submit_consent_decision(
    request_id: UUID,
    payload: ConsentActionRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    ver_req = db.scalar(
        select(VerificationRequest).where(
            VerificationRequest.id == request_id,
            VerificationRequest.user_id == current_user.id,
        )
    )
    if ver_req is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verification request not found in your wallet.",
        )
    if ver_req.status != VerificationStatus.PENDING:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"This request is already {ver_req.status.value} and cannot be decided again.",
        )

    bank = db.get(User, ver_req.bank_id)
    attr, cond = _parse_request_predicate(ver_req)
    now = utcnow()

    if payload.decision == "DENY":
        consent = ConsentRecord(
            user_id=current_user.id,
            verification_request_id=ver_req.id,
            decision=ConsentDecision.DENIED,
            disclosed_claims_json=[],
            granted_at=None,
        )
        db.add(consent)
        ver_req.status = VerificationStatus.DENIED
        _log_wallet_event(
            db,
            actor=current_user,
            action="CONSENT_DENIED",
            resource_type="verification_request",
            resource_id=str(ver_req.id),
            request=request,
            details={"bank_id": str(ver_req.bank_id), "predicate": f"{attr} {cond}"},
        )
        db.commit()
        db.refresh(ver_req)
        db.refresh(consent)
        return _serialize_wallet_request(ver_req, bank, consent, None)

    # APPROVE path: verify holder owns an ACTIVE signed credential before approving.
    cred = _pick_holder_credential(db, current_user, payload.credential_id)

    consent = ConsentRecord(
        user_id=current_user.id,
        verification_request_id=ver_req.id,
        decision=ConsentDecision.GRANTED,
        disclosed_claims_json=[f"{attr} {cond}"],
        granted_at=now,
    )
    db.add(consent)
    ver_req.status = VerificationStatus.APPROVED
    _log_wallet_event(
        db,
        actor=current_user,
        action="CONSENT_APPROVED",
        resource_type="verification_request",
        resource_id=str(ver_req.id),
        request=request,
        details={
            "bank_id": str(ver_req.bank_id),
            "credential_id": cred.credential_id or str(cred.id),
            "disclosed_claim": f"{attr} {cond}",
        },
    )

    proof: Optional[ProofRecord] = None
    if payload.generate_proof:
        proof = _build_and_save_proof(
            db,
            holder=current_user,
            ver_req=ver_req,
            cred=cred,
            request=request,
        )

    db.commit()
    db.refresh(ver_req)
    db.refresh(consent)
    if proof is not None:
        db.refresh(proof)
    return _serialize_wallet_request(ver_req, bank, consent, proof)


@wallet_router.post(
    "/requests/{request_id}/generate-proof",
    response_model=WalletVerificationRequestItem,
)
def generate_proof_for_approved_request(
    request_id: UUID,
    payload: GenerateProofRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    ver_req = db.scalar(
        select(VerificationRequest).where(
            VerificationRequest.id == request_id,
            VerificationRequest.user_id == current_user.id,
        )
    )
    if ver_req is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verification request not found in your wallet.",
        )

    consent = db.scalar(
        select(ConsentRecord)
        .where(ConsentRecord.verification_request_id == ver_req.id)
        .order_by(desc(ConsentRecord.created_at))
    )
    if consent is None or consent.decision != ConsentDecision.GRANTED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Proof generation requires explicit user approval first.",
        )

    existing_proof = db.scalar(
        select(ProofRecord).where(ProofRecord.verification_request_id == ver_req.id)
    )
    if existing_proof is not None or ver_req.status == VerificationStatus.COMPLETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A proof has already been generated for this verification request.",
        )

    cred = _pick_holder_credential(db, current_user, payload.credential_id)
    proof = _build_and_save_proof(
        db,
        holder=current_user,
        ver_req=ver_req,
        cred=cred,
        request=request,
    )
    db.commit()
    db.refresh(ver_req)
    db.refresh(proof)

    bank = db.get(User, ver_req.bank_id)
    return _serialize_wallet_request(ver_req, bank, consent, proof)


# Bank verification request creation is now handled in `bank_routes.py` (Phase 5)
# with CSPRNG nonces, expiry, and atomic replay prevention.
