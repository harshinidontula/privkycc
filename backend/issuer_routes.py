"""Phase 2: Identity Issuer API routes.

All endpoints require an authenticated `IDENTITY_ISSUER` role and keep the
Ed25519 private key strictly on the Python backend.
All identity attributes are mock identity records only (no Aadhaar integration).
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

if __package__:
    from .auth import hash_password, require_roles
    from .crypto_utils import (
        CREDENTIAL_COMMITMENT_FIELDS,
        POSEIDON_VERSION,
        build_canonical_credential_payload,
        compute_credential_commitment,
        field_element_from_str,
        generate_credential_salt,
        generate_unique_credential_id,
        get_active_issuer_public_key_info,
        get_key_fingerprint,
        sign_credential_payload,
        verify_credential_signature,
    )
    from .database import get_db
    from .eddsa_poseidon import (
        compute_age_circuit_commitment,
        get_issuer_bjj_public_key,
        get_issuer_bjj_seed,
        sign_poseidon,
    )
    from .models import AuditLog, Credential, CredentialStatus, User, UserRole, utcnow
    from .schemas import (
        AuditLogSummary,
        CredentialDetailResponse,
        CredentialSummary,
        IssueCredentialRequest,
        IssuerCredentialListResponse,
        IssuerPublicKeyResponse,
        MockIdentityDetails,
        RevokeCredentialRequest,
        UpdateExpiryRequest,
        VerifyCredentialResponse,
    )
else:
    from auth import hash_password, require_roles
    from crypto_utils import (
        CREDENTIAL_COMMITMENT_FIELDS,
        POSEIDON_VERSION,
        build_canonical_credential_payload,
        compute_credential_commitment,
        field_element_from_str,
        generate_credential_salt,
        generate_unique_credential_id,
        get_active_issuer_public_key_info,
        get_key_fingerprint,
        sign_credential_payload,
        verify_credential_signature,
    )
    from database import get_db
    from eddsa_poseidon import (
        compute_age_circuit_commitment,
        get_issuer_bjj_public_key,
        get_issuer_bjj_seed,
        sign_poseidon,
    )
    from models import AuditLog, Credential, CredentialStatus, User, UserRole, utcnow
    from schemas import (
        AuditLogSummary,
        CredentialDetailResponse,
        CredentialSummary,
        IssueCredentialRequest,
        IssuerCredentialListResponse,
        IssuerPublicKeyResponse,
        MockIdentityDetails,
        RevokeCredentialRequest,
        UpdateExpiryRequest,
        VerifyCredentialResponse,
    )

router = APIRouter(prefix="/api/issuer", tags=["Identity Issuer (Phase 2)"])


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: Optional[datetime]) -> Optional[str]:
    normalized = _ensure_utc(dt)
    if normalized is None:
        return None
    return normalized.replace(microsecond=0).isoformat()


def _log_event(
    db: Session,
    *,
    actor: User,
    action: str,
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
            resource_type="credential",
            resource_id=resource_id,
            ip_address=ip_address,
            details_json=details,
        )
    )


def _sync_expiry_status(cred: Credential, now: Optional[datetime] = None) -> bool:
    """Persist EXPIRED status when a non-revoked credential passes expires_at."""
    if cred.status == CredentialStatus.REVOKED:
        return False
    ref_now = now or utcnow()
    exp = _ensure_utc(cred.expires_at)
    if exp is not None and exp <= ref_now and cred.status != CredentialStatus.EXPIRED:
        cred.status = CredentialStatus.EXPIRED
        return True
    if exp is not None and exp > ref_now and cred.status == CredentialStatus.EXPIRED:
        cred.status = CredentialStatus.ACTIVE
        return True
    return False


def serialize_credential_summary(cred: Credential, holder: Optional[User] = None) -> CredentialSummary:
    meta = cred.metadata_json or {}
    return CredentialSummary(
        id=cred.id,
        credential_id=cred.credential_id or str(cred.id),
        credential_type=cred.credential_type,
        schema_version=cred.schema_version,
        status=cred.effective_status,
        commitment_hash=cred.commitment_hash,
        signature_algorithm=cred.signature_algorithm or "Ed25519",
        poseidon_version=cred.poseidon_version or POSEIDON_VERSION,
        kyc_tier=meta.get("kyc_tier"),
        holder_name=meta.get("full_name") or (holder.full_name if holder else None),
        holder_email=holder.email if holder else None,
        mock_id_number=meta.get("mock_id_number"),
        citizenship=meta.get("citizenship"),
        issued_at=cred.issued_at,
        expires_at=cred.expires_at,
        revoked_at=cred.revoked_at,
    )


def _get_issuer_credential(db: Session, issuer: User, identifier: str) -> Credential:
    """Look up a credential owned by this issuer via human credential_id or UUID."""
    cred = db.scalar(
        select(Credential).where(
            Credential.issuer_id == issuer.id,
            Credential.credential_id == identifier,
        )
    )
    if cred is None:
        try:
            uid = UUID(identifier)
        except ValueError:
            uid = None
        if uid is not None:
            cred = db.scalar(
                select(Credential).where(
                    Credential.issuer_id == issuer.id,
                    Credential.id == uid,
                )
            )
    if cred is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Credential not found for this issuer.",
        )
    return cred


def _build_detail_response(
    db: Session,
    cred: Credential,
    issuer: User,
) -> CredentialDetailResponse:
    holder = db.get(User, cred.user_id)
    meta = cred.metadata_json or {}
    cred_key = cred.credential_id or str(cred.id)

    logs = db.scalars(
        select(AuditLog)
        .where(
            AuditLog.resource_type == "credential",
            AuditLog.resource_id == cred_key,
        )
        .order_by(desc(AuditLog.created_at))
        .limit(30)
    ).all()

    key_id = get_key_fingerprint(cred.issuer_public_key) if cred.issuer_public_key else None

    return CredentialDetailResponse(
        id=cred.id,
        credential_id=cred_key,
        user_id=cred.user_id,
        issuer_id=cred.issuer_id,
        holder_name=holder.full_name if holder else meta.get("full_name", "Unknown"),
        holder_email=holder.email if holder else "",
        issuer_name=issuer.full_name,
        issuer_organization=issuer.organization_name,
        credential_type=cred.credential_type,
        schema_version=cred.schema_version,
        status=cred.effective_status,
        stored_status=cred.status.value,
        commitment_hash=cred.commitment_hash,
        commitment_dec=meta.get("commitment_dec"),
        commitment_fields=meta.get("commitment_fields") or list(CREDENTIAL_COMMITMENT_FIELDS),
        commitment_salt=meta.get("commitment_salt"),
        poseidon_version=cred.poseidon_version or POSEIDON_VERSION,
        signature_ed25519=cred.signature_ed25519,
        signature_algorithm=cred.signature_algorithm or "Ed25519",
        issuer_public_key=cred.issuer_public_key,
        issuer_key_id=key_id,
        mock_identity=MockIdentityDetails(
            full_name=meta.get("full_name", ""),
            date_of_birth=meta.get("date_of_birth", ""),
            address=meta.get("address", ""),
            mock_id_number=meta.get("mock_id_number", ""),
            citizenship=meta.get("citizenship", ""),
            kyc_tier=meta.get("kyc_tier", "TIER_2"),
            is_mock_identity=True,
        ),
        issued_at=cred.issued_at,
        issued_at_unix=meta.get("issued_at_unix"),
        expires_at=cred.expires_at,
        revoked_at=cred.revoked_at,
        revocation_reason=cred.revocation_reason,
        created_at=cred.created_at,
        updated_at=cred.updated_at,
        audit_logs=[AuditLogSummary.model_validate(log) for log in logs],
    )


def _canonical_bytes_for_credential(cred: Credential) -> bytes:
    meta = cred.metadata_json or {}
    issued_iso = meta.get("signed_issued_at_iso") or _iso_utc(cred.issued_at) or ""
    expires_iso = meta.get("signed_expires_at_iso")
    if expires_iso is None and cred.expires_at is not None:
        expires_iso = _iso_utc(cred.expires_at)

    return build_canonical_credential_payload(
        credential_id=cred.credential_id or str(cred.id),
        commitment_hash=cred.commitment_hash,
        holder_id=str(cred.user_id),
        issuer_id=str(cred.issuer_id),
        credential_type=cred.credential_type,
        kyc_tier=meta.get("kyc_tier", "TIER_2"),
        issued_at_iso=issued_iso,
        expires_at_iso=expires_iso,
        schema_version=cred.schema_version,
        poseidon_version=cred.poseidon_version or POSEIDON_VERSION,
    )


@router.get("/public-key", response_model=IssuerPublicKeyResponse)
def get_issuer_public_key(
    _issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
):
    try:
        info = get_active_issuer_public_key_info()
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    return IssuerPublicKeyResponse(**info)


@router.post(
    "/credentials",
    response_model=CredentialDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def issue_credential(
    payload: IssueCredentialRequest,
    request: Request,
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    # Find or register the identity holder (USER role only).
    holder = db.scalar(select(User).where(User.email == payload.holder_email))
    created_new_holder = False

    if holder is not None:
        if holder.role != UserRole.USER:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This email belongs to a non-USER account and cannot receive a holder credential.",
            )
    else:
        raw_password = payload.holder_password or secrets.token_urlsafe(20)
        holder = User(
            email=payload.holder_email,
            full_name=payload.full_name,
            password_hash=hash_password(raw_password),
            role=UserRole.USER,
            is_active=True,
        )
        db.add(holder)
        db.flush()
        created_new_holder = True

    issued_at = utcnow().replace(microsecond=0)
    issued_at_unix = int(issued_at.timestamp())
    expires_at = (issued_at + timedelta(days=payload.validity_days)).replace(microsecond=0)
    credential_id = generate_unique_credential_id()
    salt = generate_credential_salt()

    commitment = compute_credential_commitment(
        credential_id=credential_id,
        full_name=payload.full_name,
        date_of_birth=payload.date_of_birth,
        address=payload.address,
        mock_id_number=payload.mock_id_number.upper(),
        citizenship=payload.citizenship.upper(),
        kyc_tier=payload.kyc_tier,
        issued_at_unix=issued_at_unix,
        salt=salt,
    )

    issued_iso = _iso_utc(issued_at) or ""
    expires_iso = _iso_utc(expires_at)

    canonical_bytes = build_canonical_credential_payload(
        credential_id=credential_id,
        commitment_hash=commitment["commitment_hex"],
        holder_id=str(holder.id),
        issuer_id=str(issuer.id),
        credential_type=payload.credential_type.upper(),
        kyc_tier=payload.kyc_tier,
        issued_at_iso=issued_iso,
        expires_at_iso=expires_iso,
        schema_version="2.0",
        poseidon_version=POSEIDON_VERSION,
    )

    try:
        sig_info = sign_credential_payload(canonical_bytes)
        bjj_seed = get_issuer_bjj_seed()
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    # Phase 4: Compute Poseidon(5) age commitment & sign with EdDSA-Poseidon on Baby Jubjub
    # so the holder's browser can generate a real Groth16 proof in `circuits/age.circom`.
    dob_parts = payload.date_of_birth.split("-")
    dob_year, dob_month, dob_day = int(dob_parts[0]), int(dob_parts[1]), int(dob_parts[2])
    cred_id_field = field_element_from_str(credential_id)
    zk_commitment_int = compute_age_circuit_commitment(
        credential_id_field=cred_id_field,
        dob_year=dob_year,
        dob_month=dob_month,
        dob_day=dob_day,
        salt=int(salt),
    )
    eddsa_sig = sign_poseidon(bjj_seed, zk_commitment_int)
    zk_age_credential = {
        "circuit": "age_gte_18_groth16",
        "credentialIdField": str(cred_id_field),
        "dobYear": str(dob_year),
        "dobMonth": str(dob_month),
        "dobDay": str(dob_day),
        "salt": str(salt),
        "credentialCommitment": str(zk_commitment_int),
        "sigR8x": eddsa_sig["R8x"],
        "sigR8y": eddsa_sig["R8y"],
        "sigS": eddsa_sig["S"],
        "issuerPubKeyX": eddsa_sig["Ax"],
        "issuerPubKeyY": eddsa_sig["Ay"],
    }

    metadata = {
        "is_mock_identity": True,
        "full_name": payload.full_name,
        "date_of_birth": payload.date_of_birth,
        "address": payload.address,
        "mock_id_number": payload.mock_id_number.upper(),
        "citizenship": payload.citizenship.upper(),
        "kyc_tier": payload.kyc_tier,
        "issued_at_unix": issued_at_unix,
        "signed_issued_at_iso": issued_iso,
        "signed_expires_at_iso": expires_iso,
        "commitment_salt": salt,
        "commitment_dec": commitment["commitment_dec"],
        "commitment_fields": commitment["input_fields"],
        "issuer_key_id": sig_info["key_id"],
        "zk_age_credential": zk_age_credential,
    }

    cred = Credential(
        credential_id=credential_id,
        user_id=holder.id,
        issuer_id=issuer.id,
        credential_type=payload.credential_type.upper(),
        commitment_hash=commitment["commitment_hex"],
        schema_version="2.0",
        status=CredentialStatus.ACTIVE,
        signature_ed25519=sig_info["signature_b64"],
        issuer_public_key=sig_info["public_key_b64"],
        signature_algorithm=sig_info["algorithm"],
        poseidon_version=POSEIDON_VERSION,
        metadata_json=metadata,
        issued_at=issued_at,
        expires_at=expires_at,
    )
    db.add(cred)

    _log_event(
        db,
        actor=issuer,
        action="CREDENTIAL_ISSUED",
        resource_id=credential_id,
        request=request,
        details={
            "holder_email": holder.email,
            "created_new_holder": created_new_holder,
            "kyc_tier": payload.kyc_tier,
            "credential_type": cred.credential_type,
            "key_id": sig_info["key_id"],
            "poseidon_version": POSEIDON_VERSION,
        },
    )
    db.commit()
    db.refresh(cred)
    return _build_detail_response(db, cred, issuer)


@router.get("/credentials", response_model=IssuerCredentialListResponse)
def list_and_search_credentials(
    q: Optional[str] = Query(default=None, max_length=120),
    status_filter: Optional[str] = Query(default="ALL", alias="status"),
    kyc_tier: Optional[str] = Query(default="ALL"),
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    all_creds = db.scalars(
        select(Credential)
        .where(Credential.issuer_id == issuer.id)
        .order_by(desc(Credential.created_at))
    ).all()

    now = utcnow()
    dirty = False
    for c in all_creds:
        if _sync_expiry_status(c, now):
            dirty = True
    if dirty:
        db.commit()

    holders_map: dict[UUID, User] = {}
    holder_ids = {c.user_id for c in all_creds}
    if holder_ids:
        holders = db.scalars(select(User).where(User.id.in_(holder_ids))).all()
        holders_map = {h.id: h for h in holders}

    counts = {"ALL": len(all_creds), "ACTIVE": 0, "EXPIRED": 0, "REVOKED": 0}
    for c in all_creds:
        eff = c.effective_status
        counts[eff] = counts.get(eff, 0) + 1

    norm_status = (status_filter or "ALL").upper()
    norm_tier = (kyc_tier or "ALL").upper()
    norm_q = (q or "").strip().lower()

    items: list[CredentialSummary] = []
    for c in all_creds:
        holder = holders_map.get(c.user_id)
        meta = c.metadata_json or {}
        eff = c.effective_status

        if norm_status != "ALL" and eff != norm_status:
            continue
        if norm_tier != "ALL" and (meta.get("kyc_tier") or "").upper() != norm_tier:
            continue
        if norm_q:
            haystack = " ".join(
                str(x or "")
                for x in (
                    c.credential_id,
                    c.credential_type,
                    c.commitment_hash,
                    meta.get("full_name"),
                    meta.get("mock_id_number"),
                    meta.get("citizenship"),
                    holder.email if holder else "",
                    holder.full_name if holder else "",
                )
            ).lower()
            if norm_q not in haystack:
                continue

        items.append(serialize_credential_summary(c, holder))

    return IssuerCredentialListResponse(items=items, total=len(items), counts=counts)


@router.get("/credentials/{credential_id}", response_model=CredentialDetailResponse)
def get_credential_detail(
    credential_id: str,
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    cred = _get_issuer_credential(db, issuer, credential_id)
    if _sync_expiry_status(cred):
        db.commit()
        db.refresh(cred)
    return _build_detail_response(db, cred, issuer)


@router.post("/credentials/{credential_id}/verify", response_model=VerifyCredentialResponse)
def verify_credential(
    credential_id: str,
    request: Request,
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    cred = _get_issuer_credential(db, issuer, credential_id)
    if _sync_expiry_status(cred):
        db.commit()
        db.refresh(cred)

    meta = cred.metadata_json or {}
    cred_key = cred.credential_id or str(cred.id)

    # 1. Verify Ed25519 signature over canonical credential payload
    canonical_bytes = _canonical_bytes_for_credential(cred)
    sig_valid = False
    if cred.signature_ed25519 and cred.issuer_public_key:
        sig_valid = verify_credential_signature(
            payload_bytes=canonical_bytes,
            signature_b64=cred.signature_ed25519,
            public_key_b64=cred.issuer_public_key,
        )

    # 2. Recompute circomlib BN254 Poseidon commitment from stored mock identity + salt
    recomputed_hex = None
    commitment_valid = False
    try:
        recomputed = compute_credential_commitment(
            credential_id=cred_key,
            full_name=meta["full_name"],
            date_of_birth=meta["date_of_birth"],
            address=meta["address"],
            mock_id_number=meta["mock_id_number"],
            citizenship=meta["citizenship"],
            kyc_tier=meta["kyc_tier"],
            issued_at_unix=int(meta["issued_at_unix"]),
            salt=str(meta["commitment_salt"]),
        )
        recomputed_hex = recomputed["commitment_hex"]
        commitment_valid = recomputed_hex.lower() == cred.commitment_hash.lower()
    except Exception:
        commitment_valid = False

    overall_valid = sig_valid and commitment_valid
    eff_status = cred.effective_status

    if not overall_valid:
        message = "Cryptographic check failed: signature or Poseidon commitment mismatch."
    elif eff_status == CredentialStatus.REVOKED.value:
        message = "Signature and commitment are authentic, but this credential is REVOKED."
    elif eff_status == CredentialStatus.EXPIRED.value:
        message = "Signature and commitment are authentic, but this credential is EXPIRED."
    else:
        message = "Ed25519 signature and BN254 Poseidon commitment are cryptographically valid."

    _log_event(
        db,
        actor=issuer,
        action="CREDENTIAL_SIGNATURE_VERIFIED" if overall_valid else "CREDENTIAL_SIGNATURE_INVALID",
        resource_id=cred_key,
        request=request,
        details={
            "signature_valid": sig_valid,
            "commitment_valid": commitment_valid,
            "effective_status": eff_status,
        },
    )
    db.commit()

    return VerifyCredentialResponse(
        credential_id=cred_key,
        signature_valid=sig_valid,
        commitment_valid=commitment_valid,
        overall_valid=overall_valid,
        effective_status=eff_status,
        algorithm=cred.signature_algorithm or "Ed25519",
        key_id=get_key_fingerprint(cred.issuer_public_key) if cred.issuer_public_key else None,
        issuer_public_key=cred.issuer_public_key,
        poseidon_version=cred.poseidon_version or POSEIDON_VERSION,
        stored_commitment_hex=cred.commitment_hash,
        recomputed_commitment_hex=recomputed_hex,
        verified_at=utcnow(),
        message=message,
    )


@router.post("/credentials/{credential_id}/revoke", response_model=CredentialDetailResponse)
def revoke_credential(
    credential_id: str,
    payload: RevokeCredentialRequest,
    request: Request,
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    cred = _get_issuer_credential(db, issuer, credential_id)
    if cred.status == CredentialStatus.REVOKED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This credential has already been revoked.",
        )

    now = utcnow()
    cred.status = CredentialStatus.REVOKED
    cred.revoked_at = now
    cred.revocation_reason = payload.reason

    _log_event(
        db,
        actor=issuer,
        action="CREDENTIAL_REVOKED",
        resource_id=cred.credential_id or str(cred.id),
        request=request,
        details={"reason": payload.reason},
    )
    db.commit()
    db.refresh(cred)
    return _build_detail_response(db, cred, issuer)


@router.patch("/credentials/{credential_id}/expiry", response_model=CredentialDetailResponse)
def update_credential_expiry(
    credential_id: str,
    payload: UpdateExpiryRequest,
    request: Request,
    issuer: User = Depends(require_roles(UserRole.IDENTITY_ISSUER)),
    db: Session = Depends(get_db),
):
    cred = _get_issuer_credential(db, issuer, credential_id)
    if cred.status == CredentialStatus.REVOKED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot modify expiry on a revoked credential.",
        )

    new_expiry = _ensure_utc(payload.expires_at)
    if new_expiry is None:
        raise HTTPException(status_code=422, detail="Invalid expiry timestamp.")
    new_expiry = new_expiry.replace(microsecond=0)
    new_expires_iso = _iso_utc(new_expiry)

    meta = dict(cred.metadata_json or {})
    meta["signed_expires_at_iso"] = new_expires_iso

    cred.expires_at = new_expiry
    cred.metadata_json = meta
    cred.status = CredentialStatus.EXPIRED if new_expiry <= utcnow() else CredentialStatus.ACTIVE

    # Re-sign canonical payload so the issuer Ed25519 signature stays valid
    # after an authorized lifecycle expiry change.
    canonical_bytes = _canonical_bytes_for_credential(cred)
    try:
        sig_info = sign_credential_payload(canonical_bytes)
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    cred.signature_ed25519 = sig_info["signature_b64"]
    cred.issuer_public_key = sig_info["public_key_b64"]
    cred.signature_algorithm = sig_info["algorithm"]
    meta["issuer_key_id"] = sig_info["key_id"]
    cred.metadata_json = meta

    _log_event(
        db,
        actor=issuer,
        action="CREDENTIAL_EXPIRY_UPDATED",
        resource_id=cred.credential_id or str(cred.id),
        request=request,
        details={
            "new_expires_at": new_expires_iso,
            "resulting_status": cred.status.value,
            "re_signed": True,
        },
    )
    db.commit()
    db.refresh(cred)
    return _build_detail_response(db, cred, issuer)
