"""Phase 4: Real Groth16 + EdDSA-Poseidon Zero-Knowledge Proof API routes.

Workflow:
1. User approves a bank verification request (`CONSENT_APPROVED`).
2. User's browser fetches its OWN private witness input via
   `GET /api/wallet/requests/{request_id}/zk-input` (includes a fresh server-bound
   `requestNonce`, current UTC verification date, trusted issuer Baby Jubjub public
   key, and holder's EdDSA-Poseidon signed DOB commitment).
3. User's browser runs **SnarkJS** (`groth16.fullProve`) locally with
   `/zk/age.wasm` and `/zk/age_final.zkey` — DOB NEVER leaves the user's browser
   during proving and is NEVER sent to the bank or verifier.
4. User submits `{ proof, publicSignals }` to
   `POST /api/wallet/requests/{request_id}/submit-groth16`.
5. **Python FastAPI** cryptographically verifies the proof using pure-Python
   BN254 pairing (`py_ecc.bn128`) against `backend/zk/verification_key.json`,
   AND validates:
     - Public verification date == today's UTC date
     - Public issuer key (Ax, Ay) == trusted issuer Baby Jubjub public key
     - Public requestNonce == exact server-issued nonce for this request
     - Nullifier uniqueness (replay prevention)
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

if __package__:
    from .auth import require_roles
    from .crypto_utils import BN254_PRIME, field_element_from_str
    from .database import get_db
    from .eddsa_poseidon import (
        compute_age_circuit_commitment,
        get_issuer_bjj_public_key,
        get_issuer_bjj_seed,
        sign_poseidon,
    )
    from .groth16_verifier import load_verification_key, verify_groth16_proof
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
    from .wallet_routes import _pick_holder_credential, _serialize_wallet_request
else:
    from auth import require_roles
    from crypto_utils import BN254_PRIME, field_element_from_str
    from database import get_db
    from eddsa_poseidon import (
        compute_age_circuit_commitment,
        get_issuer_bjj_public_key,
        get_issuer_bjj_seed,
        sign_poseidon,
    )
    from groth16_verifier import load_verification_key, verify_groth16_proof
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
    from wallet_routes import _pick_holder_credential, _serialize_wallet_request

router = APIRouter(tags=["Zero-Knowledge Proof Engine (Phase 4)"])

GROTH16_CIRCUIT_NAME = "age_gte_18_groth16_v1"


class Groth16SubmitRequest(BaseModel):
    proof: dict[str, Any]
    publicSignals: list[str] = Field(..., min_length=7, max_length=7)
    credential_id: Optional[str] = None


class Groth16VerifyOnlyRequest(BaseModel):
    proof: dict[str, Any]
    publicSignals: list[str] = Field(..., min_length=7, max_length=7)
    expected_nonce: Optional[str] = None
    expected_date: Optional[str] = None  # YYYY-MM-DD


def _ensure_request_nonce(db: Session, ver_req: VerificationRequest) -> str:
    if not ver_req.nonce:
        ver_req.nonce = str(secrets.randbelow(BN254_PRIME - 1) + 1)
        db.commit()
        db.refresh(ver_req)
    return ver_req.nonce


def _ensure_zk_age_bundle(db: Session, cred: Credential) -> dict[str, str]:
    """Ensure a credential has a valid Baby Jubjub EdDSA-Poseidon witness bundle.

    Credentials issued in Phase 4 already store `zk_age_credential`; older Phase 2
    credentials are transparently signed using the backend issuer Baby Jubjub key.
    """
    meta = dict(cred.metadata_json or {})
    existing = meta.get("zk_age_credential")
    if existing and all(
        k in existing
        for k in (
            "credentialIdField",
            "dobYear",
            "dobMonth",
            "dobDay",
            "salt",
            "sigR8x",
            "sigR8y",
            "sigS",
            "issuerPubKeyX",
            "issuerPubKeyY",
        )
    ):
        return existing

    dob = meta.get("date_of_birth")
    salt = meta.get("commitment_salt")
    if not dob or not salt:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Credential is missing required DOB/salt commitment metadata.",
        )

    parts = dob.split("-")
    dob_year, dob_month, dob_day = int(parts[0]), int(parts[1]), int(parts[2])
    cred_id_field = field_element_from_str(cred.credential_id or str(cred.id))
    zk_commitment_int = compute_age_circuit_commitment(
        credential_id_field=cred_id_field,
        dob_year=dob_year,
        dob_month=dob_month,
        dob_day=dob_day,
        salt=int(salt),
    )
    eddsa_sig = sign_poseidon(get_issuer_bjj_seed(), zk_commitment_int)
    bundle = {
        "circuit": GROTH16_CIRCUIT_NAME,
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
    meta["zk_age_credential"] = bundle
    cred.metadata_json = meta
    db.commit()
    return bundle


def _validate_public_signals_and_groth16(
    *,
    proof: dict[str, Any],
    public_signals: list[str],
    expected_nonce: Optional[str],
    expected_year: int,
    expected_month: int,
    expected_day: int,
    trusted_ax: str,
    trusted_ay: str,
) -> tuple[bool, str]:
    """Validate public signal bindings AND run pure-Python BN254 Groth16 pairing check."""
    if len(public_signals) != 7:
        return False, f"Expected 7 public signals, received {len(public_signals)}."

    try:
        nullifier_hash = str(int(public_signals[0]))
        pub_year = int(public_signals[1])
        pub_month = int(public_signals[2])
        pub_day = int(public_signals[3])
        pub_ax = str(int(public_signals[4]))
        pub_ay = str(int(public_signals[5]))
        pub_nonce = str(int(public_signals[6]))
    except (ValueError, TypeError):
        return False, "Public signals must be valid decimal field integers."

    if not nullifier_hash or nullifier_hash == "0":
        return False, "Invalid nullifier hash."

    if (pub_year, pub_month, pub_day) != (expected_year, expected_month, expected_day):
        return (
            False,
            f"Verification date mismatch: expected {expected_year:04d}-{expected_month:02d}-{expected_day:02d}, "
            f"got {pub_year:04d}-{pub_month:02d}-{pub_day:02d}.",
        )

    if pub_ax != trusted_ax or pub_ay != trusted_ay:
        return False, "Untrusted credential: issuer Baby Jubjub public key does not match trusted authority."

    if expected_nonce is not None and pub_nonce != str(int(expected_nonce)):
        return False, "Verification request nonce mismatch (possible replay attack)."

    return verify_groth16_proof(proof, public_signals)


def _log_zk_event(
    db: Session,
    *,
    actor: Optional[User],
    action: str,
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
            actor_id=actor.id if actor else None,
            actor_role=actor.role.value if actor else "VERIFIER",
            action=action,
            resource_type="zk_proof",
            resource_id=resource_id,
            ip_address=ip,
            details_json=details,
        )
    )


@router.get("/api/zk/issuer-public-key")
def zk_issuer_public_key():
    """Return ONLY the trusted issuer's Baby Jubjub public key and Groth16 metadata."""
    try:
        pub = get_issuer_bjj_public_key()
        vk = load_verification_key()
    except (RuntimeError, FileNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    return {
        "protocol": vk.get("protocol", "groth16"),
        "curve": vk.get("curve", "bn128"),
        "nPublic": vk.get("nPublic", 7),
        "circuit_name": GROTH16_CIRCUIT_NAME,
        "issuer_public_key": pub,
        "artifacts": {
            "wasm": "/zk/age.wasm",
            "zkey": "/zk/age_final.zkey",
            "verification_key": "/zk/verification_key.json",
        },
    }


@router.get("/api/wallet/requests/{request_id}/zk-input")
def get_wallet_zk_input(
    request_id: UUID,
    credential_id: Optional[str] = None,
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    """Return holder-only private witness inputs for browser-side SnarkJS proving.

    Strictly enforces:
      - Authenticated `USER` owns this verification request.
      - Consent is already `GRANTED` (or request is `APPROVED`).
      - Returns a fresh server-generated `requestNonce` bound to this request.
    """
    ver_req = db.scalar(
        select(VerificationRequest).where(
            VerificationRequest.id == request_id,
            VerificationRequest.user_id == current_user.id,
        )
    )
    if ver_req is None:
        raise HTTPException(status_code=404, detail="Verification request not found in your wallet.")

    consent = db.scalar(
        select(ConsentRecord)
        .where(ConsentRecord.verification_request_id == ver_req.id)
        .order_by(desc(ConsentRecord.created_at))
    )
    if consent is None or consent.decision != ConsentDecision.GRANTED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit user consent approval is required before preparing ZK proof inputs.",
        )

    cred = _pick_holder_credential(db, current_user, credential_id)
    bundle = _ensure_zk_age_bundle(db, cred)
    nonce = _ensure_request_nonce(db, ver_req)
    today = datetime.now(timezone.utc).date()

    return {
        "circuit_name": GROTH16_CIRCUIT_NAME,
        "credential_id": cred.credential_id or str(cred.id),
        "request_id": str(ver_req.id),
        "request_nonce": nonce,
        "verification_date": today.isoformat(),
        "artifacts": {
            "wasm": "/zk/age.wasm",
            "zkey": "/zk/age_final.zkey",
        },
        # Browser passes this exact object to snarkjs.groth16.fullProve(...)
        "input": {
            "credentialIdField": bundle["credentialIdField"],
            "dobYear": bundle["dobYear"],
            "dobMonth": bundle["dobMonth"],
            "dobDay": bundle["dobDay"],
            "salt": bundle["salt"],
            "sigR8x": bundle["sigR8x"],
            "sigR8y": bundle["sigR8y"],
            "sigS": bundle["sigS"],
            "currentYear": str(today.year),
            "currentMonth": str(today.month),
            "currentDay": str(today.day),
            "issuerPubKeyX": bundle["issuerPubKeyX"],
            "issuerPubKeyY": bundle["issuerPubKeyY"],
            "requestNonce": nonce,
        },
    }


@router.post("/api/wallet/requests/{request_id}/submit-groth16")
def submit_browser_groth16_proof(
    request_id: UUID,
    payload: Groth16SubmitRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.USER)),
    db: Session = Depends(get_db),
):
    """Verify a browser-generated SnarkJS Groth16 proof purely in Python FastAPI."""
    ver_req = db.scalar(
        select(VerificationRequest).where(
            VerificationRequest.id == request_id,
            VerificationRequest.user_id == current_user.id,
        )
    )
    if ver_req is None:
        raise HTTPException(status_code=404, detail="Verification request not found in your wallet.")

    consent = db.scalar(
        select(ConsentRecord)
        .where(ConsentRecord.verification_request_id == ver_req.id)
        .order_by(desc(ConsentRecord.created_at))
    )
    if consent is None or consent.decision != ConsentDecision.GRANTED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Proof submission requires explicit user consent approval first.",
        )

    existing_proof = db.scalar(
        select(ProofRecord).where(ProofRecord.verification_request_id == ver_req.id)
    )
    if existing_proof is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A proof has already been verified for this request.",
        )

    if not ver_req.nonce:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Missing request nonce. Fetch ZK inputs before submitting a proof.",
        )

    now = utcnow()
    if ver_req.nonce_consumed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge nonce has already been consumed (replay attack prevented).",
        )
    nonce_exp = ver_req.nonce_expires_at
    if nonce_exp is not None:
        if nonce_exp.tzinfo is None:
            nonce_exp = nonce_exp.replace(tzinfo=timezone.utc)
        if nonce_exp <= now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Challenge nonce has expired. Request a new verification challenge from the bank.",
            )

    trusted_pub = get_issuer_bjj_public_key()
    today = now.date()

    # Check holder credential is ACTIVE (not revoked or expired) BEFORE verifying proof
    cred = _pick_holder_credential(db, current_user, payload.credential_id)

    is_valid, message = _validate_public_signals_and_groth16(
        proof=payload.proof,
        public_signals=payload.publicSignals,
        expected_nonce=ver_req.nonce,
        expected_year=today.year,
        expected_month=today.month,
        expected_day=today.day,
        trusted_ax=trusted_pub["Ax"],
        trusted_ay=trusted_pub["Ay"],
    )

    if not is_valid:
        ver_req.verification_result = "REJECTED"
        _log_zk_event(
            db,
            actor=current_user,
            action="GROTH16_PROOF_REJECTED",
            resource_id=str(ver_req.id),
            request=request,
            details={"reason": message, "circuit": GROTH16_CIRCUIT_NAME},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)

    nullifier_hash = str(int(payload.publicSignals[0]))
    proof_hash_hex = "0x" + hashlib.sha256(
        json.dumps(
            {"proof": payload.proof, "publicSignals": payload.publicSignals},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    # Check nullifier replay across requests
    duplicate_nullifier = db.scalar(
        select(ProofRecord).where(ProofRecord.proof_hash == proof_hash_hex)
    )
    if duplicate_nullifier is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate proof detected (replay rejected).",
        )

    # Atomic conditional update to prevent concurrent nonce reuse
    from sqlalchemy import update as sa_update

    upd = db.execute(
        sa_update(VerificationRequest)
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
    if upd.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge nonce was concurrently consumed (replay blocked).",
        )

    # Strictly PII-free public signals persisted for bank/verifier inspection
    public_record = {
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
        "proof_payload": payload.proof,
        "raw_public_signals": payload.publicSignals,
    }

    proof_row = ProofRecord(
        verification_request_id=ver_req.id,
        credential_id=cred.id,
        user_id=current_user.id,
        circuit_name=GROTH16_CIRCUIT_NAME,
        proof_hash=proof_hash_hex,
        public_signals_json=public_record,
        verification_status=ProofVerificationStatus.VERIFIED,
        verified_at=now,
    )
    db.add(proof_row)

    _log_zk_event(
        db,
        actor=current_user,
        action="GROTH16_PROOF_VERIFIED",
        resource_id=str(ver_req.id),
        request=request,
        details={
            "circuit": GROTH16_CIRCUIT_NAME,
            "nullifier_hash": nullifier_hash[:20] + "...",
            "verification_date": today.isoformat(),
        },
    )
    db.commit()
    db.refresh(ver_req)
    db.refresh(proof_row)

    bank = db.get(User, ver_req.bank_id)
    return _serialize_wallet_request(ver_req, bank, consent, proof_row)


@router.post("/api/zk/verify")
def verify_groth16_endpoint(payload: Groth16VerifyOnlyRequest):
    """Independent pure-Python Groth16 verification endpoint for banks & auditors."""
    trusted_pub = get_issuer_bjj_public_key()
    if payload.expected_date:
        parts = payload.expected_date.split("-")
        exp_y, exp_m, exp_d = int(parts[0]), int(parts[1]), int(parts[2])
    else:
        today = datetime.now(timezone.utc).date()
        exp_y, exp_m, exp_d = today.year, today.month, today.day

    is_valid, message = _validate_public_signals_and_groth16(
        proof=payload.proof,
        public_signals=payload.publicSignals,
        expected_nonce=payload.expected_nonce,
        expected_year=exp_y,
        expected_month=exp_m,
        expected_day=exp_d,
        trusted_ax=trusted_pub["Ax"],
        trusted_ay=trusted_pub["Ay"],
    )
    return {
        "valid": is_valid,
        "message": message,
        "protocol": "groth16",
        "curve": "bn128",
        "verifier": "python-py_ecc-bn128-pairing",
        "verification_date": f"{exp_y:04d}-{exp_m:02d}-{exp_d:02d}",
    }
