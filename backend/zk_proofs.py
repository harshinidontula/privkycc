"""Privacy-preserving proof generation utilities for PrivKYC Phase 3.

Supports `AGE >= 18` predicate verification bound to an issued BN254 Poseidon
credential commitment and verified Ed25519 issuer signature.

PRIVACY GUARANTEE:
Public signals and proof payloads NEVER contain raw date of birth, exact age,
address, mock ID number, full name, or commitment blinding salt.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Optional

if __package__:
    from .crypto_utils import (
        POSEIDON_VERSION,
        compute_credential_commitment,
        field_element_from_str,
        get_key_fingerprint,
        poseidon_hash,
        verify_credential_signature,
    )
else:
    from crypto_utils import (
        POSEIDON_VERSION,
        compute_credential_commitment,
        field_element_from_str,
        get_key_fingerprint,
        poseidon_hash,
        verify_credential_signature,
    )

AGE_CIRCUIT_NAME = "age_gte_18_v1"
PROOF_SCHEME_VERSION = "poseidon-bn254-commitment-proof-v1"


def compute_is_age_at_least(
    date_of_birth: str,
    min_age: int = 18,
    reference_date: Optional[date] = None,
) -> bool:
    """Return True iff the person born on YYYY-MM-DD is at least `min_age` years old."""
    dob = datetime.strptime(date_of_birth.strip(), "%Y-%m-%d").date()
    ref = reference_date or datetime.now(timezone.utc).date()
    years = ref.year - dob.year - ((ref.month, ref.day) < (dob.month, dob.day))
    return years >= min_age


def _parse_age_threshold(condition: str) -> int:
    """Extract numeric age threshold from conditions like '>= 18' or '>=18'."""
    cleaned = condition.strip().replace(" ", "")
    if cleaned.startswith(">="):
        return int(cleaned[2:])
    if cleaned.isdigit():
        return int(cleaned)
    return 18


def generate_age_predicate_proof(
    *,
    credential_id: str,
    commitment_hash: str,
    issuer_signature_b64: str,
    issuer_public_key_b64: str,
    canonical_credential_bytes: bytes,
    metadata: dict[str, Any],
    request_id: str,
    condition: str = ">= 18",
    reference_date: Optional[date] = None,
) -> dict[str, Any]:
    """Generate a Poseidon-bound AGE >= N proof after consent approval.

    Strictly verifies the issuer's Ed25519 signature and Poseidon commitment
    before evaluating the predicate. Never leaks DOB, exact age, address, or ID.
    """
    ref = reference_date or datetime.now(timezone.utc).date()
    min_age = _parse_age_threshold(condition)
    if min_age <= 0 or min_age > 150:
        raise ValueError(f"Unsupported age threshold: {min_age}")

    # 1. Verify issuer Ed25519 signature authenticity.
    sig_valid = verify_credential_signature(
        payload_bytes=canonical_credential_bytes,
        signature_b64=issuer_signature_b64,
        public_key_b64=issuer_public_key_b64,
    )
    if not sig_valid:
        raise ValueError("Cannot generate proof: issuer Ed25519 signature is invalid.")

    # 2. Verify BN254 Poseidon commitment integrity against stored mock identity.
    recomputed = compute_credential_commitment(
        credential_id=credential_id,
        full_name=metadata["full_name"],
        date_of_birth=metadata["date_of_birth"],
        address=metadata["address"],
        mock_id_number=metadata["mock_id_number"],
        citizenship=metadata["citizenship"],
        kyc_tier=metadata["kyc_tier"],
        issued_at_unix=int(metadata["issued_at_unix"]),
        salt=str(metadata["commitment_salt"]),
    )
    if recomputed["commitment_hex"].lower() != commitment_hash.lower():
        raise ValueError("Cannot generate proof: Poseidon credential commitment mismatch.")

    # 3. Evaluate predicate privately inside backend prover (never exposed raw).
    satisfied = compute_is_age_at_least(metadata["date_of_birth"], min_age=min_age, reference_date=ref)

    # 4. Bind nullifier & proof hash to credential commitment + request ID via Poseidon BN254.
    commitment_fe = int(commitment_hash, 16) if commitment_hash.startswith("0x") else int(commitment_hash)
    request_fe = field_element_from_str(request_id)
    salt_fe = int(metadata["commitment_salt"])
    ref_yyyymmdd = ref.year * 10000 + ref.month * 100 + ref.day

    nullifier_int = poseidon_hash([commitment_fe, request_fe, salt_fe])
    proof_int = poseidon_hash([commitment_fe, nullifier_int, ref_yyyymmdd, min_age, int(satisfied)])

    nullifier_hex = f"0x{nullifier_int:064x}"
    proof_hash_hex = f"0x{proof_int:064x}"

    # 5. Construct strictly PII-free public signals for the bank verifier.
    public_signals = {
        "circuit_name": AGE_CIRCUIT_NAME,
        "proof_scheme": PROOF_SCHEME_VERSION,
        "poseidon_version": POSEIDON_VERSION,
        "attribute": "AGE",
        "condition": f">= {min_age}",
        "predicate": f"AGE >= {min_age}",
        "min_age": min_age,
        "satisfied": satisfied,
        "reference_date": ref.isoformat(),
        "credential_commitment": commitment_hash,
        "nullifier_hash": nullifier_hex,
        "issuer_key_id": get_key_fingerprint(issuer_public_key_b64),
        "issuer_signature_verified": True,
    }

    return {
        "circuit_name": AGE_CIRCUIT_NAME,
        "proof_hash": proof_hash_hex,
        "public_signals": public_signals,
        "satisfied": satisfied,
    }
