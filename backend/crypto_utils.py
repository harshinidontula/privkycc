"""Cryptographic utilities for PrivKYC Phase 2: Identity Issuer.

Includes:
1. Circomlib-compatible Poseidon hash over the BN254 (alt_bn128) scalar field
   via `circomlibpy` (verified against circomlibjs test vector:
   poseidon([1, 2]) == 7853200120776062878684798364095072458815029376092732009249414926327459813530).
2. Ed25519 credential signing and verification using `cryptography`.
   Private keys stay strictly on the Python backend and are never exposed to clients.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from circomlibpy.poseidon import PoseidonHash
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

if __package__:
    from .config import BACKEND_DIR, get_settings
else:
    from config import BACKEND_DIR, get_settings

logger = logging.getLogger("privkyc.crypto")

# BN254 / alt_bn128 scalar field prime (Circom default curve)
BN254_PRIME = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)

POSEIDON_VERSION = "circomlib-bn254-poseidon-v1"

# Canonical ordered inputs for the PrivKYC credential commitment circuit.
CREDENTIAL_COMMITMENT_FIELDS = (
    "credential_id",
    "full_name",
    "dob_yyyymmdd",
    "address",
    "mock_id_number",
    "citizenship",
    "kyc_tier_code",
    "issued_at_unix",
    "salt",
)

KYC_TIER_CODES = {
    "TIER_1": 1,
    "TIER_2": 2,
    "TIER_3": 3,
}

_poseidon_instance = PoseidonHash()


def poseidon_hash(inputs: Sequence[int]) -> int:
    """Compute circomlib-compatible Poseidon hash over BN254 for 1..16 field elements."""
    if not (1 <= len(inputs) <= 16):
        raise ValueError("Poseidon hash supports between 1 and 16 inputs.")
    normalized = [int(x) % BN254_PRIME for x in inputs]
    return int(_poseidon_instance.hash(len(normalized), normalized))


def field_element_from_str(value: str) -> int:
    """Deterministically hash a UTF-8 string into the BN254 scalar field."""
    normalized = value.strip().encode("utf-8")
    digest = hashlib.sha256(normalized).digest()
    return int.from_bytes(digest, "big") % BN254_PRIME


def generate_credential_salt() -> str:
    """Generate a cryptographically random BN254 field element salt as decimal string."""
    return str(secrets.randbelow(BN254_PRIME - 1) + 1)


def dob_to_yyyymmdd(dob_str: str) -> int:
    """Convert ISO YYYY-MM-DD date string into integer YYYYMMDD."""
    parsed = datetime.strptime(dob_str.strip(), "%Y-%m-%d")
    return parsed.year * 10000 + parsed.month * 100 + parsed.day


def compute_credential_commitment(
    *,
    credential_id: str,
    full_name: str,
    date_of_birth: str,
    address: str,
    mock_id_number: str,
    citizenship: str,
    kyc_tier: str,
    issued_at_unix: int,
    salt: str,
) -> dict[str, Any]:
    """Compute the ZKP-ready Poseidon commitment over canonical mock identity fields."""
    tier_code = KYC_TIER_CODES.get(kyc_tier.upper())
    if tier_code is None:
        raise ValueError(f"Unsupported KYC tier: {kyc_tier}")

    inputs = [
        field_element_from_str(credential_id),
        field_element_from_str(full_name),
        dob_to_yyyymmdd(date_of_birth),
        field_element_from_str(address),
        field_element_from_str(mock_id_number.upper()),
        field_element_from_str(citizenship.upper()),
        tier_code,
        int(issued_at_unix),
        int(salt) % BN254_PRIME,
    ]
    commitment_int = poseidon_hash(inputs)
    commitment_hex = f"0x{commitment_int:064x}"
    return {
        "commitment_dec": str(commitment_int),
        "commitment_hex": commitment_hex,
        "poseidon_version": POSEIDON_VERSION,
        "input_fields": list(CREDENTIAL_COMMITMENT_FIELDS),
        "input_count": len(inputs),
    }


def generate_unique_credential_id() -> str:
    """Generate a human-readable, globally unique credential ID."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    rand_part = secrets.token_hex(6).upper()
    return f"PKYC-{date_part}-{rand_part}"


# ---------------------------------------------------------------------------
# Ed25519 Issuer Key Management & Signing
# ---------------------------------------------------------------------------

_DEV_KEY_FILE: Path = BACKEND_DIR / ".issuer_ed25519.key"


def _load_private_key_from_string(raw_value: str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM or base64-encoded raw 32-byte seed."""
    cleaned = raw_value.strip()
    if "BEGIN PRIVATE KEY" in cleaned:
        key = serialization.load_pem_private_key(cleaned.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("ISSUER_ED25519_PRIVATE_KEY must be an Ed25519 private key.")
        return key

    if "\\n" in cleaned and "BEGIN PRIVATE KEY" in cleaned.replace("\\n", "\n"):
        key = serialization.load_pem_private_key(
            cleaned.replace("\\n", "\n").encode("utf-8"), password=None
        )
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("ISSUER_ED25519_PRIVATE_KEY must be an Ed25519 private key.")
        return key

    raw_bytes = base64.b64decode(cleaned)
    if len(raw_bytes) != 32:
        raise ValueError("Base64 ISSUER_ED25519_PRIVATE_KEY must decode to exactly 32 bytes.")
    return Ed25519PrivateKey.from_private_bytes(raw_bytes)


def get_issuer_private_key() -> Ed25519PrivateKey:
    """Retrieve the issuer Ed25519 private key strictly on the backend."""
    settings = get_settings()
    env_key = settings.issuer_ed25519_private_key.strip()
    if env_key:
        return _load_private_key_from_string(env_key)

    if settings.environment.lower() == "production":
        raise RuntimeError(
            "ISSUER_ED25519_PRIVATE_KEY must be set in production environment variables."
        )

    # Local dev / test fallback persisted in a gitignored *.key file so signatures
    # remain verifiable across restarts during development.
    if _DEV_KEY_FILE.exists():
        stored = _DEV_KEY_FILE.read_text(encoding="utf-8").strip()
        if stored:
            return _load_private_key_from_string(stored)

    private_key = Ed25519PrivateKey.generate()
    raw_seed = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    b64_seed = base64.b64encode(raw_seed).decode("ascii")
    _DEV_KEY_FILE.write_text(b64_seed, encoding="utf-8")
    logger.warning(
        "Generated local development Ed25519 issuer key at %s (gitignored). "
        "Set ISSUER_ED25519_PRIVATE_KEY in backend/.env for persistent deployments.",
        _DEV_KEY_FILE.name,
    )
    return private_key


def get_public_key_b64(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def get_key_fingerprint(public_key_b64: str) -> str:
    raw = base64.b64decode(public_key_b64)
    return hashlib.sha256(raw).hexdigest()[:16].upper()


def get_active_issuer_public_key_info() -> dict[str, str]:
    """Return ONLY the public key and fingerprint (never the private key)."""
    private_key = get_issuer_private_key()
    pub_b64 = get_public_key_b64(private_key.public_key())
    return {
        "algorithm": "Ed25519",
        "public_key_b64": pub_b64,
        "key_id": get_key_fingerprint(pub_b64),
        "poseidon_version": POSEIDON_VERSION,
        "bn254_prime": str(BN254_PRIME),
    }


def build_canonical_credential_payload(
    *,
    credential_id: str,
    commitment_hash: str,
    holder_id: str,
    issuer_id: str,
    credential_type: str,
    kyc_tier: str,
    issued_at_iso: str,
    expires_at_iso: str | None,
    schema_version: str,
    poseidon_version: str,
) -> bytes:
    """Serialize credential claims into deterministic canonical bytes for Ed25519 signing."""
    payload = {
        "credential_id": credential_id,
        "commitment_hash": commitment_hash,
        "holder_id": holder_id,
        "issuer_id": issuer_id,
        "credential_type": credential_type,
        "kyc_tier": kyc_tier,
        "issued_at": issued_at_iso,
        "expires_at": expires_at_iso,
        "schema_version": schema_version,
        "poseidon_version": poseidon_version,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_credential_payload(payload_bytes: bytes) -> dict[str, str]:
    """Sign canonical credential bytes with the backend Ed25519 private key."""
    private_key = get_issuer_private_key()
    public_key = private_key.public_key()
    signature = private_key.sign(payload_bytes)
    pub_b64 = get_public_key_b64(public_key)
    return {
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "public_key_b64": pub_b64,
        "key_id": get_key_fingerprint(pub_b64),
        "algorithm": "Ed25519",
    }


def verify_credential_signature(
    *,
    payload_bytes: bytes,
    signature_b64: str,
    public_key_b64: str,
) -> bool:
    """Verify an Ed25519 signature over canonical credential bytes."""
    try:
        pub_raw = base64.b64decode(public_key_b64)
        sig_raw = base64.b64decode(signature_b64)
        public_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        public_key.verify(sig_raw, payload_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False
