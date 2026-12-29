"""Pure-Python EdDSA-Poseidon signer & verifier on Baby Jubjub (circomlib-compatible).

Matches `circomlib/circuits/eddsaposeidon.circom` (`EdDSAPoseidonVerifier`):
  - Curve: Baby Jubjub twisted Edwards curve over BN254 scalar field Fr:
      a * x^2 + y^2 = 1 + d * x^2 * y^2  (mod p)
      a = 168700, d = 168696
  - Subgroup base point Base8 (cofactor 8 cleared) & prime subgroup order l.
  - Challenge hash: h = Poseidon([R8x, R8y, Ax, Ay, M]) over BN254.
  - Verification equation: S * Base8 == R8 + h * A.

Because `EdDSAPoseidonVerifier` inside the Circom circuit checks only the algebraic
EdDSA-Poseidon equation on Baby Jubjub, deriving the secret scalar and deterministic
nonce via SHA-512 (Python stdlib) is 100% cryptographically sound and interoperable
with Circom / SnarkJS with zero Node.js backend dependency.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from pathlib import Path
from typing import Tuple

if __package__:
    from .config import BACKEND_DIR, get_settings
    from .crypto_utils import BN254_PRIME, poseidon_hash
else:
    from config import BACKEND_DIR, get_settings
    from crypto_utils import BN254_PRIME, poseidon_hash

logger = logging.getLogger("privkyc.eddsa_poseidon")

# Baby Jubjub twisted Edwards parameters over BN254 scalar field Fr
P = BN254_PRIME
A = 168700
D = 168696
SUBORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041

# Base8 = 8 * Generator (prime-order subgroup generator matching circomlib)
BASE8: Tuple[int, int] = (
    5299619240641551281634865583518297030282874472190772894086521144482721001553,
    16950150798460657717958625567821834550301663161624707787222815936182638968203,
)
IDENTITY: Tuple[int, int] = (0, 1)


def is_on_baby_jubjub(pt: Tuple[int, int]) -> bool:
    x, y = pt[0] % P, pt[1] % P
    x2 = (x * x) % P
    y2 = (y * y) % P
    lhs = (A * x2 + y2) % P
    rhs = (1 + D * x2 * y2) % P
    return lhs == rhs


def point_add(p1: Tuple[int, int], p2: Tuple[int, int]) -> Tuple[int, int]:
    """Complete addition formula for Baby Jubjub twisted Edwards curve."""
    x1, y1 = p1
    x2, y2 = p2
    x1y2 = (x1 * y2) % P
    y1x2 = (y1 * x2) % P
    y1y2 = (y1 * y2) % P
    x1x2 = (x1 * x2) % P
    dx1x2y1y2 = (D * x1x2 * y1y2) % P

    num_x = (x1y2 + y1x2) % P
    den_x = (1 + dx1x2y1y2) % P
    num_y = (y1y2 - A * x1x2) % P
    den_y = (1 - dx1x2y1y2) % P

    x3 = (num_x * pow(den_x, -1, P)) % P
    y3 = (num_y * pow(den_y, -1, P)) % P
    return (x3, y3)


def point_mul(pt: Tuple[int, int], scalar: int) -> Tuple[int, int]:
    """Double-and-add scalar multiplication on Baby Jubjub."""
    k = scalar
    result = IDENTITY
    addend = (pt[0] % P, pt[1] % P)
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def derive_keypair(seed: bytes) -> tuple[int, Tuple[int, int]]:
    """Derive Baby Jubjub (secret_scalar, public_point A) from a 32-byte seed."""
    digest = hashlib.sha512(seed).digest()
    s_raw = int.from_bytes(digest[:32], "little")
    # Ensure non-zero scalar in prime subgroup
    s = (s_raw % (SUBORDER - 1)) + 1
    pub_a = point_mul(BASE8, s)
    return s, pub_a


def sign_poseidon(seed: bytes, message: int) -> dict[str, str]:
    """Sign a BN254 field element `message` using EdDSA-Poseidon on Baby Jubjub."""
    m = int(message) % P
    s, pub_a = derive_keypair(seed)

    # Deterministic nonce r derived from H(seed_prefix || M)
    digest = hashlib.sha512(seed).digest()
    nonce_material = digest[32:] + m.to_bytes(32, "little")
    r_digest = hashlib.sha512(nonce_material).digest()
    r = (int.from_bytes(r_digest, "little") % (SUBORDER - 1)) + 1

    r8 = point_mul(BASE8, r)
    # Challenge matching circomlib EdDSAPoseidonVerifier: Poseidon(5)([R8x, R8y, Ax, Ay, M])
    # Circuit verifies: S * Base8 == R8 + hm * (8 * A)  =>  S = (r + hm * 8 * s) mod SUBORDER
    hm = poseidon_hash([r8[0], r8[1], pub_a[0], pub_a[1], m])
    sig_s = (r + hm * 8 * s) % SUBORDER

    return {
        "Ax": str(pub_a[0]),
        "Ay": str(pub_a[1]),
        "R8x": str(r8[0]),
        "R8y": str(r8[1]),
        "S": str(sig_s),
        "M": str(m),
    }


def verify_poseidon_signature(
    *,
    ax: int,
    ay: int,
    r8x: int,
    r8y: int,
    sig_s: int,
    message: int,
) -> bool:
    """Verify EdDSA-Poseidon signature matching circomlib `EdDSAPoseidonVerifier`."""
    try:
        pub_a = (int(ax) % P, int(ay) % P)
        r8 = (int(r8x) % P, int(r8y) % P)
        s = int(sig_s)
        m = int(message) % P

        if s < 0 or s >= SUBORDER:
            return False
        if not is_on_baby_jubjub(pub_a) or not is_on_baby_jubjub(r8):
            return False
        if pub_a == IDENTITY:
            return False

        hm = poseidon_hash([r8[0], r8[1], pub_a[0], pub_a[1], m])
        lhs = point_mul(BASE8, s)
        a8 = point_mul(pub_a, 8)
        rhs = point_add(r8, point_mul(a8, hm))
        return lhs == rhs
    except (ValueError, TypeError, ZeroDivisionError):
        return False


def compute_age_circuit_commitment(
    *,
    credential_id_field: int,
    dob_year: int,
    dob_month: int,
    dob_day: int,
    salt: int,
) -> int:
    """Compute the exact BN254 Poseidon(5) commitment used by `circuits/age.circom`."""
    return poseidon_hash([
        int(credential_id_field) % P,
        int(dob_year),
        int(dob_month),
        int(dob_day),
        int(salt) % P,
    ])


# ---------------------------------------------------------------------------
# Backend-only Baby Jubjub seed management (uses ISSUER_ED25519_PRIVATE_KEY
# derived via SHA-256 domain separation or dedicated local dev keyfile).
# ---------------------------------------------------------------------------

_DEV_BJJ_KEY_FILE: Path = BACKEND_DIR / ".issuer_bjj.key"


def get_issuer_bjj_seed() -> bytes:
    """Return the backend-only 32-byte Baby Jubjub issuer signing seed."""
    settings = get_settings()
    env_key = settings.issuer_ed25519_private_key.strip()
    if env_key:
        # Domain-separated derivation from backend-only issuer secret
        return hashlib.sha256(b"privkyc:eddsa-poseidon:bjj:v1:" + env_key.encode("utf-8")).digest()

    if settings.environment.lower() == "production":
        raise RuntimeError(
            "ISSUER_ED25519_PRIVATE_KEY must be set in production for EdDSA-Poseidon signing."
        )

    if _DEV_BJJ_KEY_FILE.exists():
        stored = _DEV_BJJ_KEY_FILE.read_text(encoding="utf-8").strip()
        if stored:
            raw = base64.b64decode(stored)
            if len(raw) == 32:
                return raw

    import os

    seed = os.urandom(32)
    _DEV_BJJ_KEY_FILE.write_text(base64.b64encode(seed).decode("ascii"), encoding="utf-8")
    logger.warning(
        "Generated local dev Baby Jubjub issuer seed at %s (gitignored).",
        _DEV_BJJ_KEY_FILE.name,
    )
    return seed


def get_issuer_bjj_public_key() -> dict[str, str]:
    """Return ONLY the trusted issuer Baby Jubjub public key (Ax, Ay)."""
    seed = get_issuer_bjj_seed()
    _, pub_a = derive_keypair(seed)
    return {
        "Ax": str(pub_a[0]),
        "Ay": str(pub_a[1]),
        "curve": "BabyJubjub",
        "scheme": "EdDSA-Poseidon",
    }
