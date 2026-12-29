"""Pure-Python BN254 Groth16 Zero-Knowledge Proof Verifier (SnarkJS compatible).

Verifies real Groth16 proofs generated in the user's browser by SnarkJS against
`backend/zk/verification_key.json` using BN254 optimal Ate pairings from `py_ecc`.

Uses a single iterative final exponentiation over the product of the four Miller
loops (4x faster than calling `final_exponentiate` four times and immune to
Python 3.12 recursion limits in `py_ecc`'s recursive `FQ12.__pow__`).

No Node.js backend or simulated boolean checks are used.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Sequence

from py_ecc.bn128 import (
    FQ,
    FQ2,
    FQ12,
    add,
    b as bn128_b,
    b2 as bn128_b2,
    curve_order,
    field_modulus,
    is_on_curve,
    multiply,
    neg,
)
from py_ecc.bn128.bn128_pairing import (
    ate_loop_count,
    cast_point_to_fq12,
    linefunc,
    log_ate_loop_count,
    twist,
)
from py_ecc.bn128.bn128_curve import add as fq12_add, double as fq12_double

if __package__:
    from .config import BACKEND_DIR
else:
    from config import BACKEND_DIR

VKEY_PATH: Path = BACKEND_DIR / "zk" / "verification_key.json"

# BN254 final exponent: (p^12 - 1) / r
_FINAL_EXP = (field_modulus**12 - 1) // curve_order


def _fq12_pow_iterative(base: FQ12, exponent: int) -> FQ12:
    """Iterative square-and-multiply exponentiation in FQ12 (avoids RecursionError)."""
    result = FQ12.one()
    cur = base
    exp = exponent
    while exp > 0:
        if exp & 1:
            result = result * cur
        cur = cur * cur
        exp >>= 1
    return result


def _miller_loop_no_exp(Q, P) -> FQ12:
    """BN254 optimal Ate Miller loop without final exponentiation (iterative Frobenius)."""
    if Q is None or P is None:
        return FQ12.one()
    R = Q
    f = FQ12.one()
    for i in range(log_ate_loop_count, -1, -1):
        f = f * f * linefunc(R, R, P)
        R = fq12_double(R)
        if ate_loop_count & (1 << i):
            f = f * linefunc(R, Q, P)
            R = fq12_add(R, Q)
    Q1 = (_fq12_pow_iterative(Q[0], field_modulus), _fq12_pow_iterative(Q[1], field_modulus))
    nQ2 = (
        _fq12_pow_iterative(Q1[0], field_modulus),
        -_fq12_pow_iterative(Q1[1], field_modulus),
    )
    f = f * linefunc(R, Q1, P)
    R = fq12_add(R, Q1)
    f = f * linefunc(R, nQ2, P)
    return f


def _parse_g1(pt: Sequence[Any]) -> tuple[FQ, FQ]:
    if len(pt) < 2:
        raise ValueError("Invalid G1 point encoding.")
    x = int(pt[0])
    y = int(pt[1])
    if x == 0 and y == 0:
        raise ValueError("Zero G1 point is not permitted.")
    if not (0 <= x < field_modulus and 0 <= y < field_modulus):
        raise ValueError("G1 coordinate out of BN254 base field range.")
    point = (FQ(x), FQ(y))
    if not is_on_curve(point, bn128_b):
        raise ValueError("G1 point is not on the BN254 curve.")
    return point


def _parse_g2(pt: Sequence[Any]) -> tuple[FQ2, FQ2]:
    """Parse SnarkJS G2 point: [[x0, x1], [y0, y1], [1, 0]] -> (FQ2([x0, x1]), FQ2([y0, y1]))."""
    if len(pt) < 2 or len(pt[0]) < 2 or len(pt[1]) < 2:
        raise ValueError("Invalid G2 point encoding.")
    x0, x1 = int(pt[0][0]), int(pt[0][1])
    y0, y1 = int(pt[1][0]), int(pt[1][1])
    for coord in (x0, x1, y0, y1):
        if not (0 <= coord < field_modulus):
            raise ValueError("G2 coordinate out of BN254 base field range.")
    point = (FQ2([x0, x1]), FQ2([y0, y1]))
    if not is_on_curve(point, bn128_b2):
        raise ValueError("G2 point is not on the BN254 twist curve.")
    return point


@lru_cache(maxsize=1)
def load_verification_key(path: str | None = None) -> dict[str, Any]:
    target = Path(path) if path else VKEY_PATH
    if not target.exists():
        raise FileNotFoundError(
            f"Groth16 verification key not found at {target}. Run `npm --prefix circuits run build`."
        )
    return json.loads(target.read_text(encoding="utf-8"))


def verify_groth16_proof(
    proof: dict[str, Any],
    public_signals: Sequence[Any],
    vkey: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Verify a SnarkJS BN254 Groth16 proof using `py_ecc.bn128` optimal Ate pairings.

    Checks:
      e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1  in GT (FQ12)
    Returns (is_valid, reason_message).
    """
    try:
        vk = vkey if vkey is not None else load_verification_key()
        if vk.get("protocol") != "groth16" or vk.get("curve") != "bn128":
            return False, "Unsupported verification key protocol or curve."

        n_public = int(vk["nPublic"])
        ic_raw = vk["IC"]
        if len(public_signals) != n_public or len(ic_raw) != n_public + 1:
            return (
                False,
                f"Expected {n_public} public signals, got {len(public_signals)}.",
            )

        scalars: list[int] = []
        for sig in public_signals:
            val = int(sig)
            if not (0 <= val < curve_order):
                return False, "Public signal is outside the BN254 scalar field."
            scalars.append(val)

        vk_alpha_1 = _parse_g1(vk["vk_alpha_1"])
        vk_beta_2 = _parse_g2(vk["vk_beta_2"])
        vk_gamma_2 = _parse_g2(vk["vk_gamma_2"])
        vk_delta_2 = _parse_g2(vk["vk_delta_2"])
        ic = [_parse_g1(pt) for pt in ic_raw]

        pi_a = _parse_g1(proof["pi_a"])
        pi_b = _parse_g2(proof["pi_b"])
        pi_c = _parse_g1(proof["pi_c"])

        # Compute vk_x = IC[0] + sum_i(public_signals[i] * IC[i + 1])
        vk_x = ic[0]
        for scalar, ic_pt in zip(scalars, ic[1:]):
            if scalar != 0:
                vk_x = add(vk_x, multiply(ic_pt, scalar))

        # Four Miller loops + ONE iterative final exponentiation
        # (4x faster than 4 pairings and immune to Python 3.12 recursion limits!)
        miller_prod = (
            _miller_loop_no_exp(twist(pi_b), cast_point_to_fq12(neg(pi_a)))
            * _miller_loop_no_exp(twist(vk_beta_2), cast_point_to_fq12(vk_alpha_1))
            * _miller_loop_no_exp(twist(vk_gamma_2), cast_point_to_fq12(vk_x))
            * _miller_loop_no_exp(twist(vk_delta_2), cast_point_to_fq12(pi_c))
        )
        gt_val = _fq12_pow_iterative(miller_prod, _FINAL_EXP)
        if gt_val == FQ12.one():
            return True, "Groth16 BN254 pairing verification succeeded."
        return False, "Invalid Groth16 proof: pairing check failed."
    except KeyError as exc:
        return False, f"Malformed proof payload: missing field {exc}."
    except (ValueError, TypeError) as exc:
        return False, f"Invalid proof encoding: {exc}."
    except FileNotFoundError as exc:
        return False, str(exc)
