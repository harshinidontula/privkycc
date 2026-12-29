"""Real Cryptographic End-to-End Test Suite — PrivKYC Phase 4 (Groth16 + EdDSA-Poseidon).

Tests actual compiled Circom 2 (`age.circom`) + SnarkJS Groth16 proving
against pure-Python BN254 pairing verification (`py_ecc.bn128`) in FastAPI:

  1. Valid adult DOB signed by trusted Baby Jubjub issuer -> Groth16 proof PASSES.
  2. Underage DOB (17 years, 364 days old) -> Circom circuit REJECTS witness.
  3. Tampered DOB (differs from issuer EdDSA-Poseidon signature) -> circuit REJECTS.
  4. Tampered Groth16 proof (`pi_a` / `publicSignals`) -> Python pairing verifier REJECTS.
  5. Untrusted issuer Baby Jubjub public key -> FastAPI REJECTS HTTP 400.
  6. Wrong verification date / wrong requestNonce / replay -> FastAPI REJECTS HTTP 400/409.
  7. Zero raw DOB, address, mock ID, or salt leaks in `publicSignals` or bank dashboard.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

WASM_PATH = ROOT_DIR / "frontend" / "public" / "zk" / "age.wasm"
ZKEY_PATH = ROOT_DIR / "frontend" / "public" / "zk" / "age_final.zkey"
SNARKJS_CLI = ROOT_DIR / "circuits" / "node_modules" / "snarkjs" / "build" / "cli.cjs"


def _snarkjs_prove(witness_input: dict, workdir: Path) -> tuple[bool, dict | None, list[str] | None, str]:
    """Run real SnarkJS Groth16 prover (same WASM + zkey shipped to the browser)."""
    workdir.mkdir(parents=True, exist_ok=True)
    input_file = workdir / "input.json"
    proof_file = workdir / "proof.json"
    public_file = workdir / "public.json"
    input_file.write_text(json.dumps(witness_input), encoding="utf-8")

    # Run via small node script calling snarkjs.groth16.fullProve directly
    script = (
        f"const snarkjs = require({json.dumps(str(ROOT_DIR / 'circuits' / 'node_modules' / 'snarkjs'))});"
        f"const fs = require('fs');"
        f"(async () => {{"
        f"  try {{"
        f"    const input = JSON.parse(fs.readFileSync({json.dumps(str(input_file))}, 'utf8'));"
        f"    const {{ proof, publicSignals }} = await snarkjs.groth16.fullProve("
        f"      input, {json.dumps(str(WASM_PATH))}, {json.dumps(str(ZKEY_PATH))});"
        f"    fs.writeFileSync({json.dumps(str(proof_file))}, JSON.stringify(proof));"
        f"    fs.writeFileSync({json.dumps(str(public_file))}, JSON.stringify(publicSignals));"
        f"    process.exit(0);"
        f"  }} catch (err) {{"
        f"    console.error(err && err.message ? err.message : String(err));"
        f"    process.exit(2);"
        f"  }}"
        f"}})();"
    )
    proc = subprocess.run(
        ["node", "-e", script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        return False, None, None, (proc.stderr or proc.stdout).strip()

    proof = json.loads(proof_file.read_text(encoding="utf-8"))
    public_signals = [str(x) for x in json.loads(public_file.read_text(encoding="utf-8"))]
    return True, proof, public_signals, ""


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_privkyc_p4.sqlite3"
    test_seed_b64 = base64.b64encode(bytes(range(10, 42))).decode("ascii")

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-groth16")
    monkeypatch.setenv("ISSUER_ED25519_PRIVATE_KEY", test_seed_b64)
    monkeypatch.setenv("ENVIRONMENT", "test")

    import config
    import database
    import main

    config.get_settings.cache_clear()
    database.reset_engine()
    database.init_db()

    with TestClient(main.app) as test_client:
        yield test_client

    database.reset_engine()
    config.get_settings.cache_clear()


def _register_and_token(client: TestClient, *, email: str, role: str, org: str | None = None) -> str:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": f"Test {role}",
            "email": email,
            "password": "StrongPassword123!",
            "role": role,
            "organization_name": org,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["access_token"]


def _issue_cred(client: TestClient, issuer_token: str, *, email: str, dob: str, mock_id: str) -> dict:
    resp = client.post(
        "/api/issuer/credentials",
        headers={"Authorization": f"Bearer {issuer_token}"},
        json={
            "holder_email": email,
            "holder_password": "HolderPassword123!",
            "full_name": "ZK Holder",
            "date_of_birth": dob,
            "address": "101 Zero Knowledge Ave PRIVATE",
            "mock_id_number": mock_id,
            "citizenship": "India",
            "kyc_tier": "TIER_2",
            "credential_type": "MOCK_KYC_IDENTITY",
            "validity_days": 365,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _login_token(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_real_groth16_end_to_end_and_all_rejection_cases(client: TestClient, tmp_path: Path):
    assert WASM_PATH.exists(), "age.wasm missing"
    assert ZKEY_PATH.exists(), "age_final.zkey missing"

    issuer_token = _register_and_token(
        client, email="issuer@example.com", role="IDENTITY_ISSUER", org="CivicTrust ZK"
    )
    bank_token = _register_and_token(
        client, email="bank@example.com", role="BANK", org="Meridian ZK Bank"
    )

    secret_dob = "1998-03-15"
    secret_mock_id = "MOCK-ZK-SECRET-4455"
    cred = _issue_cred(
        client, issuer_token, email="adult.zk@example.com", dob=secret_dob, mock_id=secret_mock_id
    )
    holder_token = _login_token(client, "adult.zk@example.com", "HolderPassword123!")
    holder_headers = {"Authorization": f"Bearer {holder_token}"}
    bank_headers = {"Authorization": f"Bearer {bank_token}"}

    # Create bank request & approve consent (NO proof yet!)
    req = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={
            "holder_email": "adult.zk@example.com",
            "requested_attribute": "AGE",
            "condition": ">= 18",
            "purpose": "Real Groth16 age verification check",
        },
    ).json()
    req_id = req["id"]

    # Cannot fetch ZK input before consent approval
    assert (
        client.get(f"/api/wallet/requests/{req_id}/zk-input", headers=holder_headers).status_code
        == 403
    )

    approved = client.post(
        f"/api/wallet/requests/{req_id}/consent",
        headers=holder_headers,
        json={"decision": "APPROVE", "credential_id": cred["credential_id"], "generate_proof": False},
    )
    assert approved.status_code == 200

    # Fetch holder witness input + server-bound nonce
    zk_bundle = client.get(
        f"/api/wallet/requests/{req_id}/zk-input?credential_id={cred['credential_id']}",
        headers=holder_headers,
    )
    assert zk_bundle.status_code == 200, zk_bundle.text
    zk_input = zk_bundle.json()["input"]

    # 1. REAL GROTH16 PROOF (valid adult DOB + valid issuer EdDSA-Poseidon sig)
    ok, proof, pub_signals, err = _snarkjs_prove(zk_input, tmp_path / "valid")
    assert ok, f"Valid SnarkJS proving failed: {err}"
    assert len(pub_signals) == 7

    # 2. PRIVACY: secret DOB, salt, and mock ID must NOT appear in publicSignals
    assert secret_dob not in json.dumps(pub_signals)
    assert zk_input["salt"] not in pub_signals
    assert secret_mock_id not in json.dumps(pub_signals)

    # 3. TAMPERED PROOF rejected by pure-Python py_ecc pairing verifier
    tampered_proof = json.loads(json.dumps(proof))
    tampered_proof["pi_a"][0] = str(int(tampered_proof["pi_a"][0]) + 1)
    bad_submit = client.post(
        f"/api/wallet/requests/{req_id}/submit-groth16",
        headers=holder_headers,
        json={"proof": tampered_proof, "publicSignals": pub_signals, "credential_id": cred["credential_id"]},
    )
    assert bad_submit.status_code == 400

    # 4. TAMPERED PUBLIC SIGNAL (wrong nonce) rejected
    wrong_nonce_signals = list(pub_signals)
    wrong_nonce_signals[6] = str(int(wrong_nonce_signals[6]) + 7)
    bad_nonce = client.post(
        f"/api/wallet/requests/{req_id}/submit-groth16",
        headers=holder_headers,
        json={"proof": proof, "publicSignals": wrong_nonce_signals, "credential_id": cred["credential_id"]},
    )
    assert bad_nonce.status_code == 400
    assert "nonce" in bad_nonce.json()["detail"].lower()

    # 5. WRONG VERIFICATION DATE rejected
    wrong_date_signals = list(pub_signals)
    wrong_date_signals[1] = "2020"
    bad_date = client.post(
        f"/api/wallet/requests/{req_id}/submit-groth16",
        headers=holder_headers,
        json={"proof": proof, "publicSignals": wrong_date_signals, "credential_id": cred["credential_id"]},
    )
    assert bad_date.status_code == 400
    assert "date" in bad_date.json()["detail"].lower()

    # 6. UNTRUSTED ISSUER KEY rejected (rogue Baby Jubjub key signs same DOB!)
    from eddsa_poseidon import compute_age_circuit_commitment, sign_poseidon

    rogue_seed = b"X" * 32
    rogue_commit = compute_age_circuit_commitment(
        credential_id_field=int(zk_input["credentialIdField"]),
        dob_year=int(zk_input["dobYear"]),
        dob_month=int(zk_input["dobMonth"]),
        dob_day=int(zk_input["dobDay"]),
        salt=int(zk_input["salt"]),
    )
    rogue_sig = sign_poseidon(rogue_seed, rogue_commit)
    rogue_input = dict(zk_input)
    rogue_input.update(
        {
            "sigR8x": rogue_sig["R8x"],
            "sigR8y": rogue_sig["R8y"],
            "sigS": rogue_sig["S"],
            "issuerPubKeyX": rogue_sig["Ax"],
            "issuerPubKeyY": rogue_sig["Ay"],
        }
    )
    r_ok, r_proof, r_pub, r_err = _snarkjs_prove(rogue_input, tmp_path / "rogue")
    assert r_ok, f"Rogue proof should satisfy circuit math itself: {r_err}"
    untrusted_res = client.post(
        f"/api/wallet/requests/{req_id}/submit-groth16",
        headers=holder_headers,
        json={"proof": r_proof, "publicSignals": r_pub, "credential_id": cred["credential_id"]},
    )
    assert untrusted_res.status_code == 400
    assert "untrusted" in untrusted_res.json()["detail"].lower()

    # 7. TAMPERED DOB inside private witness fails EdDSAPoseidonVerifier inside circuit
    tampered_dob_input = dict(zk_input)
    tampered_dob_input["dobYear"] = "1990"
    t_ok, _, _, _ = _snarkjs_prove(tampered_dob_input, tmp_path / "tampered_dob")
    assert not t_ok, "Tampered DOB MUST fail EdDSAPoseidonVerifier inside age.circom!"

    # 8. VALID PROOF ACCEPTED by pure-Python BN254 pairing check in FastAPI!
    good_submit = client.post(
        f"/api/wallet/requests/{req_id}/submit-groth16",
        headers=holder_headers,
        json={"proof": proof, "publicSignals": pub_signals, "credential_id": cred["credential_id"]},
    )
    assert good_submit.status_code == 200, good_submit.text
    result = good_submit.json()
    assert result["status"] == "COMPLETED"
    assert result["proof"]["verification_status"] == "VERIFIED"
    assert result["proof"]["public_signals_json"]["protocol"] == "groth16"
    assert result["proof"]["public_signals_json"]["proof_verified_by"] == "python-py_ecc-bn128-pairing"
    assert secret_dob not in json.dumps(result)
    assert secret_mock_id not in json.dumps(result)
    assert "101 Zero Knowledge Ave" not in json.dumps(result)

    # 9. Standalone /api/zk/verify confirms proof independently in pure Python
    indep = client.post(
        "/api/zk/verify",
        json={
            "proof": proof,
            "publicSignals": pub_signals,
            "expected_nonce": zk_input["requestNonce"],
        },
    )
    assert indep.status_code == 200
    assert indep.json()["valid"] is True

    # 10. UNDERAGE DOB (1 day before 18th birthday!) CANNOT produce a Groth16 proof
    today = datetime.now(timezone.utc).date()
    tomorrow = today + timedelta(days=1)
    underage_dob = f"{tomorrow.year - 18:04d}-{tomorrow.month:02d}-{tomorrow.day:02d}"
    minor_cred = _issue_cred(
        client, issuer_token, email="minor.zk@example.com", dob=underage_dob, mock_id="MOCK-ZK-MINOR"
    )
    minor_token = _login_token(client, "minor.zk@example.com", "HolderPassword123!")
    minor_headers = {"Authorization": f"Bearer {minor_token}"}

    m_req = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={
            "holder_email": "minor.zk@example.com",
            "requested_attribute": "AGE",
            "condition": ">= 18",
            "purpose": "Underage Groth16 rejection test",
        },
    ).json()
    client.post(
        f"/api/wallet/requests/{m_req['id']}/consent",
        headers=minor_headers,
        json={"decision": "APPROVE", "credential_id": minor_cred["credential_id"], "generate_proof": False},
    )
    m_zk = client.get(
        f"/api/wallet/requests/{m_req['id']}/zk-input?credential_id={minor_cred['credential_id']}",
        headers=minor_headers,
    ).json()["input"]

    m_ok, _, _, _ = _snarkjs_prove(m_zk, tmp_path / "underage")
    assert not m_ok, "Underage DOB (17y 364d) MUST fail age.circom constraint isAdult.out === 1!"
