"""Phase 5: Bank Verifier Real Cryptographic Test Suite.

Covers all 6 mandatory scenarios using real Circom 2 (`age.circom`) + SnarkJS
Groth16 proofs verified by pure-Python `py_ecc` BN254 pairings in FastAPI:
  1. Valid customer -> VERIFIED, nonce atomically consumed, zero raw PII exposed.
  2. Underage customer -> cannot generate Groth16 proof (`isAdult.out === 1` fails).
  3. Tampered proof -> REJECTED (`INVALID_PROOF`).
  4. Reused nonce -> REJECTED HTTP 409 (`REUSED_NONCE`, atomic replay protection).
  5. Expired nonce -> REJECTED HTTP 400 (`EXPIRED_NONCE`).
  6. Revoked credential -> REJECTED HTTP 400 (`CREDENTIAL_REVOKED`).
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


def _snarkjs_prove(witness_input: dict, workdir: Path) -> tuple[bool, dict | None, list[str] | None, str]:
    workdir.mkdir(parents=True, exist_ok=True)
    input_file = workdir / "input.json"
    proof_file = workdir / "proof.json"
    public_file = workdir / "public.json"
    input_file.write_text(json.dumps(witness_input), encoding="utf-8")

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
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        return False, None, None, (proc.stderr or proc.stdout).strip()
    return (
        True,
        json.loads(proof_file.read_text(encoding="utf-8")),
        [str(x) for x in json.loads(public_file.read_text(encoding="utf-8"))],
        "",
    )


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_privkyc_p5.sqlite3"
    test_seed_b64 = base64.b64encode(bytes(range(20, 52))).decode("ascii")

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-bank-p5")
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


def _register_token(client: TestClient, email: str, role: str, org: str | None = None) -> str:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": f"User {role}",
            "email": email,
            "password": "StrongPassword123!",
            "role": role,
            "organization_name": org,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["access_token"]


def _issue(client: TestClient, issuer_token: str, email: str, dob: str, mock_id: str) -> dict:
    resp = client.post(
        "/api/issuer/credentials",
        headers={"Authorization": f"Bearer {issuer_token}"},
        json={
            "holder_email": email,
            "holder_password": "HolderPassword123!",
            "full_name": "Customer Name",
            "date_of_birth": dob,
            "address": "999 Private Lane SECRET",
            "mock_id_number": mock_id,
            "citizenship": "India",
            "kyc_tier": "TIER_2",
            "credential_type": "MOCK_KYC_IDENTITY",
            "validity_days": 365,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _login(client: TestClient, email: str) -> str:
    r = client.post(
        "/api/auth/login",
        json={"email": email, "password": "HolderPassword123!"},
    )
    assert r.status_code == 200
    return r.json()["access_token"]


def test_bank_verifier_all_six_scenarios(client: TestClient, tmp_path: Path):
    import database
    from models import VerificationRequest
    from sqlalchemy import select

    issuer_token = _register_token(client, "issuer.p5@example.com", "IDENTITY_ISSUER", "Issuer P5")
    bank_token = _register_token(client, "bank.p5@example.com", "BANK", "Bank P5")
    issuer_headers = {"Authorization": f"Bearer {issuer_token}"}
    bank_headers = {"Authorization": f"Bearer {bank_token}"}

    # Issue valid adult credential
    adult_cred = _issue(client, issuer_token, "valid.p5@example.com", "1994-07-01", "MOCK-P5-VALID")
    adult_headers = {"Authorization": f"Bearer {_login(client, 'valid.p5@example.com')}"}

    # Issue credential that we will later REVOKE
    rev_cred = _issue(client, issuer_token, "revoked.p5@example.com", "1992-01-10", "MOCK-P5-REV")
    rev_headers = {"Authorization": f"Bearer {_login(client, 'revoked.p5@example.com')}"}

    # Issue underage credential
    today = datetime.now(timezone.utc).date()
    tomorrow = today + timedelta(days=1)
    minor_dob = f"{tomorrow.year - 18:04d}-{tomorrow.month:02d}-{tomorrow.day:02d}"
    minor_cred = _issue(client, issuer_token, "minor.p5@example.com", minor_dob, "MOCK-P5-MINOR")
    minor_headers = {"Authorization": f"Bearer {_login(client, 'minor.p5@example.com')}"}

    # Privacy check: /api/bank/users exposes ZERO raw identity fields
    users_list = client.get("/api/bank/users", headers=bank_headers).json()["users"]
    raw_users_str = json.dumps(users_list)
    assert "1994-07-01" not in raw_users_str
    assert "MOCK-P5-VALID" not in raw_users_str
    assert "999 Private Lane SECRET" not in raw_users_str

    # SCENARIO 1: Valid customer -> VERIFIED + atomic nonce consumed
    req1 = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={
            "holder_email": "valid.p5@example.com",
            "purpose": "Checking account opening",
            "nonce_ttl_minutes": 30,
        },
    ).json()
    client.post(
        f"/api/wallet/requests/{req1['id']}/consent",
        headers=adult_headers,
        json={"decision": "APPROVE", "credential_id": adult_cred["credential_id"], "generate_proof": False},
    )
    zk1 = client.get(
        f"/api/wallet/requests/{req1['id']}/zk-input?credential_id={adult_cred['credential_id']}",
        headers=adult_headers,
    ).json()["input"]
    ok1, proof1, pub1, err1 = _snarkjs_prove(zk1, tmp_path / "p5_valid")
    assert ok1, err1

    # SCENARIO 3: Tampered proof -> REJECTED
    bad_proof = json.loads(json.dumps(proof1))
    bad_proof["pi_c"][0] = str(int(bad_proof["pi_c"][0]) + 1)
    tampered_res = client.post(
        f"/api/bank/requests/{req1['id']}/verify",
        headers=bank_headers,
        json={"proof": bad_proof, "publicSignals": pub1, "credential_id": adult_cred["credential_id"]},
    )
    assert tampered_res.status_code == 400
    assert tampered_res.json()["detail"]["result"] == "REJECTED"
    assert tampered_res.json()["detail"]["code"] == "INVALID_PROOF"

    # Now submit the genuine proof -> VERIFIED
    ver_ok = client.post(
        f"/api/bank/requests/{req1['id']}/verify",
        headers=bank_headers,
        json={"proof": proof1, "publicSignals": pub1, "credential_id": adult_cred["credential_id"]},
    )
    assert ver_ok.status_code == 200, ver_ok.text
    assert ver_ok.json()["result"] == "VERIFIED"
    assert ver_ok.json()["request"]["nonce_consumed"] is True
    assert "1994-07-01" not in json.dumps(ver_ok.json())
    assert "MOCK-P5-VALID" not in json.dumps(ver_ok.json())

    # SCENARIO 4: Reused nonce -> REJECTED 409 (atomic replay prevention)
    replay = client.post(
        f"/api/bank/requests/{req1['id']}/verify",
        headers=bank_headers,
        json={"proof": proof1, "publicSignals": pub1, "credential_id": adult_cred["credential_id"]},
    )
    assert replay.status_code == 409
    assert replay.json()["detail"]["code"] == "REUSED_NONCE"

    # SCENARIO 5: Expired nonce -> REJECTED 400
    req_exp = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={"holder_email": "valid.p5@example.com", "purpose": "Expired nonce test", "nonce_ttl_minutes": 10},
    ).json()
    client.post(
        f"/api/wallet/requests/{req_exp['id']}/consent",
        headers=adult_headers,
        json={"decision": "APPROVE", "credential_id": adult_cred["credential_id"], "generate_proof": False},
    )
    zk_exp = client.get(
        f"/api/wallet/requests/{req_exp['id']}/zk-input?credential_id={adult_cred['credential_id']}",
        headers=adult_headers,
    ).json()["input"]
    ok_exp, proof_exp, pub_exp, _ = _snarkjs_prove(zk_exp, tmp_path / "p5_exp")
    assert ok_exp

    # Force nonce expiry in DB
    gen = database.get_db()
    db = next(gen)
    row = db.scalar(select(VerificationRequest).where(VerificationRequest.id == __import__("uuid").UUID(req_exp["id"])))
    row.nonce_expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.commit()
    try:
        next(gen)
    except StopIteration:
        pass

    exp_res = client.post(
        f"/api/bank/requests/{req_exp['id']}/verify",
        headers=bank_headers,
        json={"proof": proof_exp, "publicSignals": pub_exp, "credential_id": adult_cred["credential_id"]},
    )
    assert exp_res.status_code == 400
    assert exp_res.json()["detail"]["code"] == "EXPIRED_NONCE"

    # SCENARIO 6: Revoked credential -> REJECTED 400
    req_rev = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={"holder_email": "revoked.p5@example.com", "purpose": "Revoked cred test", "nonce_ttl_minutes": 30},
    ).json()
    client.post(
        f"/api/wallet/requests/{req_rev['id']}/consent",
        headers=rev_headers,
        json={"decision": "APPROVE", "credential_id": rev_cred["credential_id"], "generate_proof": False},
    )
    zk_rev = client.get(
        f"/api/wallet/requests/{req_rev['id']}/zk-input?credential_id={rev_cred['credential_id']}",
        headers=rev_headers,
    ).json()["input"]
    ok_rev, proof_rev, pub_rev, _ = _snarkjs_prove(zk_rev, tmp_path / "p5_rev")
    assert ok_rev

    # Issuer revokes credential AFTER proof was generated!
    assert client.post(
        f"/api/issuer/credentials/{rev_cred['credential_id']}/revoke",
        headers=issuer_headers,
        json={"reason": "Compromised mock credential"},
    ).status_code == 200

    rev_res = client.post(
        f"/api/bank/requests/{req_rev['id']}/verify",
        headers=bank_headers,
        json={"proof": proof_rev, "publicSignals": pub_rev, "credential_id": rev_cred["credential_id"]},
    )
    assert rev_res.status_code == 400
    assert rev_res.json()["detail"]["code"] == "CREDENTIAL_REVOKED"

    # SCENARIO 2: Underage customer cannot generate proof in age.circom
    req_min = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={"holder_email": "minor.p5@example.com", "purpose": "Underage test", "nonce_ttl_minutes": 30},
    ).json()
    client.post(
        f"/api/wallet/requests/{req_min['id']}/consent",
        headers=minor_headers,
        json={"decision": "APPROVE", "credential_id": minor_cred["credential_id"], "generate_proof": False},
    )
    zk_min = client.get(
        f"/api/wallet/requests/{req_min['id']}/zk-input?credential_id={minor_cred['credential_id']}",
        headers=minor_headers,
    ).json()["input"]
    ok_min, _, _, _ = _snarkjs_prove(zk_min, tmp_path / "p5_minor")
    assert not ok_min, "Underage customer MUST NOT be able to generate a valid Groth16 proof!"

    # Verify bank overview statistics & zero PII
    overview = client.get("/api/bank/overview", headers=bank_headers).json()
    assert overview["stats"]["verified_count"] == 1
    assert overview["stats"]["consumed_nonces"] == 1
    assert overview["stats"]["rejected_count"] >= 2
    assert "1994-07-01" not in json.dumps(overview)
    assert "MOCK-P5-VALID" not in json.dumps(overview)
    assert "999 Private Lane SECRET" not in json.dumps(overview)
