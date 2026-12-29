import base64
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_privkyc_p2.sqlite3"
    # Deterministic valid 32-byte Ed25519 seed strictly for testing
    test_seed_b64 = base64.b64encode(bytes(range(32))).decode("ascii")

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-67890")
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


def _register_and_token(
    client: TestClient, *, email: str, role: str, org: str | None = None, password: str = "StrongPass123!"
) -> str:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": f"Test {role}",
            "email": email,
            "password": password,
            "role": role,
            "organization_name": org,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["access_token"]


def _issue_payload(email: str = "aarav.holder@example.com", mock_id: str = "MOCK-IN-2026-0001"):
    return {
        "holder_email": email,
        "holder_password": "HolderPassword123!",
        "full_name": "Aarav Sharma",
        "date_of_birth": "1996-05-14",
        "address": "42 MG Road, Indiranagar, Bengaluru 560038",
        "mock_id_number": mock_id,
        "citizenship": "India",
        "kyc_tier": "TIER_2",
        "credential_type": "MOCK_KYC_IDENTITY",
        "validity_days": 365,
    }


def test_poseidon_bn254_circomlib_vector():
    from crypto_utils import poseidon_hash

    expected = 7853200120776062878684798364095072458815029376092732009249414926327459813530
    assert poseidon_hash([1, 2]) == expected


def test_issuer_rbac_and_public_key_safety(client: TestClient):
    user_token = _register_and_token(client, email="u@example.com", role="USER")
    bank_token = _register_and_token(client, email="b@example.com", role="BANK", org="Bank Co")
    issuer_token = _register_and_token(
        client, email="i@example.com", role="IDENTITY_ISSUER", org="Issuer Co"
    )

    assert client.get("/api/issuer/public-key").status_code == 401
    assert (
        client.get("/api/issuer/public-key", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 403
    )
    assert (
        client.get("/api/issuer/public-key", headers={"Authorization": f"Bearer {bank_token}"}).status_code
        == 403
    )

    pk_resp = client.get(
        "/api/issuer/public-key", headers={"Authorization": f"Bearer {issuer_token}"}
    )
    assert pk_resp.status_code == 200
    body = pk_resp.json()
    assert body["algorithm"] == "Ed25519"
    assert "private" not in str(body).lower()


def test_issue_verify_search_expire_revoke_flow(client: TestClient):
    issuer_token = _register_and_token(
        client, email="issuer@example.com", role="IDENTITY_ISSUER", org="CivicTrust"
    )
    headers = {"Authorization": f"Bearer {issuer_token}"}

    # 1. Issue credential (creates new USER holder account + Poseidon commitment + Ed25519 sig)
    issued = client.post("/api/issuer/credentials", json=_issue_payload(), headers=headers)
    assert issued.status_code == 201, issued.text
    cred = issued.json()
    cred_id = cred["credential_id"]
    assert cred_id.startswith("PKYC-")
    assert cred["status"] == "ACTIVE"
    assert cred["commitment_hash"].startswith("0x")
    assert cred["signature_ed25519"]
    assert cred["issuer_public_key"]
    assert cred["mock_identity"]["is_mock_identity"] is True
    assert "private" not in str(cred).lower()

    # Holder can log in and see the issued credential on their dashboard
    holder_login = client.post(
        "/api/auth/login",
        json={"email": "aarav.holder@example.com", "password": "HolderPassword123!"},
    )
    assert holder_login.status_code == 200
    holder_dash = client.get(
        "/api/dashboard/user",
        headers={"Authorization": f"Bearer {holder_login.json()['access_token']}"},
    )
    assert holder_dash.status_code == 200
    assert holder_dash.json()["stats"]["active_credentials"] == 1
    assert holder_dash.json()["credentials"][0]["credential_id"] == cred_id

    # 2. Verify authentic signature & Poseidon commitment
    verify_ok = client.post(f"/api/issuer/credentials/{cred_id}/verify", headers=headers)
    assert verify_ok.status_code == 200
    v = verify_ok.json()
    assert v["signature_valid"] is True
    assert v["commitment_valid"] is True
    assert v["overall_valid"] is True
    assert v["effective_status"] == "ACTIVE"

    # 3. Search & filter
    found = client.get("/api/issuer/credentials?q=MOCK-IN-2026-0001&status=ACTIVE", headers=headers)
    assert found.status_code == 200
    assert found.json()["total"] == 1
    assert found.json()["counts"]["ACTIVE"] == 1

    # 4. Update expiry to the past -> status becomes EXPIRED and signature remains valid
    past_iso = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    exp_resp = client.patch(
        f"/api/issuer/credentials/{cred_id}/expiry",
        json={"expires_at": past_iso},
        headers=headers,
    )
    assert exp_resp.status_code == 200
    assert exp_resp.json()["status"] == "EXPIRED"

    verify_exp = client.post(f"/api/issuer/credentials/{cred_id}/verify", headers=headers)
    assert verify_exp.status_code == 200
    assert verify_exp.json()["overall_valid"] is True
    assert verify_exp.json()["effective_status"] == "EXPIRED"

    exp_filter = client.get("/api/issuer/credentials?status=EXPIRED", headers=headers)
    assert exp_filter.json()["total"] == 1
    assert exp_filter.json()["counts"]["EXPIRED"] == 1

    # 5. Revoke credential -> status becomes REVOKED, prevents re-revoke & expiry edits
    rev_resp = client.post(
        f"/api/issuer/credentials/{cred_id}/revoke",
        json={"reason": "Mock ID replaced by holder"},
        headers=headers,
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["status"] == "REVOKED"
    assert rev_resp.json()["revocation_reason"] == "Mock ID replaced by holder"

    dup_rev = client.post(
        f"/api/issuer/credentials/{cred_id}/revoke",
        json={"reason": "Duplicate attempt"},
        headers=headers,
    )
    assert dup_rev.status_code == 409

    blocked_exp = client.patch(
        f"/api/issuer/credentials/{cred_id}/expiry",
        json={"expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()},
        headers=headers,
    )
    assert blocked_exp.status_code == 409

    rev_filter = client.get("/api/issuer/credentials?status=REVOKED", headers=headers)
    assert rev_filter.json()["total"] == 1
    assert rev_filter.json()["counts"]["REVOKED"] == 1

    # Audit log captures full lifecycle
    detail = client.get(f"/api/issuer/credentials/{cred_id}", headers=headers).json()
    actions = {log["action"] for log in detail["audit_logs"]}
    assert {
        "CREDENTIAL_ISSUED",
        "CREDENTIAL_SIGNATURE_VERIFIED",
        "CREDENTIAL_EXPIRY_UPDATED",
        "CREDENTIAL_REVOKED",
    }.issubset(actions)


def test_tampered_metadata_fails_poseidon_and_signature_verification(client: TestClient):
    import database
    from models import Credential
    from sqlalchemy import select

    issuer_token = _register_and_token(
        client, email="issuer2@example.com", role="IDENTITY_ISSUER", org="CivicTrust 2"
    )
    headers = {"Authorization": f"Bearer {issuer_token}"}
    cred_id = client.post(
        "/api/issuer/credentials",
        json=_issue_payload(email="tamper@example.com", mock_id="MOCK-IN-2026-9999"),
        headers=headers,
    ).json()["credential_id"]

    # Simulate direct database tampering of mock identity address
    gen = database.get_db()
    db = next(gen)
    row = db.scalar(select(Credential).where(Credential.credential_id == cred_id))
    tampered_meta = dict(row.metadata_json)
    tampered_meta["address"] = "TAMPERED ADDRESS 999"
    row.metadata_json = tampered_meta
    db.commit()
    try:
        next(gen)
    except StopIteration:
        pass

    verify = client.post(f"/api/issuer/credentials/{cred_id}/verify", headers=headers)
    assert verify.status_code == 200
    assert verify.json()["commitment_valid"] is False
    assert verify.json()["overall_valid"] is False
