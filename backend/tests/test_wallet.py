import base64
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_privkyc_p3.sqlite3"
    test_seed_b64 = base64.b64encode(bytes(range(32))).decode("ascii")

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-wallet")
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


def _issue_mock_credential(
    client: TestClient,
    issuer_token: str,
    *,
    email: str,
    dob: str,
    mock_id: str,
    address: str = "42 Secret Street, Private City 560001",
):
    resp = client.post(
        "/api/issuer/credentials",
        headers={"Authorization": f"Bearer {issuer_token}"},
        json={
            "holder_email": email,
            "holder_password": "HolderPassword123!",
            "full_name": "Priya Nair",
            "date_of_birth": dob,
            "address": address,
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


def test_full_wallet_consent_proof_and_privacy_guarantees(client: TestClient):
    issuer_token = _register_and_token(
        client, email="issuer@example.com", role="IDENTITY_ISSUER", org="CivicTrust Authority"
    )
    bank_token = _register_and_token(
        client, email="bank@example.com", role="BANK", org="Meridian National Bank"
    )
    other_user_token = _register_and_token(
        client, email="other.user@example.com", role="USER"
    )

    secret_dob = "1995-04-20"
    secret_addr = "742 Evergreen Terrace SECRET-ADDR"
    secret_mock_id = "MOCK-SECRET-7788"

    cred = _issue_mock_credential(
        client,
        issuer_token,
        email="priya@example.com",
        dob=secret_dob,
        mock_id=secret_mock_id,
        address=secret_addr,
    )
    holder_token = _login_token(client, "priya@example.com", "HolderPassword123!")
    holder_headers = {"Authorization": f"Bearer {holder_token}"}
    bank_headers = {"Authorization": f"Bearer {bank_token}"}

    # 1. Wallet shows received credential from issuer without leaking salt/private key
    wallet_creds = client.get("/api/wallet/credentials", headers=holder_headers)
    assert wallet_creds.status_code == 200
    cred_list = wallet_creds.json()
    assert len(cred_list) == 1
    assert cred_list[0]["issuer_organization"] == "CivicTrust Authority"
    assert cred_list[0]["credential_id"] == cred["credential_id"]
    assert cred_list[0]["status"] == "ACTIVE"
    assert cred_list[0]["is_age_18_plus"] is True
    assert secret_mock_id not in str(cred_list)
    assert secret_addr not in str(cred_list)
    assert secret_dob not in str(cred_list)

    # 2. Only BANK role can create verification requests
    assert (
        client.post(
            "/api/bank/requests",
            headers=holder_headers,
            json={"holder_email": "priya@example.com", "purpose": "Unauthorized check"},
        ).status_code
        == 403
    )

    # Bank sends 2 requests: one to DENY, one to APPROVE (two-step)
    req_deny = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={
            "holder_email": "priya@example.com",
            "requested_attribute": "AGE",
            "condition": ">= 18",
            "purpose": "Credit card onboarding eligibility check",
        },
    )
    assert req_deny.status_code == 201, req_deny.text
    deny_id = req_deny.json()["id"]

    req_approve = client.post(
        "/api/bank/requests",
        headers=bank_headers,
        json={
            "holder_email": "priya@example.com",
            "requested_attribute": "AGE",
            "condition": ">= 18",
            "purpose": "Savings account age verification",
        },
    )
    assert req_approve.status_code == 201, req_approve.text
    approve_id = req_approve.json()["id"]

    # 3. Proof generation STRICTLY blocked while PENDING
    blocked_pending = client.post(
        f"/api/wallet/requests/{approve_id}/generate-proof",
        json={},
        headers=holder_headers,
    )
    assert blocked_pending.status_code == 403

    # 4. Cross-user cannot decide another user's request
    cross = client.post(
        f"/api/wallet/requests/{deny_id}/consent",
        json={"decision": "DENY"},
        headers={"Authorization": f"Bearer {other_user_token}"},
    )
    assert cross.status_code == 404

    # 5. DENY request -> records DENIED consent, NO proof generated, blocks later proof generation
    denied = client.post(
        f"/api/wallet/requests/{deny_id}/consent",
        json={"decision": "DENY"},
        headers=holder_headers,
    )
    assert denied.status_code == 200
    assert denied.json()["status"] == "DENIED"
    assert denied.json()["consent"]["decision"] == "DENIED"
    assert denied.json()["proof"] is None

    blocked_denied = client.post(
        f"/api/wallet/requests/{deny_id}/generate-proof",
        json={},
        headers=holder_headers,
    )
    assert blocked_denied.status_code == 403

    # 6. Two-step APPROVE (without immediate proof) -> status APPROVED, then generate-proof -> COMPLETED
    approved = client.post(
        f"/api/wallet/requests/{approve_id}/consent",
        json={
            "decision": "APPROVE",
            "credential_id": cred["credential_id"],
            "generate_proof": False,
        },
        headers=holder_headers,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "APPROVED"
    assert approved.json()["consent"]["decision"] == "GRANTED"
    assert approved.json()["consent"]["granted_at"] is not None
    assert approved.json()["proof"] is None

    completed = client.post(
        f"/api/wallet/requests/{approve_id}/generate-proof",
        json={"credential_id": cred["credential_id"]},
        headers=holder_headers,
    )
    assert completed.status_code == 200
    body = completed.json()
    assert body["status"] == "COMPLETED"
    assert body["proof"]["verification_status"] == "VERIFIED"
    assert body["proof"]["public_signals_json"]["satisfied"] is True
    assert body["proof"]["public_signals_json"]["predicate"] == "AGE >= 18"

    # 7. PRIVACY CHECK: No raw DOB, address, mock ID, or salt leaks to proof or bank dashboard
    bank_dash = client.get("/api/dashboard/bank", headers=bank_headers)
    assert bank_dash.status_code == 200
    leaked_check_targets = [str(body), str(bank_dash.json())]
    for target in leaked_check_targets:
        assert secret_dob not in target
        assert secret_addr not in target
        assert secret_mock_id not in target
        assert "commitment_salt" not in target

    # 8. Wallet overview counts accurately reflect PENDING=0, APPROVED=0, DENIED=1, COMPLETED=1
    overview = client.get("/api/wallet/overview", headers=holder_headers).json()
    assert overview["request_counts"]["DENIED"] == 1
    assert overview["request_counts"]["COMPLETED"] == 1
    assert overview["request_counts"]["PENDING"] == 0
    assert overview["stats"]["verified_proofs"] == 1


def test_underage_credential_fails_age_18_predicate_without_leaking_dob(client: TestClient):
    issuer_token = _register_and_token(
        client, email="issuer3@example.com", role="IDENTITY_ISSUER", org="Issuer 3"
    )
    bank_token = _register_and_token(
        client, email="bank3@example.com", role="BANK", org="Bank 3"
    )

    minor_dob = "2015-08-10"
    _issue_mock_credential(
        client,
        issuer_token,
        email="minor@example.com",
        dob=minor_dob,
        mock_id="MOCK-MINOR-001",
    )
    minor_token = _login_token(client, "minor@example.com", "HolderPassword123!")

    req_id = client.post(
        "/api/bank/requests",
        headers={"Authorization": f"Bearer {bank_token}"},
        json={
            "holder_email": "minor@example.com",
            "requested_attribute": "AGE",
            "condition": ">= 18",
            "purpose": "Adult brokerage account eligibility check",
        },
    ).json()["id"]

    res = client.post(
        f"/api/wallet/requests/{req_id}/consent",
        headers={"Authorization": f"Bearer {minor_token}"},
        json={"decision": "APPROVE", "generate_proof": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "COMPLETED"
    assert body["proof"]["verification_status"] == "INVALID"
    assert body["proof"]["public_signals_json"]["satisfied"] is False
    assert minor_dob not in str(body)
