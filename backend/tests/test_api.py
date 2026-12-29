import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_privkyc.sqlite3"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-12345")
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


def _register(client: TestClient, *, email: str, password: str, role: str, org: str | None = None):
    payload = {
        "full_name": f"Test {role}",
        "email": email,
        "password": password,
        "role": role,
        "organization_name": org,
    }
    return client.post("/api/auth/register", json=payload)


def test_health_and_db_schema(client: TestClient):
    api_resp = client.get("/health")
    assert api_resp.status_code == 200
    assert api_resp.json()["status"] == "ok"
    assert api_resp.json()["database_configured"] is True

    head_resp = client.head("/health")
    assert head_resp.status_code == 200

    db_resp = client.get("/health/db")
    assert db_resp.status_code == 200
    data = db_resp.json()
    assert data["connected"] is True
    assert data["select_one"] == 1
    assert data["config_source"] == "os.environ"
    assert data["missing_tables"] == []
    assert set(
        [
            "users",
            "credentials",
            "verification_requests",
            "consent_records",
            "proof_records",
            "audit_logs",
        ]
    ).issubset(set(data["existing_tables"]))


def test_normalize_database_url_and_secret_safety():
    import database

    url = database.normalize_database_url('  "postgres://user:supersecret@ep-demo.neon.tech/neondb"  ')
    assert url == "postgresql+psycopg2://user:supersecret@ep-demo.neon.tech/neondb?sslmode=require"

    url2 = database.normalize_database_url(
        "'postgresql://user:supersecret@ep-demo.neon.tech/neondb?sslmode=require&channel_binding=require'"
    )
    assert url2.startswith("postgresql+psycopg2://")
    assert "sslmode=require" in url2
    assert "channel_binding=require" in url2

    safe = database.describe_database_url_safe(url)
    assert "supersecret" not in safe
    assert "user" not in safe
    assert "ep-demo.neon.tech" in safe
    assert "sslmode=require" in safe


def test_invalid_database_url_returns_503_without_leaking_secret(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://baduser:TopSecretPass99!@invalid-host.invalid/neondb")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-12345")

    import config
    import database
    import main

    config.get_settings.cache_clear()
    database.reset_engine()

    with TestClient(main.app) as bad_client:
        resp = bad_client.get("/health/db")
        assert resp.status_code == 503
        body = resp.json()
        assert body["connected"] is False
        assert "TopSecretPass99!" not in str(body)
        assert "baduser" not in str(body)

    database.reset_engine()
    config.get_settings.cache_clear()


def test_unconfigured_db_reports_503(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("JWT_SECRET", "test-secret-key-at-least-32-bytes-long-12345")

    import config
    import database
    import main

    config.get_settings.cache_clear()
    database.reset_engine()

    with TestClient(main.app) as unconfigured_client:
        api_resp = unconfigured_client.get("/health")
        assert api_resp.status_code == 200
        assert api_resp.json()["database_configured"] is False

        resp = unconfigured_client.get("/health/db")
        assert resp.status_code == 503
        assert resp.json()["connected"] is False
        assert resp.json()["config_source"] == "os.environ-empty"

    database.reset_engine()
    config.get_settings.cache_clear()


def test_register_login_logout_and_audit(client: TestClient):
    reg = _register(client, email="Alice@Example.com", password="StrongPassword123!", role="USER")
    assert reg.status_code == 201
    reg_data = reg.json()
    assert reg_data["user"]["email"] == "alice@example.com"
    assert reg_data["user"]["role"] == "USER"
    assert "password_hash" not in reg_data["user"]
    assert reg_data["access_token"]

    # Duplicate email rejected
    dup = _register(client, email="alice@example.com", password="StrongPassword123!", role="USER")
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds
    login = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # /me returns authenticated user
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"

    # Logout succeeds and audit log records lifecycle events
    out = client.post("/api/auth/logout", headers=headers)
    assert out.status_code == 200

    logs = client.get("/api/audit-logs", headers=headers)
    assert logs.status_code == 200
    actions = {entry["action"] for entry in logs.json()}
    assert {"USER_REGISTERED", "LOGIN_FAILED", "USER_LOGIN", "USER_LOGOUT"}.issubset(actions)


def test_role_based_access_control(client: TestClient):
    # Issuer & Bank require organization_name
    missing_org = _register(client, email="bank@no.org", password="StrongPassword123!", role="BANK")
    assert missing_org.status_code == 422

    user_token = _register(
        client, email="holder@example.com", password="StrongPassword123!", role="USER"
    ).json()["access_token"]
    issuer_token = _register(
        client,
        email="issuer@example.com",
        password="StrongPassword123!",
        role="IDENTITY_ISSUER",
        org="CivicTrust Authority",
    ).json()["access_token"]
    bank_token = _register(
        client,
        email="bank@example.com",
        password="StrongPassword123!",
        role="BANK",
        org="Meridian Bank",
    ).json()["access_token"]

    # Unauthenticated blocked
    assert client.get("/api/dashboard/user").status_code == 401
    assert client.get("/api/dashboard/issuer").status_code == 401
    assert client.get("/api/dashboard/bank").status_code == 401

    # Invalid token blocked
    assert (
        client.get("/api/auth/me", headers={"Authorization": "Bearer not-a-real-jwt"}).status_code
        == 401
    )

    # Authorized access succeeds
    assert (
        client.get("/api/dashboard/user", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 200
    )
    assert (
        client.get(
            "/api/dashboard/issuer", headers={"Authorization": f"Bearer {issuer_token}"}
        ).status_code
        == 200
    )
    assert (
        client.get("/api/dashboard/bank", headers={"Authorization": f"Bearer {bank_token}"}).status_code
        == 200
    )

    # Cross-role access blocked with 403
    assert (
        client.get("/api/dashboard/issuer", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 403
    )
    assert (
        client.get("/api/dashboard/bank", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 403
    )
    assert (
        client.get("/api/dashboard/user", headers={"Authorization": f"Bearer {bank_token}"}).status_code
        == 403
    )
    assert (
        client.get(
            "/api/dashboard/bank", headers={"Authorization": f"Bearer {issuer_token}"}
        ).status_code
        == 403
    )
