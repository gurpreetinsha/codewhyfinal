from fastapi.testclient import TestClient

from app.main import app


def test_workspace_is_public_without_authentication():
    client = TestClient(app)

    assert client.get("/api/health").json()["auth_required"] is False
    assert client.get("/api/health").json()["oauth_configured"] is False
    assert client.get("/api/demo").status_code == 200


def test_authentication_and_account_routes_are_not_registered():
    client = TestClient(app)

    assert client.get("/api/auth/status").status_code == 404
    assert client.get("/api/auth/github").status_code == 404
    assert client.get("/api/auth/google").status_code == 404
    assert client.get("/api/account/overview").status_code == 404
    assert client.get("/api/admin/users").status_code == 404


def test_security_dashboard_does_not_require_sign_in():
    client = TestClient(app)

    response = client.get("/api/admin/security/stats")
    assert response.status_code == 200
