import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture
def client(tmp_path):
    database = tmp_path / "api_test.db"
    application = create_app(database)

    with TestClient(application) as test_client:
        yield test_client


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_missing_identity_is_rejected(client):
    response = client.get("/documents")

    assert response.status_code == 401


def test_unknown_identity_is_rejected(client):
    response = client.get(
        "/documents",
        headers={"X-Demo-Principal": "unknown_user"},
    )

    assert response.status_code == 401


def test_document_creation_and_listing(client):
    headers = {"X-Demo-Principal": "alpha_owner"}

    response = client.post(
        "/documents",
        headers=headers,
        json={
            "title": "API Test Policy",
            "content": "Authorization protects confidential documents.",
            "source": "api-test",
        },
    )

    assert response.status_code == 201

    document_id = response.json()["document_id"]

    listing = client.get("/documents", headers=headers)

    assert listing.status_code == 200
    assert listing.json()["documents"][0]["document_id"] == document_id


def test_api_redacts_pii_before_storage(client):
    headers = {"X-Demo-Principal": "alpha_owner"}

    response = client.post(
        "/documents",
        headers=headers,
        json={
            "title": "Contact Record",
            "content": "Contact alex@example.test",
        },
    )

    assert response.status_code == 201
    assert response.json()["pii_detected"] is True

    retrieval = client.get(
        "/retrieve",
        headers=headers,
        params={"query": "REDACTED"},
    )

    assert retrieval.status_code == 200
    assert "alex@example.test" not in str(retrieval.json())


def test_api_permission_lifecycle(client):
    owner = {"X-Demo-Principal": "alpha_owner"}
    reader = {"X-Demo-Principal": "alpha_reader"}

    created = client.post(
        "/documents",
        headers=owner,
        json={
            "title": "Shared Policy",
            "content": "Confidential records require authorization.",
        },
    )

    document_id = created.json()["document_id"]

    before = client.get(
        "/retrieve",
        headers=reader,
        params={"query": "confidential"},
    )

    assert before.json()["result_count"] == 0

    granted = client.post(
        f"/documents/{document_id}/permissions",
        headers=owner,
        json={"principal_id": "alpha_reader"},
    )

    assert granted.status_code == 200

    after = client.get(
        "/retrieve",
        headers=reader,
        params={"query": "confidential"},
    )

    assert after.json()["result_count"] == 1

    revoked = client.delete(
        f"/documents/{document_id}/permissions/alpha_reader",
        headers=owner,
    )

    assert revoked.status_code == 200

    after_revoke = client.get(
        "/retrieve",
        headers=reader,
        params={"query": "confidential"},
    )

    assert after_revoke.json()["result_count"] == 0


def test_api_prevents_cross_tenant_listing(client):
    owner = {"X-Demo-Principal": "alpha_owner"}
    beta = {"X-Demo-Principal": "beta_owner"}

    client.post(
        "/documents",
        headers=owner,
        json={
            "title": "Alpha Private Policy",
            "content": "Alpha confidential information.",
        },
    )

    response = client.get("/documents", headers=beta)

    assert response.status_code == 200
    assert response.json()["documents"] == []


def test_api_rejects_invalid_document(client):
    response = client.post(
        "/documents",
        headers={"X-Demo-Principal": "alpha_owner"},
        json={
            "title": "",
            "content": "",
        },
    )

    assert response.status_code == 422


def test_api_deletion(client):
    headers = {"X-Demo-Principal": "alpha_owner"}

    created = client.post(
        "/documents",
        headers=headers,
        json={
            "title": "Deletion Policy",
            "content": "Deletion removes searchable content.",
        },
    )

    document_id = created.json()["document_id"]

    response = client.delete(
        f"/documents/{document_id}",
        headers=headers,
    )

    assert response.status_code == 200

    listing = client.get("/documents", headers=headers)

    assert listing.json()["documents"] == []


def test_api_audit_is_tenant_scoped(client):
    alpha = {"X-Demo-Principal": "alpha_owner"}
    beta = {"X-Demo-Principal": "beta_owner"}

    client.post(
        "/documents",
        headers=alpha,
        json={
            "title": "Alpha Audit Policy",
            "content": "Alpha audit isolation test.",
        },
    )

    client.post(
        "/documents",
        headers=beta,
        json={
            "title": "Beta Audit Policy",
            "content": "Beta audit isolation test.",
        },
    )

    response = client.get("/audit", headers=alpha)

    assert response.status_code == 200
    assert all(event["tenant_id"] == "alpha" for event in response.json()["events"])
