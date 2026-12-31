from __future__ import annotations

from collections.abc import Iterator
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import (
    Application,
    Build,
    BuildFinding,
    Finding,
    ReleaseDecision,
    ScanReport,
    User,
)


@pytest.fixture
def api_context(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    monkeypatch.setenv("AUTH_TOKEN_SECRET", "test-auth-secret-that-is-at-least-32-bytes-long")
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    test_session = sessionmaker(bind=engine, class_=Session)

    def override_db():
        with test_session() as db:
            yield db

    app.dependency_overrides.clear()
    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        yield client, test_session
    app.dependency_overrides.clear()
    engine.dispose()


def register_and_login(client: TestClient, email: str) -> str:
    registration = client.post(
        "/auth/register",
        json={"email": email, "password": "valid-long-password-123"},
    )
    assert registration.status_code == 201
    response = client.post(
        "/auth/login",
        json={"email": email, "password": "valid-long-password-123"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def create_application(client: TestClient, token: str, name: str) -> dict:
    response = client.post(
        "/applications",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": name},
    )
    assert response.status_code == 201
    return response.json()


def test_authentication_rejects_missing_invalid_and_expired_credentials(api_context, monkeypatch):
    client, _ = api_context
    assert client.get("/applications").status_code == 401
    assert client.get(
        "/applications",
        headers={"Authorization": "Bearer invalid.token.value"},
    ).status_code == 401

    token = register_and_login(client, "expires@example.test")
    monkeypatch.setattr("app.services.authentication.time.time", lambda: 10**12)
    assert client.get(
        "/applications",
        headers={"Authorization": f"Bearer {token}"},
    ).status_code == 401


def test_password_hash_is_not_returned_and_duplicate_registration_conflicts(api_context):
    client, db_factory = api_context
    token = register_and_login(client, "owner@example.test")
    user_response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert user_response.status_code == 200
    assert "password_hash" not in user_response.json()
    with db_factory() as db:
        assert db.query(User).one().password_hash != "valid-long-password-123"

    duplicate = client.post(
        "/auth/register",
        json={"email": "OWNER@example.test", "password": "valid-long-password-123"},
    )
    assert duplicate.status_code == 409


def test_application_and_security_data_are_isolated_by_owner(api_context):
    client, db_factory = api_context
    owner_token = register_and_login(client, "one@example.test")
    other_token = register_and_login(client, "two@example.test")
    owner_app = create_application(client, owner_token, "API")
    other_app = create_application(client, other_token, "API")

    owner_headers = {
        "Authorization": f"Bearer {owner_token}",
        "X-Application-ID": owner_app["id"],
    }
    other_headers = {
        "Authorization": f"Bearer {other_token}",
        "X-Application-ID": other_app["id"],
    }
    owner_build = client.post("/builds", headers=owner_headers, json={"build_number": "1"})
    other_build = client.post("/builds", headers=other_headers, json={"build_number": "1"})
    assert owner_build.status_code == other_build.status_code == 201

    owner_finding = client.post(
        "/findings/",
        headers=owner_headers,
        json={"scanner": "trivy", "title": "owner finding", "severity": "HIGH"},
    )
    other_finding = client.post(
        "/findings/",
        headers=other_headers,
        json={"scanner": "trivy", "title": "other finding", "severity": "LOW"},
    )
    assert owner_finding.status_code == other_finding.status_code == 201

    assert client.get("/risk/summary", headers=owner_headers).json()["total_findings"] == 1
    assert client.get("/risk/summary", headers=other_headers).json()["total_findings"] == 1
    assert len(client.get("/builds", headers=owner_headers).json()) == 1
    assert len(client.get("/builds", headers=other_headers).json()) == 1

    assert client.get(f"/builds/{other_build.json()['id']}", headers=owner_headers).status_code == 404
    assert client.get(f"/findings/{other_finding.json()['id']}", headers=owner_headers).status_code == 404
    cross_application_comparison = client.post(
        f"/builds/{owner_build.json()['id']}/compare/{other_build.json()['id']}",
        headers=owner_headers,
        json={},
    )
    assert cross_application_comparison.status_code == 404
    assert client.post(
        "/policy/evaluate",
        headers=owner_headers,
        json={"build_id": other_build.json()["id"]},
    ).status_code == 404
    assert client.post(
        "/releases/evaluate",
        headers=owner_headers,
        json={"build_id": other_build.json()["id"]},
    ).status_code == 404
    assert client.get(
        "/applications",
        headers={"Authorization": f"Bearer {owner_token}", "X-Application-ID": other_app["id"]},
    ).status_code == 200
    assert [row["id"] for row in client.get(
        "/applications",
        headers={"Authorization": f"Bearer {owner_token}"},
    ).json()] == [owner_app["id"]]

    stored_findings = db_factory().query(Finding).all()
    assert {str(row.application_id) for row in stored_findings} == {
        owner_app["id"],
        other_app["id"],
    }


def test_selected_application_is_required_and_forged_owner_is_rejected(api_context):
    client, _ = api_context
    token = register_and_login(client, "scope@example.test")
    application = create_application(client, token, "Owned")
    other_token = register_and_login(client, "not-owner@example.test")
    headers = {
        "Authorization": f"Bearer {other_token}",
        "X-Application-ID": application["id"],
    }

    assert client.get("/risk/summary", headers={"Authorization": f"Bearer {token}"}).status_code == 400
    assert client.get("/risk/summary", headers=headers).status_code == 404
    invalid_name = client.post(
        "/applications",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "  "},
    )
    assert invalid_name.status_code == 422


def test_report_upload_checks_build_tenant_and_size(api_context):
    client, _ = api_context
    owner_token = register_and_login(client, "reports@example.test")
    other_token = register_and_login(client, "other-reports@example.test")
    owner_app = create_application(client, owner_token, "Reports")
    other_app = create_application(client, other_token, "Reports")
    owner_headers = {
        "Authorization": f"Bearer {owner_token}",
        "X-Application-ID": owner_app["id"],
    }
    other_headers = {
        "Authorization": f"Bearer {other_token}",
        "X-Application-ID": other_app["id"],
    }
    other_build = client.post("/builds", headers=other_headers, json={"build_number": "private"})
    assert other_build.status_code == 201

    cross_tenant_upload = client.post(
        f"/reports/upload/trivy?build_id={other_build.json()['id']}",
        headers=owner_headers,
        files={"file": ("report.json", b"{}", "application/json")},
    )
    assert cross_tenant_upload.status_code == 404

    oversized_upload = client.post(
        "/reports/upload/gitleaks",
        headers=owner_headers,
        files={"file": ("report.json", b" " * (20 * 1024 * 1024 + 1), "application/json")},
    )
    assert oversized_upload.status_code == 413

    assert client.get("/reports/", headers=owner_headers).json() == []
    assert client.get("/reports/", headers=other_headers).json() == []


def test_upload_normalize_and_deduplicate_report_within_application(api_context, monkeypatch):
    client, db_factory = api_context
    owner_token = register_and_login(client, "scanner@example.test")
    other_token = register_and_login(client, "scanner-other@example.test")
    owner_app = create_application(client, owner_token, "Scanner target")
    other_app = create_application(client, other_token, "Scanner target")
    owner_headers = {
        "Authorization": f"Bearer {owner_token}",
        "X-Application-ID": owner_app["id"],
    }
    other_headers = {
        "Authorization": f"Bearer {other_token}",
        "X-Application-ID": other_app["id"],
    }
    owner_build = client.post("/builds", headers=owner_headers, json={"build_number": "build-1"})
    assert owner_build.status_code == 201
    report_bytes = (
        b'{"Results":[{"Target":"requirements.txt","Vulnerabilities":['
        b'{"VulnerabilityID":"CVE-2025-1234","PkgName":"sample-package",'
        b'"InstalledVersion":"1.0.0","Severity":"HIGH",'
        b'"CVSS":{"nvd":{"V3Score":8.1,"V3Vector":"CVSS:3.1/AV:N"}}}]}]}'
    )

    for upload_number in range(2):
        uploaded = client.post(
            "/reports/upload/trivy",
            headers=owner_headers,
            params={"build_id": owner_build.json()["id"]},
            files={"file": ("trivy.json", report_bytes, "application/json")},
        )
        assert uploaded.status_code == 201
        normalized = client.post(
            f"/reports/{uploaded.json()['id']}/normalize",
            headers=owner_headers,
        )
        assert normalized.status_code == 200
        assert normalized.json()["created_findings"] == (1 if upload_number == 0 else 0)

    cross_application_upload = client.post(
        "/reports/upload/trivy",
        headers=other_headers,
        params={"build_id": owner_build.json()["id"]},
        files={"file": ("trivy.json", report_bytes, "application/json")},
    )
    assert cross_application_upload.status_code == 404

    summary = client.get("/risk/summary", headers=owner_headers).json()
    assert summary["total_findings"] == 1
    assert summary["cvss_enriched"] == 1
    assert summary["average_risk_score"] is None
    assert len(client.get("/reports/", headers=owner_headers).json()) == 2
    build = client.get(f"/builds/{owner_build.json()['id']}", headers=owner_headers).json()
    assert build["finding_count"] == 1
    assert build["report_count"] == 2
    assert client.get("/risk/summary", headers=other_headers).json()["total_findings"] == 0

    epss = client.post("/risk/enrich/epss", headers=owner_headers, json={})
    assert epss.status_code == 200
    assert epss.json()["enriched"] == 0
    calculated = client.post("/risk/calculate", headers=owner_headers, json={})
    assert calculated.status_code == 200
    assert calculated.json()["complete"] == 0
    assert calculated.json()["incomplete"] == 1
    incomplete_finding = client.get(
        "/risk/findings?incomplete_only=true",
        headers=owner_headers,
    ).json()[0]
    assert incomplete_finding["cvss_score"] == 8.1
    assert incomplete_finding["epss_probability"] is None
    assert incomplete_finding["risk_score"] is None

    baseline = client.post(
        "/builds",
        headers=owner_headers,
        json={"build_number": "build-0"},
    )
    comparison = client.post(
        f"/builds/{owner_build.json()['id']}/compare/{baseline.json()['id']}",
        headers=owner_headers,
        json={},
    )
    assert comparison.status_code == 200
    assert comparison.json()["new_count"] == 1

    monkeypatch.setattr("app.services.policy_engine._opa_executable", lambda: None)
    monkeypatch.setattr("app.services.policy_engine._conftest_executable", lambda: None)
    policy = client.post(
        "/policy/evaluate",
        headers=owner_headers,
        json={"build_id": owner_build.json()["id"]},
    )
    assert policy.status_code == 200
    assert policy.json()["evaluation_status"] == "EVALUATION_UNAVAILABLE"
    assert policy.json()["decision"] == "BLOCK"
    release = client.post(
        "/releases/evaluate",
        headers=owner_headers,
        json={"build_id": owner_build.json()["id"]},
    )
    assert release.status_code == 200
    assert release.json()["decision"] == "BLOCK"
    with db_factory() as db:
        assert db.query(Finding).count() == 1
        assert db.query(BuildFinding).count() == 1
        assert db.query(ScanReport).count() == 2


def test_release_approval_requires_owned_build_and_uses_authenticated_identity(api_context):
    client, db_factory = api_context
    owner_token = register_and_login(client, "release-owner@example.test")
    other_token = register_and_login(client, "release-other@example.test")
    owner_app = create_application(client, owner_token, "release app")
    other_app = create_application(client, other_token, "release app")
    owner_headers = {
        "Authorization": f"Bearer {owner_token}",
        "X-Application-ID": owner_app["id"],
    }
    other_headers = {
        "Authorization": f"Bearer {other_token}",
        "X-Application-ID": other_app["id"],
    }
    build_response = client.post("/builds", headers=owner_headers, json={"build_number": "release-1"})
    assert build_response.status_code == 201
    with db_factory() as db:
        decision = ReleaseDecision(
            build_id=UUID(build_response.json()["id"]),
            decision="REQUIRE_APPROVAL",
            reason="Approval required",
            evaluation_status="SUCCEEDED",
        )
        db.add(decision)
        db.commit()
        decision_id = str(decision.id)

    foreign_action = client.post(
        f"/releases/decisions/{decision_id}/approve",
        headers=other_headers,
        json={"comment": "forbidden"},
    )
    assert foreign_action.status_code == 404
    forged_identity = client.post(
        f"/releases/decisions/{decision_id}/approve",
        headers=owner_headers,
        json={"comment": "approved", "approver_identity": "another@example.test"},
    )
    assert forged_identity.status_code == 422
    approved = client.post(
        f"/releases/decisions/{decision_id}/approve",
        headers=owner_headers,
        json={"comment": "approved"},
    )
    assert approved.status_code == 200
    assert approved.json()["approver_identity"] == "release-owner@example.test"

    with db_factory() as db:
        rejection_decision = ReleaseDecision(
            build_id=UUID(build_response.json()["id"]),
            decision="REQUIRE_APPROVAL",
            reason="Second approval required",
            evaluation_status="SUCCEEDED",
        )
        allow_decision = ReleaseDecision(
            build_id=UUID(build_response.json()["id"]),
            decision="ALLOW",
            reason="No approval required",
            evaluation_status="SUCCEEDED",
        )
        db.add_all([rejection_decision, allow_decision])
        db.commit()
        rejection_id = str(rejection_decision.id)
        allow_id = str(allow_decision.id)

    rejected = client.post(
        f"/releases/decisions/{rejection_id}/reject",
        headers=owner_headers,
        json={"comment": "Rejected after review"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["approval_status"] == "REJECTED"
    assert rejected.json()["approver_identity"] == "release-owner@example.test"
    ineligible_rejection = client.post(
        f"/releases/decisions/{allow_id}/reject",
        headers=owner_headers,
        json={"comment": "Not eligible"},
    )
    assert ineligible_rejection.status_code == 409


def test_application_names_are_parameterized_data_not_sql(api_context):
    client, _ = api_context
    token = register_and_login(client, "sql@example.test")
    literal_name = "'; DROP TABLE applications;--"
    application = create_application(client, token, literal_name)
    response = client.get("/applications", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()[0]["name"] == literal_name
    assert application["id"] == response.json()[0]["id"]
