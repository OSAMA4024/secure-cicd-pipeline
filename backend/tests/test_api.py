from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.dependencies import get_current_application
from app.database import get_db
from app.main import app


class EmptyQuery:
    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return None

    def all(self):
        return []

    def join(self, *args, **kwargs):
        return self

    def count(self):
        return 0

    def order_by(self, *args, **kwargs):
        return self

    def offset(self, *args, **kwargs):
        return self

    def limit(self, *args, **kwargs):
        return self


class EmptySession:
    def query(self, *args, **kwargs):
        return EmptyQuery()


def override_db():
    yield EmptySession()


@pytest.fixture
def client():
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_application] = lambda: SimpleNamespace(id=uuid4())
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_existing_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_vite_dev_origins_are_allowed_by_cors(client):
    for origin in ("http://localhost:8080", "http://127.0.0.1:8080"):
        response = client.options(
            "/risk/summary",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
            },
        )
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == origin


def test_unsupported_scanner_rejected(client):
    response = client.post(
        "/reports/upload/unknown",
        files={"file": ("report.json", b"{}", "application/json")},
    )
    assert response.status_code == 422


def test_malformed_json_rejected(client):
    response = client.post(
        "/reports/upload/gitleaks",
        files={"file": ("gitleaks.json", b"{bad", "application/json")},
    )
    assert response.status_code == 422


def test_missing_report_returns_not_found(client):
    response = client.post("/reports/00000000-0000-0000-0000-000000000000/normalize")
    assert response.status_code == 404


def test_sbom_components_endpoint_returns_paged_list(client):
    response = client.get("/reports/sbom/components?skip=0&limit=10")
    assert response.status_code == 200
    assert response.json() == []


def test_build_list_returns_empty_list_without_builds(client):
    response = client.get("/builds")
    assert response.status_code == 200
    assert response.json() == []


def test_report_list_returns_empty_list_without_reports(client):
    response = client.get("/reports/")
    assert response.status_code == 200
    assert response.json() == []
