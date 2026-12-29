from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app


class EmptyQuery:
    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return None

    def all(self):
        return []


class EmptySession:
    def query(self, *args, **kwargs):
        return EmptyQuery()


def override_db():
    yield EmptySession()


app.dependency_overrides[get_db] = override_db
client = TestClient(app)


def test_existing_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_unsupported_scanner_rejected():
    response = client.post(
        "/reports/upload/unknown",
        files={"file": ("report.json", b"{}", "application/json")},
    )
    assert response.status_code == 422


def test_malformed_json_rejected():
    response = client.post(
        "/reports/upload/gitleaks",
        files={"file": ("gitleaks.json", b"{bad", "application/json")},
    )
    assert response.status_code == 422


def test_missing_report_returns_not_found():
    response = client.post("/reports/00000000-0000-0000-0000-000000000000/normalize")
    assert response.status_code == 404
