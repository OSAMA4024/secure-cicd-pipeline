from datetime import datetime

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import Application, Finding, User
from app.services.cvss_enrichment import extract_trivy_cvss, fetch_nvd_cvss, parse_nvd_response
from app.services.epss_enrichment import fetch_epss, parse_epss_response
from app.services.risk_scoring import calculate_findings_risk, calculate_risk_score


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    User.__table__.create(bind=engine)
    Application.__table__.create(bind=engine)
    Finding.__table__.create(bind=engine)
    session_factory = sessionmaker(bind=engine, class_=Session)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def test_trivy_extracts_cvss_v31():
    result = extract_trivy_cvss({
        "SeveritySource": "nvd",
        "CVSS": {
            "nvd": {
                "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "V3Score": 9.8,
            }
        },
    })
    assert result["cvss_score"] == 9.8
    assert result["cvss_vector"].startswith("CVSS:3.1/")
    assert result["cvss_version"] == "3.1"
    assert result["cvss_source"] == "trivy:nvd"


def test_trivy_extracts_cvss_v40():
    result = extract_trivy_cvss({
        "CVSS": {
            "nvd": {
                "V4Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "V4Score": 9.3,
            }
        },
    })
    assert result["cvss_score"] == 9.3
    assert result["cvss_version"] == "4.0"


def test_trivy_missing_or_invalid_cvss_returns_empty():
    assert extract_trivy_cvss({"CVSS": None}) == {}
    assert extract_trivy_cvss({"CVSS": {"nvd": {"V3Score": 11}}}) == {}
    assert extract_trivy_cvss({"CVSS": {"nvd": {"V3Score": "invalid"}}}) == {}


def test_nvd_v31_response_parses():
    payload = {
        "vulnerabilities": [{
            "cve": {
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {
                            "baseScore": 8.1,
                            "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }]
                }
            }
        }]
    }
    result = parse_nvd_response(payload)
    assert result["cvss_score"] == 8.1
    assert result["cvss_version"] == "3.1"
    assert result["cvss_source"] == "nvd"


def test_nvd_v40_response_parses():
    payload = {
        "vulnerabilities": [{
            "cve": {
                "metrics": {
                    "cvssMetricV40": [{
                        "cvssData": {
                            "baseScore": 9.1,
                            "vectorString": "CVSS:4.0/AV:N/AC:L",
                        }
                    }]
                }
            }
        }]
    }
    assert parse_nvd_response(payload)["cvss_version"] == "4.0"


def test_nvd_invalid_response_returns_empty():
    assert parse_nvd_response(None) == {}
    assert parse_nvd_response({"vulnerabilities": []}) == {}
    assert parse_nvd_response({
        "vulnerabilities": [{
            "cve": {
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {"baseScore": 11}
                    }]
                }
            }
        }]
    }) == {}


class MockNvdClient:
    def __init__(self, status_code=200, payload=None, error=None):
        self.status_code = status_code
        self.payload = payload
        self.error = error

    def get(self, *args, **kwargs):
        if self.error:
            raise self.error
        request = httpx.Request("GET", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        return httpx.Response(self.status_code, json=self.payload, request=request)


def test_nvd_external_failure_returns_empty(monkeypatch):
    monkeypatch.setenv("EXTERNAL_API_RETRIES", "1")
    assert fetch_nvd_cvss("CVE-2024-1234", MockNvdClient(error=httpx.TimeoutException("timeout"))) == {}


class MockEpssClient:
    def __init__(self, status_code=200, payload=None, error=None):
        self.status_code = status_code
        self.payload = payload
        self.error = error

    def get(self, *args, **kwargs):
        if self.error:
            raise self.error
        request = httpx.Request("GET", "https://api.first.org/data/v1/epss")
        return httpx.Response(self.status_code, json=self.payload, request=request)


def test_epss_valid_probability_percentile_and_date():
    result = parse_epss_response({
        "data": [{
            "cve": "CVE-2024-1234",
            "epss": "0.92345",
            "percentile": "0.998",
            "date": "2026-12-30",
        }]
    })
    values = result["CVE-2024-1234"]
    assert values["epss_probability"] == 0.92345
    assert values["epss_percentile"] == 0.998
    assert isinstance(values["epss_score_date"], datetime)


def test_epss_missing_cve_and_invalid_probability_are_ignored():
    assert parse_epss_response({"data": [{"epss": "0.5"}]}) == {}
    assert parse_epss_response({"data": [{"cve": "CVE-1", "epss": "1.2"}]}) == {}
    assert fetch_epss([], MockEpssClient()) == {}


def test_epss_timeout_returns_empty(monkeypatch):
    monkeypatch.setenv("EXTERNAL_API_RETRIES", "1")
    client = MockEpssClient(error=httpx.TimeoutException("timeout"))
    assert fetch_epss(["CVE-2024-1234"], client) == {}


@pytest.mark.parametrize(
    ("cvss", "epss", "expected"),
    [
        (9.8, 0.90, 88.2),
        (9.8, 0.05, 4.9),
        (5.0, 0.05, 2.5),
        (0.0, 1.0, 0.0),
        (10.0, 1.0, 100.0),
    ],
)
def test_risk_score_boundaries(cvss, epss, expected):
    assert calculate_risk_score(cvss, epss) == expected


def test_risk_score_missing_values_and_invalid_values():
    assert calculate_risk_score(None, 0.5) is None
    assert calculate_risk_score(7.5, None) is None
    with pytest.raises(ValueError):
        calculate_risk_score(11, 0.5)
    with pytest.raises(ValueError):
        calculate_risk_score(7.5, -0.1)


def test_repeated_risk_calculation_is_deterministic_and_not_duplicate(db_session):
    finding = Finding(
        scanner="trivy",
        title="CVE test",
        severity="HIGH",
        rule_id="CVE-2024-1234",
        cvss_score=7.5,
        epss_probability=0.2,
    )
    db_session.add(finding)
    db_session.commit()

    first = calculate_findings_risk(db_session)
    db_session.refresh(finding)
    first_score = finding.risk_score
    second = calculate_findings_risk(db_session)
    db_session.refresh(finding)

    assert first["complete"] == 1
    assert second["complete"] == 1
    assert first_score == finding.risk_score == 15.0
    assert db_session.query(Finding).count() == 1
