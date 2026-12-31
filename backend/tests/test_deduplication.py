import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import Application, Finding, User
from app.services.deduplication import fingerprint, process_finding
from app.services.normalization import normalize_report


REPORTS = Path(__file__).resolve().parents[2] / "reports" / "json"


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


def load_semgrep_findings():
    with (REPORTS / "semgrep.json").open("r", encoding="utf-8") as handle:
        report = json.load(handle)
    return normalize_report("Semgrep", report)


def ingest(db: Session, findings: list[dict]) -> int:
    created = sum(process_finding(db, finding)[1] for finding in findings)
    db.commit()
    return created


def test_three_semgrep_lines_are_distinct_and_repeat_upload_is_idempotent(db_session):
    findings = load_semgrep_findings()

    assert [finding["location"] for finding in findings] == ["25", "72", "105"]
    assert {finding["scanner"] for finding in findings} == {"semgrep"}
    assert ingest(db_session, findings) == 3
    assert db_session.query(Finding).count() == 3

    assert ingest(db_session, findings) == 0
    assert db_session.query(Finding).count() == 3
    assert {
        row.location for row in db_session.query(Finding).all()
    } == {"25", "72", "105"}


def test_same_semgrep_rule_and_file_at_another_line_is_not_duplicate(db_session):
    first = load_semgrep_findings()[0]
    second = {**first, "location": "72"}

    assert fingerprint(first) != fingerprint(second)
    assert ingest(db_session, [first, second]) == 2
    assert db_session.query(Finding).count() == 2


def test_scanner_casing_does_not_create_another_identity(db_session):
    finding = load_semgrep_findings()[0]
    legacy_cased = Finding(**{**finding, "scanner": "Semgrep"})
    db_session.add(legacy_cased)
    db_session.commit()
    existing_id = legacy_cased.id

    created = ingest(db_session, [finding])

    assert created == 0
    assert db_session.query(Finding).count() == 1
    assert db_session.query(Finding).one().id == existing_id
    assert fingerprint({**finding, "scanner": "SEMgrep"}) == fingerprint(finding)


def test_trivy_deduplication_still_uses_vulnerability_and_package(db_session):
    finding = {
        "scanner": "TrIvY",
        "title": "Original title",
        "description": "Original description",
        "severity": "HIGH",
        "rule_id": "CVE-2025-0001",
        "package_name": "sample-package",
        "file_path": "lockfile.json",
        "location": "1.0.0",
    }

    assert ingest(db_session, [finding]) == 1
    assert ingest(
        db_session,
        [{**finding, "title": "Updated title", "location": "1.0.1"}],
    ) == 0
    assert db_session.query(Finding).count() == 1
    stored = db_session.query(Finding).one()
    assert stored.scanner == "trivy"
    assert stored.location == "1.0.0"


def test_deduplication_is_scoped_to_application(db_session):
    user = User(email="owner@example.test", password_hash="test-hash")
    db_session.add(user)
    db_session.flush()
    first_app = Application(owner_user_id=user.id, name="first")
    second_app = Application(owner_user_id=user.id, name="second")
    db_session.add_all([first_app, second_app])
    db_session.flush()
    finding = {
        "scanner": "trivy",
        "title": "Shared CVE identity",
        "severity": "HIGH",
        "rule_id": "CVE-2025-1234",
        "package_name": "sample-package",
    }

    process_finding(db_session, finding, first_app.id)
    process_finding(db_session, finding, first_app.id)
    process_finding(db_session, finding, second_app.id)
    db_session.commit()

    assert db_session.query(Finding).count() == 2
    assert {
        row.application_id for row in db_session.query(Finding).all()
    } == {first_app.id, second_app.id}
