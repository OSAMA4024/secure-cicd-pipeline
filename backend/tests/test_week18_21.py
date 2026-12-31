from unittest.mock import Mock

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import (
    Application,
    Build,
    BuildFinding,
    Finding,
    PolicyEvaluation,
    RegressionComparison,
    RegressionRecord,
    ReleaseDecision,
    ReleaseApprovalEvent,
    User,
)
from app.services.policy_engine import execute_policy
from app.services.regression_detection import compare_builds
from app.services.risk_classification import classify_risk_score, classify_findings
from app.services.release_decision import evaluate_release, record_release_action


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    for table in (
        User.__table__,
        Application.__table__,
        Finding.__table__,
        Build.__table__,
        BuildFinding.__table__,
        RegressionComparison.__table__,
        RegressionRecord.__table__,
        PolicyEvaluation.__table__,
        ReleaseDecision.__table__,
        ReleaseApprovalEvent.__table__,
    ):
        table.create(bind=engine)
    session_factory = sessionmaker(bind=engine, class_=Session)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "LOW"),
        (24.99, "LOW"),
        (25, "MEDIUM"),
        (49.99, "MEDIUM"),
        (50, "HIGH"),
        (74.99, "HIGH"),
        (75, "CRITICAL"),
        (100, "CRITICAL"),
    ],
)
def test_risk_classification_boundaries(score, expected):
    category, status = classify_risk_score(score, 7.5, 0.2)
    assert category == expected
    assert status == "CLASSIFIED"


def test_missing_risk_information_is_incomplete():
    assert classify_risk_score(None, None, 0.2) == (None, "INCOMPLETE")
    assert classify_risk_score(None, 7.5, None) == (None, "INCOMPLETE")
    assert classify_risk_score(None, 7.5, 0.2) == (None, "UNSCORED")


def test_repeated_classification_updates_same_finding(db_session):
    finding = Finding(
        scanner="trivy",
        title="CVE test",
        severity="HIGH",
        rule_id="CVE-2024-1",
        package_name="openssl",
        cvss_score=9.8,
        epss_probability=0.9,
        risk_score=88.2,
    )
    db_session.add(finding)
    db_session.commit()

    first = classify_findings(db_session)
    db_session.refresh(finding)
    second = classify_findings(db_session)

    assert first["CRITICAL"] == 1
    assert second["CRITICAL"] == 1
    assert finding.risk_category == "CRITICAL"
    assert db_session.query(Finding).count() == 1


def test_build_new_resolved_unchanged_and_repeated_comparison(db_session):
    baseline = Build(build_number="101", commit_sha="baseline")
    current = Build(build_number="102", commit_sha="current")
    db_session.add_all([baseline, current])
    db_session.flush()

    unchanged = Finding(
        scanner="trivy",
        title="Unchanged",
        severity="HIGH",
        rule_id="CVE-2024-1",
        package_name="openssl",
        risk_score=80,
    )
    resolved = Finding(
        scanner="semgrep",
        title="Resolved",
        severity="MEDIUM",
        rule_id="rule.resolved",
        file_path="app.py",
        location="10",
        risk_score=30,
    )
    new = Finding(
        scanner="trivy",
        title="New",
        severity="CRITICAL",
        rule_id="CVE-2024-2",
        package_name="libxml",
        risk_score=90,
    )
    db_session.add_all([unchanged, resolved, new])
    db_session.flush()

    db_session.add_all([
        BuildFinding(build_id=baseline.id, finding_id=unchanged.id),
        BuildFinding(build_id=baseline.id, finding_id=resolved.id),
        BuildFinding(build_id=current.id, finding_id=unchanged.id),
        BuildFinding(build_id=current.id, finding_id=new.id),
    ])
    db_session.commit()

    first = compare_builds(db_session, current.id, baseline.id)
    second = compare_builds(db_session, current.id, baseline.id)

    assert first["new_count"] == 1
    assert first["resolved_count"] == 1
    assert first["unchanged_count"] == 1
    assert second["comparison_id"] == first["comparison_id"]
    assert db_session.query(RegressionComparison).count() == 1


def test_severity_and_risk_increase_detection(db_session):
    baseline = Build(build_number="201")
    current = Build(build_number="202")
    db_session.add_all([baseline, current])
    db_session.flush()

    baseline_finding = Finding(
        scanner="trivy",
        title="Package issue",
        severity="MEDIUM",
        rule_id="CVE-2024-5",
        package_name="curl",
        risk_score=30,
    )
    current_finding = Finding(
        scanner="trivy",
        title="Package issue",
        severity="HIGH",
        rule_id="CVE-2024-5",
        package_name="curl",
        risk_score=60,
    )
    db_session.add_all([baseline_finding, current_finding])
    db_session.flush()
    db_session.add_all([
        BuildFinding(build_id=baseline.id, finding_id=baseline_finding.id),
        BuildFinding(build_id=current.id, finding_id=current_finding.id),
    ])
    db_session.commit()

    result = compare_builds(db_session, current.id, baseline.id)
    assert result["severity_increased_count"] == 1
    assert result["risk_increased_count"] == 1


def test_policy_unavailable_never_allows(db_session, monkeypatch):
    monkeypatch.setattr("app.services.policy_engine.shutil.which", lambda _name: None)
    evaluation = execute_policy(db_session, {"risk_classifications": [], "regression_records": []})
    assert evaluation.evaluation_status == "EVALUATION_UNAVAILABLE"
    assert evaluation.decision == "BLOCK"
    assert evaluation.violations


def test_policy_execution_failure_never_allows(db_session, monkeypatch):
    monkeypatch.setattr("app.services.policy_engine.shutil.which", lambda name: "/usr/bin/opa" if name == "opa" else None)
    monkeypatch.setattr(
        "app.services.policy_engine.subprocess.run",
        lambda *args, **kwargs: Mock(
            returncode=2,
            stdout="",
            stderr="invalid policy",
        ),
    )
    evaluation = execute_policy(db_session, {"risk_classifications": [], "regression_records": []})
    assert evaluation.evaluation_status == "EVALUATION_FAILED"
    assert evaluation.decision == "BLOCK"


def test_release_blocked_when_policy_unavailable(db_session, monkeypatch):
    build = Build(build_number="301")
    db_session.add(build)
    db_session.commit()
    monkeypatch.setattr("app.services.policy_engine.shutil.which", lambda _name: None)

    decision = evaluate_release(db_session, build.id)
    assert decision.decision == "BLOCK"
    assert decision.evaluation_status == "EVALUATION_UNAVAILABLE"


def test_block_decision_cannot_be_approved(db_session):
    build = Build(build_number="401")
    db_session.add(build)
    db_session.flush()
    release = ReleaseDecision(
        build_id=build.id,
        decision="BLOCK",
        reason="Critical",
        evaluation_status="SUCCEEDED",
    )
    db_session.add(release)
    db_session.commit()

    with pytest.raises(PermissionError):
        record_release_action(db_session, release.id, "APPROVED", "developer", "please approve")
