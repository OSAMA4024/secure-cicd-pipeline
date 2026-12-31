from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import Build, BuildFinding, Finding, RegressionComparison, RegressionRecord
from app.services.deduplication import fingerprint


SEVERITY_RANK = {"UNKNOWN": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}


def _finding_identity(finding: Finding) -> str:
    return fingerprint({
        "scanner": finding.scanner,
        "rule_id": finding.rule_id,
        "package_name": finding.package_name,
        "file_path": finding.file_path,
        "title": finding.title,
        "location": finding.location,
    })


def findings_for_build(
    db: Session,
    build_id: Any,
    application_id: Any = None,
) -> list[Finding]:
    query = db.query(Finding).join(
        BuildFinding, BuildFinding.finding_id == Finding.id
    ).filter(
        BuildFinding.build_id == build_id,
        Finding.application_id == application_id,
    )
    return query.all()


def compare_builds(
    db: Session,
    current_build_id: Any,
    baseline_build_id: Any,
    application_id: Any = None,
) -> dict[str, Any]:
    current = db.query(Build).filter(
        Build.id == current_build_id,
        Build.application_id == application_id,
    ).first()
    baseline = db.query(Build).filter(
        Build.id == baseline_build_id,
        Build.application_id == application_id,
    ).first()
    if not current:
        raise LookupError("Current build not found")
    if not baseline:
        raise LookupError("Baseline build not found")
    if current.id == baseline.id:
        raise ValueError("Baseline and current build must be different")

    existing = (
        db.query(RegressionComparison)
        .filter(
            RegressionComparison.current_build_id == current.id,
            RegressionComparison.baseline_build_id == baseline.id,
        )
        .first()
    )
    if existing:
        records = db.query(RegressionRecord).filter(RegressionRecord.comparison_id == existing.id).all()
        return {
            "comparison_id": existing.id,
            "current_build": {"id": current.id, "build_number": current.build_number},
            "baseline_build": {"id": baseline.id, "build_number": baseline.build_number},
            "new_count": existing.new_count,
            "resolved_count": existing.resolved_count,
            "unchanged_count": existing.unchanged_count,
            "severity_increased_count": existing.severity_increased_count,
            "severity_decreased_count": existing.severity_decreased_count,
            "risk_increased_count": existing.risk_increased_count,
            "risk_decreased_count": existing.risk_decreased_count,
            "identity_limitations": existing.identity_limitations,
            "records": records,
        }

    current_findings = findings_for_build(db, current.id, application_id)
    baseline_findings = findings_for_build(db, baseline.id, application_id)
    current_map = {_finding_identity(finding): finding for finding in current_findings}
    baseline_map = {_finding_identity(finding): finding for finding in baseline_findings}

    comparison = RegressionComparison(
        current_build_id=current.id,
        baseline_build_id=baseline.id,
        identity_limitations="Title-only identities are retained only for findings without a scanner-specific identity.",
    )
    db.add(comparison)
    db.flush()

    records: list[dict[str, Any]] = []

    for identity, finding in current_map.items():
        if identity not in baseline_map:
            records.append({
                "change_type": "NEW",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": None,
                "current_severity": finding.severity,
                "baseline_risk_score": None,
                "current_risk_score": finding.risk_score,
            })
            continue

        baseline_finding = baseline_map[identity]
        baseline_rank = SEVERITY_RANK.get(str(baseline_finding.severity).upper(), 0)
        current_rank = SEVERITY_RANK.get(str(finding.severity).upper(), 0)
        if baseline_rank < current_rank:
            records.append({
                "change_type": "SEVERITY_INCREASED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": baseline_finding.severity,
                "current_severity": finding.severity,
                "baseline_risk_score": baseline_finding.risk_score,
                "current_risk_score": finding.risk_score,
            })
        elif baseline_rank > current_rank:
            records.append({
                "change_type": "SEVERITY_DECREASED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": baseline_finding.severity,
                "current_severity": finding.severity,
                "baseline_risk_score": baseline_finding.risk_score,
                "current_risk_score": finding.risk_score,
            })

        baseline_risk = baseline_finding.risk_score
        current_risk = finding.risk_score
        if baseline_risk is not None and current_risk is not None and current_risk > baseline_risk:
            records.append({
                "change_type": "RISK_INCREASED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": baseline_finding.severity,
                "current_severity": finding.severity,
                "baseline_risk_score": baseline_risk,
                "current_risk_score": current_risk,
            })
        elif baseline_risk is not None and current_risk is not None and current_risk < baseline_risk:
            records.append({
                "change_type": "RISK_DECREASED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": baseline_finding.severity,
                "current_severity": finding.severity,
                "baseline_risk_score": baseline_risk,
                "current_risk_score": current_risk,
            })
        elif baseline_rank == current_rank and (baseline_risk is None or current_risk == baseline_risk):
            records.append({
                "change_type": "UNCHANGED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": baseline_finding.severity,
                "current_severity": finding.severity,
                "baseline_risk_score": baseline_risk,
                "current_risk_score": current_risk,
            })

    for identity, finding in baseline_map.items():
        if identity not in current_map:
            records.append({
                "change_type": "RESOLVED",
                "finding_identity": identity,
                "finding_id": finding.id,
                "scanner": finding.scanner,
                "title": finding.title,
                "baseline_severity": finding.severity,
                "current_severity": None,
                "baseline_risk_score": finding.risk_score,
                "current_risk_score": None,
            })

    for record in records:
        db.add(RegressionRecord(comparison_id=comparison.id, **record))

    comparison.new_count = sum(record["change_type"] == "NEW" for record in records)
    comparison.resolved_count = sum(record["change_type"] == "RESOLVED" for record in records)
    comparison.unchanged_count = sum(record["change_type"] == "UNCHANGED" for record in records)
    comparison.severity_increased_count = sum(record["change_type"] == "SEVERITY_INCREASED" for record in records)
    comparison.severity_decreased_count = sum(record["change_type"] == "SEVERITY_DECREASED" for record in records)
    comparison.risk_increased_count = sum(record["change_type"] == "RISK_INCREASED" for record in records)
    comparison.risk_decreased_count = sum(record["change_type"] == "RISK_DECREASED" for record in records)
    db.commit()
    db.refresh(comparison)

    persisted = db.query(RegressionRecord).filter(RegressionRecord.comparison_id == comparison.id).all()
    return {
        "comparison_id": comparison.id,
        "current_build": {"id": current.id, "build_number": current.build_number},
        "baseline_build": {"id": baseline.id, "build_number": baseline.build_number},
        "new_count": comparison.new_count,
        "resolved_count": comparison.resolved_count,
        "unchanged_count": comparison.unchanged_count,
        "severity_increased_count": comparison.severity_increased_count,
        "severity_decreased_count": comparison.severity_decreased_count,
        "risk_increased_count": comparison.risk_increased_count,
        "risk_decreased_count": comparison.risk_decreased_count,
        "identity_limitations": comparison.identity_limitations,
        "records": persisted,
    }
