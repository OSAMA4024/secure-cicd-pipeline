from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import Finding


def fingerprint(finding: dict[str, Any]) -> str:
    scanner = str(finding.get("scanner") or "").strip().lower()
    rule_id = finding.get("rule_id") or ""
    package_name = finding.get("package_name") or ""
    file_path = finding.get("file_path") or ""
    title = finding.get("title") or ""
    location = str(finding.get("location") or "").strip()

    if scanner == "semgrep":
        return f"semgrep|rule|{rule_id}|{file_path}|line|{location}"
    if scanner == "trivy" and rule_id and package_name:
        return f"trivy|vulnerability|{rule_id}|{package_name}"
    if rule_id and file_path:
        return f"{scanner}|rule|{rule_id}|{file_path}"
    if rule_id and package_name:
        return f"{scanner}|rule|{rule_id}|{package_name}"
    if rule_id:
        return f"{scanner}|rule|{rule_id}|{location or title}"
    return f"{scanner}|title|{title}|{file_path or location}"


def find_duplicate(
    db: Session,
    finding: dict[str, Any],
    application_id: Any = None,
) -> Finding | None:
    scanner = str(finding.get("scanner") or "").strip().lower()
    rule_id = finding.get("rule_id")
    file_path = finding.get("file_path")
    package_name = finding.get("package_name")
    location = str(finding.get("location") or "").strip()
    scanner_match = func.lower(Finding.scanner) == scanner
    application_match = Finding.application_id == application_id

    if scanner == "semgrep":
        if not rule_id or not file_path or not location:
            return None
        existing = db.query(Finding).filter(
            scanner_match,
            application_match,
            Finding.rule_id == rule_id,
            Finding.file_path == file_path,
            Finding.location == location,
        ).first()
    elif scanner == "trivy" and rule_id and package_name:
        existing = db.query(Finding).filter(
            scanner_match,
            application_match,
            Finding.rule_id == rule_id,
            Finding.package_name == package_name,
        ).first()
    elif rule_id and file_path:
        existing = db.query(Finding).filter(
            scanner_match,
            application_match,
            Finding.rule_id == rule_id,
            Finding.file_path == file_path,
        ).first()
    elif rule_id:
        existing = db.query(Finding).filter(
            scanner_match,
            application_match,
            Finding.rule_id == rule_id,
            Finding.title == finding["title"],
        ).first()
    else:
        existing = db.query(Finding).filter(
            scanner_match,
            application_match,
            Finding.title == finding["title"],
            Finding.file_path == file_path,
        ).first()

    return existing


def process_finding(
    db: Session,
    finding: dict[str, Any],
    application_id: Any = None,
) -> tuple[Finding, bool]:
    normalized_finding = dict(finding)
    normalized_finding["scanner"] = str(finding.get("scanner") or "").strip().lower()
    normalized_finding["application_id"] = application_id

    existing = find_duplicate(db, normalized_finding, application_id)
    if existing:
        existing.severity = normalized_finding["severity"]
        if normalized_finding.get("description") is not None:
            existing.description = normalized_finding["description"]
        existing.status = "Open"
        if normalized_finding.get("correlation_key"):
            existing.correlation_key = normalized_finding["correlation_key"]
        for field in (
            "cvss_score",
            "cvss_vector",
            "cvss_version",
            "cvss_source",
            "cvss_updated_at",
        ):
            if normalized_finding.get(field) is not None:
                setattr(existing, field, normalized_finding[field])
        db.flush()
        return existing, False

    new_finding = Finding(**normalized_finding)
    db.add(new_finding)
    db.flush()
    return new_finding, True


def correlate_findings(
    db: Session,
    findings: list[Finding],
    application_id: Any = None,
) -> int:
    correlated = 0
    for finding in findings:
        if not finding.correlation_key:
            continue
        matches = db.query(Finding).filter(
            Finding.id != finding.id,
            Finding.correlation_key == finding.correlation_key,
            Finding.application_id == application_id,
        ).all()
        if matches:
            correlated += len(matches)
    return correlated
