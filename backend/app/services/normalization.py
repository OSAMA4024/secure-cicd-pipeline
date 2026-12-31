from __future__ import annotations

import logging
from typing import Any

from app.services.cvss_enrichment import extract_trivy_cvss

logger = logging.getLogger(__name__)


def normalize_severity(value: Any, scanner: str = "") -> str:
    if value is None:
        return "UNKNOWN"

    normalized = str(value).strip().upper()
    if scanner == "semgrep":
        return {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(normalized, "UNKNOWN")
    if scanner == "zap":
        return {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}.get(normalized, "UNKNOWN")
    if normalized in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}:
        return normalized
    if normalized.startswith("CRIT"):
        return "CRITICAL"
    if normalized.startswith("WARN"):
        return "MEDIUM"
    return "UNKNOWN"


def _text(value: Any, default: str = "") -> str:
    return str(value).strip() if value is not None and str(value).strip() else default


def normalize_gitleaks(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, list):
        logger.warning("Gitleaks report must be a top-level array")
        return []

    findings = []
    for item in report:
        if not isinstance(item, dict):
            continue
        rule_id = _text(item.get("RuleID"))
        findings.append({
            "scanner": "gitleaks",
            "title": _text(item.get("Description")) or rule_id or "Secret detected",
            "description": _text(item.get("Description")) or "Secret detected",
            "severity": "HIGH",
            "file_path": _text(item.get("File")) or None,
            "rule_id": rule_id or None,
            "location": str(item.get("StartLine")) if item.get("StartLine") is not None else None,
            "correlation_key": rule_id or None,
        })
    return findings


def normalize_semgrep(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        return []

    findings = []
    for item in report.get("results", []) or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        rule_id = _text(item.get("check_id"))
        findings.append({
            "scanner": "semgrep",
            "title": rule_id or "Semgrep finding",
            "description": _text(extra.get("message")) or "Semgrep finding",
            "severity": normalize_severity(extra.get("severity"), "semgrep"),
            "file_path": _text(item.get("path")) or None,
            "rule_id": rule_id or None,
            "location": str(start.get("line")) if start.get("line") is not None else None,
            "correlation_key": rule_id or None,
        })
    return findings


def normalize_trivy(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        return []

    findings = []
    for result in report.get("Results", []) or []:
        if not isinstance(result, dict):
            continue
        target = _text(result.get("Target")) or None
        for item in result.get("Vulnerabilities", []) or []:
            if not isinstance(item, dict):
                continue
            vulnerability_id = _text(item.get("VulnerabilityID"))
            title = _text(item.get("Title")) or vulnerability_id or "Trivy vulnerability"
            description = _text(item.get("Description")) or title
            package_name = _text(item.get("PkgName")) or None
            findings.append({
                "scanner": "trivy",
                "title": title,
                "description": description,
                "severity": normalize_severity(item.get("Severity")),
                "file_path": target,
                "rule_id": vulnerability_id or None,
                "package_name": package_name,
                "location": _text(item.get("InstalledVersion")) or None,
                "correlation_key": vulnerability_id or None,
                **extract_trivy_cvss(item),
            })
    return findings


def normalize_checkov(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        return []

    results = report.get("results") if isinstance(report.get("results"), dict) else {}
    findings = []
    for item in results.get("failed_checks", []) or []:
        if not isinstance(item, dict):
            continue
        rule_id = _text(item.get("check_id"))
        title = _text(item.get("check_name")) or rule_id or "Checkov policy failure"
        findings.append({
            "scanner": "checkov",
            "title": title,
            "description": _text(item.get("check_name")) or "Checkov policy failure",
            "severity": "MEDIUM",
            "file_path": _text(item.get("repo_file_path") or item.get("file_path")) or None,
            "rule_id": rule_id or None,
            "location": str(item.get("file_line_range")) if item.get("file_line_range") is not None else None,
            "correlation_key": rule_id or None,
        })
    return findings


def normalize_zap(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        return []

    findings = []
    for site in report.get("site", []) or []:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts", []) or []:
            if not isinstance(alert, dict):
                continue
            instances = alert.get("instances") if isinstance(alert.get("instances"), list) else []
            locations = [str(i.get("uri")) for i in instances if isinstance(i, dict) and i.get("uri")]
            plugin_id = _text(alert.get("pluginid"))
            title = _text(alert.get("alert")) or plugin_id or "ZAP alert"
            findings.append({
                "scanner": "zap",
                "title": title,
                "description": _text(alert.get("desc")) or _text(alert.get("otherinfo")) or title,
                "severity": normalize_severity(alert.get("riskcode"), "zap"),
                "file_path": locations[0] if locations else None,
                "rule_id": plugin_id or None,
                "location": ", ".join(locations[:10]) or None,
                "correlation_key": plugin_id or None,
            })
    return findings


def normalize_syft(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict):
        return []

    findings = []
    for artifact in report.get("artifacts", []) or []:
        if not isinstance(artifact, dict):
            continue
        locations = artifact.get("locations") if isinstance(artifact.get("locations"), list) else []
        location = locations[0].get("path") if locations and isinstance(locations[0], dict) else None
        findings.append({
            "component_id": _text(artifact.get("id")) or None,
            "name": _text(artifact.get("name")) or "Unknown component",
            "version": _text(artifact.get("version")) or None,
            "component_type": _text(artifact.get("type")) or None,
            "purl": _text(artifact.get("purl")) or None,
            "location": location,
        })
    return findings


def normalize_report(scanner: str, report: Any) -> list[dict[str, Any]]:
    normalizers = {
        "gitleaks": normalize_gitleaks,
        "semgrep": normalize_semgrep,
        "trivy": normalize_trivy,
        "checkov": normalize_checkov,
        "zap": normalize_zap,
        "syft": normalize_syft,
    }
    normalizer = normalizers.get(scanner.strip().lower())
    if normalizer is None:
        raise ValueError("Unsupported scanner")
    return normalizer(report)
