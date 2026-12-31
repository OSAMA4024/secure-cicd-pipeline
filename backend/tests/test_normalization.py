import json
from pathlib import Path

from app.services.normalization import normalize_report


REPORTS = Path(__file__).resolve().parents[2] / "reports" / "json"


def load_report(scanner: str):
    with (REPORTS / f"{scanner}.json").open("r", encoding="utf-8") as handle:
        return json.load(handle)


def test_gitleaks_empty_report_returns_no_findings():
    assert normalize_report("gitleaks", []) == []


def test_semgrep_normalizes_actual_report():
    report = load_report("semgrep")
    findings = normalize_report("semgrep", report)
    assert len(findings) == len(report["results"])
    assert all(finding["scanner"] == "semgrep" for finding in findings)
    assert all(finding["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"} for finding in findings)


def test_trivy_normalizes_multiple_result_groups():
    report = load_report("trivy")
    findings = normalize_report("trivy", report)
    expected = sum(
        len(result.get("Vulnerabilities") or [])
        for result in report["Results"]
        if isinstance(result, dict)
    )
    assert len(findings) == expected


def test_trivy_normalization_extracts_available_scanner_cvss():
    report = {
        "Results": [{
            "Target": "alpine",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-1234",
                "Severity": "HIGH",
                "SeveritySource": "nvd",
                "CVSS": {
                    "nvd": {
                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "V3Score": 9.8,
                    }
                },
            }]
        }]
    }
    finding = normalize_report("trivy", report)[0]
    assert finding["cvss_score"] == 9.8
    assert finding["cvss_version"] == "3.1"
    assert finding["cvss_source"] == "trivy:nvd"


def test_checkov_failed_checks_only():
    report = load_report("checkov")
    findings = normalize_report("checkov", report)
    assert len(findings) == len(report["results"]["failed_checks"])


def test_zap_normalizes_actual_alerts():
    report = load_report("zap")
    findings = normalize_report("zap", report)
    expected = sum(
        len(site.get("alerts") or [])
        for site in report["site"]
        if isinstance(site, dict)
    )
    assert len(findings) == expected
    assert all(finding["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"} for finding in findings)


def test_syft_inventory_does_not_create_security_findings():
    report = load_report("syft")
    components = normalize_report("syft", report)
    assert len(components) == len(report["artifacts"])
    assert all("scanner" not in component for component in components)
