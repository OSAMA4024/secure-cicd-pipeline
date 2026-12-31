from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.models import Finding


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _valid_score(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


def extract_trivy_cvss(vulnerability: dict[str, Any]) -> dict[str, Any]:
    """Extract CVSS v4.0 or v3.1 data provided by Trivy without contacting NVD."""
    cvss = vulnerability.get("CVSS")
    if not isinstance(cvss, dict):
        return {}

    preferred_source = str(vulnerability.get("SeveritySource") or "").strip().lower()
    source_names = [preferred_source] if preferred_source else []
    source_names.extend(name for name in cvss if name not in source_names)

    for source_name in source_names:
        source = cvss.get(source_name)
        if not isinstance(source, dict):
            continue
        for score_key, vector_key, version in (
            ("V4Score", "V4Vector", "4.0"),
            ("V3Score", "V3Vector", "3.1"),
        ):
            score = _valid_score(source.get(score_key))
            vector = source.get(vector_key)
            if score is not None:
                vector_text = str(vector).strip() if vector is not None else None
                if vector_text and "CVSS:3.0/" in vector_text:
                    version = "3.0"
                return {
                    "cvss_score": score,
                    "cvss_vector": vector_text or None,
                    "cvss_version": version,
                    "cvss_source": f"trivy:{source_name}",
                    "cvss_updated_at": datetime.now(timezone.utc),
                }
    return {}


def parse_nvd_response(payload: Any) -> dict[str, Any]:
    """Parse the NVD CVE response and prefer CVSS v4.0, then v3.1."""
    if not isinstance(payload, dict):
        return {}
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return {}
    cve = vulnerabilities[0].get("cve") if isinstance(vulnerabilities[0], dict) else None
    if not isinstance(cve, dict):
        return {}
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}

    for metric_name, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
    ):
        entries = metrics.get(metric_name)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = _valid_score(data.get("baseScore"))
            vector = data.get("vectorString")
            if score is not None:
                return {
                    "cvss_score": score,
                    "cvss_vector": str(vector).strip() if vector else None,
                    "cvss_version": version,
                    "cvss_source": "nvd",
                    "cvss_updated_at": datetime.now(timezone.utc),
                }
    return {}


def fetch_nvd_cvss(cve_id: str, client: httpx.Client | None = None) -> dict[str, Any]:
    """Fetch CVSS from NVD; all network and validation failures return empty data."""
    timeout = float(os.getenv("EXTERNAL_API_TIMEOUT_SECONDS", "10"))
    headers = {"User-Agent": "SecureGate-CICD/1.0"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        response = http.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
        )
        if response.status_code == 429:
            return {}
        response.raise_for_status()
        return parse_nvd_response(response.json())
    except (httpx.HTTPError, httpx.TimeoutException, ValueError, TypeError):
        return {}
    finally:
        if owns_client:
            http.close()


def enrich_findings_cvss(db: Session, finding_ids: list[Any] | None = None, refresh: bool = False) -> dict[str, int]:
    query = db.query(Finding).filter(Finding.scanner != "syft")
    if finding_ids is not None:
        query = query.filter(Finding.id.in_(finding_ids))

    external_enabled = os.getenv("EXTERNAL_ENRICHMENT_ENABLED", "false").lower() in {"1", "true", "yes"}
    enriched = 0
    scanner_enriched = 0
    unchanged = 0
    external_requested = 0

    findings = query.all()
    for finding in findings:
        if finding.cvss_score is not None and not refresh:
            unchanged += 1
            continue

        cve_id = str(finding.rule_id or "").strip().upper()
        if not cve_id.startswith("CVE-") or not external_enabled:
            unchanged += 1
            continue

        external_requested += 1
        values = fetch_nvd_cvss(cve_id)
        if values:
            for key, value in values.items():
                setattr(finding, key, value)
            enriched += 1
        else:
            unchanged += 1

    db.commit()
    return {
        "processed": len(findings),
        "enriched": enriched,
        "scanner_enriched": scanner_enriched,
        "external_requested": external_requested,
        "unchanged": unchanged,
    }
