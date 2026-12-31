from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.models import Finding


EPSS_API_URL = "https://api.first.org/data/v1/epss"


def parse_epss_response(payload: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(payload, dict):
        return {}
    rows = payload.get("data")
    if not isinstance(rows, list):
        return {}

    parsed: dict[str, dict[str, Any]] = {}
    now = datetime.now(timezone.utc)
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve_id = str(row.get("cve") or "").strip().upper()
        if not cve_id:
            continue
        try:
            probability = float(row["epss"])
        except (KeyError, TypeError, ValueError):
            continue
        if not 0 <= probability <= 1:
            continue

        percentile = None
        if row.get("percentile") is not None:
            try:
                percentile = float(row["percentile"])
            except (TypeError, ValueError):
                percentile = None
            if percentile is not None and not 0 <= percentile <= 1:
                percentile = None

        score_date = row.get("date")
        score_datetime = None
        if isinstance(score_date, str):
            try:
                score_datetime = datetime.strptime(score_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                score_datetime = None

        parsed[cve_id] = {
            "epss_probability": probability,
            "epss_percentile": percentile,
            "epss_score_date": score_datetime,
            "epss_updated_at": now,
        }
    return parsed


def fetch_epss(cve_ids: list[str], client: httpx.Client | None = None) -> dict[str, dict[str, Any]]:
    unique_ids = sorted({cve_id.strip().upper() for cve_id in cve_ids if cve_id and cve_id.strip().upper().startswith("CVE-")})
    if not unique_ids:
        return {}

    timeout = float(os.getenv("EXTERNAL_API_TIMEOUT_SECONDS", "10"))
    retries = max(1, int(os.getenv("EXTERNAL_API_RETRIES", "2")))
    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        for attempt in range(retries):
            try:
                response = http.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(unique_ids)},
                )
                if response.status_code == 429:
                    if attempt + 1 < retries:
                        time.sleep(0.25 * (attempt + 1))
                        continue
                    return {}
                response.raise_for_status()
                return parse_epss_response(response.json())
            except (httpx.HTTPError, httpx.TimeoutException, ValueError, TypeError):
                if attempt + 1 < retries:
                    time.sleep(0.25 * (attempt + 1))
                    continue
                return {}
        return {}
    finally:
        if owns_client:
            http.close()


def enrich_findings_epss(db: Session, finding_ids: list[Any] | None = None, refresh: bool = False) -> dict[str, int]:
    query = db.query(Finding)
    if finding_ids is not None:
        query = query.filter(Finding.id.in_(finding_ids))

    findings = query.all()
    external_enabled = os.getenv("EXTERNAL_ENRICHMENT_ENABLED", "false").lower() in {"1", "true", "yes"}
    candidates = [
        finding for finding in findings
        if finding.rule_id
        and str(finding.rule_id).upper().startswith("CVE-")
        and (refresh or finding.epss_probability is None)
    ]
    if not external_enabled:
        db.commit()
        return {
            "processed": len(findings),
            "enriched": 0,
            "requested": 0,
            "missing_cve": sum(1 for finding in findings if not finding.rule_id or not str(finding.rule_id).upper().startswith("CVE-")),
            "unchanged": len(findings) - len(candidates),
        }

    results = fetch_epss([str(finding.rule_id) for finding in candidates])
    enriched = 0
    for finding in candidates:
        values = results.get(str(finding.rule_id).upper())
        if not values:
            continue
        for key, value in values.items():
            setattr(finding, key, value)
        enriched += 1

    db.commit()
    missing_cve = sum(1 for finding in findings if not finding.rule_id or not str(finding.rule_id).upper().startswith("CVE-"))
    return {
        "processed": len(findings),
        "enriched": enriched,
        "requested": len(candidates),
        "missing_cve": missing_cve,
        "unchanged": len(findings) - len(candidates),
    }
