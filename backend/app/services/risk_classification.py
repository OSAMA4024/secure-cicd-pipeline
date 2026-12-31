from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Finding


RISK_THRESHOLDS = {
    "LOW": (0.0, 24.99),
    "MEDIUM": (25.0, 49.99),
    "HIGH": (50.0, 74.99),
    "CRITICAL": (75.0, 100.0),
}


def classify_risk_score(score: float | None, cvss_score: float | None = None, epss_probability: float | None = None) -> tuple[str | None, str]:
    if cvss_score is None or epss_probability is None:
        return None, "INCOMPLETE"
    if score is None:
        return None, "UNSCORED"
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")
    if score < 25:
        category = "LOW"
    elif score < 50:
        category = "MEDIUM"
    elif score < 75:
        category = "HIGH"
    else:
        category = "CRITICAL"
    return category, "CLASSIFIED"


def classify_findings(db: Session, finding_ids: list[Any] | None = None) -> dict[str, int]:
    query = db.query(Finding)
    if finding_ids is not None:
        query = query.filter(Finding.id.in_(finding_ids))
    findings = query.all()
    counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0, "INCOMPLETE": 0, "UNSCORED": 0}

    for finding in findings:
        category, status = classify_risk_score(finding.risk_score, finding.cvss_score, finding.epss_probability)
        finding.risk_category = category
        finding.risk_status = status
        finding.risk_classified_at = datetime.now(timezone.utc) if status == "CLASSIFIED" else None
        counts[category or status] += 1

    db.commit()
    return {
        "processed": len(findings),
        **counts,
    }
