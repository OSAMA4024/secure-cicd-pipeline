from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Finding


RISK_FORMULA_VERSION = "cvss_epss_v1"


def calculate_risk_score(cvss_score: float | None, epss_probability: float | None) -> float | None:
    """Calculate CVSS x EPSS x 10 deterministically; incomplete inputs remain None."""
    if cvss_score is None or epss_probability is None:
        return None
    if not 0 <= cvss_score <= 10:
        raise ValueError("CVSS score must be between 0 and 10")
    if not 0 <= epss_probability <= 1:
        raise ValueError("EPSS probability must be between 0 and 1")
    score = cvss_score * epss_probability * 10
    return round(min(100.0, max(0.0, score)), 4)


def calculate_findings_risk(db: Session, finding_ids: list[Any] | None = None) -> dict[str, int]:
    query = db.query(Finding)
    if finding_ids is not None:
        query = query.filter(Finding.id.in_(finding_ids))

    findings = query.all()
    complete = 0
    incomplete = 0
    recalculated = 0
    for finding in findings:
        score = calculate_risk_score(finding.cvss_score, finding.epss_probability)
        if score is None:
            finding.risk_score = None
            finding.risk_formula_version = None
            finding.risk_calculated_at = None
            incomplete += 1
            continue
        finding.risk_score = score
        finding.risk_formula_version = RISK_FORMULA_VERSION
        finding.risk_calculated_at = datetime.now(timezone.utc)
        complete += 1
        recalculated += 1

    db.commit()
    return {
        "processed": len(findings),
        "complete": complete,
        "incomplete": incomplete,
        "recalculated": recalculated,
    }
