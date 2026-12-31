from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application
from app.database import get_db
from app.models import Finding
from app.models.identity import Application
from app.schemas.finding import FindingResponse
from app.services.cvss_enrichment import enrich_findings_cvss
from app.services.epss_enrichment import enrich_findings_epss
from app.services.risk_scoring import calculate_findings_risk
from app.services.risk_classification import classify_findings


router = APIRouter(prefix="/risk", tags=["Risk Scoring"])


class EnrichmentRequest(BaseModel):
    finding_ids: list[UUID] | None = None
    refresh: bool = False


class EnrichmentResponse(BaseModel):
    processed: int
    enriched: int = 0
    requested: int = 0
    unchanged: int = 0
    missing_cve: int = 0
    scanner_enriched: int = 0
    external_requested: int = 0


class RiskCalculationResponse(BaseModel):
    processed: int
    complete: int
    incomplete: int
    recalculated: int


def _application_finding_ids(
    db: Session,
    application: Application,
    requested_ids: list[UUID] | None,
) -> list[UUID]:
    query = db.query(Finding.id).filter(Finding.application_id == application.id)
    if requested_ids is None:
        return [row[0] for row in query.all()]
    unique_ids = list(dict.fromkeys(requested_ids))
    owned_ids = {row[0] for row in query.filter(Finding.id.in_(unique_ids)).all()}
    if owned_ids != set(unique_ids):
        raise HTTPException(status_code=404, detail="Finding not found")
    return unique_ids


@router.post("/enrich/cvss", response_model=EnrichmentResponse)
def enrich_cvss(
    request: EnrichmentRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    result = enrich_findings_cvss(
        db,
        finding_ids=_application_finding_ids(db, application, request.finding_ids),
        refresh=request.refresh,
    )
    return result


@router.post("/enrich/epss", response_model=EnrichmentResponse)
def enrich_epss(
    request: EnrichmentRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    result = enrich_findings_epss(
        db,
        finding_ids=_application_finding_ids(db, application, request.finding_ids),
        refresh=request.refresh,
    )
    return result


@router.post("/calculate", response_model=RiskCalculationResponse)
def calculate_risk(
    request: EnrichmentRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    result = calculate_findings_risk(
        db,
        finding_ids=_application_finding_ids(db, application, request.finding_ids),
    )
    return result


@router.post("/classify")
def classify_risk(
    request: EnrichmentRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    return classify_findings(
        db,
        finding_ids=_application_finding_ids(db, application, request.finding_ids),
    )


@router.get("/classification/summary")
def classification_summary(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    findings = db.query(Finding).filter(Finding.application_id == application.id).all()
    summary = {
        "total_findings": len(findings),
        "critical": sum(1 for finding in findings if finding.risk_category == "CRITICAL"),
        "high": sum(1 for finding in findings if finding.risk_category == "HIGH"),
        "medium": sum(1 for finding in findings if finding.risk_category == "MEDIUM"),
        "low": sum(1 for finding in findings if finding.risk_category == "LOW"),
        "incomplete": sum(1 for finding in findings if finding.risk_status == "INCOMPLETE"),
        "unscored": sum(1 for finding in findings if finding.risk_status == "UNSCORED"),
    }
    return summary


@router.get("/summary")
def risk_summary(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    findings = db.query(Finding).filter(Finding.application_id == application.id).all()
    cvss_complete = sum(1 for finding in findings if finding.cvss_score is not None)
    epss_complete = sum(1 for finding in findings if finding.epss_probability is not None)
    risk_complete = sum(
        1 for finding in findings
        if finding.cvss_score is not None and finding.epss_probability is not None
    )
    missing_cvss = len(findings) - cvss_complete
    missing_epss = len(findings) - epss_complete
    scored = [
        finding.risk_score for finding in findings
        if finding.risk_score is not None
        and finding.cvss_score is not None
        and finding.epss_probability is not None
    ]
    average = round(sum(scored) / len(scored), 4) if scored else None
    return {
        "total_findings": len(findings),
        "cvss_enriched": cvss_complete,
        "epss_enriched": epss_complete,
        "risk_complete": risk_complete,
        "missing_cvss": missing_cvss,
        "missing_epss": missing_epss,
        "average_risk_score": average,
        "maximum_risk_score": max(scored) if scored else None,
        "formula_version": "cvss_epss_v1",
        "formula": "Risk Score = CVSS Score x EPSS Probability x 10",
    }


@router.get("/findings", response_model=list[FindingResponse])
def risk_findings(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
    incomplete_only: bool = False,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    query = db.query(Finding).filter(Finding.application_id == application.id)
    if incomplete_only:
        query = query.filter(
            (Finding.cvss_score.is_(None)) | (Finding.epss_probability.is_(None))
        )
    return query.order_by(Finding.risk_score.desc().nullslast(), Finding.first_detected.desc()).offset(skip).limit(limit).all()
