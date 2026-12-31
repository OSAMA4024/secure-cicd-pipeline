from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application
from app.database import get_db
from app.models import Build, BuildFinding, Finding, RegressionComparison, ScanReport
from app.models.identity import Application
from app.schemas.build import BuildResponse
from app.services.regression_detection import compare_builds


router = APIRouter(prefix="/builds", tags=["Builds"])


class BuildCreate(BaseModel):
    build_number: str = Field(min_length=1, max_length=100)
    commit_sha: str | None = Field(default=None, max_length=255)
    branch: str | None = Field(default=None, max_length=255)
    repository: str | None = Field(default=None, max_length=255)
    status: str = Field(default="Created", max_length=30)
    metadata: dict[str, Any] | None = None


@router.post("", status_code=201)
def create_build(
    payload: BuildCreate,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    existing = db.query(Build).filter(
        Build.application_id == application.id,
        Build.build_number == payload.build_number,
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Build number already exists")
    build = Build(
        **payload.model_dump(exclude={"metadata"}),
        metadata_json=payload.metadata,
        application_id=application.id,
    )
    db.add(build)
    db.commit()
    db.refresh(build)
    return build


@router.get("")
def list_builds(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
) -> list[BuildResponse]:
    builds = db.query(Build).filter(
        Build.application_id == application.id
    ).order_by(Build.created_at.desc()).all()
    return _build_responses(db, builds)


@router.get("/{build_id}")
def get_build(
    build_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
) -> BuildResponse:
    build = db.query(Build).filter(
        Build.id == build_id,
        Build.application_id == application.id,
    ).first()
    if not build:
        raise HTTPException(status_code=404, detail="Build not found")
    return _build_responses(db, [build])[0]


def _build_responses(db: Session, builds: list[Build]) -> list[BuildResponse]:
    if not builds:
        return []

    build_ids = [build.id for build in builds]
    finding_stats = db.query(
        BuildFinding.build_id,
        func.count(BuildFinding.finding_id),
        func.avg(Finding.risk_score),
        func.max(Finding.risk_score),
    ).outerjoin(
        Finding, Finding.id == BuildFinding.finding_id
    ).filter(
        BuildFinding.build_id.in_(build_ids)
    ).group_by(
        BuildFinding.build_id
    ).all()
    report_counts = db.query(
        ScanReport.build_id,
        func.count(ScanReport.id),
    ).filter(
        ScanReport.build_id.in_(build_ids)
    ).group_by(
        ScanReport.build_id
    ).all()

    findings_by_build = {
        build_id: (finding_count, average_risk, maximum_risk)
        for build_id, finding_count, average_risk, maximum_risk in finding_stats
    }
    reports_by_build = {build_id: count for build_id, count in report_counts}

    responses = []
    for build in builds:
        finding_count, average_risk, maximum_risk = findings_by_build.get(
            build.id, (0, None, None)
        )
        response = BuildResponse.model_validate(build)
        responses.append(response.model_copy(update={
            "finding_count": finding_count,
            "report_count": reports_by_build.get(build.id, 0),
            "average_risk_score": round(average_risk, 4) if average_risk is not None else None,
            "maximum_risk_score": maximum_risk,
        }))
    return responses


@router.post("/{build_id}/compare/{baseline_build_id}")
def compare(
    build_id: UUID,
    baseline_build_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    owned_builds = db.query(Build.id).filter(
        Build.application_id == application.id,
        Build.id.in_([build_id, baseline_build_id]),
    ).count()
    if owned_builds != 2:
        raise HTTPException(status_code=404, detail="Build not found")
    try:
        return compare_builds(db, build_id, baseline_build_id, application.id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/{build_id}/regressions")
def build_regressions(
    build_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    if not db.query(Build).filter(
        Build.id == build_id,
        Build.application_id == application.id,
    ).first():
        raise HTTPException(status_code=404, detail="Build not found")
    comparisons = db.query(RegressionComparison).filter(
        RegressionComparison.current_build_id == build_id
    ).order_by(RegressionComparison.created_at.desc()).all()
    return comparisons
