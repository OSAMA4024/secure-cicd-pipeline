from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Build, RegressionComparison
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
def create_build(payload: BuildCreate, db: Session = Depends(get_db)):
    existing = db.query(Build).filter(Build.build_number == payload.build_number).first()
    if existing:
        raise HTTPException(status_code=409, detail="Build number already exists")
    build = Build(**payload.model_dump(exclude={"metadata"}), metadata_json=payload.metadata)
    db.add(build)
    db.commit()
    db.refresh(build)
    return build


@router.get("")
def list_builds(db: Session = Depends(get_db)):
    return db.query(Build).order_by(Build.created_at.desc()).all()


@router.get("/{build_id}")
def get_build(build_id: UUID, db: Session = Depends(get_db)):
    build = db.query(Build).filter(Build.id == build_id).first()
    if not build:
        raise HTTPException(status_code=404, detail="Build not found")
    return build


@router.post("/{build_id}/compare/{baseline_build_id}")
def compare(build_id: UUID, baseline_build_id: UUID, db: Session = Depends(get_db)):
    try:
        return compare_builds(db, build_id, baseline_build_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/{build_id}/regressions")
def build_regressions(build_id: UUID, db: Session = Depends(get_db)):
    if not db.query(Build).filter(Build.id == build_id).first():
        raise HTTPException(status_code=404, detail="Build not found")
    comparisons = db.query(RegressionComparison).filter(
        RegressionComparison.current_build_id == build_id
    ).order_by(RegressionComparison.created_at.desc()).all()
    return comparisons
