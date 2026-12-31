from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application, get_current_user
from app.database import get_db
from app.models import Build, ReleaseApprovalEvent, ReleaseDecision
from app.models.identity import Application, User
from app.services.release_decision import evaluate_release, record_release_action


router = APIRouter(prefix="/releases", tags=["Releases"])


class ReleaseEvaluateRequest(BaseModel):
    build_id: UUID


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comment: str | None = Field(default=None, max_length=2000)


@router.post("/evaluate")
def evaluate(
    request: ReleaseEvaluateRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    try:
        return evaluate_release(db, request.build_id, application.id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get("/decisions")
def decisions(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    return db.query(ReleaseDecision).join(
        Build, Build.id == ReleaseDecision.build_id
    ).filter(
        Build.application_id == application.id
    ).order_by(ReleaseDecision.created_at.desc()).all()


@router.get("/decisions/{decision_id}")
def decision(
    decision_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    item = db.query(ReleaseDecision).join(
        Build, Build.id == ReleaseDecision.build_id
    ).filter(
        ReleaseDecision.id == decision_id,
        Build.application_id == application.id,
    ).first()
    if not item:
        raise HTTPException(status_code=404, detail="Release decision not found")
    events = db.query(ReleaseApprovalEvent).filter(
        ReleaseApprovalEvent.decision_id == item.id
    ).order_by(ReleaseApprovalEvent.created_at.desc()).all()
    return {
        "decision": item,
        "approval_events": events,
    }


@router.post("/decisions/{decision_id}/approve")
def approve(
    decision_id: UUID,
    payload: ApprovalRequest,
    application: Application = Depends(get_current_application),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return record_release_action(
            db,
            decision_id,
            "APPROVED",
            current_user.email,
            payload.comment,
            application.id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/decisions/{decision_id}/reject")
def reject(
    decision_id: UUID,
    payload: ApprovalRequest,
    application: Application = Depends(get_current_application),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return record_release_action(
            db,
            decision_id,
            "REJECTED",
            current_user.email,
            payload.comment,
            application.id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
