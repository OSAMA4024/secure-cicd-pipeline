from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ReleaseApprovalEvent, ReleaseDecision
from app.services.release_decision import evaluate_release, record_release_action


router = APIRouter(prefix="/releases", tags=["Releases"])


class ReleaseEvaluateRequest(BaseModel):
    build_id: UUID


class ApprovalRequest(BaseModel):
    approver_identity: str = Field(min_length=1, max_length=255)
    comment: str | None = None


@router.post("/evaluate")
def evaluate(request: ReleaseEvaluateRequest, db: Session = Depends(get_db)):
    try:
        return evaluate_release(db, request.build_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/decisions")
def decisions(db: Session = Depends(get_db)):
    return db.query(ReleaseDecision).order_by(ReleaseDecision.created_at.desc()).all()


@router.get("/decisions/{decision_id}")
def decision(decision_id: UUID, db: Session = Depends(get_db)):
    item = db.query(ReleaseDecision).filter(ReleaseDecision.id == decision_id).first()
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
def approve(decision_id: UUID, payload: ApprovalRequest, db: Session = Depends(get_db)):
    try:
        return record_release_action(
            db,
            decision_id,
            "APPROVED",
            payload.approver_identity,
            payload.comment,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/decisions/{decision_id}/reject")
def reject(decision_id: UUID, payload: ApprovalRequest, db: Session = Depends(get_db)):
    try:
        return record_release_action(
            db,
            decision_id,
            "REJECTED",
            payload.approver_identity,
            payload.comment,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
