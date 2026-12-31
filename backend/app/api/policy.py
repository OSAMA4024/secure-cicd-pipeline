from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application
from app.database import get_db
from app.models import Build
from app.models.identity import Application
from app.services.policy_engine import POLICY_VERSION, collect_policy_input, execute_policy


router = APIRouter(prefix="/policy", tags=["Policy"])


class PolicyEvaluateRequest(BaseModel):
    build_id: UUID | None = None


@router.post("/evaluate")
def evaluate_policy(
    request: PolicyEvaluateRequest,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    if request.build_id is not None:
        if not db.query(Build).filter(
            Build.id == request.build_id,
            Build.application_id == application.id,
        ).first():
            raise HTTPException(status_code=404, detail="Build not found")
    policy_input = collect_policy_input(db, request.build_id, application.id)
    return execute_policy(db, policy_input, request.build_id, application.id)


@router.get("/rules")
def policy_rules(application: Application = Depends(get_current_application)):
    return {
        "policy_version": POLICY_VERSION,
        "policy_file": "policies/security.rego",
        "rules": [
            "Open Critical findings block release",
            "New Critical regressions block release",
            "Open High findings require approval",
            "Incomplete risk enrichment requires approval",
            "New High regressions require approval",
            "Open Medium findings warn",
        ],
    }


@router.get("/status")
def policy_status(application: Application = Depends(get_current_application)):
    import shutil
    return {
        "opa_available": shutil.which("opa") is not None,
        "conftest_available": shutil.which("conftest") is not None,
        "policy_version": POLICY_VERSION,
    }
