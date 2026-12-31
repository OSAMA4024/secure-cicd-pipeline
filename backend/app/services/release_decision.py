from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import Build, Finding, PolicyEvaluation, ReleaseApprovalEvent, ReleaseDecision
from app.services.policy_engine import collect_policy_input, execute_policy
from app.services.risk_classification import classify_findings


def evaluate_release(db: Session, build_id: Any) -> ReleaseDecision:
    build = db.query(Build).filter(Build.id == build_id).first()
    if not build:
        raise LookupError("Build not found")

    classify_findings(db)
    risk_summary = {
        "critical": db.query(Finding).filter(Finding.risk_category == "CRITICAL").count(),
        "high": db.query(Finding).filter(Finding.risk_category == "HIGH").count(),
        "medium": db.query(Finding).filter(Finding.risk_category == "MEDIUM").count(),
        "low": db.query(Finding).filter(Finding.risk_category == "LOW").count(),
        "incomplete": db.query(Finding).filter(Finding.risk_status == "INCOMPLETE").count(),
        "unscored": db.query(Finding).filter(Finding.risk_status == "UNSCORED").count(),
    }

    policy_input = collect_policy_input(db, build.id)
    policy = execute_policy(db, policy_input, build.id)

    if policy.evaluation_status != "SUCCEEDED":
        decision = "BLOCK"
        reason = "Release is blocked because policy evaluation did not complete successfully."
    elif policy.decision == "BLOCK":
        decision = "BLOCK"
        reason = "Release is blocked by an explicit critical or blocking policy violation."
    elif policy.decision == "REQUIRE_APPROVAL":
        decision = "REQUIRE_APPROVAL"
        reason = "Human approval is required by a high-risk, incomplete-enrichment, or regression policy."
    elif policy.decision == "WARN":
        decision = "WARN"
        reason = "Policy evaluation succeeded with warnings; no blocking condition was found."
    else:
        decision = "ALLOW"
        reason = "Policy evaluation succeeded and no blocking or approval condition was found."

    release = ReleaseDecision(
        build_id=build.id,
        decision=decision,
        reason=reason,
        policy_version=policy.policy_version,
        risk_summary=risk_summary,
        regression_summary={"policy_evaluation": str(policy.id)},
        evaluation_status=policy.evaluation_status,
        policy_evaluation_id=policy.id,
    )
    db.add(release)
    db.commit()
    db.refresh(release)
    return release


def record_release_action(db: Session, decision_id: Any, approval_status: str, approver_identity: str, comment: str | None) -> ReleaseApprovalEvent:
    decision = db.query(ReleaseDecision).filter(ReleaseDecision.id == decision_id).first()
    if not decision:
        raise LookupError("Release decision not found")
    if approval_status == "APPROVED" and decision.decision == "BLOCK":
        raise PermissionError("BLOCK decisions cannot be approved")
    if approval_status == "APPROVED" and decision.decision != "REQUIRE_APPROVAL":
        raise PermissionError("Only REQUIRE_APPROVAL decisions can be approved")

    event = ReleaseApprovalEvent(
        decision_id=decision.id,
        approval_status=approval_status,
        approver_identity=approver_identity,
        comment=comment,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
