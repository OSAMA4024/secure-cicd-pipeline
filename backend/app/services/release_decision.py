from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import Build, BuildFinding, Finding, PolicyEvaluation, ReleaseApprovalEvent, ReleaseDecision
from app.services.policy_engine import collect_policy_input, execute_policy
from app.services.risk_classification import classify_findings


def evaluate_release(db: Session, build_id: Any, application_id: Any = None) -> ReleaseDecision:
    build = db.query(Build).filter(
        Build.id == build_id,
        Build.application_id == application_id,
    ).first()
    if not build:
        raise LookupError("Build not found")

    finding_ids = [
        row[0]
        for row in db.query(BuildFinding.finding_id)
        .join(Finding, Finding.id == BuildFinding.finding_id)
        .filter(
            BuildFinding.build_id == build.id,
            Finding.application_id == application_id,
        )
        .all()
    ]
    classify_findings(db, finding_ids=finding_ids)
    app_findings = db.query(Finding).join(
        BuildFinding, BuildFinding.finding_id == Finding.id
    ).filter(
        Finding.application_id == application_id,
        BuildFinding.build_id == build.id,
    )
    risk_summary = {
        "critical": app_findings.filter(Finding.risk_category == "CRITICAL").count(),
        "high": app_findings.filter(Finding.risk_category == "HIGH").count(),
        "medium": app_findings.filter(Finding.risk_category == "MEDIUM").count(),
        "low": app_findings.filter(Finding.risk_category == "LOW").count(),
        "incomplete": app_findings.filter(Finding.risk_status == "INCOMPLETE").count(),
        "unscored": app_findings.filter(Finding.risk_status == "UNSCORED").count(),
    }

    policy_input = collect_policy_input(db, build.id, application_id)
    policy = execute_policy(db, policy_input, build.id, application_id)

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


def record_release_action(
    db: Session,
    decision_id: Any,
    approval_status: str,
    approver_identity: str,
    comment: str | None,
    application_id: Any = None,
) -> ReleaseApprovalEvent:
    decision = db.query(ReleaseDecision).join(
        Build, Build.id == ReleaseDecision.build_id
    ).filter(
        ReleaseDecision.id == decision_id,
        Build.application_id == application_id,
    ).first()
    if not decision:
        raise LookupError("Release decision not found")
    if decision.decision != "REQUIRE_APPROVAL":
        raise PermissionError("Only REQUIRE_APPROVAL decisions can be approved or rejected")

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
