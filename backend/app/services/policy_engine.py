from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models import Build, BuildFinding, Finding, PolicyEvaluation, RegressionRecord
from app.models.regression import RegressionComparison


POLICY_VERSION = "securegate-policy-v1"
POLICY_ROOT = Path(__file__).resolve().parents[3] / "policies"


def collect_policy_input(
    db: Session,
    build_id: Any = None,
    application_id: Any = None,
) -> dict[str, Any]:
    findings_query = db.query(Finding).filter(Finding.application_id == application_id)
    if build_id is not None:
        findings_query = findings_query.join(
            BuildFinding, BuildFinding.finding_id == Finding.id
        ).filter(BuildFinding.build_id == build_id)
    findings = findings_query.all()
    risk_classifications = []
    for finding in findings:
        risk_classifications.append({
            "id": str(finding.id),
            "risk_category": finding.risk_category,
            "risk_status": finding.risk_status,
            "risk_score": finding.risk_score,
            "status": finding.status,
        })

    regression_records = []
    if build_id:
        records = (
            db.query(RegressionRecord)
            .join(RegressionComparison, RegressionRecord.comparison_id == RegressionComparison.id)
            .filter(
                RegressionComparison.current_build_id == build_id,
                RegressionComparison.current_build_id.in_(
                    db.query(Build.id).filter(
                        Build.application_id == application_id
                    )
                ),
            )
            .all()
        )
        for record in records:
            regression_records.append({
                "id": str(record.id),
                "change_type": record.change_type,
                "current_category": record.current_severity,
            })

    return {
        "risk_classifications": risk_classifications,
        "regression_records": regression_records,
    }


def _opa_executable() -> str | None:
    return shutil.which(os.getenv("OPA_EXECUTABLE", "opa"))


def _conftest_executable() -> str | None:
    return shutil.which(os.getenv("CONFTEST_EXECUTABLE", "conftest"))


def execute_policy(
    db: Session,
    policy_input: dict[str, Any],
    build_id: Any = None,
    application_id: Any = None,
) -> PolicyEvaluation:
    opa = _opa_executable()
    conftest = _conftest_executable()
    policy_file = POLICY_ROOT / "security.rego"

    if not policy_file.exists():
        evaluation = PolicyEvaluation(
            application_id=application_id,
            build_id=build_id,
            evaluation_status="EVALUATION_UNAVAILABLE",
            policy_version=POLICY_VERSION,
            decision="BLOCK",
            violations=["Security policy file is missing"],
            warnings=[],
            explanations=["OPA policy evaluation did not run and release is not approved"],
        )
        db.add(evaluation)
        db.commit()
        db.refresh(evaluation)
        return evaluation

    try:
        if opa:
            completed = subprocess.run(
                [opa, "eval", "--format", "json", "--data", str(policy_file), "--stdin-input",
                 "data.securegate"],
                input=json.dumps(policy_input),
                capture_output=True,
                text=True,
                timeout=float(os.getenv("POLICY_TIMEOUT_SECONDS", "30")),
                check=False,
            )
            if completed.returncode != 0:
                raise RuntimeError(completed.stderr.strip() or "OPA execution failed")
            payload = json.loads(completed.stdout)
            expressions = payload.get("result", [])
            value = expressions[0].get("expressions", [{}])[0].get("value") if expressions else None
            if not isinstance(value, dict):
                raise ValueError("OPA returned malformed policy output")
        elif conftest:
            completed = subprocess.run(
                [conftest, "test", "--policy", str(POLICY_ROOT), "--output", "json", "-"],
                input=json.dumps(policy_input),
                capture_output=True,
                text=True,
                timeout=float(os.getenv("POLICY_TIMEOUT_SECONDS", "30")),
                check=False,
            )
            if completed.returncode != 0:
                raise RuntimeError(completed.stderr.strip() or "Conftest execution failed")
            payload = json.loads(completed.stdout)
            if not isinstance(payload, list):
                raise ValueError("Conftest returned malformed policy output")
            failures = [item for row in payload for item in row.get("failures", [])]
            warnings = [item for row in payload for item in row.get("warnings", [])]
            violations = [str(item.get("msg", item)) for item in failures]
            warning_messages = [str(item.get("msg", item)) for item in warnings]
            value = {
                "decision": "BLOCK" if violations else ("WARN" if warning_messages else "ALLOW"),
                "violations": violations,
                "warnings": warning_messages,
                "explanations": violations + warning_messages,
            }
        else:
            evaluation = PolicyEvaluation(
                application_id=application_id,
                build_id=build_id,
                evaluation_status="EVALUATION_UNAVAILABLE",
                policy_version=POLICY_VERSION,
                decision="BLOCK",
                violations=["OPA and Conftest are unavailable"],
                warnings=[],
                explanations=["Policy evaluation did not run; release remains blocked"],
            )
            db.add(evaluation)
            db.commit()
            db.refresh(evaluation)
            return evaluation
    except (subprocess.TimeoutExpired, subprocess.SubprocessError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
        evaluation = PolicyEvaluation(
            application_id=application_id,
            build_id=build_id,
            evaluation_status="EVALUATION_FAILED",
            policy_version=POLICY_VERSION,
            decision="BLOCK",
            violations=[str(exc)],
            warnings=[],
            explanations=["Policy execution failed; release is not allowed"],
        )
        db.add(evaluation)
        db.commit()
        db.refresh(evaluation)
        return evaluation

    decision = str(value.get("decision", "BLOCK")).upper()
    if decision not in {"ALLOW", "WARN", "REQUIRE_APPROVAL", "BLOCK"}:
        decision = "BLOCK"
    violations = sorted(set(str(item) for item in value.get("deny", value.get("violations", []))))
    warnings = sorted(set(str(item) for item in value.get("warnings", [])))
    explanations = sorted(set(str(item) for item in value.get("explanations", value.get("require_approval", []))))
    if violations:
        explanations = sorted(set(explanations + violations))

    evaluation = PolicyEvaluation(
        application_id=application_id,
        build_id=build_id,
        evaluation_status="SUCCEEDED",
        policy_version=POLICY_VERSION,
        decision=decision,
        violations=violations,
        warnings=warnings,
        explanations=explanations,
        raw_output=value,
    )
    db.add(evaluation)
    db.commit()
    db.refresh(evaluation)
    return evaluation
