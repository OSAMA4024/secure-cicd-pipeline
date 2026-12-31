import type { RiskBand } from "./security-types";
import type { Finding, PolicyRule } from "./security-types";

export function calculateRisk(cvss: number | null, epss: number | null): number | null {
  if (cvss === null || epss === null) return null;
  return Math.round(cvss * epss * 100) / 100;
}

export function getRiskBand(score: number | null): RiskBand | null {
  if (score === null) return null;
  if (score >= 7.5) return "Critical";
  if (score >= 5) return "High";
  if (score >= 2.5) return "Medium";
  return "Low";
}

export function formatRisk(score: number | null): string {
  return score === null ? "Incomplete" : score.toFixed(2);
}

export function evaluatePolicy(
  rules: PolicyRule[],
  findings: Finding[],
  scannerFailure = false,
): { decision: PolicyRule["decision"]; reason: string } {
  const activeRule = (id: string) => rules.find((rule) => rule.id === id && rule.enabled);
  const openFindings = findings.filter((finding) => finding.status !== "Resolved");
  const criticalFinding = openFindings.find(
    (finding) => getRiskBand(calculateRisk(finding.cvss, finding.epss)) === "Critical",
  );
  const newCriticalFinding = openFindings.find(
    (finding) =>
      finding.regression === "NEW" &&
      getRiskBand(calculateRisk(finding.cvss, finding.epss)) === "Critical",
  );
  const incompleteFinding = openFindings.find(
    (finding) => finding.cvss === null || finding.epss === null,
  );
  const highFinding = openFindings.find(
    (finding) => getRiskBand(calculateRisk(finding.cvss, finding.epss)) === "High",
  );
  const mediumFinding = openFindings.find(
    (finding) => getRiskBand(calculateRisk(finding.cvss, finding.epss)) === "Medium",
  );

  if (scannerFailure && activeRule("scanner-failure")) {
    return { decision: "BLOCK", reason: "A required scanner failed, so the pipeline is blocked." };
  }
  if (criticalFinding && activeRule("critical-block")) {
    return {
      decision: "BLOCK",
      reason: `Critical finding ${criticalFinding.id} matched the block rule.`,
    };
  }
  if (newCriticalFinding && activeRule("regression-block")) {
    return {
      decision: "BLOCK",
      reason: `New critical finding ${newCriticalFinding.id} matched the regression rule.`,
    };
  }
  if (incompleteFinding && activeRule("incomplete-review")) {
    return {
      decision: "REQUIRE APPROVAL",
      reason: `Finding ${incompleteFinding.id} needs human review because CVSS or EPSS is missing.`,
    };
  }
  if (highFinding && activeRule("high-approval")) {
    return {
      decision: "REQUIRE APPROVAL",
      reason: `High-risk finding ${highFinding.id} requires an authorized review.`,
    };
  }
  if (mediumFinding && activeRule("medium-warn")) {
    return {
      decision: "WARN",
      reason: `Medium-risk finding ${mediumFinding.id} continues with a visible warning.`,
    };
  }

  const lowRule = activeRule("low-allow");
  return {
    decision: lowRule?.decision ?? "ALLOW",
    reason: "No enabled policy rule requires a hold for the current sample findings.",
  };
}