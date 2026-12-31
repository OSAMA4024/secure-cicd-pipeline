import { describe, expect, it } from "vitest";

import { calculateRisk, evaluatePolicy, formatRisk, getRiskBand } from "@/lib/risk";
import { demoFindings } from "@/lib/security-demo-data";
import type { Finding, PolicyRule } from "@/lib/security-types";

describe("risk scoring", () => {
  it("calculates CVSS multiplied by EPSS and rounds to two decimals", () => {
    expect(calculateRisk(8.5, 0.9)).toBe(7.65);
  });

  it("uses the defined category boundaries", () => {
    expect(getRiskBand(2.49)).toBe("Low");
    expect(getRiskBand(2.5)).toBe("Medium");
    expect(getRiskBand(5)).toBe("High");
    expect(getRiskBand(7.5)).toBe("Critical");
    expect(getRiskBand(10)).toBe("Critical");
  });

  it("keeps missing enrichment incomplete instead of scoring it as zero", () => {
    expect(calculateRisk(null, 0.8)).toBeNull();
    expect(getRiskBand(null)).toBeNull();
    expect(formatRisk(null)).toBe("Incomplete");
  });
});

describe("demo policy evaluation", () => {
  function finding(id: string): Finding {
    const record = demoFindings.find((item) => item.id === id);
    if (!record) throw new Error(`Missing sample finding ${id}`);
    return record;
  }

  function rule(id: string, decision: PolicyRule["decision"]): PolicyRule {
    return { id, name: id, description: "Test policy rule", decision, enabled: true };
  }

  it("blocks an open critical-risk finding", () => {
    expect(evaluatePolicy([rule("critical-block", "BLOCK")], [finding("SG-2041")]).decision).toBe("BLOCK");
  });

  it("blocks a new critical regression when that rule is enabled", () => {
    expect(evaluatePolicy([rule("regression-block", "BLOCK")], [finding("SG-2041")]).decision).toBe("BLOCK");
  });

  it("requires approval for an open high-risk finding", () => {
    expect(evaluatePolicy([rule("high-approval", "REQUIRE APPROVAL")], [finding("SG-2029")]).decision).toBe("REQUIRE APPROVAL");
  });

  it("warns when an open finding falls in the medium-risk band", () => {
    expect(evaluatePolicy([rule("medium-warn", "WARN")], [finding("SG-2014")]).decision).toBe("WARN");
  });

  it("allows low-risk findings when no hold rule matches", () => {
    const lowRisk = { ...finding("SG-2007"), cvss: 3, epss: 0.5 };
    expect(evaluatePolicy([rule("low-allow", "ALLOW")], [lowRisk]).decision).toBe("ALLOW");
  });

  it("requires approval when an open finding has incomplete enrichment", () => {
    const incomplete = { ...finding("SG-1986"), status: "Open" as const };
    expect(evaluatePolicy([rule("incomplete-review", "REQUIRE APPROVAL")], [incomplete]).decision).toBe("REQUIRE APPROVAL");
  });

  it("blocks when a required scanner fails", () => {
    expect(evaluatePolicy([rule("scanner-failure", "BLOCK")], [], true).decision).toBe("BLOCK");
  });
});