export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info" | "Unknown";
export type RiskBand = Severity;
export type FindingStatus = "Open" | "In review" | "Resolved";
export type RegressionStatus = "NEW" | "EXISTING" | "RESOLVED" | "RISK INCREASED";
export type ScannerId = "gitleaks" | "semgrep" | "trivy" | "checkov" | "zap" | "syft" | "unknown";

export interface Finding {
  id: string;
  title: string;
  scanner: ScannerId;
  cve: string;
  ruleId?: string | null | undefined;
  packageName: string;
  affectedVersion: string;
  cvssVector?: string | null | undefined;
  cvssVersion?: string | null | undefined;
  cvssSource?: string | null | undefined;
  cvssUpdatedAt?: string | null | undefined;
  epssPercentile?: number | null | undefined;
  epssScoreDate?: string | null | undefined;
  epssUpdatedAt?: string | null | undefined;
  severity: Severity;
  cvss: number | null;
  epss: number | null;
  status: FindingStatus;
  regression?: RegressionStatus | undefined;
  riskScore?: number | null | undefined;
  riskCategory?: string | null | undefined;
  riskStatus?: string | null | undefined;
  riskFormulaVersion?: string | null | undefined;
  riskCalculatedAt?: string | null | undefined;
  description: string;
  evidence: string;
  filePath: string;
  location?: string | null | undefined;
  recommendation: string;
  firstSeen: string;
  firstDetectedAt?: string | null | undefined;
  lastDetected?: string | null | undefined;
  buildId: string;
}

export interface Scanner {
  id: ScannerId;
  name: string;
  category: string;
  status: "Operational" | "Attention" | "Not run";
  lastScan: string;
  duration: string;
  report: string;
  description: string;
}

export interface BuildRecord {
  id: string;
  branch: string;
  commit: string;
  date: string;
  findings: number;
  newFindings: number;
  resolvedFindings: number;
  riskIncreased: number;
  riskScore: number;
  decision: "ALLOW" | "WARN" | "REQUIRE APPROVAL" | "BLOCK";
  status: "Passed" | "Failed" | "Running";
}

export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  dependencyType: "Direct" | "Transitive";
  license: string;
  vulnerabilities: string[];
  status: "Clean" | "Vulnerable" | "Needs review";
  path: string;
  description: string;
}

export interface PipelineStage {
  id: string;
  name: string;
  status: "Passed" | "Running" | "Pending" | "Failed";
  duration: string;
  detail: string;
  log: string[];
}

export interface PipelineRun {
  id: string;
  branch: string;
  commit: string;
  date: string;
  status: "Passed" | "Failed" | "Running";
  decision: BuildRecord["decision"];
  riskScore: number;
  stages: PipelineStage[];
}

export interface PolicyRule {
  id: string;
  name: string;
  description: string;
  decision: BuildRecord["decision"];
  enabled: boolean;
}

export interface OverviewData {
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  resolvedFindings: number;
  totalComponents: number;
  successRate: number;
  averageRisk: number;
  riskDistribution: { name: RiskBand; value: number }[];
  scanners: Scanner[];
  builds: BuildRecord[];
  findings: Finding[];
}

export interface RiskAnalyticsData {
  trend: { date: string; critical: number; high: number; medium: number; low: number }[];
  findings: Finding[];
  builds: BuildRecord[];
}
