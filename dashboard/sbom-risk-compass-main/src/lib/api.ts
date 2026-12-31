import { getAccessToken, getSelectedApplicationId } from "./auth-session";

export const API_BASE_URL =
  (import.meta.env["VITE_API_BASE_URL"] as string | undefined)?.replace(/\/$/, "") ?? "";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export async function parseApiResponse<T>(response: Response): Promise<T> {
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new ApiError("The API returned a non-JSON response", response.status);
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError("The API returned invalid JSON", response.status);
  }
  if (payload === null || typeof payload !== "object") {
    throw new ApiError("The API returned an unexpected JSON shape", response.status);
  }
  return payload as T;
}

export interface BackendFinding {
  id: string;
  application_id: string | null;
  scanner: string;
  title: string;
  description: string | null;
  severity: string;
  file_path: string | null;
  rule_id: string | null;
  package_name: string | null;
  location: string | null;
  status: string;
  risk_score: number | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_version: string | null;
  cvss_source: string | null;
  cvss_updated_at: string | null;
  epss_probability: number | null;
  epss_percentile: number | null;
  epss_score_date: string | null;
  epss_updated_at: string | null;
  risk_formula_version: string | null;
  risk_calculated_at: string | null;
  risk_classified_at: string | null;
  risk_category: string | null;
  risk_status: string | null;
  build_id: string | null;
  first_detected: string;
  last_detected: string;
}

export interface RiskSummary {
  total_findings: number;
  cvss_enriched: number;
  epss_enriched: number;
  risk_complete: number;
  missing_cvss: number;
  missing_epss: number;
  average_risk_score: number | null;
  maximum_risk_score: number | null;
  formula_version: string;
  formula: string;
}

export interface ClassificationSummary {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  incomplete: number;
  unscored: number;
}

export interface BackendBuild {
  id: string;
  application_id: string | null;
  build_number: string;
  commit_sha: string | null;
  branch: string | null;
  repository: string | null;
  status: string;
  metadata_json: Record<string, unknown> | null;
  created_at: string;
  finding_count: number;
  report_count: number;
  average_risk_score: number | null;
  maximum_risk_score: number | null;
}

export interface RegressionHistory {
  id: string;
  current_build_id: string;
  baseline_build_id: string;
  new_count: number;
  resolved_count: number;
  unchanged_count: number;
  severity_increased_count: number;
  severity_decreased_count: number;
  risk_increased_count: number;
  risk_decreased_count: number;
  identity_limitations: string | null;
  created_at: string;
}

export interface RegressionComparison {
  comparison_id?: string;
  current_build?: { id: string; build_number: string };
  baseline_build?: { id: string; build_number: string };
  new_count: number;
  resolved_count: number;
  unchanged_count: number;
  severity_increased_count: number;
  severity_decreased_count: number;
  risk_increased_count: number;
  risk_decreased_count: number;
  identity_limitations?: string | null;
  records?: RegressionRecord[];
}

export interface RegressionRecord {
  id: string;
  change_type: string;
  finding_identity: string;
  finding_id: string | null;
  scanner: string;
  title: string | null;
  baseline_severity: string | null;
  current_severity: string | null;
  baseline_risk_score: number | null;
  current_risk_score: number | null;
}

export interface ScanReport {
  id: string;
  application_id: string | null;
  scanner: string;
  filename: string;
  report_type: string;
  uploaded_at: string;
  build_id: string | null;
}

export interface NormalizeReportResult {
  report_id: string;
  scanner: string;
  normalized_findings: number;
  created_findings: number;
  updated_findings: number;
  sbom_components: number;
}

export interface SbomComponent {
  id: string;
  report_id: string;
  component_id: string | null;
  name: string;
  version: string | null;
  component_type: string | null;
  purl: string | null;
  location: string | null;
}

export interface PolicyStatus {
  opa_available: boolean;
  conftest_available: boolean;
  policy_version: string;
}

export interface PolicyRuleList {
  policy_version: string;
  policy_file: string;
  rules: string[];
}

export interface PolicyEvaluation {
  id: string;
  build_id: string | null;
  evaluation_status: string;
  policy_version: string;
  decision: string;
  violations: string[];
  warnings: string[];
  explanations: string[];
  created_at: string;
}

export interface ReleaseDecision {
  id: string;
  build_id: string;
  decision: "ALLOW" | "WARN" | "REQUIRE_APPROVAL" | "BLOCK";
  reason: string;
  policy_version: string | null;
  risk_summary: Record<string, number> | null;
  regression_summary: Record<string, unknown> | null;
  evaluation_status: string;
  created_at: string;
}

export interface ReleaseApprovalEvent {
  id: string;
  decision_id: string;
  approval_status: string;
  approver_identity: string;
  comment: string | null;
  created_at: string;
}

const scannerIds = new Set(["gitleaks", "semgrep", "trivy", "checkov", "zap", "syft"]);

function dashboardSeverity(value: string): import("./security-types").Severity {
  const normalized = value.trim().toLowerCase();
  if (normalized === "critical") return "Critical";
  if (normalized === "high") return "High";
  if (normalized === "medium") return "Medium";
  if (normalized === "low") return "Low";
  if (normalized === "info") return "Info";
  return "Unknown";
}

export function toDashboardFinding(finding: BackendFinding): import("./security-types").Finding {
  const scanner = finding.scanner.toLowerCase();
  const status = finding.status.toLowerCase();
  return {
    id: finding.id,
    title: finding.title,
    scanner: (scannerIds.has(scanner)
      ? scanner
      : "unknown") as import("./security-types").ScannerId,
    cve: finding.rule_id?.toUpperCase().startsWith("CVE-") ? finding.rule_id : "—",
    ruleId: finding.rule_id,
    packageName: finding.package_name ?? "—",
    affectedVersion: finding.location ?? "—",
    location: finding.location,
    severity: dashboardSeverity(finding.severity),
    cvss: finding.cvss_score ?? null,
    cvssVector: finding.cvss_vector,
    cvssVersion: finding.cvss_version,
    cvssSource: finding.cvss_source,
    cvssUpdatedAt: finding.cvss_updated_at,
    epss: finding.epss_probability ?? null,
    epssPercentile: finding.epss_percentile,
    epssScoreDate: finding.epss_score_date,
    epssUpdatedAt: finding.epss_updated_at,
    status: status === "resolved" ? "Resolved" : status === "in review" ? "In review" : "Open",
    description: finding.description ?? "",
    evidence: finding.location ?? "No evidence was provided by the API.",
    filePath: finding.file_path ?? "—",
    recommendation: "",
    firstSeen: finding.first_detected ? new Date(finding.first_detected).toLocaleString() : "—",
    firstDetectedAt: finding.first_detected,
    buildId: finding.build_id ?? "—",
    riskScore: finding.risk_score ?? null,
    riskCategory: finding.risk_category,
    riskStatus: finding.risk_status,
    riskFormulaVersion: finding.risk_formula_version,
    riskCalculatedAt: finding.risk_calculated_at,
    lastDetected: finding.last_detected,
  };
}

export async function fetchApi<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 10_000,
): Promise<T> {
  if (!API_BASE_URL) {
    throw new ApiError("VITE_API_BASE_URL is not configured");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const abortFromCaller = () => controller.abort();
  init.signal?.addEventListener("abort", abortFromCaller, { once: true });

  try {
    const headers = new Headers(init.headers);
    if (
      init.body &&
      !(typeof FormData !== "undefined" && init.body instanceof FormData) &&
      !headers.has("Content-Type")
    ) {
      headers.set("Content-Type", "application/json");
    }
    const accessToken = getAccessToken();
    const applicationId = getSelectedApplicationId();
    if (accessToken && !headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }
    if (applicationId && !headers.has("X-Application-ID")) {
      headers.set("X-Application-ID", applicationId);
    }
    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      signal: controller.signal,
      headers,
    });
    if (!response.ok) {
      if (
        response.status === 401 &&
        !path.startsWith("/auth/") &&
        accessToken &&
        typeof window !== "undefined"
      ) {
        window.dispatchEvent(new Event("securegate:auth-expired"));
      }
      const body = await response.text();
      let message = body;
      try {
        const payload = JSON.parse(body) as { detail?: unknown; message?: unknown };
        message =
          typeof payload.detail === "string"
            ? payload.detail
            : typeof payload.message === "string"
              ? payload.message
              : body;
      } catch {
        message = body;
      }
      throw new ApiError(message || `API request failed (${response.status})`, response.status);
    }
    return await parseApiResponse<T>(response);
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (controller.signal.aborted) {
      throw new ApiError("The API request timed out or was cancelled");
    }
    throw new ApiError(error instanceof Error ? error.message : "The API request failed");
  } finally {
    clearTimeout(timeout);
    init.signal?.removeEventListener("abort", abortFromCaller);
  }
}

export function getApi<T>(path: string, signal?: AbortSignal): Promise<T> {
  return fetchApi<T>(path, { method: "GET", signal: signal ?? null });
}

export function postApi<TResponse, TBody>(
  path: string,
  body: TBody,
  signal?: AbortSignal,
): Promise<TResponse> {
  return fetchApi<TResponse>(path, {
    method: "POST",
    body: JSON.stringify(body),
    signal: signal ?? null,
  });
}
