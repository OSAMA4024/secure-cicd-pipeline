import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Boxes,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Clock3,
  Code2,
  Command,
  Download,
  ExternalLink,
  FileCode2,
  GitBranch,
  GitCompareArrows,
  Gauge,
  KeyRound,
  Layers3,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  LogOut,
  Package,
  Play,
  Plus,
  Radar,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Workflow,
  X,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import {
  API_BASE_URL,
  fetchApi,
  getApi,
  postApi,
  toDashboardFinding,
  type BackendBuild,
  type BackendFinding,
  type ClassificationSummary,
  type PolicyEvaluation,
  type PolicyRuleList,
  type PolicyStatus,
  type NormalizeReportResult,
  type RegressionComparison,
  type RegressionHistory,
  type ReleaseApprovalEvent,
  type ReleaseDecision as ApiReleaseDecision,
  type RiskSummary,
  type ScanReport,
  type SbomComponent as ApiSbomComponent,
} from "@/lib/api";
import { useApiResource } from "@/lib/api-hooks";
import { useAuth } from "@/lib/auth-context";
import { calculateRisk, evaluatePolicy, formatRisk, getRiskBand } from "@/lib/risk";
import {
  demoBuilds,
  demoFindings,
  demoPipelineRuns,
  demoPolicies,
  demoRiskTrend,
  demoSbom,
  demoScanners,
} from "@/lib/security-demo-data";
import type {
  BuildRecord,
  Finding,
  PipelineRun,
  PipelineStage,
  PolicyRule,
  SbomComponent,
  Severity,
} from "@/lib/security-types";

export type SecureGatePage =
  | "overview"
  | "findings"
  | "scanners"
  | "risk"
  | "builds"
  | "regressions"
  | "sbom"
  | "policies"
  | "pipelines"
  | "settings";

export interface DashboardSearch {
  q?: string | undefined;
  severity?: string | undefined;
  scanner?: string | undefined;
  status?: string | undefined;
  sort?: string | undefined;
  riskCategory?: string | undefined;
  page?: number | undefined;
  ecosystem?: string | undefined;
  dependency?: string | undefined;
  vulnerability?: string | undefined;
  base?: string | undefined;
  target?: string | undefined;
}

interface SecureGateAppProps {
  page: SecureGatePage;
  searchState?: DashboardSearch | undefined;
  onSearchStateChange?: ((update: Partial<DashboardSearch>) => void) | undefined;
}

const navigation: { label: string; to: string; page: SecureGatePage; icon: LucideIcon }[] = [
  { label: "Overview", to: "/", page: "overview", icon: LayoutDashboard },
  { label: "Security findings", to: "/findings", page: "findings", icon: ShieldAlert },
  { label: "Security scanners", to: "/scanners", page: "scanners", icon: Radar },
  { label: "Risk analytics", to: "/risk", page: "risk", icon: Activity },
  { label: "Build history", to: "/builds", page: "builds", icon: GitBranch },
  { label: "Security regression", to: "/regressions", page: "regressions", icon: GitCompareArrows },
  { label: "SBOM explorer", to: "/sbom", page: "sbom", icon: Boxes },
  { label: "Policy management", to: "/policies", page: "policies", icon: SlidersHorizontal },
  { label: "Pipeline runs", to: "/pipelines", page: "pipelines", icon: Workflow },
  { label: "Settings", to: "/settings", page: "settings", icon: Settings2 },
];

const pageCopy: Record<SecureGatePage, { title: string; eyebrow: string; description: string }> = {
  overview: {
    title: "Security overview",
    eyebrow: "COMMAND CENTER",
    description: "A clear view of pipeline risk, findings, and security activity.",
  },
  findings: {
    title: "Security findings",
    eyebrow: "VULNERABILITY MANAGEMENT",
    description: "Search, prioritize, and investigate findings from the configured data source.",
  },
  scanners: {
    title: "Security scanners",
    eyebrow: "TOOLING INVENTORY",
    description: "Review uploaded scanner report records returned by the backend.",
  },
  risk: {
    title: "Risk analytics",
    eyebrow: "INTELLIGENCE",
    description: "Review backend CVSS and EPSS enrichment and calculated risk.",
  },
  builds: {
    title: "Build history",
    eyebrow: "DELIVERY HISTORY",
    description: "Review registered builds and compare their persisted security posture.",
  },
  regressions: {
    title: "Security regression",
    eyebrow: "CHANGE DETECTION",
    description: "Review persisted changes between registered builds.",
  },
  sbom: {
    title: "SBOM explorer",
    eyebrow: "SOFTWARE INVENTORY",
    description: "Explore component inventory returned by the Syft SBOM API.",
  },
  policies: {
    title: "Policy management",
    eyebrow: "GUARDRAILS",
    description: "Review backend policy availability, evaluations, and release decisions.",
  },
  pipelines: {
    title: "Pipeline runs",
    eyebrow: "CI/CD ACTIVITY",
    description: "Inspect pipeline execution data when it is available from the configured backend.",
  },
  settings: {
    title: "Workspace settings",
    eyebrow: "PREFERENCES",
    description: "Review dashboard preferences and the configured API connection.",
  },
};

const severityOrder: Severity[] = ["Critical", "High", "Medium", "Low"];
const severityColors: Record<Severity, string> = {
  Critical: "var(--severity-critical)",
  High: "var(--severity-high)",
  Medium: "var(--severity-medium)",
  Low: "var(--severity-low)",
  Info: "var(--muted-foreground)",
  Unknown: "var(--muted-foreground)",
};

const openFindings = demoFindings.filter((finding) => finding.status !== "Resolved");
const findingById = new Map(demoFindings.map((finding) => [finding.id, finding]));

function riskOf(finding: Finding): number | null {
  if ("riskScore" in finding) return finding.riskScore ?? null;
  return calculateRisk(finding.cvss, finding.epss);
}

function riskSeverity(finding: Finding): Severity {
  const category = finding.riskCategory?.toLowerCase();
  if (category === "critical" || category === "high" || category === "medium" || category === "low") {
    return (category[0]?.toUpperCase() + category.slice(1)) as Severity;
  }
  return getRiskBand(riskOf(finding)) ?? finding.severity;
}

function matchesRiskCategory(finding: Finding, category: string): boolean {
  if (category === "all") return true;
  if (category === "incomplete") {
    return finding.riskStatus === "INCOMPLETE" || finding.cvss === null || finding.epss === null;
  }
  if (category === "unscored") return finding.riskStatus === "UNSCORED";
  return finding.riskCategory?.toLowerCase() === category;
}

function compareNewestFirst(a: Finding, b: Finding): number {
  const aTimestamp = Date.parse(a.firstDetectedAt ?? a.firstSeen);
  const bTimestamp = Date.parse(b.firstDetectedAt ?? b.firstSeen);
  if (Number.isFinite(aTimestamp) && Number.isFinite(bTimestamp)) return bTimestamp - aTimestamp;
  return b.firstSeen.localeCompare(a.firstSeen);
}

function severityCounts(findings: Finding[]) {
  return severityOrder.map((name) => ({
    name,
    value: findings.filter((finding) => riskSeverity(finding) === name).length,
  }));
}

function scannerName(id: Finding["scanner"]): string {
  return demoScanners.find((scanner) => scanner.id === id)?.name ?? id;
}

function SecureGateMark({ className }: { className?: string }) {
  return (
    <span className={cn("brand-mark", className)} aria-hidden="true">
      <ShieldCheck className="size-[21px]" strokeWidth={2.2} />
    </span>
  );
}

function DemoDataBadge({ subtle = false }: { subtle?: boolean }) {
  return (
    <span className={cn("demo-badge", subtle && "demo-badge-subtle")}>
      <span className="demo-dot" />
      DEMO DATA
    </span>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cn("severity-badge", `severity-${severity.toLowerCase()}`)}>{severity}</span>;
}

function RiskValue({ finding }: { finding: Finding }) {
  const score = riskOf(finding);
  const band = riskSeverity(finding);
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      {score === null ? (
        <>
          <span className="risk-incomplete">{finding.riskStatus === "UNSCORED" ? "N/A" : "Incomplete"}</span>
          <span className="text-[11px] text-muted-foreground">
            {finding.riskStatus === "UNSCORED"
              ? "No calculated risk score"
              : finding.cvss === null || finding.epss === null
                ? "CVSS / EPSS unavailable"
                : "Risk score unavailable"}
          </span>
        </>
      ) : (
        <>
          <span className="font-mono text-[13px] font-semibold text-foreground">{formatRisk(score)}</span>
          <span className={cn("risk-dot", band && `severity-bg-${band.toLowerCase()}`)} />
        </>
      )}
    </span>
  );
}

function DecisionBadge({ decision }: { decision: BuildRecord["decision"] }) {
  const className = decision === "BLOCK"
    ? "decision-block"
    : decision === "REQUIRE APPROVAL"
      ? "decision-approval"
      : decision === "WARN"
        ? "decision-warn"
        : "decision-allow";
  return <span className={cn("decision-badge", className)}>{decision}</span>;
}

function FindingStatusBadge({ status }: { status: Finding["status"] }) {
  return <span className={cn("status-badge", `status-${status.toLowerCase().replaceAll(" ", "-")}`)}>{status}</span>;
}

function PipelineStatus({ status }: { status: PipelineRun["status"] | PipelineStage["status"] }) {
  const icon = status === "Passed" ? CheckCircle2 : status === "Failed" ? XCircle : status === "Running" ? Activity : Clock3;
  const Icon = icon;
  return (
    <span className={cn("pipeline-status", `pipeline-${status.toLowerCase()}`)}>
      <Icon className="size-3.5" /> {status}
    </span>
  );
}

function SectionHeading({
  title,
  detail,
  action,
}: {
  title: string;
  detail?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <h2 className="text-[15px] font-semibold tracking-[-0.01em] text-foreground">{title}</h2>
        {detail && <p className="mt-1 text-[12px] text-muted-foreground">{detail}</p>}
      </div>
      {action}
    </div>
  );
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="flex min-h-44 flex-col items-center justify-center rounded-xl border border-dashed border-border px-6 text-center">
      <Search className="mb-3 size-5 text-muted-foreground" />
      <p className="text-sm font-medium text-foreground">{title}</p>
      <p className="mt-1 max-w-sm text-xs leading-5 text-muted-foreground">{detail}</p>
    </div>
  );
}

function ApiLoadingState({ label = "Loading live data…" }: { label?: string }) {
  return <div className="inline-note" role="status"><Activity className="size-4 animate-pulse" /><span>{label}</span></div>;
}

function ApiErrorState({ message, onRetry, actionLabel = "Retry" }: { message: string; onRetry: () => void; actionLabel?: string }) {
  return <div className="inline-note" role="alert">
    <AlertTriangle className="size-4 text-severity-critical" />
    <span className="min-w-0 flex-1">Backend request failed: {message}</span>
    <Button size="sm" variant="outline" onClick={onRetry}>{actionLabel}</Button>
  </div>;
}

function ApiEmptyState({ title, detail }: { title: string; detail: string }) {
  return <EmptyState title={title} detail={detail} />;
}

function MetricCard({
  label,
  value,
  note,
  icon: Icon,
  tone,
}: {
  label: string;
  value: string | number;
  note: string;
  icon: LucideIcon;
  tone: "blue" | "red" | "orange" | "green" | "violet" | "cyan";
}) {
  return (
    <Card className="metric-card group min-w-0 overflow-hidden">
      <CardContent className="p-4 sm:p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="truncate text-xs font-medium text-muted-foreground">{label}</p>
            <p className="mt-3 text-[26px] font-semibold leading-none tracking-[-0.04em] text-foreground">{value}</p>
          </div>
          <span className={cn("metric-icon", `metric-${tone}`)}><Icon className="size-[17px]" /></span>
        </div>
        <p className="mt-4 flex items-center gap-1.5 text-[11px] text-muted-foreground">
          <span className="metric-note-dot" />{note}
        </p>
      </CardContent>
    </Card>
  );
}

function SecureGateApp({ page, searchState, onSearchStateChange }: SecureGateAppProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [applicationDialogOpen, setApplicationDialogOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState("");
  const auth = useAuth();
  const apiHealth = useApiResource<{ status: string }>("/health");
  const apiRiskSummary = useApiResource<RiskSummary>("/risk/summary");
  const navigate = useNavigate();
  const copy = pageCopy[page];

  useEffect(() => {
    if (API_BASE_URL && !auth.loading && !auth.token) {
      void navigate({ to: "/login", replace: true });
    }
  }, [auth.loading, auth.token, navigate]);

  if (API_BASE_URL && auth.loading) {
    return <div className="dark flex min-h-screen items-center justify-center bg-background text-foreground"><ApiLoadingState label="Restoring authenticated session…" /></div>;
  }
  if (API_BASE_URL && !auth.token) {
    return <div className="dark flex min-h-screen items-center justify-center bg-background text-foreground"><Button onClick={() => void navigate({ to: "/login" })}>Sign in to SecureGate</Button></div>;
  }
  if (API_BASE_URL && auth.token && !auth.selectedApplication) {
    return <ApplicationSetupPage />;
  }

  function submitGlobalSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = globalSearch.trim();
    void navigate({ to: "/findings", search: query ? { q: query, page: 1 } : { page: 1 } });
    setMobileNavOpen(false);
  }

  return (
    <div className="dark securegate-shell min-h-screen bg-background text-foreground">
      {mobileNavOpen && <button className="sidebar-backdrop" onClick={() => setMobileNavOpen(false)} aria-label="Close navigation" />}
      <aside className={cn("securegate-sidebar", mobileNavOpen && "securegate-sidebar-open")}>
        <div className="brand-lockup">
          <SecureGateMark />
          <div className="min-w-0">
            <p className="brand-name">SecureGate</p>
            <p className="brand-caption">DEVSECOPS PLATFORM</p>
          </div>
          <button className="mobile-close" onClick={() => setMobileNavOpen(false)} aria-label="Close navigation"><X className="size-4" /></button>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-avatar">{(auth.selectedApplication?.name ?? "D").slice(0, 1).toUpperCase()}</div>
          <div className="min-w-0 flex-1">
            {API_BASE_URL ? (
              <>
                <label className="sr-only" htmlFor="active-application">Selected application</label>
                <select
                  id="active-application"
                  className="w-full truncate bg-transparent text-xs font-semibold text-foreground outline-none"
                  value={auth.selectedApplicationId ?? ""}
                  onChange={(event) => auth.selectApplication(event.target.value)}
                  aria-label="Select application"
                >
                  {auth.applications.map((application) => <option key={application.id} value={application.id}>{application.name}</option>)}
                </select>
                <p className="mt-0.5 truncate text-[10px] text-muted-foreground">{auth.user?.email ?? "Authenticated account"}</p>
              </>
            ) : (
              <>
                <p className="truncate text-xs font-semibold text-foreground">Demo workspace</p>
                <p className="mt-0.5 truncate text-[10px] text-muted-foreground">Sample data only</p>
              </>
            )}
          </div>
          {API_BASE_URL && <Button variant="ghost" size="icon-xs" aria-label="Register application" title="Register application" onClick={() => setApplicationDialogOpen(true)}><Plus className="size-4" /></Button>}
          {!API_BASE_URL && <ChevronDown className="size-3.5 text-muted-foreground" />}
        </div>

        <div className="sidebar-section-label">WORKSPACE</div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {navigation.map((item) => {
            const Icon = item.icon;
            const active = page === item.page;
            return (
              <Link
                key={item.page}
                to={item.to}
                aria-current={active ? "page" : false}
                onClick={() => setMobileNavOpen(false)}
                className={cn("sidebar-link", active && "sidebar-link-active")}
              >
                <Icon className="size-[17px]" strokeWidth={active ? 2.2 : 1.8} />
                <span>{item.label}</span>
                {item.page === "findings" && (API_BASE_URL ? apiRiskSummary.data && <span className="sidebar-count">{apiRiskSummary.data.total_findings}</span> : <span className="sidebar-count">{openFindings.length}</span>)}
              </Link>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-health">
            <span className="health-pulse" />
            <span className="text-[11px] font-medium text-foreground">{API_BASE_URL ? "Live API environment" : "Demo environment"}</span>
            <span className="ml-auto text-[10px] text-muted-foreground">{API_BASE_URL ? "LIVE" : "LOCAL"}</span>
          </div>
          <button className="user-profile text-left" onClick={() => {
            if (API_BASE_URL) {
              auth.logout();
              void navigate({ to: "/login", replace: true });
            }
          }} aria-label={API_BASE_URL ? `Sign out ${auth.user?.email ?? ""}` : "Demo account"}>
            <div className="user-avatar">{(auth.user?.email ?? "DG").slice(0, 2).toUpperCase()}</div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-medium text-foreground">{auth.user?.email ?? "Demo account"}</p>
              <p className="mt-0.5 truncate text-[10px] text-muted-foreground">{API_BASE_URL ? "Sign out" : "Demo mode"}</p>
            </div>
            <LogOut className="size-4 text-muted-foreground" />
          </button>
        </div>
      </aside>

      <div className="securegate-main">
        <header className="topbar">
          <div className="flex min-w-0 items-center gap-3">
            <Button className="mobile-menu-button" variant="ghost" size="icon-sm" onClick={() => setMobileNavOpen(true)} aria-label="Open navigation"><Menu /></Button>
            <div className="breadcrumb-line"><span>Workspace</span><span className="breadcrumb-slash">/</span><span className="text-foreground">{copy.title}</span></div>
          </div>
          <div className="topbar-actions">
            <form className="global-search" onSubmit={submitGlobalSearch} role="search">
              <Search className="size-4 shrink-0 text-muted-foreground" />
              <input aria-label="Search findings" placeholder="Search findings..." value={globalSearch} onChange={(event) => setGlobalSearch(event.target.value)} />
              <kbd><Command className="size-3" />K</kbd>
            </form>
            <div className="relative">
              <Button variant="ghost" size="icon-sm" className="topbar-icon-button" aria-label="Notifications" onClick={() => setNotificationsOpen((open) => !open)}>
                <span className="notification-indicator" /><CircleHelp className="size-[17px]" />
              </Button>
              {notificationsOpen && <div className="notification-popover"><p className="text-sm font-semibold text-foreground">{API_BASE_URL ? "Live workspace" : "Demo workspace"}</p><p className="mt-1 text-xs leading-5 text-muted-foreground">{API_BASE_URL ? "A live notification feed is not provided by the backend." : "No live alerts are connected. Sample findings are available in the dashboard."}</p><Link className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-primary" to="/findings" onClick={() => setNotificationsOpen(false)}>Review findings <ArrowRight className="size-3" /></Link></div>}
            </div>
            <div className="topbar-avatar">OS</div>
          </div>
        </header>

        <main className="page-content">
          <div className="page-title-row">
            <div className="min-w-0">
              <div className="page-eyebrow"><span className="eyebrow-line" />{copy.eyebrow}</div>
              <h1 className="page-title">{copy.title}</h1>
              <p className="page-description">{copy.description}</p>
            </div>
            <div className="page-title-actions">
              {API_BASE_URL ? (
                <span className={cn("demo-badge", apiHealth.error ? "api-status-unset" : "api-status-configured")}>
                  <span className="demo-dot" />{apiHealth.error ? "API ERROR" : apiHealth.loading ? "CONNECTING" : "LIVE API"}
                </span>
              ) : <DemoDataBadge />}
              <span className="updated-at">
                <span className={cn("health-pulse", apiHealth.error && "opacity-40")} />
                {API_BASE_URL ? apiHealth.error ? "Backend unavailable" : "Connected to FastAPI" : "Sample snapshot"}
              </span>
            </div>
          </div>

          <div key={auth.scopeVersion}>
            {page === "overview" && <OverviewPage />}
            {page === "findings" && <FindingsPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
            {page === "scanners" && <ScannersPage />}
            {page === "risk" && <RiskPage />}
            {page === "builds" && <BuildHistoryPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
            {page === "regressions" && <RegressionPage />}
            {page === "sbom" && <SbomPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
            {page === "policies" && <PoliciesPage />}
            {page === "pipelines" && <PipelinesPage />}
            {page === "settings" && <SettingsPage />}
          </div>

          <footer className="page-footer">
            <span><SecureGateMark className="footer-mark" /> SecureGate <span className="footer-separator">·</span> {API_BASE_URL ? "Live API" : "Demo environment"}</span>
            <span>{API_BASE_URL ? "Live API connection · Data shown from backend responses" : "Sample records only · No live scanner or API connection"}</span>
          </footer>
        </main>
      </div>
      {API_BASE_URL && <ApplicationCreateDialog open={applicationDialogOpen} onOpenChange={setApplicationDialogOpen} />}
    </div>
  );
}

function ApplicationSetupPage() {
  const { user, createApplication, logout } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await createApplication(name, repositoryUrl || undefined);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not register the application");
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="dark flex min-h-screen items-center justify-center bg-background px-4 text-foreground">
      <Card className="w-full max-w-lg border-border bg-card">
        <CardHeader>
          <CardTitle className="text-xl">Register your first application</CardTitle>
          <p className="text-sm text-muted-foreground">Signed in as {user?.email}. Each application has isolated findings, builds, reports, SBOM, policy evaluations, and release decisions.</p>
        </CardHeader>
        <CardContent>
          {error && <p className="mb-4 text-sm text-destructive" role="alert">{error}</p>}
          <form className="space-y-4" onSubmit={(event) => void submit(event)}>
            <label className="block space-y-1.5 text-sm"><span>Application name</span><Input required minLength={1} maxLength={120} value={name} onChange={(event) => setName(event.target.value)} /></label>
            <label className="block space-y-1.5 text-sm"><span>Repository URL (optional)</span><Input type="url" maxLength={500} value={repositoryUrl} onChange={(event) => setRepositoryUrl(event.target.value)} /></label>
            <Button className="w-full" type="submit" disabled={saving}>{saving ? "Registering…" : "Register application"}</Button>
          </form>
          <Button className="mt-3 w-full" variant="ghost" onClick={() => {
            logout();
            void navigate({ to: "/login", replace: true });
          }}>Sign out</Button>
        </CardContent>
      </Card>
    </main>
  );
}

function ApplicationCreateDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { createApplication } = useAuth();
  const [name, setName] = useState("");
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await createApplication(name, repositoryUrl || undefined);
      setName("");
      setRepositoryUrl("");
      onOpenChange(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not register the application");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Register an application</DialogTitle>
          <DialogDescription>Application data is isolated from your other applications and other users.</DialogDescription>
        </DialogHeader>
        {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
        <form className="space-y-4" onSubmit={(event) => void submit(event)}>
          <label className="block space-y-1.5 text-sm"><span>Application name</span><Input required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} /></label>
          <label className="block space-y-1.5 text-sm"><span>Repository URL (optional)</span><Input type="url" maxLength={500} value={repositoryUrl} onChange={(event) => setRepositoryUrl(event.target.value)} /></label>
          <Button className="w-full" type="submit" disabled={saving}>{saving ? "Registering…" : "Create application"}</Button>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function OverviewPage() {
  if (API_BASE_URL) return <LiveOverviewPage />;
  const critical = openFindings.filter((finding) => finding.severity === "Critical").length;
  const highRisk = openFindings.filter((finding) => ["Critical", "High"].includes(riskSeverity(finding))).length;
  const resolved = demoFindings.filter((finding) => finding.status === "Resolved").length;
  const completedBuilds = demoBuilds.filter((build) => build.status !== "Running");
  const passedBuilds = completedBuilds.filter((build) => build.status === "Passed").length;
  const successRate = completedBuilds.length ? Math.round((passedBuilds / completedBuilds.length) * 100) : 0;
  const distribution = severityCounts(openFindings);
  const chartTotal = distribution.reduce((sum, item) => sum + item.value, 0);

  return (
    <div className="page-stack">
      <section className="metric-grid" aria-label="Security summary">
        <MetricCard label="Total security findings" value={openFindings.length} note="Across all sample scanners" icon={ShieldAlert} tone="blue" />
        <MetricCard label="Critical vulnerabilities" value={critical} note="Scanner severity metadata" icon={AlertTriangle} tone="red" />
        <MetricCard label="High-risk findings" value={highRisk} note="High or critical risk bands" icon={Gauge} tone="orange" />
        <MetricCard label="Resolved vulnerabilities" value={resolved} note="Marked resolved in demo data" icon={CheckCircle2} tone="green" />
        <MetricCard label="SBOM components" value={demoSbom.length} note="Across sample package ecosystems" icon={Boxes} tone="violet" />
        <MetricCard label="Pipeline success rate" value={`${successRate}%`} note="Completed sample builds" icon={Activity} tone="cyan" />
      </section>

      <section className="overview-primary-grid">
        <Card className="panel-card risk-distribution-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Security risk distribution</CardTitle><p className="panel-subtitle">Open findings grouped by calculated risk band</p></div>
            <Link to="/risk" className="text-link">View analytics <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="risk-distribution-content">
            <div className="donut-chart-wrap">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distribution} dataKey="value" nameKey="name" innerRadius="72%" outerRadius="94%" paddingAngle={4} stroke="none" cornerRadius={4} isAnimationActive={false}>
                    {distribution.map((entry) => <Cell key={entry.name} fill={severityColors[entry.name]} />)}
                  </Pie>
                  <Tooltip content={<RiskTooltip />} />
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center"><span>{chartTotal}</span><small>open findings</small></div>
            </div>
            <div className="legend-list">
              {distribution.map((item) => (
                <div className="legend-row" key={item.name}>
                  <span className={cn("legend-swatch", `severity-bg-${item.name.toLowerCase()}`)} />
                  <span className="flex-1 text-xs text-muted-foreground">{item.name}</span>
                  <span className="font-mono text-xs font-semibold text-foreground">{item.value}</span>
                  <span className="legend-percent">{chartTotal ? Math.round((item.value / chartTotal) * 100) : 0}%</span>
                </div>
              ))}
              <div className="risk-formula"><Sparkles className="size-3.5 text-primary" /><span>Risk score = CVSS × EPSS</span></div>
            </div>
          </CardContent>
        </Card>

        <Card className="panel-card priority-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Needs attention</CardTitle><p className="panel-subtitle">Highest-priority items from the sample</p></div>
            <span className="attention-count">{critical} critical</span>
          </CardHeader>
          <CardContent className="priority-list">
            {openFindings.slice(0, 4).map((finding) => (
              <div className="priority-item" key={finding.id}>
                <span className={cn("priority-severity-bar", `severity-bg-${finding.severity.toLowerCase()}`)} />
                <div className="min-w-0 flex-1"><p className="truncate text-xs font-medium text-foreground">{finding.title}</p><p className="mt-1 truncate text-[10px] text-muted-foreground">{finding.id} <span className="dot-separator">·</span> {scannerName(finding.scanner)}</p></div>
                <div className="shrink-0 text-right"><SeverityBadge severity={finding.severity} /><p className="mt-1.5 font-mono text-[10px] text-muted-foreground">{formatRisk(riskOf(finding))}</p></div>
              </div>
            ))}
            <Link className="priority-footer-link" to="/findings">Review all findings <ArrowRight className="size-3.5" /></Link>
          </CardContent>
        </Card>
      </section>

      <section className="overview-secondary-grid">
        <Card className="panel-card scanner-activity-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Scanner activity</CardTitle><p className="panel-subtitle">Sample results from the planned toolchain</p></div>
            <Link to="/scanners" className="text-link">All scanners <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="scanner-activity-list">
            {demoScanners.map((scanner) => {
              const count = demoFindings.filter((finding) => finding.scanner === scanner.id && finding.status !== "Resolved").length;
              return <div className="scanner-activity-row" key={scanner.id}>
                <span className="scanner-avatar"><ScannerGlyph id={scanner.id} /></span>
                <div className="min-w-0 flex-1"><p className="truncate text-xs font-semibold text-foreground">{scanner.name}</p><p className="mt-0.5 truncate text-[10px] text-muted-foreground">{scanner.category}</p></div>
                <span className={cn("scanner-state", scanner.status === "Attention" ? "scanner-state-attention" : "scanner-state-ok")}><span />{scanner.status}</span>
                <span className="scanner-count"><strong>{count}</strong><small>findings</small></span>
                <span className="scanner-time">{scanner.lastScan}<small>{scanner.duration}</small></span>
              </div>;
            })}
          </CardContent>
        </Card>

        <Card className="panel-card recent-pipelines-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Recent pipeline runs</CardTitle><p className="panel-subtitle">Build decisions in the demo dataset</p></div>
            <Link to="/pipelines" className="text-link">Open runs <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="compact-build-list">
            {demoBuilds.slice(0, 4).map((build) => (
              <div className="compact-build-row" key={build.id}>
                <div className="build-id-block"><span className="build-id">{build.id}</span><span className="build-branch truncate"><GitBranch className="size-3" />{build.branch}</span></div>
                <div className="build-risk-block"><span className="text-[10px] text-muted-foreground">Risk</span><span className={cn("font-mono text-xs font-semibold", build.riskScore >= 7.5 ? "text-severity-critical" : "text-foreground")}>{build.riskScore.toFixed(2)}</span></div>
                <div className="text-right"><DecisionBadge decision={build.decision} /><div className="mt-1.5"><PipelineStatus status={build.status} /></div></div>
              </div>
            ))}
          </CardContent>
        </Card>
      </section>

      <RecentFindingsCard findings={demoFindings.slice(0, 5)} />
    </div>
  );
}

function LiveOverviewPage() {
  const risk = useApiResource<RiskSummary>("/risk/summary");
  const classification = useApiResource<ClassificationSummary>("/risk/classification/summary");
  const findings = useApiResource<BackendFinding[]>("/risk/findings?skip=0&limit=1000");
  const reports = useApiResource<ScanReport[]>("/reports/");
  const builds = useApiResource<BackendBuild[]>("/builds");
  const policyStatus = useApiResource<PolicyStatus>("/policy/status");
  const mappedFindings = (findings.data ?? []).map(toDashboardFinding);
  const counts = classification.data;
  const reportCounts = new Map<string, number>();
  for (const report of reports.data ?? []) {
    reportCounts.set(report.scanner, (reportCounts.get(report.scanner) ?? 0) + 1);
  }
  const categories = [
    { name: "Critical", value: counts?.critical ?? 0 },
    { name: "High", value: counts?.high ?? 0 },
    { name: "Medium", value: counts?.medium ?? 0 },
    { name: "Low", value: counts?.low ?? 0 },
  ];
  const classifiedTotal = categories.reduce((total, item) => total + item.value, 0);
  const severityDistribution = [...severityOrder, "Info" as Severity, "Unknown" as Severity].map((name) => ({
    name,
    value: mappedFindings.filter((finding) => finding.severity === name).length,
  })).filter((item) => item.value > 0);
  const severityCount = (severity: Severity) => severityDistribution.find((item) => item.name === severity)?.value ?? 0;
  const scannerActivity = [...reportCounts.entries()]
    .map(([scanner, count]) => ({ scanner, count }))
    .sort((a, b) => b.count - a.count);
  const errors = [risk, classification, findings, reports, builds, policyStatus].filter((resource) => resource.error);
  const loading = [risk, classification, findings, reports, builds, policyStatus].some((resource) => resource.loading);

  return <div className="page-stack">
    {loading && <ApiLoadingState label="Loading overview from FastAPI…" />}
    {errors.map((resource, index) => <ApiErrorState key={index} message={resource.error ?? "Request failed"} onRetry={resource.refetch} />)}
    {risk.data && counts && <section className="metric-grid" aria-label="Live security summary">
      <MetricCard label="Total security findings" value={risk.data.total_findings} note="From PostgreSQL findings" icon={ShieldAlert} tone="blue" />
      <MetricCard label="Critical findings" value={severityCount("Critical")} note="Original scanner severity" icon={AlertTriangle} tone="red" />
      <MetricCard label="High findings" value={severityCount("High")} note="Original scanner severity" icon={Gauge} tone="orange" />
      <MetricCard label="Medium findings" value={severityCount("Medium")} note="Original scanner severity" icon={Activity} tone="violet" />
      <MetricCard label="Low findings" value={severityCount("Low")} note="Original scanner severity" icon={ShieldCheck} tone="green" />
      <MetricCard label="Incomplete enrichment" value={counts.incomplete} note="CVSS or EPSS unavailable" icon={CircleHelp} tone="violet" />
      <MetricCard label="Unscored findings" value={counts.unscored} note="Complete enrichment; no score" icon={Activity} tone="blue" />
      <MetricCard label="Average risk score" value={risk.data.average_risk_score === null ? "N/A" : risk.data.average_risk_score.toFixed(2)} note={`${risk.data.risk_complete} findings fully scored`} icon={Activity} tone="cyan" />
      <MetricCard label="Maximum risk score" value={risk.data.maximum_risk_score === null ? "N/A" : risk.data.maximum_risk_score.toFixed(2)} note={`Formula ${risk.data.formula_version}`} icon={ShieldCheck} tone="green" />
      {reports.data && <MetricCard label="Uploaded scan reports" value={reports.data.length} note="Persisted backend reports" icon={FileCode2} tone="cyan" />}
    </section>}
    {counts && <section className="overview-primary-grid">
      <Card className="panel-card risk-distribution-card">
        <CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Risk category distribution</CardTitle><p className="panel-subtitle">Backend classifications only; incomplete and unscored are listed separately</p></div></CardHeader>
        <CardContent className="risk-distribution-content">
          {classifiedTotal === 0 ? <ApiEmptyState title="No classified risk scores" detail={`${counts.incomplete} incomplete · ${counts.unscored} unscored. Risk categories appear after backend scoring and classification.`} /> :
            <div className="donut-chart-wrap">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart><Pie data={categories.filter((item) => item.value > 0)} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="92%" paddingAngle={3} stroke="none">
                  {categories.filter((item) => item.value > 0).map((item) => <Cell key={item.name} fill={severityColors[item.name as Severity]} />)}
                </Pie><Tooltip content={<RiskTooltip />} /></PieChart>
              </ResponsiveContainer>
              <div className="donut-center"><span>{classifiedTotal}</span><small>classified</small></div>
            </div>}
          <div className="legend-list">
            {categories.map((item) => <div className="legend-row" key={item.name}>
              <span className={cn("legend-swatch", `severity-bg-${item.name.toLowerCase()}`)} />
              <span className="flex-1 text-xs text-muted-foreground">{item.name}</span><strong>{item.value}</strong>
            </div>)}
            <div className="legend-row"><span className="legend-swatch bg-muted-foreground" /><span className="flex-1 text-xs text-muted-foreground">Incomplete</span><strong>{counts.incomplete}</strong></div>
            <div className="legend-row"><span className="legend-swatch bg-muted-foreground" /><span className="flex-1 text-xs text-muted-foreground">Unscored</span><strong>{counts.unscored}</strong></div>
            <div className="risk-formula"><Sparkles className="size-3.5 text-primary" /><span>{risk.data?.formula ?? "Risk score unavailable"}</span></div>
          </div>
        </CardContent>
      </Card>
      <Card className="panel-card chart-card">
        <CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Scanner severity distribution</CardTitle><p className="panel-subtitle">Original scanner severity; not risk classification</p></div></CardHeader>
        <CardContent className="chart-content">
          {findings.data?.length ? <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityDistribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
              <XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
              <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
              <Tooltip />
              <Bar dataKey="value" name="Findings" radius={[4, 4, 0, 0]}>{severityDistribution.map((item) => <Cell key={item.name} fill={severityColors[item.name]} />)}</Bar>
            </BarChart>
          </ResponsiveContainer> : !findings.loading && <ApiEmptyState title="No findings to chart" detail="Severity distribution appears when the backend returns findings." />}
        </CardContent>
      </Card>
    </section>}
    <section className="overview-secondary-grid">
      <Card className="panel-card scanner-activity-card">
        <CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Scanner report activity</CardTitle><p className="panel-subtitle">Counts derived from uploaded report records</p></div><Link to="/scanners" className="text-link">All reports <ArrowRight className="size-3.5" /></Link></CardHeader>
        <CardContent className="chart-content">
          {reports.data?.length ? <ResponsiveContainer width="100%" height="100%">
            <BarChart data={scannerActivity} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
              <XAxis dataKey="scanner" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
              <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
              <Tooltip />
              <Bar dataKey="count" name="Reports" fill="var(--primary)" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer> : !reports.loading && <ApiEmptyState title="No scanner reports available" detail="Upload a scanner report to see activity here." />}
        </CardContent>
      </Card>
      <Card className="panel-card recent-pipelines-card">
        <CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Build history</CardTitle><p className="panel-subtitle">Build records registered in the backend</p></div><Link to="/builds" className="text-link">View builds <ArrowRight className="size-3.5" /></Link></CardHeader>
        <CardContent className="compact-build-list">
          {builds.data?.length ? builds.data.slice(0, 4).map((build) => <div className="compact-build-row" key={build.id}>
            <div className="build-id-block"><span className="build-id">{build.build_number}</span><span className="build-branch truncate"><GitBranch className="size-3" />{build.branch ?? "Branch unavailable"}</span></div>
            <span className="text-[10px] text-muted-foreground">{build.status}</span>
          </div>) : !builds.loading && <ApiEmptyState title="No builds available" detail="Register a build to enable history and comparisons." />}
        </CardContent>
      </Card>
    </section>
    {reports.data?.length ? <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Recent scan reports</CardTitle><p className="panel-subtitle">Latest uploaded report metadata returned by FastAPI</p></CardHeader>
      <CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Scanner</th><th>File</th><th>Type</th><th>Uploaded</th></tr></thead><tbody>
        {reports.data.slice(0, 5).map((report) => <tr key={report.id}><td>{report.scanner}</td><td>{report.filename}</td><td>{report.report_type}</td><td>{new Date(report.uploaded_at).toLocaleString()}</td></tr>)}
      </tbody></table></div></CardContent>
    </Card> : null}
    <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Policy engine status</CardTitle><p className="panel-subtitle">Availability reported by the backend</p></CardHeader>
      <CardContent className="metric-grid">
        {policyStatus.data ? <>
          <MetricCard label="OPA" value={policyStatus.data.opa_available ? "Available" : "Unavailable"} note="Policy engine" icon={ShieldCheck} tone={policyStatus.data.opa_available ? "green" : "red"} />
          <MetricCard label="Conftest" value={policyStatus.data.conftest_available ? "Available" : "Unavailable"} note="Policy test runner" icon={CheckCircle2} tone={policyStatus.data.conftest_available ? "green" : "red"} />
          <MetricCard label="Policy version" value={policyStatus.data.policy_version} note="From backend" icon={FileCode2} tone="blue" />
        </> : !policyStatus.loading && <ApiEmptyState title="Policy status unavailable" detail="The backend did not return policy engine status." />}
      </CardContent>
    </Card>
  </div>;
}

function RiskTooltip({ active, payload }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[] }) {
  const item = payload?.[0];
  if (!active || !item) return null;
  return <div className="chart-tooltip"><span className="chart-tooltip-dot" style={{ backgroundColor: item.color }} />{item.name}<strong>{item.value}</strong></div>;
}

function ScannerGlyph({ id }: { id: string }) {
  const glyphs: Record<string, LucideIcon> = { gitleaks: KeyRound, semgrep: Code2, trivy: Shield, checkov: LockKeyhole, zap: Radar, syft: Boxes };
  const Icon = glyphs[id] ?? Shield;
  return <Icon className="size-[17px]" />;
}

function RecentFindingsCard({ findings, compact = false }: { findings: Finding[]; compact?: boolean }) {
  const [selected, setSelected] = useState<Finding | null>(null);
  return (
    <Card className="panel-card recent-findings-card">
      <CardHeader className="panel-header-row">
        <div><CardTitle className="panel-title">Recent security findings</CardTitle><p className="panel-subtitle">Prioritized by the latest sample risk score</p></div>
        <Link to="/findings" className="text-link">Explore findings <ArrowRight className="size-3.5" /></Link>
      </CardHeader>
      <CardContent className="table-card-content">
        {findings.length ? <div className="table-scroll"><table className={cn("data-table", compact && "data-table-compact")}>
          <thead><tr><th>Finding</th><th>Scanner</th><th>CVE</th><th>Severity</th><th>Risk score</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>{findings.map((finding) => <tr key={finding.id}>
            <td><button className="table-primary-link" onClick={() => setSelected(finding)}><span className="table-id">{finding.id}</span><span className="table-title truncate">{finding.title}</span></button></td>
            <td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td>
            <td className="font-mono text-[11px] text-muted-foreground">{finding.cve}</td>
            <td><SeverityBadge severity={finding.severity} /></td>
            <td><RiskValue finding={finding} /></td>
            <td><FindingStatusBadge status={finding.status} /></td>
            <td><Button size="icon-xs" variant="ghost" aria-label={`View ${finding.id}`} onClick={() => setSelected(finding)}><ExternalLink /></Button></td>
          </tr>)}</tbody>
        </table></div> : <EmptyState title="No findings match" detail="Try changing the filters or search terms." />}
      </CardContent>
      <FindingDialog finding={selected} onClose={() => setSelected(null)} />
    </Card>
  );
}

function FindingDialog({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  return <Dialog open={finding !== null} onOpenChange={(open) => !open && onClose()}>
    <DialogContent className="detail-dialog">
      {finding && <>
        <DialogHeader>
          <div className="dialog-eyebrow"><span className="table-id">{finding.id}</span><SeverityBadge severity={finding.severity} /><FindingStatusBadge status={finding.status} /></div>
          <DialogTitle className="detail-dialog-title">{finding.title}</DialogTitle>
          <DialogDescription>{finding.description}</DialogDescription>
        </DialogHeader>
        <div className="detail-score-grid">
          <div><span>CVSS</span><strong>{finding.cvss == null ? "Incomplete" : finding.cvss.toFixed(1)}</strong></div>
          <div><span>EPSS</span><strong>{finding.epss == null ? "Incomplete" : `${(finding.epss * 100).toFixed(2)}%`}</strong></div>
          <div><span>Risk score</span><strong>{formatRisk(riskOf(finding))}</strong></div>
        </div>
        <div className="detail-section"><p className="detail-label">Technical evidence</p><pre className="evidence-block">{finding.evidence}</pre></div>
        <div className="detail-meta-grid">
          <div><p className="detail-label">Affected component</p><p>{finding.packageName} <span className="text-muted-foreground">{finding.affectedVersion}</span></p></div>
          <div><p className="detail-label">Scanner reference</p><p>{scannerName(finding.scanner)} <span className="text-muted-foreground">· {finding.cve}</span></p></div>
          <div className="detail-meta-wide"><p className="detail-label">File path / endpoint</p><p className="break-all font-mono text-[11px]">{finding.filePath}</p></div>
        </div>
        {finding.riskStatus && <div className="detail-meta-grid">
          <div><p className="detail-label">CVSS vector</p><p className="break-all font-mono text-[11px]">{finding.cvssVector ?? "N/A"}</p></div>
          <div><p className="detail-label">CVSS version / source</p><p>{finding.cvssVersion ?? "N/A"} · {finding.cvssSource ?? "N/A"}</p></div>
          <div><p className="detail-label">CVSS enrichment updated</p><p>{formatTimestamp(finding.cvssUpdatedAt)}</p></div>
          <div><p className="detail-label">EPSS percentile</p><p>{finding.epssPercentile == null ? "N/A" : `${(finding.epssPercentile * 100).toFixed(2)}%`}</p></div>
          <div><p className="detail-label">EPSS score date / updated</p><p>{formatTimestamp(finding.epssScoreDate)} · {formatTimestamp(finding.epssUpdatedAt)}</p></div>
          <div><p className="detail-label">Risk calculation</p><p>{finding.riskFormulaVersion ?? "N/A"} · {formatTimestamp(finding.riskCalculatedAt)}</p></div>
          <div><p className="detail-label">Last detected</p><p>{formatTimestamp(finding.lastDetected)}</p></div>
        </div>}
        {finding.riskStatus && <div className="detail-section"><p className="detail-label">Scanner metadata</p><p className="text-xs text-muted-foreground">Scanner: {scannerName(finding.scanner)} · Rule: {finding.ruleId ?? "N/A"} · Raw scanner payload is not exposed by the findings API.</p></div>}
        {finding.recommendation && <div className="recommendation-box"><span className="recommendation-icon"><Sparkles className="size-4" /></span><div><p className="detail-label">Recommended remediation</p><p>{finding.recommendation}</p></div></div>}
        <div className="dialog-footer-note">First seen {finding.firstSeen} <span>·</span> Build {finding.buildId} <span>·</span> {finding.riskStatus ? "Live API record" : "Sample record"}</div>
      </>}
    </DialogContent>
  </Dialog>;
}

function formatTimestamp(value?: string | null): string {
  if (!value) return "N/A";
  const timestamp = new Date(value);
  return Number.isNaN(timestamp.getTime()) ? value : timestamp.toLocaleString();
}

function FindingsPage(props: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  return API_BASE_URL ? <LiveFindingsPage {...props} /> : <DemoFindingsPage {...props} />;
}

function DemoFindingsPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const q = searchState?.q ?? "";
  const severity = searchState?.severity ?? "all";
  const scanner = searchState?.scanner ?? "all";
  const status = searchState?.status ?? "all";
  const sort = searchState?.sort ?? "risk";
  const riskCategory = searchState?.riskCategory ?? "all";
  const page = Math.max(1, searchState?.page ?? 1);
  const [selected, setSelected] = useState<Finding | null>(null);
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return [...demoFindings].filter((finding) => {
      const matchesText = !query || [finding.id, finding.title, finding.cve, finding.packageName, finding.filePath].some((value) => value.toLowerCase().includes(query));
      return matchesText && (severity === "all" || finding.severity.toLowerCase() === severity)
        && (scanner === "all" || finding.scanner === scanner)
      && (status === "all" || finding.status.toLowerCase().replaceAll(" ", "-") === status)
      && matchesRiskCategory(finding, riskCategory);
    }).sort((a, b) => {
      if (sort === "newest") return compareNewestFirst(a, b);
      if (sort === "severity") return severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity);
      if (sort === "cvss") return (b.cvss ?? -1) - (a.cvss ?? -1);
      if (sort === "epss") return (b.epss ?? -1) - (a.epss ?? -1);
      return (riskOf(b) ?? -1) - (riskOf(a) ?? -1);
    });
  }, [q, riskCategory, scanner, severity, sort, status]);

  const pageSize = 7;
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount);
  const visible = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  return <div className="page-stack">
    <div className="findings-summary-row">
      <div className="findings-summary-copy"><span className="summary-icon"><ShieldAlert className="size-4" /></span><div><p className="text-sm font-semibold text-foreground">{filtered.length} finding{filtered.length === 1 ? "" : "s"} in view</p><p className="mt-0.5 text-xs text-muted-foreground">Includes resolved sample records · sort is based on CVSS × EPSS</p></div></div>
      <Button variant="outline" size="sm" onClick={() => update({ q: "", severity: "all", scanner: "all", status: "all", riskCategory: "all", sort: "risk", page: 1 })}><X className="size-3.5" /> Clear filters</Button>
    </div>
    <Card className="panel-card">
      <CardContent className="filter-toolbar">
        <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search security findings" placeholder="Search title, CVE, package, or ID..." value={q} onChange={(event) => update({ q: event.target.value, page: 1 })} /></label>
        <Select value={severity} onValueChange={(value) => update({ severity: value, page: 1 })}><SelectTrigger aria-label="Filter by severity" className="filter-select"><SelectValue placeholder="Severity" /></SelectTrigger><SelectContent><SelectItem value="all">All severities</SelectItem>{severityOrder.map((value) => <SelectItem key={value} value={value.toLowerCase()}>{value}</SelectItem>)}</SelectContent></Select>
        <Select value={scanner} onValueChange={(value) => update({ scanner: value, page: 1 })}><SelectTrigger aria-label="Filter by scanner" className="filter-select"><SelectValue placeholder="Scanner" /></SelectTrigger><SelectContent><SelectItem value="all">All scanners</SelectItem>{demoScanners.map((item) => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}</SelectContent></Select>
        <Select value={status} onValueChange={(value) => update({ status: value, page: 1 })}><SelectTrigger aria-label="Filter by status" className="filter-select"><SelectValue placeholder="Status" /></SelectTrigger><SelectContent><SelectItem value="all">All statuses</SelectItem><SelectItem value="open">Open</SelectItem><SelectItem value="in-review">In review</SelectItem><SelectItem value="resolved">Resolved</SelectItem></SelectContent></Select>
        <Select value={riskCategory} onValueChange={(value) => update({ riskCategory: value, page: 1 })}><SelectTrigger aria-label="Filter by risk category" className="filter-select"><SelectValue placeholder="Risk category" /></SelectTrigger><SelectContent><SelectItem value="all">All risk categories</SelectItem>{["critical", "high", "medium", "low", "incomplete", "unscored"].map((value) => <SelectItem key={value} value={value}>{value[0]?.toUpperCase()}{value.slice(1)}</SelectItem>)}</SelectContent></Select>
        <Select value={sort} onValueChange={(value) => update({ sort: value, page: 1 })}><SelectTrigger aria-label="Sort findings" className="filter-select"><SelectValue placeholder="Sort" /></SelectTrigger><SelectContent><SelectItem value="risk">Highest risk</SelectItem><SelectItem value="severity">Severity</SelectItem><SelectItem value="cvss">Highest CVSS</SelectItem><SelectItem value="epss">Highest EPSS</SelectItem><SelectItem value="newest">Newest first</SelectItem></SelectContent></Select>
      </CardContent>
      <div className="table-scroll findings-table-scroll"><table className="data-table findings-table">
        <thead><tr><th>Finding ID</th><th>Vulnerability title</th><th>Scanner</th><th>CVE</th><th>Package</th><th>Affected version</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Risk score</th><th>Regression</th><th>Actions</th></tr></thead>
        <tbody>{visible.map((finding) => <tr key={finding.id}>
          <td><button className="table-id table-id-button" onClick={() => setSelected(finding)}>{finding.id}</button></td>
          <td><button className="table-primary-link" onClick={() => setSelected(finding)}><span className="table-title truncate">{finding.title}</span></button></td>
          <td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.cve}</td>
          <td>{finding.packageName}</td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.affectedVersion}</td>
          <td><SeverityBadge severity={finding.severity} /></td>
          <td className="font-mono text-xs">{finding.cvss === null ? "—" : finding.cvss.toFixed(1)}</td>
          <td className="font-mono text-xs">{finding.epss === null ? "—" : `${(finding.epss * 100).toFixed(0)}%`}</td>
          <td><RiskValue finding={finding} /></td>
          <td><RegressionBadge value={finding.regression} /></td>
          <td><Button size="icon-xs" variant="ghost" aria-label={`Open ${finding.id} details`} onClick={() => setSelected(finding)}><ExternalLink /></Button></td>
        </tr>)}</tbody>
      </table>{visible.length === 0 && <div className="p-8"><EmptyState title="No findings match these filters" detail="Try broadening the severity, scanner, status, or search terms." /></div>}</div>
      <div className="table-pagination"><span>Showing <strong>{filtered.length ? (safePage - 1) * pageSize + 1 : 0}–{Math.min(safePage * pageSize, filtered.length)}</strong> of <strong>{filtered.length}</strong></span><div className="pagination-actions"><Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => update({ page: safePage - 1 })}>Previous</Button><span>Page {safePage} of {pageCount}</span><Button variant="outline" size="sm" disabled={safePage >= pageCount} onClick={() => update({ page: safePage + 1 })}>Next</Button></div></div>
    </Card>
    <FindingDialog finding={selected} onClose={() => setSelected(null)} />
  </div>;
}

function LiveFindingsPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const resource = useApiResource<BackendFinding[]>("/risk/findings?skip=0&limit=1000");
  const [selected, setSelected] = useState<Finding | null>(null);
  const q = searchState?.q ?? "";
  const severity = searchState?.severity ?? "all";
  const scanner = searchState?.scanner ?? "all";
  const status = searchState?.status ?? "all";
  const sort = searchState?.sort ?? "risk";
  const riskCategory = searchState?.riskCategory ?? "all";
  const page = Math.max(1, searchState?.page ?? 1);
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const findings = (resource.data ?? []).map(toDashboardFinding);
  const filtered = findings.filter((finding) => {
    const query = q.trim().toLowerCase();
    const fields = [finding.id, finding.title, finding.cve, finding.packageName, finding.filePath, finding.scanner];
    return (!query || fields.some((value) => value.toLowerCase().includes(query)))
      && (severity === "all" || finding.severity.toLowerCase() === severity)
      && (scanner === "all" || finding.scanner === scanner)
      && (status === "all" || finding.status.toLowerCase().replaceAll(" ", "-") === status)
      && matchesRiskCategory(finding, riskCategory);
  }).sort((a, b) => {
    if (sort === "newest") return compareNewestFirst(a, b);
    if (sort === "severity") return severityOrder.indexOf(b.severity) - severityOrder.indexOf(a.severity);
    if (sort === "cvss") return (b.cvss ?? -1) - (a.cvss ?? -1);
    if (sort === "epss") return (b.epss ?? -1) - (a.epss ?? -1);
    return (riskOf(b) ?? -1) - (riskOf(a) ?? -1);
  });
  const pageSize = 10;
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount);
  const visible = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  if (resource.loading && !resource.data) return <div className="page-stack"><ApiLoadingState label="Loading findings from FastAPI…" /></div>;
  if (resource.error && !resource.data) return <div className="page-stack"><ApiErrorState message={resource.error} onRetry={resource.refetch} /></div>;

  return <div className="page-stack">
    {resource.error && <ApiErrorState message={resource.error} onRetry={resource.refetch} />}
    <div className="findings-summary-row">
      <div className="findings-summary-copy"><span className="summary-icon"><ShieldAlert className="size-4" /></span><div><p className="text-sm font-semibold text-foreground">{filtered.length} live finding{filtered.length === 1 ? "" : "s"} in view</p><p className="mt-0.5 text-xs text-muted-foreground">Filtered from {findings.length} backend records · client filters and pagination</p></div></div>
      <Button variant="outline" size="sm" onClick={() => update({ q: "", severity: "all", scanner: "all", status: "all", riskCategory: "all", sort: "risk", page: 1 })}><X className="size-3.5" /> Clear filters</Button>
    </div>
    <Card className="panel-card">
      <CardContent className="filter-toolbar">
        <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search security findings" placeholder="Search title, CVE, package, or ID..." value={q} onChange={(event) => update({ q: event.target.value, page: 1 })} /></label>
        <Select value={severity} onValueChange={(value) => update({ severity: value, page: 1 })}><SelectTrigger aria-label="Filter by severity" className="filter-select"><SelectValue placeholder="Severity" /></SelectTrigger><SelectContent><SelectItem value="all">All severities</SelectItem>{[...severityOrder, "Unknown" as Severity, "Info" as Severity].map((value) => <SelectItem key={value} value={value.toLowerCase()}>{value}</SelectItem>)}</SelectContent></Select>
        <Select value={scanner} onValueChange={(value) => update({ scanner: value, page: 1 })}><SelectTrigger aria-label="Filter by scanner" className="filter-select"><SelectValue placeholder="Scanner" /></SelectTrigger><SelectContent><SelectItem value="all">All scanners</SelectItem>{demoScanners.map((item) => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}</SelectContent></Select>
        <Select value={status} onValueChange={(value) => update({ status: value, page: 1 })}><SelectTrigger aria-label="Filter by status" className="filter-select"><SelectValue placeholder="Status" /></SelectTrigger><SelectContent><SelectItem value="all">All statuses</SelectItem><SelectItem value="open">Open</SelectItem><SelectItem value="in-review">In review</SelectItem><SelectItem value="resolved">Resolved</SelectItem></SelectContent></Select>
        <Select value={riskCategory} onValueChange={(value) => update({ riskCategory: value, page: 1 })}><SelectTrigger aria-label="Filter by risk category" className="filter-select"><SelectValue placeholder="Risk category" /></SelectTrigger><SelectContent><SelectItem value="all">All risk categories</SelectItem>{["critical", "high", "medium", "low", "incomplete", "unscored"].map((value) => <SelectItem key={value} value={value}>{value[0]?.toUpperCase()}{value.slice(1)}</SelectItem>)}</SelectContent></Select>
        <Select value={sort} onValueChange={(value) => update({ sort: value, page: 1 })}><SelectTrigger aria-label="Sort findings" className="filter-select"><SelectValue placeholder="Sort" /></SelectTrigger><SelectContent><SelectItem value="risk">Highest risk</SelectItem><SelectItem value="severity">Severity</SelectItem><SelectItem value="cvss">Highest CVSS</SelectItem><SelectItem value="epss">Highest EPSS</SelectItem><SelectItem value="newest">Newest first</SelectItem></SelectContent></Select>
      </CardContent>
      <div className="table-scroll findings-table-scroll"><table className="data-table findings-table">
        <thead><tr><th>Finding ID</th><th>Vulnerability title</th><th>Scanner</th><th>CVE / rule</th><th>Package</th><th>Location</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Risk score</th><th>Risk category</th><th>Actions</th></tr></thead>
        <tbody>{visible.map((finding) => <tr key={finding.id}>
          <td><button className="table-id table-id-button" onClick={() => setSelected(finding)}>{finding.id}</button></td>
          <td><button className="table-primary-link" onClick={() => setSelected(finding)}><span className="table-title">{finding.title}</span></button></td>
          <td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.cve === "—" ? finding.ruleId ?? "—" : finding.cve}</td>
          <td>{finding.packageName}</td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.location ?? finding.filePath}</td>
          <td><SeverityBadge severity={dashboardSeverityFromFinding(finding.severity)} /></td>
          <td className="font-mono text-xs">{finding.cvss == null ? "Incomplete" : finding.cvss.toFixed(1)}</td>
          <td className="font-mono text-xs">{finding.epss == null ? "Incomplete" : `${(finding.epss * 100).toFixed(2)}%`}</td>
          <td>{finding.riskScore == null ? <span className="risk-incomplete">{finding.riskStatus === "UNSCORED" ? "N/A" : "Incomplete"}</span> : <span className="font-mono text-xs">{finding.riskScore.toFixed(2)}</span>}</td>
          <td>{finding.riskCategory ?? (finding.riskStatus === "UNSCORED" ? "Unscored" : "Incomplete")}</td>
          <td><Button size="icon-xs" variant="ghost" aria-label={`View ${finding.id} details`} onClick={() => setSelected(finding)}><ExternalLink /></Button></td>
        </tr>)}</tbody>
      </table>{visible.length === 0 && <div className="p-8"><ApiEmptyState title={findings.length ? "No findings match these filters" : "No findings available"} detail={findings.length ? "Try broadening the severity, scanner, status, or search terms." : "The backend returned no finding records."} /></div>}</div>
      <div className="table-pagination"><span>Showing <strong>{filtered.length ? (safePage - 1) * pageSize + 1 : 0}–{Math.min(safePage * pageSize, filtered.length)}</strong> of <strong>{filtered.length}</strong></span><div className="pagination-actions"><Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => update({ page: safePage - 1 })}>Previous</Button><span>Page {safePage} of {pageCount}</span><Button variant="outline" size="sm" disabled={safePage >= pageCount} onClick={() => update({ page: safePage + 1 })}>Next</Button></div></div>
    </Card>
    <FindingDialog finding={selected} onClose={() => setSelected(null)} />
  </div>;
}

function dashboardSeverityFromFinding(severity: string): Severity {
  const value = severity.trim().toLowerCase();
  if (value === "critical") return "Critical";
  if (value === "high") return "High";
  if (value === "medium") return "Medium";
  if (value === "low") return "Low";
  if (value === "info") return "Info";
  return "Unknown";
}

function RegressionBadge({ value }: { value: Finding["regression"] }) {
  if (!value) return <span className="text-[11px] text-muted-foreground">Not compared</span>;
  return <span className={cn("regression-badge", `regression-${value.toLowerCase().replaceAll(" ", "-")}`)}>{value}</span>;
}

function ScannersPage() {
  return API_BASE_URL ? <LiveScannersPage /> : <DemoScannersPage />;
}

function DemoScannersPage() {
  const [selectedScannerId, setSelectedScannerId] = useState<string | null>(null);
  const selectedScanner = demoScanners.find((scanner) => scanner.id === selectedScannerId) ?? null;
  return <div className="page-stack">
    <div className="callout-banner"><span className="callout-icon"><Radar className="size-4" /></span><div><strong>Planned scanner toolchain</strong><p>These are demonstration records only. No scanner process or report endpoint is currently connected.</p></div><DemoDataBadge subtle /></div>
    <section className="scanner-card-grid">
      {demoScanners.map((scanner, index) => {
        const count = demoFindings.filter((finding) => finding.scanner === scanner.id).length;
        const open = demoFindings.filter((finding) => finding.scanner === scanner.id && finding.status !== "Resolved").length;
        return <Card className="panel-card scanner-card" key={scanner.id}>
          <CardContent className="p-5">
            <div className="scanner-card-top"><span className={cn("scanner-avatar scanner-avatar-large", `scanner-color-${index + 1}`)}><ScannerGlyph id={scanner.id} /></span><span className={cn("scanner-state", scanner.status === "Attention" ? "scanner-state-attention" : "scanner-state-ok")}><span />{scanner.status}</span></div>
            <h2 className="mt-4 text-base font-semibold text-foreground">{scanner.name}</h2><p className="mt-1 text-xs text-muted-foreground">{scanner.category}</p>
            <p className="mt-3 min-h-10 text-xs leading-5 text-muted-foreground">{scanner.description}</p>
            <div className="scanner-card-stats"><div><strong>{count}</strong><span>Total findings</span></div><div><strong>{open}</strong><span>Unresolved</span></div><div><strong>{scanner.duration}</strong><span>Duration</span></div></div>
            <div className="scanner-card-meta"><span><Clock3 className="size-3.5" />{scanner.lastScan}</span><span><FileCode2 className="size-3.5" />{scanner.report}</span></div>
            <Button variant="outline" className="mt-4 w-full" onClick={() => setSelectedScannerId(scanner.id)}>View sample report <ArrowRight className="size-3.5" /></Button>
          </CardContent>
        </Card>;
      })}
    </section>
    <div className="inline-note"><CircleHelp className="size-4" /><span>“Operational” and “Attention” are illustrative sample states, not health checks from running tools.</span></div>
    <Dialog open={selectedScanner !== null} onOpenChange={(open) => !open && setSelectedScannerId(null)}>
      <DialogContent className="detail-dialog">
        {selectedScanner && <><DialogHeader><div className="dialog-eyebrow"><DemoDataBadge subtle /><span className="scanner-state scanner-state-ok"><span />Sample report ready</span></div><DialogTitle className="detail-dialog-title">{selectedScanner.name} report</DialogTitle><DialogDescription>{selectedScanner.description}</DialogDescription></DialogHeader>
          <div className="report-summary-grid"><div><span>Artifact</span><strong>{selectedScanner.report}</strong></div><div><span>Execution time</span><strong>{selectedScanner.duration}</strong></div><div><span>Last sample run</span><strong>{selectedScanner.lastScan}</strong></div></div>
          <p className="detail-label">Sample findings</p><div className="report-finding-list">{demoFindings.filter((finding) => finding.scanner === selectedScanner.id).map((finding) => <div key={finding.id}><span className="table-id">{finding.id}</span><span className="truncate text-xs text-foreground">{finding.title}</span><SeverityBadge severity={finding.severity} /></div>)}</div>
          <p className="dialog-footer-note">This is a local demonstration summary. No report file is downloaded or fetched.</p>
        </>}
      </DialogContent>
    </Dialog>
  </div>;
}

function LiveScannersPage() {
  const { scopeVersion } = useAuth();
  const reportsResource = useApiResource<ScanReport[]>("/reports/");
  const buildsResource = useApiResource<BackendBuild[]>("/builds");
  const [scanner, setScanner] = useState("gitleaks");
  const [buildId, setBuildId] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadedReportId, setUploadedReportId] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<NormalizeReportResult | null>(null);
  const reports = reportsResource.data ?? [];
  const scanners = [...new Set(reports.map((report) => report.scanner))].sort();
  useEffect(() => {
    setUploadedReportId(null);
    setUploadResult(null);
    setUploadError(null);
  }, [scopeVersion]);
  if (reportsResource.loading && !reportsResource.data) return <div className="page-stack"><ApiLoadingState label="Loading scanner reports…" /></div>;
  if (reportsResource.error && !reportsResource.data) return <div className="page-stack"><ApiErrorState message={reportsResource.error} onRetry={reportsResource.refetch} /></div>;

  async function normalizeUploadedReport(reportId: string) {
    setUploading(true);
    setUploadError(null);
    try {
      const result = await fetchApi<NormalizeReportResult>(`/reports/${encodeURIComponent(reportId)}/normalize`, { method: "POST" });
      setUploadResult(result);
      setUploadedReportId(null);
      reportsResource.refetch();
    } catch (cause) {
      setUploadError(cause instanceof Error ? cause.message : "Report normalization failed");
      setUploadedReportId(reportId);
    } finally {
      setUploading(false);
    }
  }

  async function uploadAndNormalize(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedFile) {
      setUploadError("Choose a scanner JSON report.");
      return;
    }
    if (!selectedFile.name.toLowerCase().endsWith(".json")) {
      setUploadError("Report file must use the .json extension.");
      return;
    }
    if (selectedFile.size > 20 * 1024 * 1024) {
      setUploadError("Report file must be 20 MB or smaller.");
      return;
    }
    setUploading(true);
    setUploadError(null);
    setUploadResult(null);
    try {
      const query = buildId ? `?build_id=${encodeURIComponent(buildId)}` : "";
      const formData = new FormData();
      formData.append("file", selectedFile);
      const report = await fetchApi<ScanReport>(`/reports/upload/${scanner}${query}`, {
        method: "POST",
        body: formData,
      });
      setSelectedFile(null);
      reportsResource.refetch();
      await normalizeUploadedReport(report.id);
    } catch (cause) {
      setUploadError(cause instanceof Error ? cause.message : "Report upload failed");
      setUploading(false);
    }
  }

  return <div className="page-stack">
    {reportsResource.error && <ApiErrorState message={reportsResource.error} onRetry={reportsResource.refetch} />}
    {buildsResource.error && <ApiErrorState message={buildsResource.error} onRetry={buildsResource.refetch} />}
    <div className="callout-banner"><span className="callout-icon"><Radar className="size-4" /></span><div><strong>Live uploaded reports</strong><p>Scanner activity below is derived from report records returned by FastAPI.</p></div><span className="api-status-pill api-status-configured"><span />LIVE API</span></div>
    <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Upload and process a scanner report</CardTitle><p className="panel-subtitle">Raw JSON is retained by the backend, then normalized into application-scoped findings or SBOM components.</p></CardHeader>
      <CardContent>
        {uploadError && <p className="mb-3 text-sm text-destructive" role="alert">{uploadError}</p>}
        {uploadResult && <p className="mb-3 text-sm text-emerald-500" role="status">
          Processed {uploadResult.scanner}: {uploadResult.created_findings} findings created, {uploadResult.updated_findings} updated, {uploadResult.sbom_components} SBOM components.
        </p>}
        <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void uploadAndNormalize(event)}>
          <label className="min-w-36 space-y-1.5 text-xs"><span className="block">Scanner</span><select className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm" value={scanner} onChange={(event) => setScanner(event.target.value)}>{["gitleaks", "semgrep", "trivy", "checkov", "zap", "syft"].map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
          <label className="min-w-48 space-y-1.5 text-xs"><span className="block">Associate with build (optional)</span><select className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm" value={buildId} onChange={(event) => setBuildId(event.target.value)}><option value="">No build association</option>{(buildsResource.data ?? []).map((build) => <option key={build.id} value={build.id}>{build.build_number}</option>)}</select></label>
          <label className="min-w-56 flex-1 space-y-1.5 text-xs"><span className="block">JSON report (max 20 MB)</span><Input type="file" accept=".json,application/json" onChange={(event) => setSelectedFile(event.target.files?.[0] ?? null)} /></label>
          <Button type="submit" disabled={uploading || !selectedFile}>{uploading ? "Processing…" : "Upload and normalize"}</Button>
        </form>
        {uploadedReportId && <Button className="mt-3" variant="outline" disabled={uploading} onClick={() => void normalizeUploadedReport(uploadedReportId)}>Retry normalization</Button>}
      </CardContent>
    </Card>
    {!reports.length ? <ApiEmptyState title="No scanner reports available" detail="Upload Gitleaks, Semgrep, Trivy, Checkov, ZAP, or Syft JSON reports to the backend." /> :
      <section className="scanner-card-grid">{scanners.map((scanner, index) => {
        const scannerReports = reports.filter((report) => report.scanner === scanner);
        const latest = scannerReports[0];
        return <Card className="panel-card scanner-card" key={scanner}>
          <CardContent className="p-5">
            <div className="scanner-card-top"><span className={cn("scanner-avatar scanner-avatar-large", `scanner-color-${(index % 6) + 1}`)}><ScannerGlyph id={scanner} /></span><span className="scanner-state"><span />{scannerReports.length} reports</span></div>
            <h2 className="mt-4 text-base font-semibold text-foreground">{scanner}</h2><p className="mt-1 text-xs text-muted-foreground">{latest?.report_type ?? "Unknown report type"}</p>
            <div className="scanner-card-stats"><div><strong>{scannerReports.length}</strong><span>Uploaded reports</span></div><div><strong>{scannerReports.filter((item) => item.report_type === "security").length}</strong><span>Security</span></div><div><strong>{scannerReports.filter((item) => item.report_type === "sbom").length}</strong><span>SBOM</span></div></div>
            <div className="scanner-card-meta"><span><Clock3 className="size-3.5" />{latest ? new Date(latest.uploaded_at).toLocaleString() : "—"}</span><span><FileCode2 className="size-3.5" />{latest?.filename ?? "—"}</span></div>
          </CardContent>
        </Card>;
      })}</section>}
    {reports.length > 0 && <Card className="panel-card"><CardHeader><CardTitle className="panel-title">Uploaded scanner reports</CardTitle><p className="panel-subtitle">Report metadata from GET /reports/</p></CardHeader><CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Scanner</th><th>File</th><th>Type</th><th>Uploaded</th><th>Report ID</th></tr></thead><tbody>{reports.map((report) => <tr key={report.id}><td>{report.scanner}</td><td>{report.filename}</td><td>{report.report_type}</td><td>{new Date(report.uploaded_at).toLocaleString()}</td><td className="font-mono text-[10px]">{report.id}</td></tr>)}</tbody></table></div></CardContent></Card>}
  </div>;
}

function RiskPage() {
  if (API_BASE_URL) return <LiveRiskPage />;
  const completeFindings = openFindings.filter((finding) => riskOf(finding) !== null);
  const incompleteCount = openFindings.length - completeFindings.length;
  const scatterBySeverity = severityOrder.map((severity) => ({
    severity,
    color: severityColors[severity],
    data: completeFindings.filter((finding) => finding.severity === severity && finding.cvss !== null && finding.epss !== null)
      .map((finding) => ({ name: finding.id, title: finding.title, cvss: finding.cvss ?? 0, epss: finding.epss ?? 0, score: riskOf(finding) ?? 0 })),
  }));
  const mostDangerous = [...openFindings].sort((a, b) => (riskOf(b) ?? -1) - (riskOf(a) ?? -1)).slice(0, 6);
  return <div className="page-stack">
    <div className="risk-rule-banner"><span className="risk-rule-icon"><Sparkles className="size-4" /></span><div><strong>Risk model</strong><p>Risk Score = CVSS × EPSS <span>·</span> CVSS 0–10 <span>·</span> EPSS 0–1</p></div><div className="risk-rule-bands">{severityOrder.map((band) => <span key={band}><i className={`severity-bg-${band.toLowerCase()}`} />{band}</span>)}</div></div>
    <section className="risk-analytics-grid">
      <Card className="panel-card chart-card risk-trend-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Finding trend</CardTitle><p className="panel-subtitle">Sample vulnerability counts across December</p></div><Badge variant="outline" className="subtle-outline-badge">8 checkpoints</Badge></CardHeader><CardContent className="chart-content"><ResponsiveContainer width="100%" height="100%"><AreaChart data={demoRiskTrend} margin={{ top: 10, right: 8, left: -18, bottom: 0 }}><defs>{severityOrder.map((band) => <linearGradient id={`fill-${band.toLowerCase()}`} key={band} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={severityColors[band]} stopOpacity={0.28} /><stop offset="100%" stopColor={severityColors[band]} stopOpacity={0.01} /></linearGradient>)}</defs><CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="date" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip content={<TrendTooltip />} />{severityOrder.map((band) => <Area key={band} type="monotone" dataKey={band.toLowerCase()} name={band} stackId="1" stroke={severityColors[band]} fill={`url(#fill-${band.toLowerCase()})`} strokeWidth={2} />)}</AreaChart></ResponsiveContainer></CardContent></Card>
      <Card className="panel-card chart-card"><CardHeader><CardTitle className="panel-title">CVSS vs EPSS</CardTitle><p className="panel-subtitle">Only findings with complete enrichment</p></CardHeader><CardContent className="chart-content scatter-chart-content"><ResponsiveContainer width="100%" height="100%"><ScatterChart margin={{ top: 12, right: 10, left: -16, bottom: 0 }}><CartesianGrid stroke="var(--chart-grid)" /><XAxis type="number" dataKey="cvss" name="CVSS" domain={[0, 10]} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis type="number" dataKey="epss" name="EPSS" domain={[0, 1]} tickFormatter={(value: number) => `${Math.round(value * 100)}%`} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip cursor={{ strokeDasharray: "4 4" }} content={<ScatterTooltip />} />{scatterBySeverity.map((group) => <Scatter key={group.severity} name={group.severity} data={group.data} fill={group.color} />)}</ScatterChart></ResponsiveContainer><div className="scatter-axis-x">CVSS score</div></CardContent></Card>
    </section>
    <section className="risk-analytics-grid risk-analytics-bottom">
      <Card className="panel-card chart-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Risk score by build</CardTitle><p className="panel-subtitle">Latest sample pipeline builds · score out of 10</p></div><Link to="/builds" className="text-link">Compare builds <ArrowRight className="size-3.5" /></Link></CardHeader><CardContent className="chart-content bar-chart-content"><ResponsiveContainer width="100%" height="100%"><BarChart data={[...demoBuilds].reverse()} margin={{ top: 12, right: 12, left: -16, bottom: 0 }}><CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="id" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis domain={[0, 10]} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip content={<BuildRiskTooltip />} /><Bar dataKey="riskScore" name="Risk score" radius={[4, 4, 0, 0]}>{[...demoBuilds].reverse().map((build) => <Cell key={build.id} fill={build.riskScore >= 7.5 ? "var(--severity-critical)" : build.riskScore >= 5 ? "var(--severity-high)" : "var(--primary)"} />)}</Bar></BarChart></ResponsiveContainer></CardContent></Card>
      <Card className="panel-card dangerous-findings-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Highest risk findings</CardTitle><p className="panel-subtitle">Sorted by calculated risk score</p></div><span className="incomplete-count">{incompleteCount} incomplete</span></CardHeader><CardContent className="dangerous-list">{mostDangerous.map((finding, index) => <div className="dangerous-item" key={finding.id}><span className="dangerous-rank">{String(index + 1).padStart(2, "0")}</span><span className={cn("dangerous-bar", `severity-bg-${riskSeverity(finding).toLowerCase()}`)} /><div className="min-w-0 flex-1"><p className="truncate text-xs font-medium text-foreground">{finding.title}</p><p className="mt-1 text-[10px] text-muted-foreground">{finding.id} · {finding.cve}</p></div><div className="text-right"><span className="font-mono text-xs font-semibold text-foreground">{formatRisk(riskOf(finding))}</span><p className="mt-1"><SeverityBadge severity={riskSeverity(finding)} /></p></div></div>)}</CardContent></Card>
    </section>
    {incompleteCount > 0 && <div className="inline-note"><AlertTriangle className="size-4 text-severity-medium" /><span>{incompleteCount} finding has missing CVSS / EPSS enrichment. Its score remains incomplete; the available scanner severity is still shown.</span></div>}
  </div>;
}

function TrendTooltip({ active, payload, label }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return <div className="chart-tooltip chart-tooltip-column"><span className="chart-tooltip-label">{label}</span>{payload.map((item) => <span key={item.name} className="chart-tooltip-row"><i className="chart-tooltip-dot" style={{ backgroundColor: item.color }} />{item.name}<strong>{item.value}</strong></span>)}</div>;
}

function LiveRiskPage() {
  const summary = useApiResource<RiskSummary>("/risk/summary");
  const classification = useApiResource<ClassificationSummary>("/risk/classification/summary");
  const findings = useApiResource<BackendFinding[]>("/risk/findings?skip=0&limit=1000");
  const [riskActionBusy, setRiskActionBusy] = useState(false);
  const [riskActionMessage, setRiskActionMessage] = useState<string | null>(null);
  const [riskActionError, setRiskActionError] = useState<string | null>(null);
  const records = findings.data ?? [];
  const incomplete = records.filter((finding) => finding.cvss_score == null || finding.epss_probability == null);
  const scored = records.filter((finding) => finding.risk_score != null);
  const cvssRecords = records.filter((finding) => finding.cvss_score != null);
  const epssRecords = records.filter((finding) => finding.epss_probability != null);
  const riskCategoryDistribution = classification.data ? [
    { name: "Critical", value: classification.data.critical },
    { name: "High", value: classification.data.high },
    { name: "Medium", value: classification.data.medium },
    { name: "Low", value: classification.data.low },
  ].filter((item) => item.value > 0) : [];
  const cvssDistribution = [
    { name: "0-3.9", count: cvssRecords.filter((finding) => finding.cvss_score! < 4).length },
    { name: "4-6.9", count: cvssRecords.filter((finding) => finding.cvss_score! >= 4 && finding.cvss_score! < 7).length },
    { name: "7-8.9", count: cvssRecords.filter((finding) => finding.cvss_score! >= 7 && finding.cvss_score! < 9).length },
    { name: "9-10", count: cvssRecords.filter((finding) => finding.cvss_score! >= 9).length },
  ];
  const epssDistribution = [
    { name: "0-1%", count: epssRecords.filter((finding) => finding.epss_probability! < 0.01).length },
    { name: "1-10%", count: epssRecords.filter((finding) => finding.epss_probability! >= 0.01 && finding.epss_probability! < 0.1).length },
    { name: "10-50%", count: epssRecords.filter((finding) => finding.epss_probability! >= 0.1 && finding.epss_probability! < 0.5).length },
    { name: "50-100%", count: epssRecords.filter((finding) => finding.epss_probability! >= 0.5).length },
  ];
  const riskScoreDistribution = [
    { name: "0-24.99", count: scored.filter((finding) => finding.risk_score! < 25).length },
    { name: "25-49.99", count: scored.filter((finding) => finding.risk_score! >= 25 && finding.risk_score! < 50).length },
    { name: "50-74.99", count: scored.filter((finding) => finding.risk_score! >= 50 && finding.risk_score! < 75).length },
    { name: "75-100", count: scored.filter((finding) => finding.risk_score! >= 75).length },
  ];
  const topRisk = [...records]
    .filter((finding) => finding.risk_score !== null)
    .sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1))
    .slice(0, 6);
  const resources = [summary, classification, findings];
  async function runRiskAction(
    endpoint: string,
    label: string,
  ) {
    setRiskActionBusy(true);
    setRiskActionError(null);
    setRiskActionMessage(null);
    try {
      const result = await postApi<{
        processed: number;
        enriched?: number;
        complete?: number;
        incomplete?: number;
        recalculated?: number;
        requested?: number;
      }, { finding_ids?: string[]; refresh?: boolean }>(endpoint, {});
      setRiskActionMessage(
        `${label}: processed ${result.processed}; enriched ${result.enriched ?? result.recalculated ?? 0}; incomplete ${result.incomplete ?? "—"}.`,
      );
      summary.refetch();
      classification.refetch();
      findings.refetch();
    } catch (cause) {
      setRiskActionError(cause instanceof Error ? cause.message : `${label} failed`);
    } finally {
      setRiskActionBusy(false);
    }
  }

  if (resources.some((resource) => resource.loading) && !summary.data) {
    return <div className="page-stack"><ApiLoadingState label="Loading risk analysis from FastAPI…" /></div>;
  }

  return <div className="page-stack">
    {resources.filter((resource) => resource.error).map((resource, index) => <ApiErrorState key={index} message={resource.error ?? "Request failed"} onRetry={resource.refetch} />)}
    {summary.data && classification.data && <div className="risk-rule-banner">
      <span className="risk-rule-icon"><Sparkles className="size-4" /></span>
      <div><strong>Backend risk model</strong><p>{summary.data.formula} · formula {summary.data.formula_version}</p></div>
      <div className="risk-rule-bands"><span>{summary.data.cvss_enriched}/{summary.data.total_findings} CVSS</span><span>{summary.data.epss_enriched}/{summary.data.total_findings} EPSS</span><span>{classification.data.incomplete} incomplete</span></div>
    </div>}
    <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Risk processing</CardTitle><p className="panel-subtitle">Enrichment is optional and requires EXTERNAL_ENRICHMENT_ENABLED=true on the backend. No scores are substituted when external services are disabled.</p></CardHeader>
      <CardContent>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={riskActionBusy} onClick={() => void runRiskAction("/risk/enrich/cvss", "CVSS enrichment")}>Enrich CVSS</Button>
          <Button variant="outline" disabled={riskActionBusy} onClick={() => void runRiskAction("/risk/enrich/epss", "EPSS enrichment")}>Enrich EPSS</Button>
          <Button disabled={riskActionBusy} onClick={() => void runRiskAction("/risk/calculate", "Risk calculation")}>Calculate risk</Button>
          <Button variant="outline" disabled={riskActionBusy} onClick={() => void runRiskAction("/risk/classify", "Risk classification")}>Classify findings</Button>
        </div>
        {riskActionMessage && <p className="mt-3 text-sm text-emerald-500" role="status">{riskActionMessage}</p>}
        {riskActionError && <p className="mt-3 text-sm text-destructive" role="alert">{riskActionError}</p>}
      </CardContent>
    </Card>
    {classification.data && <section className="metric-grid" aria-label="Live risk classification">
      <MetricCard label="Critical" value={classification.data.critical} note="Risk category" icon={ShieldAlert} tone="red" />
      <MetricCard label="High" value={classification.data.high} note="Risk category" icon={AlertTriangle} tone="orange" />
      <MetricCard label="Medium" value={classification.data.medium} note="Risk category" icon={Gauge} tone="violet" />
      <MetricCard label="Low" value={classification.data.low} note="Risk category" icon={ShieldCheck} tone="green" />
      <MetricCard label="Incomplete" value={classification.data.incomplete} note="CVSS or EPSS missing" icon={CircleHelp} tone="cyan" />
      <MetricCard label="Unscored" value={classification.data.unscored} note="Enrichment present; no score" icon={Activity} tone="blue" />
    </section>}
    <section className="risk-analytics-grid">
      <Card className="panel-card chart-card">
        <CardHeader><CardTitle className="panel-title">Risk distribution</CardTitle><p className="panel-subtitle">Only backend-classified and enriched records are counted</p></CardHeader>
        <CardContent className="chart-content">
          {scored.length && riskCategoryDistribution.length ? <div className="donut-chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart><Pie data={riskCategoryDistribution} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="92%" paddingAngle={3} stroke="none">
                {riskCategoryDistribution.map((item) => <Cell key={item.name} fill={severityColors[item.name as Severity]} />)}
              </Pie><Tooltip content={<RiskTooltip />} /></PieChart>
            </ResponsiveContainer>
            <div className="donut-center"><span>{scored.length}</span><small>scored</small></div>
          </div> : <ApiEmptyState title="No classified risk scores yet" detail="The backend has no findings with calculated risk and a risk category. No chart is drawn for incomplete or unscored data." />}
        </CardContent>
      </Card>
      <Card className="panel-card chart-card">
        <CardHeader><CardTitle className="panel-title">Highest-risk findings</CardTitle><p className="panel-subtitle">Risk scores returned by the backend</p></CardHeader>
        <CardContent className="dangerous-list">
          {topRisk.length ? topRisk.map((finding, index) => <div className="dangerous-item" key={finding.id}>
            <span className="dangerous-rank">{String(index + 1).padStart(2, "0")}</span>
            <span className={cn("dangerous-bar", `severity-bg-${(finding.risk_category ?? "low").toLowerCase()}`)} />
            <div className="min-w-0 flex-1"><p className="truncate text-xs font-medium text-foreground">{finding.title}</p><p className="mt-1 text-[10px] text-muted-foreground">{finding.scanner} · {finding.rule_id ?? "No CVE/rule ID"}</p></div>
            <strong className="font-mono text-xs">{finding.risk_score?.toFixed(2)}</strong>
          </div>) : <ApiEmptyState title="No scored findings" detail="The backend has no findings with a calculated risk score." />}
        </CardContent>
      </Card>
    </section>
    <section className="risk-analytics-grid">
      <Card className="panel-card chart-card">
        <CardHeader><CardTitle className="panel-title">CVSS score distribution</CardTitle><p className="panel-subtitle">Only CVSS values returned by the backend</p></CardHeader>
        <CardContent className="chart-content">{cvssRecords.length ? <ResponsiveContainer width="100%" height="100%">
          <BarChart data={cvssDistribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip /><Bar dataKey="count" name="Findings" fill="var(--primary)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer> : <ApiEmptyState title="No CVSS scores available" detail="The backend has not returned CVSS scores to chart." />}</CardContent>
      </Card>
      <Card className="panel-card chart-card">
        <CardHeader><CardTitle className="panel-title">EPSS probability distribution</CardTitle><p className="panel-subtitle">Probability bands use the actual 0-1 EPSS values</p></CardHeader>
        <CardContent className="chart-content">{epssRecords.length ? <ResponsiveContainer width="100%" height="100%">
          <BarChart data={epssDistribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip /><Bar dataKey="count" name="Findings" fill="var(--severity-high)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer> : <ApiEmptyState title="No EPSS probabilities available" detail="The backend has not returned EPSS probabilities to chart." />}</CardContent>
      </Card>
      <Card className="panel-card chart-card">
        <CardHeader><CardTitle className="panel-title">Risk score distribution</CardTitle><p className="panel-subtitle">Calculated risk scores from 0 to 100</p></CardHeader>
        <CardContent className="chart-content">{scored.length ? <ResponsiveContainer width="100%" height="100%">
          <BarChart data={riskScoreDistribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip /><Bar dataKey="count" name="Findings" fill="var(--severity-critical)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer> : <ApiEmptyState title="No risk scores available" detail="Risk scores remain unavailable until CVSS and EPSS enrichment is complete." />}</CardContent>
      </Card>
    </section>
    {incomplete.length > 0 && <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Incomplete enrichment</CardTitle><p className="panel-subtitle">{incomplete.length} of {records.length} loaded findings lack CVSS or EPSS values</p></CardHeader>
      <CardContent className="dangerous-list">{incomplete.slice(0, 8).map((finding) => <div className="dangerous-item" key={finding.id}>
        <span className="dangerous-rank"><CircleHelp className="size-4" /></span><span className="min-w-0 flex-1 truncate text-xs text-foreground">{finding.title}</span>
        <span className="text-[10px] text-muted-foreground">CVSS {finding.cvss_score == null ? "Incomplete" : finding.cvss_score.toFixed(1)} · EPSS {finding.epss_probability == null ? "Incomplete" : `${(finding.epss_probability * 100).toFixed(2)}%`}</span>
      </div>)}</CardContent>
    </Card>}
  </div>;
}

function ScatterTooltip({ active, payload }: { active?: boolean; payload?: { payload?: { title?: string; cvss?: number; epss?: number; score?: number } }[] }) {
  const item = payload?.[0]?.payload;
  if (!active || !item) return null;
  return <div className="chart-tooltip chart-tooltip-column"><strong className="max-w-48 truncate">{item.title}</strong><span>CVSS {item.cvss?.toFixed(1)} · EPSS {item.epss === undefined ? "—" : `${(item.epss * 100).toFixed(0)}%`}</span><span>Risk score <b>{item.score?.toFixed(2)}</b></span></div>;
}

function BuildRiskTooltip({ active, payload }: { active?: boolean; payload?: { payload?: BuildRecord }[] }) {
  const build = payload?.[0]?.payload;
  if (!active || !build) return null;
  return <div className="chart-tooltip chart-tooltip-column"><strong>{build.id} · {build.branch}</strong><span>Risk score <b>{build.riskScore.toFixed(2)}</b></span><span>{build.findings} findings · {build.decision}</span></div>;
}

function BuildHistoryPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  if (API_BASE_URL) return <LiveBuildHistoryPage />;
  const builds = demoBuilds;
  const baseId = searchState?.base ?? builds[1]?.id ?? builds[0]?.id ?? "";
  const targetId = searchState?.target ?? builds[0]?.id ?? "";
  const base = builds.find((build) => build.id === baseId) ?? builds[1] ?? builds[0];
  const target = builds.find((build) => build.id === targetId) ?? builds[0];
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const comparison = base && target ? {
    findings: target.findings - base.findings,
    newFindings: target.newFindings - base.newFindings,
    resolved: target.resolvedFindings - base.resolvedFindings,
    risk: Number((target.riskScore - base.riskScore).toFixed(2)),
  } : null;

  return <div className="page-stack">
    <div className="build-history-summary"><div><span className="summary-icon"><GitBranch className="size-4" /></span><div><p className="text-sm font-semibold text-foreground">{builds.length} sample builds</p><p className="mt-0.5 text-xs text-muted-foreground">Ordered newest first · build records are illustrative</p></div></div><Button variant="outline" size="sm" onClick={() => update({ base: builds[1]?.id, target: builds[0]?.id })}><GitCompareArrows className="size-3.5" />Reset comparison</Button></div>
    <Card className="panel-card compare-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Build comparison</CardTitle><p className="panel-subtitle">Choose two sample builds to compare their recorded posture</p></div><span className="compare-icon"><GitCompareArrows className="size-4" /></span></CardHeader><CardContent>
      <div className="compare-select-row"><div><label className="filter-label" htmlFor="compare-base">BASELINE BUILD</label><Select value={base?.id ?? ""} onValueChange={(value) => update({ base: value })}><SelectTrigger id="compare-base" aria-label="Baseline build"><SelectValue /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.id} · {build.branch}</SelectItem>)}</SelectContent></Select></div><ArrowRight className="compare-arrow" /><div><label className="filter-label" htmlFor="compare-target">TARGET BUILD</label><Select value={target?.id ?? ""} onValueChange={(value) => update({ target: value })}><SelectTrigger id="compare-target" aria-label="Target build"><SelectValue /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.id} · {build.branch}</SelectItem>)}</SelectContent></Select></div></div>
      {base && target && comparison && <div className="comparison-results"><ComparisonMetric label="Total findings" value={comparison.findings} suffix="vs baseline" /><ComparisonMetric label="New findings" value={comparison.newFindings} suffix="change" /><ComparisonMetric label="Resolved findings" value={comparison.resolved} suffix="change" /><ComparisonMetric label="Risk score" value={comparison.risk} suffix="points" /></div>}
      {base && target && <div className="compare-build-meta"><span><GitBranch className="size-3.5" />{base.branch} <span className="font-mono">{base.commit}</span></span><ArrowRight className="size-3.5 text-muted-foreground" /><span><GitBranch className="size-3.5" />{target.branch} <span className="font-mono">{target.commit}</span></span><span className="ml-auto text-[10px] text-muted-foreground">{target.date}</span></div>}
    </CardContent></Card>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Build timeline</CardTitle><p className="panel-subtitle">Decision and risk history from sample runs</p></div><DemoDataBadge subtle /></CardHeader><CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Build</th><th>Branch / commit</th><th>Date</th><th>Findings</th><th>New</th><th>Resolved</th><th>Risk increased</th><th>Risk score</th><th>Decision</th><th>Status</th></tr></thead><tbody>{builds.map((build) => <tr key={build.id}><td className="font-mono text-xs font-semibold text-primary">{build.id}</td><td><span className="block text-xs text-foreground">{build.branch}</span><span className="mt-1 block font-mono text-[10px] text-muted-foreground">{build.commit}</span></td><td className="whitespace-nowrap text-[11px] text-muted-foreground">{build.date}</td><td>{build.findings}</td><td><span className="delta-pill delta-up">+{build.newFindings}</span></td><td><span className="delta-pill delta-down">−{build.resolvedFindings}</span></td><td>{build.riskIncreased}</td><td className="font-mono text-xs font-semibold">{build.riskScore.toFixed(2)}</td><td><DecisionBadge decision={build.decision} /></td><td><PipelineStatus status={build.status} /></td></tr>)}</tbody></table></div></CardContent></Card>
  </div>;
}

function LiveBuildHistoryPage() {
  const { scopeVersion } = useAuth();
  const buildsResource = useApiResource<BackendBuild[]>("/builds");
  const reportsResource = useApiResource<ScanReport[]>("/reports/");
  const [baselineId, setBaselineId] = useState("");
  const [currentId, setCurrentId] = useState("");
  const [selectedBuildId, setSelectedBuildId] = useState<string | null>(null);
  const [comparison, setComparison] = useState<RegressionComparison | null>(null);
  const [comparisonRevision, setComparisonRevision] = useState(0);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const builds = buildsResource.data ?? [];
  const baseline = builds.some((build) => build.id === baselineId) ? baselineId : builds[1]?.id || "";
  const current = builds.some((build) => build.id === currentId) ? currentId : builds[0]?.id || "";
  useEffect(() => {
    if (builds.length && !builds.some((build) => build.id === currentId)) setCurrentId(builds[0]?.id ?? "");
    if (builds.length > 1 && !builds.some((build) => build.id === baselineId)) setBaselineId(builds[1]?.id ?? "");
  }, [builds, currentId, baselineId]);
  useEffect(() => {
    setBaselineId("");
    setCurrentId("");
    setSelectedBuildId(null);
    setComparison(null);
    setCompareError(null);
  }, [scopeVersion]);

  async function runComparison() {
    if (!current || !baseline || current === baseline) return;
    setComparing(true);
    setCompareError(null);
    try {
      const result = await postApi<RegressionComparison, Record<string, never>>(
        `/builds/${encodeURIComponent(current)}/compare/${encodeURIComponent(baseline)}`,
        {},
      );
      setComparison(result);
      setComparisonRevision((revision) => revision + 1);
    } catch (error) {
      setCompareError(error instanceof Error ? error.message : "Build comparison failed");
    } finally {
      setComparing(false);
    }
  }

  if ((buildsResource.loading || reportsResource.loading) && !buildsResource.data) return <div className="page-stack"><ApiLoadingState label="Loading build history…" /></div>;
  if (buildsResource.error && !buildsResource.data) return <div className="page-stack"><ApiErrorState message={buildsResource.error} onRetry={buildsResource.refetch} /></div>;
  if (!builds.length) return <div className="page-stack">
    <BuildRegistrationCard onCreated={buildsResource.refetch} />
    <ApiEmptyState title="No builds available" detail="Register a build and associate uploaded reports with it to enable comparisons." />
  </div>;

  return <div className="page-stack">
    {buildsResource.error && <ApiErrorState message={buildsResource.error} onRetry={buildsResource.refetch} />}
    {reportsResource.error && <ApiErrorState message={reportsResource.error} onRetry={reportsResource.refetch} />}
    <BuildRegistrationCard onCreated={buildsResource.refetch} />
    <Card className="panel-card compare-card">
      <CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Live build comparison</CardTitle><p className="panel-subtitle">Compare findings linked to two registered builds</p></div><span className="compare-icon"><GitCompareArrows className="size-4" /></span></CardHeader>
      <CardContent>
        <div className="compare-select-row">
          <div><label className="filter-label" htmlFor="live-baseline">BASELINE BUILD</label><Select value={baseline} onValueChange={setBaselineId}><SelectTrigger id="live-baseline" aria-label="Baseline build"><SelectValue placeholder="Choose baseline" /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.build_number} · {build.branch ?? "No branch"}</SelectItem>)}</SelectContent></Select></div>
          <ArrowRight className="compare-arrow" />
          <div><label className="filter-label" htmlFor="live-current">CURRENT BUILD</label><Select value={current} onValueChange={setCurrentId}><SelectTrigger id="live-current" aria-label="Current build"><SelectValue placeholder="Choose current build" /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.build_number} · {build.branch ?? "No branch"}</SelectItem>)}</SelectContent></Select></div>
        </div>
        <Button className="mt-4" disabled={comparing || !current || !baseline || current === baseline} onClick={() => void runComparison()}>
          <GitCompareArrows className="size-3.5" />{comparing ? "Comparing…" : "Compare builds"}
        </Button>
        {compareError && <ApiErrorState message={compareError} onRetry={() => void runComparison()} />}
        {comparison && <div className="mt-5">
          <div className="comparison-results">
            <ComparisonMetric label="New findings" value={comparison.new_count} suffix="new" />
            <ComparisonMetric label="Resolved findings" value={comparison.resolved_count} suffix="resolved" />
            <ComparisonMetric label="Unchanged findings" value={comparison.unchanged_count} suffix="unchanged" />
            <ComparisonMetric label="Severity increased" value={comparison.severity_increased_count} suffix="increased" />
            <ComparisonMetric label="Severity decreased" value={comparison.severity_decreased_count} suffix="decreased" />
            <ComparisonMetric label="Risk increased" value={comparison.risk_increased_count} suffix="increased" />
            <ComparisonMetric label="Risk decreased" value={comparison.risk_decreased_count} suffix="decreased" />
          </div>
          {comparison.identity_limitations && <p className="mt-4 text-xs text-muted-foreground">{comparison.identity_limitations}</p>}
          {comparison.records?.length ? <div className="table-scroll mt-4"><table className="data-table"><thead><tr><th>Change</th><th>Finding</th><th>Scanner</th><th>Severity</th><th>Risk</th></tr></thead><tbody>{comparison.records.map((record) => <tr key={record.id}>
            <td>{record.change_type}</td><td>{record.title ?? record.finding_identity}</td><td>{record.scanner}</td>
            <td>{record.baseline_severity ?? "—"} → {record.current_severity ?? "—"}</td>
            <td>{record.baseline_risk_score === null ? "N/A" : record.baseline_risk_score} → {record.current_risk_score === null ? "N/A" : record.current_risk_score}</td>
          </tr>)}</tbody></table></div> : <ApiEmptyState title="No finding changes" detail="The backend comparison returned no detailed change records." />}
        </div>}
      </CardContent>
    </Card>
    <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Registered builds</CardTitle><p className="panel-subtitle">Live records and persisted finding/report associations</p></CardHeader>
      <CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Build</th><th>Branch</th><th>Commit</th><th>Repository</th><th>Status</th><th>Findings</th><th>Reports</th><th>Average risk</th><th>Maximum risk</th><th>Created</th><th>Details</th></tr></thead><tbody>{builds.map((build) => <tr key={build.id}>
        <td>{build.build_number}</td><td>{build.branch ?? "—"}</td><td className="font-mono">{build.commit_sha ?? "—"}</td><td>{build.repository ?? "—"}</td><td>{build.status}</td>
        <td>{build.finding_count}</td><td>{build.report_count}</td><td>{build.average_risk_score == null ? "N/A" : build.average_risk_score.toFixed(2)}</td><td>{build.maximum_risk_score == null ? "N/A" : build.maximum_risk_score.toFixed(2)}</td>
        <td>{formatTimestamp(build.created_at)}</td><td><Button size="sm" variant="outline" onClick={() => setSelectedBuildId(build.id)}>View details</Button></td>
      </tr>)}</tbody></table></div></CardContent>
    </Card>
    <BuildComparisonHistory buildId={current} refreshKey={comparisonRevision} />
    {selectedBuildId && <BuildDetailDialog
      buildId={selectedBuildId}
      reports={reportsResource.data ?? []}
      onClose={() => setSelectedBuildId(null)}
    />}
  </div>;
}

function BuildRegistrationCard({ onCreated }: { onCreated: () => void }) {
  const [buildNumber, setBuildNumber] = useState("");
  const [branch, setBranch] = useState("");
  const [commitSha, setCommitSha] = useState("");
  const [repository, setRepository] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setCreated(null);
    try {
      const build = await postApi<BackendBuild, {
        build_number: string;
        branch?: string;
        commit_sha?: string;
        repository?: string;
      }>("/builds", {
        build_number: buildNumber.trim(),
        ...(branch.trim() ? { branch: branch.trim() } : {}),
        ...(commitSha.trim() ? { commit_sha: commitSha.trim() } : {}),
        ...(repository.trim() ? { repository: repository.trim() } : {}),
      });
      setCreated(`Registered build ${build.build_number}.`);
      setBuildNumber("");
      onCreated();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Build registration failed");
    } finally {
      setBusy(false);
    }
  }

  return <Card className="panel-card">
    <CardHeader><CardTitle className="panel-title">Register a build</CardTitle><p className="panel-subtitle">Build numbers are unique within the selected application.</p></CardHeader>
    <CardContent>
      {error && <p className="mb-3 text-sm text-destructive" role="alert">{error}</p>}
      {created && <p className="mb-3 text-sm text-emerald-500" role="status">{created}</p>}
      <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void submit(event)}>
        <label className="min-w-36 flex-1 space-y-1.5 text-xs"><span className="block">Build number</span><Input required maxLength={100} value={buildNumber} onChange={(event) => setBuildNumber(event.target.value)} /></label>
        <label className="min-w-36 flex-1 space-y-1.5 text-xs"><span className="block">Branch (optional)</span><Input maxLength={255} value={branch} onChange={(event) => setBranch(event.target.value)} /></label>
        <label className="min-w-36 flex-1 space-y-1.5 text-xs"><span className="block">Commit SHA (optional)</span><Input maxLength={255} value={commitSha} onChange={(event) => setCommitSha(event.target.value)} /></label>
        <label className="min-w-36 flex-1 space-y-1.5 text-xs"><span className="block">Repository (optional)</span><Input maxLength={255} value={repository} onChange={(event) => setRepository(event.target.value)} /></label>
        <Button type="submit" disabled={busy}>{busy ? "Registering…" : "Register build"}</Button>
      </form>
    </CardContent>
  </Card>;
}

function BuildDetailDialog({ buildId, reports, onClose }: { buildId: string; reports: ScanReport[]; onClose: () => void }) {
  const resource = useApiResource<BackendBuild>(`/builds/${encodeURIComponent(buildId)}`);
  const build = resource.data;
  const associatedReports = reports.filter((report) => report.build_id === buildId);
  return <Dialog open onOpenChange={(open) => !open && onClose()}>
    <DialogContent className="detail-dialog">
      {resource.loading && !build && <ApiLoadingState label="Loading build details…" />}
      {resource.error && !build && <ApiErrorState message={resource.error} onRetry={resource.refetch} />}
      {build && <>
        <DialogHeader><DialogTitle className="detail-dialog-title">{build.build_number}</DialogTitle><DialogDescription>Build details returned by GET /builds/{build.id}</DialogDescription></DialogHeader>
        <div className="report-summary-grid">
          <div><span>Status</span><strong>{build.status}</strong></div>
          <div><span>Branch</span><strong>{build.branch ?? "N/A"}</strong></div>
          <div><span>Repository</span><strong>{build.repository ?? "N/A"}</strong></div>
          <div><span>Commit</span><strong className="break-all font-mono text-[10px]">{build.commit_sha ?? "N/A"}</strong></div>
          <div><span>Finding count</span><strong>{build.finding_count}</strong></div>
          <div><span>Average / maximum risk</span><strong>{build.average_risk_score == null ? "N/A" : build.average_risk_score.toFixed(2)} / {build.maximum_risk_score == null ? "N/A" : build.maximum_risk_score.toFixed(2)}</strong></div>
        </div>
        <div className="detail-section">
          <p className="detail-label">Associated scan reports</p>
          {reports.length === 0 ? <p className="text-xs text-muted-foreground">Report association data is unavailable.</p> :
            associatedReports.length ? associatedReports.map((report) => <p key={report.id} className="text-xs text-muted-foreground">{report.scanner} · {report.filename} · {formatTimestamp(report.uploaded_at)}</p>) :
              <p className="text-xs text-muted-foreground">No scan reports are associated with this build.</p>}
        </div>
      </>}
    </DialogContent>
  </Dialog>;
}

function BuildComparisonHistory({ buildId, refreshKey }: { buildId: string; refreshKey: number }) {
  const resource = useApiResource<RegressionHistory[]>(`/builds/${encodeURIComponent(buildId)}/regressions`);
  useEffect(() => {
    if (refreshKey > 0) resource.refetch();
  }, [refreshKey, resource.refetch]);
  const history = resource.data ?? [];
  return <Card className="panel-card">
    <CardHeader><CardTitle className="panel-title">Persisted comparison history</CardTitle><p className="panel-subtitle">Historical comparisons returned by the selected build's regression endpoint</p></CardHeader>
    <CardContent className="table-card-content">
      {resource.loading && !resource.data ? <ApiLoadingState label="Loading comparison history…" /> :
        resource.error && !resource.data ? <ApiErrorState message={resource.error} onRetry={resource.refetch} /> :
          history.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Baseline build</th><th>Created</th><th>New</th><th>Resolved</th><th>Unchanged</th><th>Severity ↑ / ↓</th><th>Risk ↑ / ↓</th></tr></thead><tbody>
            {history.map((item) => <tr key={item.id}><td className="font-mono text-xs">{item.baseline_build_id}</td><td>{formatTimestamp(item.created_at)}</td><td>{item.new_count}</td><td>{item.resolved_count}</td><td>{item.unchanged_count}</td><td>{item.severity_increased_count} / {item.severity_decreased_count}</td><td>{item.risk_increased_count} / {item.risk_decreased_count}</td></tr>)}
          </tbody></table></div> : <ApiEmptyState title="No comparison history" detail="The backend has not persisted a comparison for this build." />}
    </CardContent>
  </Card>;
}

function ComparisonMetric({ label, value, suffix }: { label: string; value: number; suffix: string }) {
  const positiveIsGood = label === "Resolved findings";
  const tone = value === 0 ? "neutral" : (value > 0) === positiveIsGood ? "good" : "bad";
  return <div className="comparison-metric"><span>{label}</span><strong className={`comparison-${tone}`}>{value > 0 && label !== "Risk score" ? "+" : ""}{value}{label === "Risk score" ? "" : ""}</strong><small>{suffix}</small></div>;
}

function RegressionPage() {
  if (API_BASE_URL) return <LiveBuildHistoryPage />;
  const categories: { title: string; key: Finding["regression"]; description: string; icon: LucideIcon; tone: string }[] = [
    { title: "New findings", key: "NEW", description: "First detected in a recent sample build", icon: ArrowUpRight, tone: "red" },
    { title: "Existing", key: "EXISTING", description: "Still present from an earlier scan", icon: Layers3, tone: "blue" },
    { title: "Resolved", key: "RESOLVED", description: "Marked fixed in the demo record", icon: CheckCircle2, tone: "green" },
    { title: "Risk increased", key: "RISK INCREASED", description: "Existing issue with an increased risk marker", icon: ArrowDownRight, tone: "orange" },
  ];
  return <div className="page-stack">
    <section className="regression-summary-grid">{categories.map((category) => {
      const Icon = category.icon;
      const count = demoFindings.filter((finding) => finding.regression === category.key).length;
      return <Card className="panel-card regression-summary-card" key={category.key}><CardContent className="p-4"><span className={`regression-icon regression-icon-${category.tone}`}><Icon className="size-4" /></span><p className="mt-4 text-[24px] font-semibold tracking-tight text-foreground">{count}</p><p className="mt-1 text-xs font-medium text-foreground">{category.title}</p><p className="mt-1 text-[10px] text-muted-foreground">{category.description}</p></CardContent></Card>;
    })}</section>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Finding changes</CardTitle><p className="panel-subtitle">Classification based on sample regression labels</p></div><span className="regression-window"><GitCompareArrows className="size-3.5" />#8418 → #8421</span></CardHeader><CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Finding</th><th>Change type</th><th>Severity</th><th>Risk score</th><th>Scanner</th><th>First seen</th><th>Current status</th></tr></thead><tbody>{demoFindings.map((finding) => <tr key={finding.id}><td><span className="table-id">{finding.id}</span><span className="table-title truncate">{finding.title}</span></td><td><RegressionBadge value={finding.regression} /></td><td><SeverityBadge severity={finding.severity} /></td><td><RiskValue finding={finding} /></td><td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td><td className="whitespace-nowrap text-[11px] text-muted-foreground">{finding.firstSeen}</td><td><FindingStatusBadge status={finding.status} /></td></tr>)}</tbody></table></div></CardContent></Card>
    <div className="inline-note"><CircleHelp className="size-4" /><span>Regression labels are demonstration data. They are not produced by a live baseline comparison.</span></div>
  </div>;
}

function SbomPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  return API_BASE_URL
    ? <LiveSbomPage searchState={searchState} onSearchStateChange={onSearchStateChange} />
    : <DemoSbomPage searchState={searchState} onSearchStateChange={onSearchStateChange} />;
}

function DemoSbomPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const q = searchState?.q ?? "";
  const dependency = searchState?.dependency ?? "all";
  const vulnerability = searchState?.vulnerability ?? "all";
  const ecosystem = searchState?.ecosystem ?? "all";
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const [selected, setSelected] = useState<SbomComponent | null>(null);
  const filtered = useMemo(() => demoSbom.filter((component) => {
    const query = q.trim().toLowerCase();
    const matchesQuery = !query || [component.name, component.version, component.id, component.license, component.path].some((item) => item.toLowerCase().includes(query));
    const matchesDependency = dependency === "all" || component.dependencyType.toLowerCase() === dependency;
    const matchesVulnerability = vulnerability === "all" || (vulnerability === "vulnerable" ? component.status === "Vulnerable" : vulnerability === "clean" ? component.status === "Clean" : component.status === "Needs review");
    return matchesQuery && matchesDependency && matchesVulnerability && (ecosystem === "all" || component.ecosystem.toLowerCase() === ecosystem);
  }), [dependency, ecosystem, q, vulnerability]);
  const direct = demoSbom.filter((component) => component.dependencyType === "Direct").length;
  const transitive = demoSbom.length - direct;
  const vulnerable = demoSbom.filter((component) => component.status === "Vulnerable").length;
  const ecosystems = [...new Set(demoSbom.map((component) => component.ecosystem))];
  return <div className="page-stack">
    <div className="sbom-metric-grid"><SbomMetric icon={Boxes} label="Components" value={demoSbom.length} note="Sample package inventory" /><SbomMetric icon={Package} label="Direct dependencies" value={direct} note={`${transitive} transitive`} /><SbomMetric icon={ShieldAlert} label="Vulnerable" value={vulnerable} note="Known CVE references" /><SbomMetric icon={CheckCircle2} label="Clean" value={demoSbom.length - vulnerable - 1} note="No sample CVE attached" /></div>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Software components</CardTitle><p className="panel-subtitle">Sample CycloneDX-style inventory from the planned Syft output</p></div><DemoDataBadge subtle /></CardHeader><CardContent className="filter-toolbar sbom-filter-toolbar">
      <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search SBOM components" placeholder="Search package, version, license..." value={q} onChange={(event) => update({ q: event.target.value })} /></label>
      <Select value={dependency} onValueChange={(value) => update({ dependency: value })}><SelectTrigger aria-label="Filter dependency type" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All dependency types</SelectItem><SelectItem value="direct">Direct</SelectItem><SelectItem value="transitive">Transitive</SelectItem></SelectContent></Select>
      <Select value={vulnerability} onValueChange={(value) => update({ vulnerability: value })}><SelectTrigger aria-label="Filter vulnerability status" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All vulnerability states</SelectItem><SelectItem value="vulnerable">Vulnerable</SelectItem><SelectItem value="clean">Clean</SelectItem><SelectItem value="review">Needs review</SelectItem></SelectContent></Select>
      <Select value={ecosystem} onValueChange={(value) => update({ ecosystem: value })}><SelectTrigger aria-label="Filter ecosystem" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All ecosystems</SelectItem>{ecosystems.map((item) => <SelectItem key={item} value={item.toLowerCase()}>{item}</SelectItem>)}</SelectContent></Select>
    </CardContent><CardContent className="table-card-content sbom-table-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Dependency</th><th>License</th><th>Associated CVEs</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{filtered.map((component) => <tr key={component.id}><td><button className="table-primary-link" onClick={() => setSelected(component)}><Package className="size-4 shrink-0 text-primary" /><span className="table-title truncate">{component.name}</span></button></td><td className="font-mono text-xs">{component.version}</td><td><span className="ecosystem-pill">{component.ecosystem}</span></td><td><span className="dependency-type">{component.dependencyType}</span></td><td className="text-xs text-muted-foreground">{component.license}</td><td className="font-mono text-[10px] text-muted-foreground">{component.vulnerabilities.length ? component.vulnerabilities.join(", ") : "—"}</td><td><SbomStatus status={component.status} /></td><td><Button size="icon-xs" variant="ghost" aria-label={`View ${component.name} details`} onClick={() => setSelected(component)}><ExternalLink /></Button></td></tr>)}</tbody></table>{filtered.length === 0 && <div className="p-8"><EmptyState title="No components match" detail="Adjust the inventory filters or search for a different package." /></div>}</div></CardContent></Card>
    <section className="sbom-comparison-grid"><Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Dependency changes</CardTitle><p className="panel-subtitle">Historical comparison</p></div><span className="compare-icon"><GitCompareArrows className="size-4" /></span></CardHeader><CardContent className="dependency-empty-state"><p>The archive includes one illustrative software inventory but no earlier SBOM snapshot to compare.</p></CardContent></Card><div className="sbom-source-card"><span className="sbom-source-icon"><Boxes className="size-5" /></span><div><strong>SBOM source: Syft</strong><p>Syft is the planned component inventory generator. This sample inventory is not fetched from a build.</p><Link to="/scanners">View scanner plan <ArrowRight className="size-3.5" /></Link></div></div></section>
    <Dialog open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}><DialogContent className="detail-dialog">{selected && <><DialogHeader><div className="dialog-eyebrow"><span className="ecosystem-pill">{selected.ecosystem}</span><SbomStatus status={selected.status} /></div><DialogTitle className="detail-dialog-title">{selected.name} <span className="font-mono text-base font-medium text-muted-foreground">{selected.version}</span></DialogTitle><DialogDescription>{selected.description}</DialogDescription></DialogHeader><div className="report-summary-grid"><div><span>Dependency type</span><strong>{selected.dependencyType}</strong></div><div><span>License</span><strong>{selected.license}</strong></div><div><span>Package URL</span><strong className="break-all font-mono text-[10px]">{selected.id}</strong></div></div><div className="detail-section"><p className="detail-label">Known vulnerability references</p>{selected.vulnerabilities.length ? selected.vulnerabilities.map((cve) => <span className="cve-chip" key={cve}>{cve}</span>) : <p className="text-xs text-muted-foreground">No sample CVE references are attached to this component.</p>}</div><div className="detail-section"><p className="detail-label">Inventory source path</p><p className="font-mono text-xs text-muted-foreground">{selected.path}</p></div><p className="dialog-footer-note">Component metadata is part of the local demonstration dataset.</p></>}</DialogContent></Dialog>
  </div>;
}

function LiveSbomPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const resource = useApiResource<ApiSbomComponent[]>("/reports/sbom/components?skip=0&limit=1000");
  const q = searchState?.q?.trim().toLowerCase() ?? "";
  const componentType = searchState?.ecosystem ?? "all";
  const [selected, setSelected] = useState<ApiSbomComponent | null>(null);
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const components = resource.data ?? [];
  const filtered = components.filter((component) =>
    [component.name, component.version ?? "", component.component_id ?? "", component.purl ?? "", component.location ?? ""]
      .some((value) => value.toLowerCase().includes(q))
      && (componentType === "all" || component.component_type?.toLowerCase() === componentType),
  );
  if (resource.loading && !resource.data) return <div className="page-stack"><ApiLoadingState label="Loading Syft SBOM components…" /></div>;
  if (resource.error && !resource.data) return <div className="page-stack"><ApiErrorState message={resource.error} onRetry={resource.refetch} /></div>;
  return <div className="page-stack">
    {resource.error && <ApiErrorState message={resource.error} onRetry={resource.refetch} />}
    <div className="sbom-metric-grid">
      <SbomMetric icon={Boxes} label="Components" value={components.length} note="Returned by SBOM API" />
      <SbomMetric icon={Package} label="Types" value={new Set(components.map((item) => item.component_type).filter(Boolean)).size} note="Reported by Syft" />
      <SbomMetric icon={FileCode2} label="With PURL" value={components.filter((item) => item.purl).length} note="Package URLs present" />
      <SbomMetric icon={ShieldAlert} label="Vulnerabilities" value="N/A" note="No component vulnerability API" />
    </div>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Syft SBOM components</CardTitle><p className="panel-subtitle">Real component rows; vulnerability and license data are not inferred</p></div><span className="api-status-pill api-status-configured"><span />LIVE API</span></CardHeader>
      <CardContent className="filter-toolbar">
        <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search SBOM components" placeholder="Search name, version, PURL..." value={searchState?.q ?? ""} onChange={(event) => update({ q: event.target.value })} /></label>
        <Select value={componentType} onValueChange={(value) => update({ ecosystem: value })}><SelectTrigger aria-label="Filter SBOM by package type" className="filter-select"><SelectValue placeholder="Package type" /></SelectTrigger><SelectContent><SelectItem value="all">All package types</SelectItem>{[...new Set(components.map((item) => item.component_type).filter((value): value is string => Boolean(value)))].sort().map((type) => <SelectItem key={type} value={type.toLowerCase()}>{type}</SelectItem>)}</SelectContent></Select>
      </CardContent>
      {filtered.length ? <CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Component</th><th>Version</th><th>Type</th><th>PURL</th><th>Location</th><th>Report ID</th></tr></thead><tbody>{filtered.map((component) => <tr key={component.id}>
        <td><button className="table-primary-link" onClick={() => setSelected(component)}>{component.name}</button></td><td>{component.version ?? "—"}</td><td>{component.component_type ?? "—"}</td><td className="font-mono text-[10px]">{component.purl ?? "—"}</td><td>{component.location ?? "—"}</td><td className="font-mono text-[10px]">{component.report_id}</td>
      </tr>)}</tbody></table></div></CardContent> : <CardContent><ApiEmptyState title={components.length ? "No components match" : "No SBOM components available"} detail={components.length ? "Adjust the search term." : "Normalize a Syft report to create component rows."} /></CardContent>}
    </Card>
    <Dialog open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
      <DialogContent className="detail-dialog">
        {selected && <>
          <DialogHeader><DialogTitle className="detail-dialog-title">{selected.name}</DialogTitle><DialogDescription>Component details returned by the Syft SBOM API</DialogDescription></DialogHeader>
          <div className="report-summary-grid">
            <div><span>Version</span><strong>{selected.version ?? "N/A"}</strong></div>
            <div><span>Package type</span><strong>{selected.component_type ?? "N/A"}</strong></div>
            <div><span>Supplier</span><strong>Not provided by backend</strong></div>
            <div><span>License</span><strong>Not provided by backend</strong></div>
            <div><span>Package identifier</span><strong className="break-all font-mono text-[10px]">{selected.purl ?? selected.component_id ?? "N/A"}</strong></div>
            <div><span>Location</span><strong className="break-all font-mono text-[10px]">{selected.location ?? "N/A"}</strong></div>
            <div><span>Source report</span><strong className="break-all font-mono text-[10px]">{selected.report_id}</strong></div>
          </div>
        </>}
      </DialogContent>
    </Dialog>
  </div>;
}

function SbomMetric({ icon: Icon, label, value, note }: { icon: LucideIcon; label: string; value: string | number; note: string }) {
  return <Card className="panel-card sbom-metric-card"><CardContent className="p-4"><span className="sbom-metric-icon"><Icon className="size-4" /></span><div><p className="text-[21px] font-semibold text-foreground">{value}</p><p className="text-xs font-medium text-foreground">{label}</p></div><p className="text-[10px] text-muted-foreground">{note}</p></CardContent></Card>;
}

function SbomStatus({ status }: { status: SbomComponent["status"] }) {
  const classes = status === "Vulnerable" ? "sbom-status-vulnerable" : status === "Needs review" ? "sbom-status-review" : "sbom-status-clean";
  return <span className={cn("sbom-status", classes)}><span />{status}</span>;
}

function PoliciesPage() {
  return API_BASE_URL ? <LivePoliciesPage /> : <DemoPoliciesPage />;
}

function LivePoliciesPage() {
  const { scopeVersion, user } = useAuth();
  const statusResource = useApiResource<PolicyStatus>("/policy/status");
  const rulesResource = useApiResource<PolicyRuleList>("/policy/rules");
  const buildsResource = useApiResource<BackendBuild[]>("/builds");
  const decisionsResource = useApiResource<ApiReleaseDecision[]>("/releases/decisions");
  const [evaluation, setEvaluation] = useState<PolicyEvaluation | null>(null);
  const [newDecision, setNewDecision] = useState<ApiReleaseDecision | null>(null);
  const [buildId, setBuildId] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [approvalEvents, setApprovalEvents] = useState<ReleaseApprovalEvent[]>([]);
  const [historyLoadedFor, setHistoryLoadedFor] = useState<string | null>(null);
  const [historyBusy, setHistoryBusy] = useState(false);
  const decisions = [
    ...(newDecision ? [newDecision] : []),
    ...(decisionsResource.data ?? []).filter((decision) => decision.id !== newDecision?.id),
  ];
  const errors = [statusResource, rulesResource, buildsResource, decisionsResource].filter((resource) => resource.error);

  useEffect(() => {
    setEvaluation(null);
    setNewDecision(null);
    setBuildId("");
    setComment("");
    setActionError(null);
    setApprovalEvents([]);
    setHistoryLoadedFor(null);
  }, [scopeVersion]);

  async function evaluatePolicyLive() {
    setBusy(true);
    setActionError(null);
    try {
      const result = await postApi<PolicyEvaluation, { build_id: string | null }>("/policy/evaluate", { build_id: null });
      setEvaluation(result);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Policy evaluation request failed");
    } finally {
      setBusy(false);
    }
  }

  async function evaluateReleaseLive() {
    if (!buildId) return;
    setBusy(true);
    setActionError(null);
    try {
      const result = await postApi<ApiReleaseDecision, { build_id: string }>("/releases/evaluate", { build_id: buildId });
      setNewDecision(result);
      decisionsResource.refetch();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Release evaluation request failed");
    } finally {
      setBusy(false);
    }
  }

  async function recordApproval(decisionId: string, action: "approve" | "reject") {
    setBusy(true);
    setActionError(null);
    try {
      const event = await postApi<ReleaseApprovalEvent, { comment: string | null }>(
        `/releases/decisions/${encodeURIComponent(decisionId)}/${action}`,
        { comment: comment.trim() || null },
      );
      setApprovalEvents((current) => [event, ...current]);
      decisionsResource.refetch();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Release action failed");
    } finally {
      setBusy(false);
    }
  }

  async function loadApprovalHistory(decisionId: string) {
    setHistoryBusy(true);
    setActionError(null);
    try {
      const result = await getApi<{ decision: ApiReleaseDecision; approval_events: ReleaseApprovalEvent[] }>(
        `/releases/decisions/${encodeURIComponent(decisionId)}`,
      );
      setHistoryLoadedFor(decisionId);
      setApprovalEvents(result.approval_events);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Could not load approval history");
    } finally {
      setHistoryBusy(false);
    }
  }

  if ([statusResource, rulesResource].some((resource) => resource.loading) && !statusResource.data) {
    return <div className="page-stack"><ApiLoadingState label="Loading policy governance from FastAPI…" /></div>;
  }

  return <div className="page-stack">
    {errors.map((resource, index) => <ApiErrorState key={index} message={resource.error ?? "Request failed"} onRetry={resource.refetch} />)}
    {actionError && <ApiErrorState message={actionError} onRetry={() => setActionError(null)} actionLabel="Dismiss" />}
    <div className="policy-intro-banner"><span className="policy-intro-icon"><ShieldCheck className="size-4" /></span><div><strong>Live policy governance</strong><p>Policy status, rules, evaluations, and release decisions are read from the backend.</p></div><span className="api-status-pill api-status-configured"><span />LIVE API</span></div>
    {statusResource.data && <div className="metric-grid">
      <MetricCard label="OPA" value={statusResource.data.opa_available ? "Available" : "Unavailable"} note="Policy engine status" icon={ShieldCheck} tone={statusResource.data.opa_available ? "green" : "red"} />
      <MetricCard label="Conftest" value={statusResource.data.conftest_available ? "Available" : "Unavailable"} note="Policy test runner status" icon={CheckCircle2} tone={statusResource.data.conftest_available ? "green" : "red"} />
      <MetricCard label="Policy version" value={statusResource.data.policy_version} note="Backend policy version" icon={FileCode2} tone="blue" />
    </div>}
    <div className="policy-layout-grid">
      <Card className="panel-card policy-rules-card">
        <CardHeader><CardTitle className="panel-title">Backend policy rules</CardTitle><p className="panel-subtitle">{rulesResource.data?.policy_file ?? "Policy file unavailable"}</p></CardHeader>
        <CardContent className="policy-rule-list">
          {rulesResource.data?.rules.length ? rulesResource.data.rules.map((rule, index) => <div className="policy-rule-row" key={`${index}-${rule}`}>
            <span className={cn("policy-rule-icon", `policy-rule-icon-${index % 4}`)}><PolicyIcon id={rule.toLowerCase()} /></span>
            <div className="min-w-0 flex-1"><p className="text-xs leading-5 text-foreground">{rule}</p></div>
          </div>) : <ApiEmptyState title="No policy rules returned" detail="Check the backend policy rules endpoint." />}
        </CardContent>
      </Card>
      <div className="policy-result-column">
        <Card className={cn("policy-decision-card", evaluation && `policy-decision-${evaluation.decision.toLowerCase().replaceAll("_", "-")}`)}>
          <CardContent className="p-5">
            <div className="policy-result-top"><div><span className="policy-result-label">POLICY EVALUATION</span><h2>{evaluation?.evaluation_status ?? "NOT EVALUATED"}</h2></div><span className="policy-result-icon"><ShieldAlert className="size-5" /></span></div>
            {evaluation ? <>
              <p className="policy-reason">Decision: {evaluation.decision} · Policy {evaluation.policy_version}</p>
              <div className="policy-result-divider" />
              <p className="policy-result-meta"><span>Violations</span><strong>{evaluation.violations.length}</strong></p>
              {evaluation.violations.map((violation, index) => <p className="mt-2 text-xs text-severity-critical" key={`v-${index}`}>{violation}</p>)}
              <p className="policy-result-meta mt-3"><span>Warnings</span><strong>{evaluation.warnings.length}</strong></p>
              {evaluation.warnings.map((warning, index) => <p className="mt-2 text-xs text-severity-high" key={`w-${index}`}>{warning}</p>)}
              {evaluation.explanations.map((explanation, index) => <p className="mt-2 text-xs text-muted-foreground" key={`e-${index}`}>{explanation}</p>)}
            </> : <p className="policy-reason">Run the backend policy evaluator to see its actual status and decision. Unavailable or failed policy execution must not be treated as approval.</p>}
            <Button className="mt-5 w-full" disabled={busy} onClick={() => void evaluatePolicyLive()}><Play className="size-3.5" />{busy ? "Working…" : "Evaluate backend policy"}</Button>
          </CardContent>
        </Card>
        <Card className="panel-card">
          <CardHeader><CardTitle className="panel-title">Evaluate a release</CardTitle><p className="panel-subtitle">A release decision is recorded for the selected registered build.</p></CardHeader>
          <CardContent>
            {buildsResource.data?.length ? <>
              <Select value={buildId || buildsResource.data[0]?.id || ""} onValueChange={setBuildId}><SelectTrigger aria-label="Select build for release evaluation"><SelectValue placeholder="Select build" /></SelectTrigger><SelectContent>{buildsResource.data.map((build) => <SelectItem key={build.id} value={build.id}>{build.build_number} · {build.branch ?? "No branch"}</SelectItem>)}</SelectContent></Select>
              <Button className="mt-3 w-full" disabled={busy} onClick={() => void evaluateReleaseLive()}><ShieldCheck className="size-3.5" />Evaluate release</Button>
            </> : <ApiEmptyState title="No builds available" detail="Register a build before evaluating a release." />}
          </CardContent>
        </Card>
      </div>
    </div>
    <Card className="panel-card">
      <CardHeader><CardTitle className="panel-title">Release decision history</CardTitle><p className="panel-subtitle">Persisted decisions returned by GET /releases/decisions</p></CardHeader>
      <CardContent className="table-card-content">
        {decisions.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Decision</th><th>Build ID</th><th>Reason</th><th>Policy</th><th>Evaluation</th><th>Created</th><th>Actions</th></tr></thead><tbody>{decisions.map((decision) => {
          const events = approvalEvents.filter((event) => event.decision_id === decision.id);
          const canReview = decision.decision === "REQUIRE_APPROVAL" && decision.evaluation_status === "SUCCEEDED";
          return <tr key={decision.id}>
            <td><span className={cn("decision-badge", decision.decision === "BLOCK" ? "decision-block" : decision.decision === "WARN" ? "decision-warn" : decision.decision === "REQUIRE_APPROVAL" ? "decision-approval" : "decision-allow")}>{decision.decision}</span></td>
            <td className="font-mono text-[10px]">{decision.build_id}</td><td>{decision.reason}</td><td>{decision.policy_version ?? "—"}</td><td>{decision.evaluation_status}</td><td>{new Date(decision.created_at).toLocaleString()}</td>
            <td><div className="flex min-w-56 flex-col gap-2">
              <Button size="sm" variant="outline" disabled={historyBusy} onClick={() => void loadApprovalHistory(decision.id)}>
                {historyBusy && historyLoadedFor !== decision.id ? "Loading…" : "Approval history"}
              </Button>
              {canReview && <>
              <Input aria-label={`Approval comment for ${decision.id}`} placeholder="Comment (optional)" value={comment} onChange={(event) => setComment(event.target.value)} />
              <span className="text-[10px] text-muted-foreground">Approval identity: {user?.email ?? "signed-in account"}</span>
              <div className="flex gap-2"><Button size="sm" disabled={busy} onClick={() => void recordApproval(decision.id, "approve")}>Approve</Button><Button size="sm" variant="outline" disabled={busy} onClick={() => void recordApproval(decision.id, "reject")}>Reject</Button></div>
              </>}
              {events.map((event) => <span className="text-[10px] text-muted-foreground" key={event.id}>{event.approval_status} by {event.approver_identity}{event.comment ? ` · ${event.comment}` : ""}</span>)}
              {historyLoadedFor === decision.id && events.length === 0 && <span className="text-[10px] text-muted-foreground">No approval events recorded.</span>}
              {!canReview && <span className="text-[10px] text-muted-foreground">No approval or rejection action available.</span>}
            </div></td>
          </tr>;
        })}</tbody></table></div> : <ApiEmptyState title="No release decisions" detail="Evaluate a registered build to create the first persisted release decision." />}
      </CardContent>
    </Card>
    <div className="inline-note"><CircleHelp className="size-4" /><span>The current API has no policy-evaluation history list route. This page shows the current evaluation result and persisted release decision history only.</span></div>
    <div className="inline-note"><LockKeyhole className="size-4" /><span>Approval events are attributed to the authenticated account. The backend does not yet support separate approver roles or multi-party approval.</span></div>
  </div>;
}

function DemoPoliciesPage() {
  const [rules, setRules] = useState<PolicyRule[]>(demoPolicies.map((rule) => ({ ...rule })));
  const [hasEvaluated, setHasEvaluated] = useState(false);
  const result = evaluatePolicy(rules, demoFindings);
  function toggleRule(ruleId: string, enabled: boolean) {
    setRules((current) => current.map((rule) => rule.id === ruleId ? { ...rule, enabled } : rule));
  }
  return <div className="page-stack">
    <div className="policy-intro-banner"><span className="policy-intro-icon"><ShieldCheck className="size-4" /></span><div><strong>Risk-aware pipeline guardrails</strong><p>Adjust rules, then evaluate the sample finding set. OPA / Conftest is the planned policy engine; this screen runs a local demo simulation.</p></div><DemoDataBadge subtle /></div>
    <div className="policy-layout-grid">
      <Card className="panel-card policy-rules-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Policy rules</CardTitle><p className="panel-subtitle">Toggle a rule to include or exclude it from the demo evaluation</p></div><span className="active-rules-count">{rules.filter((rule) => rule.enabled).length} / {rules.length} active</span></CardHeader><CardContent className="policy-rule-list">{rules.map((rule, index) => <div className="policy-rule-row" key={rule.id}><span className={cn("policy-rule-icon", `policy-rule-icon-${index % 4}`)}><PolicyIcon id={rule.id} /></span><div className="min-w-0 flex-1"><div className="policy-rule-name-row"><p className="text-xs font-semibold text-foreground">{rule.name}</p><DecisionBadge decision={rule.decision} /></div><p className="mt-1.5 text-[11px] leading-5 text-muted-foreground">{rule.description}</p></div><Switch aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.name}`} checked={rule.enabled} onCheckedChange={(checked) => toggleRule(rule.id, checked)} /></div>)}</CardContent></Card>
      <div className="policy-result-column"><Card className={cn("policy-decision-card", `policy-decision-${result.decision.toLowerCase().replaceAll(" ", "-")}`)}><CardContent className="p-5"><div className="policy-result-top"><div><span className="policy-result-label">CURRENT SAMPLE DECISION</span><h2>{result.decision}</h2></div><span className="policy-result-icon">{result.decision === "BLOCK" ? <ShieldAlert className="size-5" /> : result.decision === "ALLOW" ? <CheckCircle2 className="size-5" /> : <AlertTriangle className="size-5" />}</span></div><p className="policy-reason">{result.reason}</p><div className="policy-result-divider" /><div className="policy-result-meta"><span>Evaluated findings</span><strong>{openFindings.length} open</strong></div><div className="policy-result-meta"><span>Enabled rules</span><strong>{rules.filter((rule) => rule.enabled).length} of {rules.length}</strong></div><Button className="mt-5 w-full" onClick={() => setHasEvaluated(true)}><Play className="size-3.5" />Run demo evaluation</Button>{hasEvaluated && <p className="mt-3 flex items-center gap-1.5 text-[10px] text-muted-foreground"><Check className="size-3 text-severity-low" />Evaluation refreshed locally just now</p>}</CardContent></Card>
        <Card className="panel-card policy-decision-key"><CardHeader><CardTitle className="panel-title">Decision levels</CardTitle><p className="panel-subtitle">Possible outcomes from the policy rules</p></CardHeader><CardContent className="decision-key-list"><DecisionKey decision="BLOCK" description="Stop pipeline progression" /><DecisionKey decision="REQUIRE APPROVAL" description="Wait for an authorized review" /><DecisionKey decision="WARN" description="Continue with a visible warning" /><DecisionKey decision="ALLOW" description="Continue without a policy hold" /></CardContent></Card>
      </div>
    </div>
    <div className="inline-note"><LockKeyhole className="size-4" /><span>Policy switches and evaluation results stay in this page session. They are not saved to OPA or an API.</span></div>
  </div>;
}

function PolicyIcon({ id }: { id: string }) {
  const icon = id.includes("critical") || id.includes("regression") ? ShieldAlert : id.includes("approval") ? CheckCircle2 : id.includes("incomplete") ? CircleHelp : id.includes("failure") ? XCircle : Gauge;
  const Icon = icon;
  return <Icon className="size-4" />;
}

function DecisionKey({ decision, description }: { decision: BuildRecord["decision"]; description: string }) {
  return <div className="decision-key-row"><DecisionBadge decision={decision} /><span>{description}</span></div>;
}

function PipelinesPage() {
  return API_BASE_URL ? <LivePipelinesPage /> : <DemoPipelinesPage />;
}

function LivePipelinesPage() {
  const buildsResource = useApiResource<BackendBuild[]>("/builds");
  const decisionsResource = useApiResource<ApiReleaseDecision[]>("/releases/decisions");
  const resources = [buildsResource, decisionsResource];
  return <div className="page-stack">
    {resources.filter((resource) => resource.error).map((resource, index) => <ApiErrorState key={index} message={resource.error ?? "Request failed"} onRetry={resource.refetch} />)}
    {resources.some((resource) => resource.loading) && <ApiLoadingState label="Loading build and release records…" />}
    <div className="callout-banner"><span className="callout-icon"><Workflow className="size-4" /></span><div><strong>Pipeline run details are not exposed by this backend</strong><p>FastAPI provides registered builds and release decisions, but no pipeline-run or stage API. This page will not simulate live runs.</p></div><span className="api-status-pill api-status-unset"><span />UNAVAILABLE</span></div>
    <section className="overview-secondary-grid">
      <Card className="panel-card"><CardHeader><CardTitle className="panel-title">Registered builds</CardTitle><p className="panel-subtitle">Live GET /builds response</p></CardHeader><CardContent className="compact-build-list">
        {buildsResource.data?.length ? buildsResource.data.map((build) => <div className="compact-build-row" key={build.id}><div className="build-id-block"><span className="build-id">{build.build_number}</span><span className="build-branch truncate">{build.branch ?? "Branch unavailable"} · {build.commit_sha ?? "No commit SHA"}</span></div><span className="text-[10px] text-muted-foreground">{build.status}</span></div>) : !buildsResource.loading && <ApiEmptyState title="No builds available" detail="No build records have been registered." />}
      </CardContent></Card>
      <Card className="panel-card"><CardHeader><CardTitle className="panel-title">Release decisions</CardTitle><p className="panel-subtitle">Persisted decision history</p></CardHeader><CardContent className="compact-build-list">
        {decisionsResource.data?.length ? decisionsResource.data.slice(0, 6).map((decision) => <div className="compact-build-row" key={decision.id}><div className="build-id-block"><span className="build-id">{decision.decision}</span><span className="build-branch truncate">{decision.reason}</span></div><span className="text-[10px] text-muted-foreground">{decision.evaluation_status}</span></div>) : !decisionsResource.loading && <ApiEmptyState title="No release decisions" detail="No release evaluations have been recorded." />}
      </CardContent></Card>
    </section>
  </div>;
}

function DemoPipelinesPage() {
  const [runs, setRuns] = useState<PipelineRun[]>(demoPipelineRuns);
  const [selectedRunId, setSelectedRunId] = useState(demoPipelineRuns[0]?.id ?? "");
  const [expandedStages, setExpandedStages] = useState<string[]>(["policy"]);
  const selectedRun = runs.find((run) => run.id === selectedRunId) ?? runs[0];
  const currentStageIndex = selectedRun?.stages.findIndex((stage) => stage.status === "Running") ?? -1;

  function addDemoRun() {
    const source = demoPipelineRuns[0];
    if (!source) return;
    const stages = source.stages.map((stage, index) => ({ ...stage, status: index === 0 ? "Passed" as const : index === 1 ? "Running" as const : "Pending" as const, duration: index === 0 ? "00:08" : "—", detail: index === 0 ? "Repository cloned" : index === 1 ? "Building sample application" : "Waiting to start", log: index === 0 ? ["Demo run initialized", "Sample branch checked out"] : index === 1 ? ["Simulated application build is running"] : ["Waiting for the previous stage"] }));
    const run: PipelineRun = { ...source, id: "#8422", branch: "demo/manual-trigger", commit: "c4f9a2b", date: "Just now · demo", status: "Running", decision: "ALLOW", riskScore: 0, stages };
    setRuns((current) => [run, ...current.filter((item) => item.id !== run.id)]);
    setSelectedRunId(run.id);
    setExpandedStages(["build"]);
  }

  function toggleStage(stageId: string) {
    setExpandedStages((current) => current.includes(stageId) ? current.filter((id) => id !== stageId) : [...current, stageId]);
  }

  return <div className="page-stack">
    <div className="pipeline-toolbar"><div className="pipeline-summary"><span className="pipeline-live-dot" /><div><p className="text-sm font-semibold text-foreground">Pipeline demo console</p><p className="mt-0.5 text-xs text-muted-foreground">{runs.length} sample runs · 12 workflow stages</p></div></div><div className="pipeline-toolbar-actions"><DemoDataBadge subtle /><Button onClick={addDemoRun}><Play className="size-3.5" />Simulate demo run</Button></div></div>
    <div className="pipeline-layout-grid">
      <Card className="panel-card pipeline-run-list-card"><CardHeader><CardTitle className="panel-title">Recent runs</CardTitle><p className="panel-subtitle">Select a sample pipeline to inspect</p></CardHeader><CardContent className="pipeline-run-list">{runs.map((run) => <button key={run.id} className={cn("pipeline-run-button", selectedRunId === run.id && "pipeline-run-selected")} onClick={() => setSelectedRunId(run.id)}><span className="run-status-icon"><PipelineStatus status={run.status} /></span><span className="min-w-0 flex-1"><span className="flex items-center justify-between gap-2"><strong>{run.id}</strong><span className="font-mono text-[10px] text-muted-foreground">{run.riskScore.toFixed(2)} risk</span></span><span className="mt-1 block truncate text-[10px] text-muted-foreground">{run.branch} · {run.commit}</span><span className="mt-1.5 block text-[10px] text-muted-foreground">{run.date}</span></span></button>)}</CardContent></Card>
      {selectedRun && <Card className="panel-card pipeline-detail-card"><CardHeader className="pipeline-detail-header"><div className="pipeline-detail-title"><div><div className="dialog-eyebrow"><span className="table-id">{selectedRun.id}</span><PipelineStatus status={selectedRun.status} /><DecisionBadge decision={selectedRun.decision} /></div><CardTitle className="panel-title">{selectedRun.branch}</CardTitle><p className="panel-subtitle">Commit <span className="font-mono">{selectedRun.commit}</span> <span>·</span> {selectedRun.date}</p></div><div className="pipeline-risk-score"><span>RISK SCORE</span><strong>{selectedRun.riskScore.toFixed(2)}</strong></div></div></CardHeader><CardContent className="pipeline-stage-list">{selectedRun.stages.map((stage, index) => {
        const expanded = expandedStages.includes(stage.id);
        const isCurrent = index === currentStageIndex;
        return <div className={cn("pipeline-stage", `pipeline-stage-${stage.status.toLowerCase()}`, isCurrent && "pipeline-stage-current")} key={`${selectedRun.id}-${stage.id}`}><div className="stage-timeline"><span className="stage-timeline-dot">{stage.status === "Passed" ? <Check className="size-3" /> : stage.status === "Failed" ? <X className="size-3" /> : <span>{String(index + 1).padStart(2, "0")}</span>}</span>{index < selectedRun.stages.length - 1 && <span className="stage-timeline-line" />}</div><div className="stage-main"><button className="stage-summary" onClick={() => toggleStage(stage.id)}><div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><p className="text-xs font-semibold text-foreground">{stage.name}</p>{isCurrent && <span className="current-stage-tag">CURRENT</span>}</div><p className="mt-1 text-[10px] text-muted-foreground">{stage.detail}</p></div><span className="stage-duration">{stage.duration}</span><PipelineStatus status={stage.status} /><ChevronDown className={cn("size-3.5 text-muted-foreground transition-transform", expanded && "rotate-180")} /></button>{expanded && <div className="stage-log"><p className="stage-log-label">EXECUTION LOG</p>{stage.log.map((line, lineIndex) => <p key={`${stage.id}-${lineIndex}`}><span>{String(lineIndex + 1).padStart(2, "0")}</span>{line}</p>)}</div>}</div></div>;
      })}</CardContent></Card>}
    </div>
    <div className="inline-note"><Play className="size-4" /><span>“Simulate demo run” only adds a temporary sample run in this browser session; it does not invoke CI or scanners.</span></div>
  </div>;
}

function SettingsPage() {
  const [preferences, setPreferences] = useState({ securityDigest: true, compactTables: false, weeklySummary: true });
  const apiBase = API_BASE_URL;
  const health = useApiResource<{ status: string }>("/health");
  const toggle = (key: keyof typeof preferences, value: boolean) => setPreferences((current) => ({ ...current, [key]: value }));
  return <div className="page-stack settings-layout">
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon"><Layers3 className="size-4" /></span><div><CardTitle className="panel-title">Workspace</CardTitle><p className="panel-subtitle">General details for this SecureGate demonstration</p></div></CardHeader><CardContent className="settings-content"><SettingsRow label="Workspace name" detail="Shown in the dashboard navigation"><span className="settings-value">Acme Engineering</span></SettingsRow><SettingsRow label="Environment" detail="Sample data only; no live scans are running"><span className="environment-pill"><span />DEMO</span></SettingsRow><SettingsRow label="Risk formula" detail="Applied when both enrichment values are present"><span className="formula-value">CVSS × EPSS</span></SettingsRow></CardContent></Card>
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon settings-section-icon-blue"><Code2 className="size-4" /></span><div><CardTitle className="panel-title">API integration</CardTitle><p className="panel-subtitle">FastAPI backend connection</p></div><span className={cn("api-status-pill", !apiBase || health.error ? "api-status-unset" : "api-status-configured")}><span />{!apiBase ? "Not configured" : health.loading ? "Connecting" : health.error ? "Unavailable" : "Connected"}</span></CardHeader><CardContent className="settings-content"><SettingsRow label="API base URL" detail="Read from VITE_API_BASE_URL"><span className="api-url-value">{apiBase || "Not configured"}</span></SettingsRow><div className="api-endpoints"><p className="detail-label">Connected backend routes</p><div>{["GET /health", "GET /findings/", "GET /risk/summary", "GET /risk/classification/summary", "GET /risk/findings", "GET /reports/", "GET /reports/sbom/components", "GET /builds", "POST /builds/{id}/compare/{baseline_id}", "GET /policy/status", "POST /policy/evaluate", "GET /releases/decisions", "POST /releases/evaluate"].map((endpoint) => <code key={endpoint}>{endpoint}</code>)}</div></div><p className="settings-footnote"><CircleHelp className="size-3.5" />Backend API reads are live when configured. Sample-only pipeline runs remain separate because the backend does not expose a pipeline-run API.</p></CardContent></Card>
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon settings-section-icon-violet"><Settings2 className="size-4" /></span><div><CardTitle className="panel-title">Preferences</CardTitle><p className="panel-subtitle">Local display preferences for this session</p></div></CardHeader><CardContent className="settings-content"><PreferenceRow label="Security digest" detail="Show the security digest preference in this session" checked={preferences.securityDigest} onCheckedChange={(checked) => toggle("securityDigest", checked)} /><PreferenceRow label="Compact tables" detail="Use a denser row layout for future table views" checked={preferences.compactTables} onCheckedChange={(checked) => toggle("compactTables", checked)} /><PreferenceRow label="Weekly summary" detail="Keep the weekly summary preference enabled" checked={preferences.weeklySummary} onCheckedChange={(checked) => toggle("weeklySummary", checked)} /><p className="settings-footnote"><CircleHelp className="size-3.5" />These demo preferences are not saved to an account or service.</p></CardContent></Card>
    <div className="settings-build-info"><span><SecureGateMark className="footer-mark" /> SecureGate DevSecOps Platform</span><span>FYP demonstration workspace · sample snapshot</span></div>
  </div>;
}

function SettingsRow({ label, detail, children }: { label: string; detail: string; children: React.ReactNode }) {
  return <div className="settings-row"><div><p className="text-xs font-semibold text-foreground">{label}</p><p className="mt-1 text-[11px] text-muted-foreground">{detail}</p></div><div className="settings-row-value">{children}</div></div>;
}

function PreferenceRow({ label, detail, checked, onCheckedChange }: { label: string; detail: string; checked: boolean; onCheckedChange: (value: boolean) => void }) {
  return <div className="settings-row"><div><p className="text-xs font-semibold text-foreground">{label}</p><p className="mt-1 text-[11px] text-muted-foreground">{detail}</p></div><Switch aria-label={label} checked={checked} onCheckedChange={onCheckedChange} /></div>;
}

export { SecureGateApp };