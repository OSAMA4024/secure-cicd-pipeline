import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp, type DashboardSearch } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";
import { dashboardSearchSchema } from "@/lib/dashboard-search";

export const Route = createFileRoute("/findings")({
  validateSearch: dashboardSearchSchema,
  head: () => dashboardHead("Security findings", "Search, prioritize, and investigate sample security findings."),
  component: FindingsRoute,
});

function FindingsRoute() {
  const searchState = Route.useSearch();
  const navigate = Route.useNavigate();

  return (
    <SecureGateApp
      page="findings"
      searchState={searchState}
      onSearchStateChange={(update: Partial<DashboardSearch>) => {
        void navigate({ search: (previous) => ({ ...previous, ...update }), replace: true });
      }}
    />
  );
}