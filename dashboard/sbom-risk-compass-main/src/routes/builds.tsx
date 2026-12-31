import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp, type DashboardSearch } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";
import { dashboardSearchSchema } from "@/lib/dashboard-search";

export const Route = createFileRoute("/builds")({
  validateSearch: dashboardSearchSchema,
  head: () => dashboardHead("Build history", "Compare illustrative sample builds and their recorded security posture."),
  component: BuildHistoryRoute,
});

function BuildHistoryRoute() {
  const searchState = Route.useSearch();
  const navigate = Route.useNavigate();

  return (
    <SecureGateApp
      page="builds"
      searchState={searchState}
      onSearchStateChange={(update: Partial<DashboardSearch>) => {
        void navigate({ search: (previous) => ({ ...previous, ...update }), replace: true });
      }}
    />
  );
}