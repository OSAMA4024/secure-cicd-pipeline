import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp, type DashboardSearch } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";
import { dashboardSearchSchema } from "@/lib/dashboard-search";

export const Route = createFileRoute("/sbom")({
  validateSearch: dashboardSearchSchema,
  head: () => dashboardHead("SBOM explorer", "Explore the sample software component inventory, licenses, and vulnerability references."),
  component: SbomRoute,
});

function SbomRoute() {
  const searchState = Route.useSearch();
  const navigate = Route.useNavigate();

  return (
    <SecureGateApp
      page="sbom"
      searchState={searchState}
      onSearchStateChange={(update: Partial<DashboardSearch>) => {
        void navigate({ search: (previous) => ({ ...previous, ...update }), replace: true });
      }}
    />
  );
}