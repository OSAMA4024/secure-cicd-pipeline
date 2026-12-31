import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/regressions")({
  head: () => dashboardHead("Security regression", "Review sample finding changes across illustrative builds."),
  component: () => <SecureGateApp page="regressions" />,
});