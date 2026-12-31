import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/")({
  head: () => dashboardHead("Security overview", "A clear view of pipeline risk, findings, and security activity."),
  component: () => <SecureGateApp page="overview" />,
});
