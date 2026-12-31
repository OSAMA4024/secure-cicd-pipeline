import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/risk")({
  head: () => dashboardHead("Risk analytics", "Explore sample risk trends, severity distribution, and CVSS versus EPSS."),
  component: () => <SecureGateApp page="risk" />,
});