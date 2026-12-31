import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/scanners")({
  head: () => dashboardHead("Security scanners", "Review planned scanner tools and their illustrative sample reports."),
  component: () => <SecureGateApp page="scanners" />,
});