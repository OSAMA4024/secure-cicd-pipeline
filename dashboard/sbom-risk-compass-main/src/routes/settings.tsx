import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/settings")({
  head: () => dashboardHead("Workspace settings", "Review the SecureGate sample workspace and planned API connection point."),
  component: () => <SecureGateApp page="settings" />,
});