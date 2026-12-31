import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/policies")({
  head: () => dashboardHead("Policy management", "Adjust demonstration policy rules and review the local sample evaluation."),
  component: () => <SecureGateApp page="policies" />,
});