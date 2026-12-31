import { createFileRoute } from "@tanstack/react-router";

import { SecureGateApp } from "@/components/securegate/securegate-app";
import { dashboardHead } from "@/lib/dashboard-meta";

export const Route = createFileRoute("/pipelines")({
  head: () => dashboardHead("Pipeline runs", "Inspect sample pipeline stages and execution logs in the SecureGate demo."),
  component: () => <SecureGateApp page="pipelines" />,
});