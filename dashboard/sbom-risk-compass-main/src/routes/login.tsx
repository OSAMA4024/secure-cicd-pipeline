import { createFileRoute } from "@tanstack/react-router";

import { AuthPage } from "@/components/securegate/auth-page";

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Sign in | SecureGate" }] }),
  component: AuthPage,
});
