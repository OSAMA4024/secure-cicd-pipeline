import { QueryClient } from "@tanstack/react-query";
import { createRouter, rootRouteId } from "@tanstack/react-router";
import { describe, expect, it } from "vitest";

import { routeTree } from "@/routeTree.gen";

// Match routes without running loaders or rendering: loaders may need a server or
// network the test run lacks, and jsdom never loads the stylesheets React waits on.
describe("App routing", () => {
  it("matches every SecureGate dashboard page", () => {
    const router = createRouter({ routeTree, context: { queryClient: new QueryClient() } });

    const pages = [
      "/",
      "/findings",
      "/scanners",
      "/risk",
      "/builds",
      "/regressions",
      "/sbom",
      "/policies",
      "/pipelines",
      "/settings",
    ];

    for (const page of pages) {
      const matches = router.matchRoutes(page);
      expect(matches.at(-1)?.routeId, page).not.toBe(rootRouteId);
    }
  });
});
