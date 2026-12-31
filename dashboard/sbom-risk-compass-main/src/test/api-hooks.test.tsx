import { renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  scopeVersion: 0,
  getApi: vi.fn(),
}));

vi.mock("@/lib/api", () => ({
  API_BASE_URL: "http://127.0.0.1:8000",
  getApi: state.getApi,
}));

vi.mock("@/lib/auth-context", () => ({
  useAuth: () => ({ scopeVersion: state.scopeVersion }),
}));

vi.mock("@/lib/auth-session", () => ({
  getAccessToken: () => "test-token",
  getSelectedApplicationId: () => "test-application",
}));

import { useApiResource } from "@/lib/api-hooks";

describe("useApiResource application scope", () => {
  beforeEach(() => {
    state.scopeVersion = 0;
    state.getApi.mockReset();
  });

  it("hides the previous application's data while the new scope loads", async () => {
    state.getApi
      .mockResolvedValueOnce({ application: "first" })
      .mockResolvedValueOnce({ application: "second" });

    const { result, rerender } = renderHook(() =>
      useApiResource<{ application: string }>("/risk/summary"),
    );

    await waitFor(() => expect(result.current.data).toEqual({ application: "first" }));

    state.scopeVersion = 1;
    rerender();

    expect(result.current.data).toBeNull();
    await waitFor(() => expect(result.current.data).toEqual({ application: "second" }));
  });
});
