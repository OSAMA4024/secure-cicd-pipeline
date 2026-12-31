import { describe, expect, it } from "vitest";

import { ApiError, parseApiResponse } from "@/lib/api";

describe("API response parsing", () => {
  it("accepts JSON objects and arrays", async () => {
    const objectResponse = Response.json({ status: "healthy" });
    const listResponse = Response.json([{ id: "finding-1" }]);

    await expect(parseApiResponse<{ status: string }>(objectResponse)).resolves.toEqual({
      status: "healthy",
    });
    await expect(parseApiResponse<{ id: string }[]>(listResponse)).resolves.toEqual([
      { id: "finding-1" },
    ]);
  });

  it("rejects non-JSON content", async () => {
    const response = new Response("<html>error</html>", {
      headers: { "content-type": "text/html" },
      status: 502,
    });

    await expect(parseApiResponse(response)).rejects.toMatchObject({
      name: "ApiError",
      message: "The API returned a non-JSON response",
      status: 502,
    });
  });

  it("rejects malformed or scalar JSON payloads", async () => {
    const malformedResponse = new Response("{invalid", {
      headers: { "content-type": "application/json" },
      status: 200,
    });
    const scalarResponse = Response.json(null);

    await expect(parseApiResponse(malformedResponse)).rejects.toMatchObject({
      name: "ApiError",
      message: "The API returned invalid JSON",
    });
    await expect(parseApiResponse(scalarResponse)).rejects.toMatchObject({
      message: "The API returned an unexpected JSON shape",
    });
  });
});
