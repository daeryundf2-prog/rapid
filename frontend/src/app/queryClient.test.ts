import { describe, expect, it } from "vitest";
import { ApiError } from "../api/client";
import { createAppQueryClient, shouldRetryQuery } from "./queryClient";

describe("createAppQueryClient default retry", () => {
  it("does not retry 4xx client errors (400, 401, 403, 404, 409, 422)", () => {
    const retry = createAppQueryClient().getDefaultOptions().queries?.retry;
    expect(retry).toBe(shouldRetryQuery);
    for (const status of [400, 401, 403, 404, 409, 422]) {
      expect(shouldRetryQuery(0, new ApiError("client error", status, null)), String(status)).toBe(false);
    }
  });

  it("retries 5xx and network errors up to two times", () => {
    for (const error of [
      new ApiError("server error", 500, null),
      new ApiError("unavailable", 503, null),
      new TypeError("Failed to fetch"),
    ]) {
      expect(shouldRetryQuery(0, error)).toBe(true);
      expect(shouldRetryQuery(1, error)).toBe(true);
      expect(shouldRetryQuery(2, error)).toBe(false);
    }
  });
});
