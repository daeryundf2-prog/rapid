import { QueryObserver } from "@tanstack/react-query";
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

describe("a change while a list is read for the first time", () => {
  it("reads the list again, because the answer on its way can be older than the change", async () => {
    const client = createAppQueryClient();
    let stored = 0;
    const answers: Array<() => void> = [];
    const observer = new QueryObserver(client, {
      queryKey: ["review-map", "run-1", "board-rows"],
      queryFn: () => {
        const read = stored;
        return new Promise<number>((resolve) => answers.push(() => resolve(read)));
      },
    });
    const stop = observer.subscribe(() => undefined);
    stored = 1;
    const refreshed = client.invalidateQueries({ queryKey: ["review-map", "run-1"] });
    expect(answers).toHaveLength(1);
    answers[0]?.();
    await expect.poll(() => answers.length).toBe(2);
    answers[1]?.();
    await refreshed;
    expect(observer.getCurrentResult().data).toBe(1);
    stop();
  });

  it("marks a first read that no screen shows any more, so that the next screen reads it again", async () => {
    const client = createAppQueryClient();
    let answer = () => {};
    const reading = client.fetchQuery({
      queryKey: ["cases"],
      queryFn: () =>
        new Promise<number>((resolve) => {
          answer = () => resolve(0);
        }),
    });
    const refreshed = client.invalidateQueries({ queryKey: ["cases"] });
    answer();
    expect(await reading).toBe(0);
    await refreshed;
    expect(client.getQueryState(["cases"])?.isInvalidated).toBe(true);
  });

  it("reads a list that is already shown once", async () => {
    const client = createAppQueryClient();
    let reads = 0;
    const observer = new QueryObserver(client, { queryKey: ["runs"], queryFn: async () => ++reads });
    const stop = observer.subscribe(() => undefined);
    await expect.poll(() => reads).toBe(1);
    await client.invalidateQueries({ queryKey: ["runs"] });
    expect(reads).toBe(2);
    stop();
  });
});
