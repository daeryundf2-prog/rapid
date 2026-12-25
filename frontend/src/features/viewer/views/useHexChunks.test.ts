import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hexRangeHandler, installFetch, jsonResponse } from "../testSupport";
import { useHexChunks } from "./useHexChunks";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("useHexChunks", () => {
  it("asks for a failed block again on the next scroll instead of keeping 읽기 실패", async () => {
    const ok = hexRangeHandler(8192, () => 0x41);
    let failNext = true;
    const calls = installFetch({
      "source-hex-range": (url, init) => {
        if (failNext) {
          failNext = false;
          return jsonResponse({ detail: "일시 오류" }, 500);
        }
        return ok(url, init);
      },
    });
    const { result, rerender } = renderHook(
      ({ start, end }) => useHexChunks("r1", "C:/e/a.bin", 8192, null, start, end),
      { initialProps: { start: 0, end: 10 } },
    );
    await waitFor(() => expect(result.current.byteAt(0)).toBe("error"));

    rerender({ start: 1, end: 11 });
    await waitFor(() => expect(result.current.byteAt(0)).toBe(0x41));
    expect(calls.map((call) => call.url.searchParams.get("offset"))).toEqual(["0", "0"]);
  });
});
