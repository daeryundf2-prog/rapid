import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  api,
  apiResponse,
  authToken,
  captureFragmentToken,
  downloadFile,
  downloadNameFromDisposition,
  errorMessageFromDetail,
  parseEvidenceJson,
  setAuthToken,
} from "./client";

describe("captureFragmentToken", () => {
  afterEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    window.history.replaceState(null, "", "/v2/");
  });

  it("stores a #token= fragment in sessionStorage and strips it", () => {
    const applied = captureFragmentToken("#token=secret-token");
    expect(applied).toBe(true);
    expect(authToken()).toBe("secret-token");
    expect(window.location.hash).toBe("");
  });

  it("decodes URI-encoded tokens", () => {
    captureFragmentToken("#token=a%20b%2Fc");
    expect(authToken()).toBe("a b/c");
  });

  it("returns false when no token fragment exists", () => {
    expect(captureFragmentToken("")).toBe(false);
    expect(captureFragmentToken("#section")).toBe(false);
  });

  it("falls back to the v1 localStorage token", () => {
    window.localStorage.setItem("rapidtriage.authToken", "legacy-token");
    expect(authToken()).toBe("legacy-token");
  });

  it("handles malformed percent encoding in token fragment without throwing (review #34)", () => {
    expect(() => captureFragmentToken("#token=bad%E0%A4%A")).not.toThrow();
    expect(authToken()).toBe("bad%E0%A4%A");
    expect(window.location.hash).toBe("");
  });

  it("clears legacy localStorage token on setAuthToken and migrates on read (review #34)", () => {
    window.localStorage.setItem("rapidtriage.authToken", "dummy-v1");
    setAuthToken("dummy-v2");
    expect(window.sessionStorage.getItem("rapidtriage.authToken")).toBe("dummy-v2");
    expect(window.localStorage.getItem("rapidtriage.authToken")).toBeNull();

    window.sessionStorage.clear();
    window.localStorage.setItem("rapidtriage.authToken", "dummy-v1");
    expect(authToken()).toBe("dummy-v1");
    expect(window.sessionStorage.getItem("rapidtriage.authToken")).toBe("dummy-v1");
    expect(window.localStorage.getItem("rapidtriage.authToken")).toBeNull();
  });

  it("leaves the shared legacy token to the main window in the viewer window", () => {
    window.history.replaceState(null, "", "/v2/?popout=viewer");
    window.localStorage.setItem("rapidtriage.authToken", "dummy-v1");
    expect(authToken()).toBe("");
    expect(window.localStorage.getItem("rapidtriage.authToken")).toBe("dummy-v1");
    expect(window.sessionStorage.getItem("rapidtriage.authToken")).toBeNull();
  });
});

describe("api", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.sessionStorage.clear();
    window.localStorage.clear();
  });

  it("sends the token as X-RapidTriage-Token", async () => {
    setAuthToken("abc123");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('{"ok": true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await api("/api/runs");
    const headers = fetchMock.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(headers["X-RapidTriage-Token"]).toBe("abc123");
  });

  it("throws ApiError with status and detail on failure", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response('{"detail": "missing or invalid RapidTriage auth token"}', {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
      ),
    );
    await expect(api("/api/runs")).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      message: "missing or invalid RapidTriage auth token",
    });
    await expect(api("/api/runs")).rejects.toBeInstanceOf(ApiError);
  });
});

describe("422 details (D1 /flags/row, review follow-up)", () => {
  it("surfaces the Korean detail string and validation message lists", async () => {
    const { errorMessageFromDetail, api, ApiError } = await import("./client");
    expect(errorMessageFromDetail("알 수 없는 kind입니다: zzz")).toBe("알 수 없는 kind입니다: zzz");
    expect(
      errorMessageFromDetail([{ msg: "record_index는 0 이상이어야 합니다" }, { msg: "kind가 필요합니다" }]),
    ).toBe("record_index는 0 이상이어야 합니다 · kind가 필요합니다");
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ detail: "알 수 없는 kind입니다: zzz" }), {
            status: 422,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    const error = await api("/api/runs/r/flags/row?kind=zzz&record_index=0").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as Error).message).toBe("알 수 없는 kind입니다: zzz");
    expect((error as InstanceType<typeof ApiError>).status).toBe(422);
    vi.unstubAllGlobals();
  });
});

describe("downloadNameFromDisposition (원격 윈도우 다운로드)", () => {
  it("reads an RFC 5987 filename* (Starlette's only form for a Korean name)", () => {
    expect(
      downloadNameFromDisposition(
        "attachment; filename*=utf-8''%ED%95%9C%EA%B8%80%ED%8C%8C%EC%9D%BC.txt",
        "fallback.txt",
      ),
    ).toBe("한글파일.txt");
  });

  it("prefers filename* over the ASCII fallback the server sends beside it", () => {
    expect(
      downloadNameFromDisposition(
        "attachment; filename=\"report.csv\"; filename*=utf-8''%EB%B3%B4%EA%B3%A0%EC%84%9C.csv",
        "fallback.csv",
      ),
    ).toBe("보고서.csv");
  });

  it("keeps a quoted ASCII name and its spaces", () => {
    expect(downloadNameFromDisposition('attachment; filename="case report.docx"', "fallback.docx")).toBe(
      "case report.docx",
    );
  });

  it("replaces characters Windows rejects in a file name but keeps a leading dot", () => {
    expect(downloadNameFromDisposition("attachment; filename*=utf-8''a%3Ab%7Cc.txt", "fallback.txt")).toBe(
      "a_b_c.txt",
    );
    expect(downloadNameFromDisposition('attachment; filename=".bash_history"', "fallback.txt")).toBe(
      ".bash_history",
    );
    expect(downloadNameFromDisposition('attachment; filename="../../etc/passwd"', "fallback.txt")).toBe(
      ".._.._etc_passwd",
    );
  });

  it("falls back when the header has no name, and on a name of only dots", () => {
    expect(downloadNameFromDisposition("", "fallback.json")).toBe("fallback.json");
    expect(downloadNameFromDisposition("attachment", "fallback.json")).toBe("fallback.json");
    expect(downloadNameFromDisposition('attachment; filename=".."', "fallback.json")).toBe("fallback.json");
  });

  it("keeps an undecodable percent sequence as typed rather than losing the name", () => {
    expect(downloadNameFromDisposition("attachment; filename*=utf-8''%E0%A4%A.txt", "fallback.json")).toBe(
      "%E0%A4%A.txt",
    );
  });
});

describe("downloadFile blob MIME safety", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("forces application/octet-stream on blob: URLs for text/html and image/svg+xml responses", async () => {
    const blobs: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return "blob:safe-download";
    });
    const revokeObjectURL = vi.fn();
    vi.spyOn(URL, "createObjectURL").mockImplementation(createObjectURL as typeof URL.createObjectURL);
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(revokeObjectURL);
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    for (const [contentType, body, filename] of [
      ["text/html; charset=utf-8", "<script>alert(1)</script>", "page.html"],
      ["image/svg+xml", "<svg onload='alert(1)'/>", "icon.svg"],
      ["text/plain", "hello", "note.txt"],
    ] as const) {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response(body, {
            status: 200,
            headers: {
              "content-type": contentType,
              "content-disposition": `attachment; filename="${filename}"`,
            },
          }),
        ),
      );
      const saved = await downloadFile("/api/runs/r1/file", "fallback.bin");
      expect(saved).toBe(filename);
    }

    expect(click).toHaveBeenCalledTimes(3);
    expect(blobs).toHaveLength(3);
    expect(blobs.map((b) => b.type)).toEqual([
      "application/octet-stream",
      "application/octet-stream",
      "application/octet-stream",
    ]);
    expect(await blobs[0]?.text()).toBe("<script>alert(1)</script>");
    expect(await blobs[1]?.text()).toBe("<svg onload='alert(1)'/>");
    expect(await blobs[2]?.text()).toBe("hello");
  });

  it("defers URL.revokeObjectURL instead of revoking synchronously right after click (review #17)", async () => {
    vi.useFakeTimers();
    try {
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:delayed-download");
      const revokeObjectURL = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
      vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response("payload", {
            status: 200,
            headers: { "content-disposition": 'attachment; filename="evidence.bin"' },
          }),
        ),
      );

      await downloadFile("/api/runs/r1/file", "fallback.bin");
      expect(revokeObjectURL).not.toHaveBeenCalled();

      vi.advanceTimersByTime(60_000);
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:delayed-download");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("errorMessageFromDetail Korean fallback (review #17)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("never returns English Request failed or [object Object] for empty or message-less details", () => {
    expect(errorMessageFromDetail("")).toBe("요청에 실패했습니다");
    expect(errorMessageFromDetail("", 502)).toBe("요청에 실패했습니다 (HTTP 502)");
    expect(errorMessageFromDetail(undefined, 503)).toBe("요청에 실패했습니다 (HTTP 503)");
    expect(errorMessageFromDetail({ code: "ERR_DB" }, 500)).toBe("요청에 실패했습니다 (HTTP 500)");
    expect(errorMessageFromDetail({ code: "ERR_DB" })).toBe("요청에 실패했습니다");
    expect(errorMessageFromDetail([{ code: "X" }], 422)).toBe("요청에 실패했습니다 (HTTP 422)");
  });

  it("includes Korean status fallback on non-JSON empty statusText and object detail without message", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("<html>502</html>", { status: 502, statusText: "" })),
    );
    await expect(api("/api/runs")).rejects.toMatchObject({
      status: 502,
      message: "요청에 실패했습니다 (HTTP 502)",
    });

    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: { code: "NO_MSG" } }), {
          status: 500,
          headers: { "content-type": "application/json" },
        }),
      ),
    );
    await expect(apiResponse("/api/runs/r1/file")).rejects.toMatchObject({
      status: 500,
      message: "요청에 실패했습니다 (HTTP 500)",
    });
  });
});

describe("64-bit integers in evidence JSON", () => {
  it("keep their source digits instead of rounding to a JS number", async () => {
    const body = '{"rows":[{"t":13300000000000001,"id":-1234567890123456789,"n":42,"r":1.5}],"s":"1,2"}';
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response(body, { status: 200, headers: { "content-type": "application/json" } }),
        ),
    );
    expect(await api("/api/runs/r1/source-sqlite-table")).toEqual({
      rows: [{ t: "13300000000000001", id: "-1234567890123456789", n: 42, r: 1.5 }],
      s: "1,2",
    });
  });

  it("keep them in a browser whose JSON reviver gets no source text", () => {
    const parse = JSON.parse;
    vi.spyOn(JSON, "parse").mockImplementation((text, reviver) =>
      parse(text, reviver && ((key: string, value: unknown) => reviver.call({}, key, value))),
    );
    expect(
      parseEvidenceJson('{"values":[18446744073709551615, 7],"q":"\\": 99999999999999999999,"}'),
    ).toEqual({
      values: ["18446744073709551615", 7],
      q: '": 99999999999999999999,',
    });
  });

  it("an id field has one type in every row, and a quantity stays a number", () => {
    expect(
      parseEvidenceJson('[{"rowid":7,"size":10},{"rowid":9007199254740993,"size":9223372036854775807}]'),
    ).toEqual([
      { rowid: "7", size: 10 },
      { rowid: "9007199254740993", size: "9223372036854775807" },
    ]);
    expect(parseEvidenceJson('{"rowid":7,"chat_id":7,"message_id":"x"}')).toEqual({
      rowid: 7,
      chat_id: "7",
      message_id: "x",
    });
  });
});
