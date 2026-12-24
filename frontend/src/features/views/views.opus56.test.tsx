// biome-ignore-all lint/a11y: tests drive ARIA widgets through their DOM roles
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetCommandRegistry } from "../../commands/registry";
import type { CollectionRef, GridRow } from "../../contracts/collection";
import { resetAppStore, useAppStore } from "../../state/store";
import { EMPTY_FILTERS } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "../grid/adapter";
import { installFetch, jsonResponse, mockLayout, queryWrapper, resetGridStore } from "../grid/testSupport";
import { PAGE_SIZE } from "../grid/useCollectionQuery";
import { effectiveView } from "./availability";
import { CardView, cardModel } from "./CardView";
import { ChatView } from "./ChatView";
import { groupConversations } from "./chat";
import { switchView } from "./commands";
import { clusterRows, geoRows } from "./geo";
import { HistogramView } from "./HistogramView";
import { MapView } from "./MapView";
import { ThumbnailView } from "./ThumbnailView";
import { sortThumbs } from "./thumbnails";

let restoreLayout: () => void = () => {};

beforeEach(() => {
  resetCommandRegistry();
  resetAppStore({ route: { runId: "run-1", collection: "files" } });
  useFilterStore.setState({ filters: EMPTY_FILTERS });
  resetGridStore();
  restoreLayout = mockLayout(800, 600);
});
afterEach(() => {
  cleanup();
  restoreLayout();
  resetCommandRegistry();
  vi.unstubAllGlobals();
});

const row = (partial: Partial<GridRow> & { rowKey: string }): GridRow => ({
  ref: { collection: "artifacts", locator: partial.rowKey },
  title: partial.rowKey,
  sourcePath: null,
  timestamp: null,
  artifactType: null,
  provider: null,
  sha256: null,
  reviewStatus: null,
  tags: [],
  fields: {},
  ...partial,
});
const show = (collection: CollectionRef, q = "") =>
  useGridLocalStore.setState((s) => ({ route: { ...s.route, collection, q } }));
const renderQ = (ui: React.ReactElement) => render(ui, { wrapper: queryWrapper().wrapper });
const file = (name: string) => ({
  path: `C:/case/${name}`,
  name,
  extension: name.split(".").at(-1),
});
const pageOf = (kind: string, total: number, make: (index: number) => object) => (url: URL) => {
  const offset = Number(url.searchParams.get("offset") ?? 0);
  const limit = Number(url.searchParams.get("limit") ?? 0);
  const count = Math.max(0, Math.min(limit, total - offset));
  return jsonResponse({
    artifacts: {
      [kind]: { total, artifacts: Array.from({ length: count }, (_, i) => make(offset + i)) },
    },
  });
};

describe("wall clocks without a recorded zone are never shifted into the display zone", () => {
  const exif = (zone: string) =>
    row({
      rowKey: "p1",
      artifactType: "media-image",
      timestamp: "2024-01-02T09:00:00",
      fields: { details: { timestamp_timezone: zone, gps_latitude: 37.5, gps_longitude: 127 } },
    });

  it.each(["exif-local", "local-unknown"])("a card shows the %s time as written", (zone) => {
    const model = cardModel(exif(zone), "Asia/Seoul");
    expect(model.time).toBe("2024-01-02 09:00:00 현지(미확정)");
    expect(cardModel(row({ rowKey: "u", timestamp: "2024-01-02T09:00:00Z" }), "Asia/Seoul").time).toBe(
      "2024-01-02 18:00:00 KST",
    );
  });

  it("the map table and its clusters show it as written", async () => {
    act(() => useAppStore.getState().navigate({ runId: "run-1", collection: "artifacts", tz: "Asia/Seoul" }));
    show({ id: "artifacts", kind: "media-image" });
    installFetch({
      "/artifacts": pageOf("media-image", 1, () => ({
        artifact_type: "media-image",
        path: "C:/case/p1.jpg",
        details: {
          timestamp: "2024-01-02T09:00:00",
          timestamp_timezone: "exif-local",
          gps_latitude: 37.5,
          gps_longitude: 127,
        },
      })),
    });
    renderQ(<MapView />);
    await screen.findByRole("table");
    expect(document.body.textContent).toContain("2024-01-02 09:00:00 현지(미확정)");
    expect(document.body.textContent).not.toContain("18:00:00");
  });

  it("a cluster's GPS time stays a UTC instant", () => {
    const base = exif("exif-local");
    const gps = {
      ...base,
      fields: { details: { ...(base.fields.details as object), gps_timestamp: "2024-01-02T00:00:00Z" } },
    };
    expect(clusterRows(geoRows([gps]))[0]).toMatchObject({
      first: "2024-01-02T00:00:00Z",
      firstZone: null,
    });
  });
});

describe("열 보기 on a node whose default view is thumbnails", () => {
  it("switches to the columns and back", () => {
    act(() =>
      useAppStore.getState().navigate({ runId: "run-1", collection: "artifacts", kind: "media-image" }),
    );
    const shown = () => {
      const { route } = useAppStore.getState();
      return effectiveView(route.view, { id: route.collection, kind: route.kind });
    };
    expect(shown()).toBe("thumbnails");
    act(() => switchView("columns"));
    expect(shown()).toBe("columns");
    expect(window.location.hash).toContain("view=columns");
    act(() => switchView("thumbnails"));
    expect(shown()).toBe("thumbnails");
  });
});

describe("chat order and conversations", () => {
  const message = (key: string, timestamp: string | null, details: Record<string, unknown> = {}) =>
    row({
      rowKey: key,
      artifactType: "mobile-message",
      fields: { details: { conversation_id: "c1", message_text: key, timestamp, ...details } },
    });

  it("a message without a time does not break the time order of the others", () => {
    const [conversation] = groupConversations([
      message("late", "2026-01-01T05:00:00Z"),
      message("no-time", null),
      message("early", "2026-01-01T01:00:00Z"),
      message("middle", "2026-01-01T03:00:00Z"),
    ]);
    const timed = conversation?.messages.map((m) => m.text).filter((text) => text !== "no-time");
    expect(timed).toEqual(["early", "middle", "late"]);
    expect(conversation?.messages).toHaveLength(4);
    expect(conversation?.lastTimestamp).toBe("2026-01-01T05:00:00Z");
  });

  it("two apps using the same thread id stay two conversations", () => {
    const conversations = groupConversations([
      message("w", "2026-01-01T01:00:00Z", { conversation_id: "1", service: "WhatsApp" }),
      message("s", "2026-01-01T02:00:00Z", { conversation_id: "1", service: "SMS" }),
    ]);
    expect(conversations.map((c) => [c.service, c.messages.length])).toEqual([
      ["SMS", 1],
      ["WhatsApp", 1],
    ]);
    expect(new Set(conversations.map((c) => c.id)).size).toBe(2);
  });

  const chatPages = (failing: boolean, first: (index: number) => object) => (url: URL) =>
    failing && Number(url.searchParams.get("offset")) >= PAGE_SIZE
      ? jsonResponse({ detail: "출력 파일을 읽을 수 없습니다" }, 422)
      : pageOf("mobile-export", PAGE_SIZE * 2, first)(url);

  it("a failed later page is disclosed beside the loaded conversations", async () => {
    show({ id: "artifacts", kind: "mobile-export" });
    installFetch({
      "/artifacts": chatPages(true, (i) => ({
        artifact_type: "mobile-message",
        details: { conversation_id: "c1", message_text: `m${i}`, timestamp: "2026-01-01T00:00:00Z" },
      })),
    });
    renderQ(<ChatView />);
    await screen.findByRole("listbox");
    expect((await screen.findByRole("alert")).textContent).toContain("출력 파일을 읽을 수 없습니다");
  });

  it("a failed later page ends the search for messages instead of waiting forever", async () => {
    show({ id: "artifacts", kind: "mobile-export" });
    installFetch({
      "/artifacts": chatPages(true, () => ({ artifact_type: "mobile-contact", details: {} })),
    });
    renderQ(<ChatView />);
    expect((await screen.findByRole("alert")).textContent).toContain("출력 파일을 읽을 수 없습니다");
  });
});

describe("thumbnails", () => {
  const media = (names: string[]) => () =>
    jsonResponse({
      artifacts: {
        "media-image": {
          total: names.length,
          artifacts: names.map((name) => ({
            artifact_type: "media-image",
            path: `C:/case/${name}`,
            details: {},
          })),
        },
      },
    });

  it.each([
    [
      "an extension filter",
      () => useFilterStore.setState({ filters: { ...EMPTY_FILTERS, ext: ["png"] } }),
      {},
    ],
    ["a text filter", () => {}, { q: "keep" }],
    ["a category", () => {}, { category: "documents" }],
  ] as const)("%s also excludes the pictures read from the media artifacts", async (_name, filter, node) => {
    filter();
    show(
      { id: "files", ...("category" in node ? { category: node.category } : {}) },
      "q" in node ? node.q : "",
    );
    installFetch({
      "/files": () => jsonResponse({ candidates: [file("keep.png")], total: 1, matched: 1 }),
      "/artifacts": media(["other.jpg"]),
      "/source-thumbnail": () => new Response("thumb"),
    });
    renderQ(<ThumbnailView />);
    await screen.findByRole("gridcell", { name: /keep\.png/ });
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)));
    expect(screen.queryByRole("gridcell", { name: /other\.jpg/ })).toBeNull();
  });

  it("a failed later page says so instead of searching forever", async () => {
    installFetch({
      "/files": (url) =>
        Number(url.searchParams.get("offset")) >= PAGE_SIZE
          ? jsonResponse({ detail: "출력 파일을 읽을 수 없습니다" }, 422)
          : jsonResponse({
              candidates: Array.from({ length: PAGE_SIZE }, (_, i) => file(`n${i}.txt`)),
              total: PAGE_SIZE * 2,
            }),
      "/artifacts": media([]),
    });
    renderQ(<ThumbnailView />);
    expect((await screen.findByRole("alert")).textContent).toContain("출력 파일을 읽을 수 없습니다");
  });

  it("sorts by the instant the grid shows: a time without an offset is UTC", () => {
    const rows = [
      row({ rowKey: "five", timestamp: "2025-01-01T05:00:00" }),
      row({ rowKey: "three", timestamp: "2025-01-01T03:00:00Z" }),
    ];
    expect(sortThumbs(rows, "date-asc").map((r) => r.rowKey)).toEqual(["three", "five"]);
  });
});

describe("cards", () => {
  const files = (failing: boolean) => (url: URL) =>
    failing && Number(url.searchParams.get("offset")) >= PAGE_SIZE
      ? jsonResponse({ detail: "출력 파일을 읽을 수 없습니다" }, 422)
      : jsonResponse({
          candidates: Array.from({ length: PAGE_SIZE }, (_, i) => file(`n${i}.txt`)),
          total: PAGE_SIZE * 30,
        });

  it("a failed page is an error, not 'no matching rows'", async () => {
    useFilterStore.setState({ filters: { ...EMPTY_FILTERS, tags: ["없는태그"] } });
    installFetch({ "/files": files(true) });
    renderQ(<CardView />);
    expect((await screen.findByRole("alert")).textContent).toContain("출력 파일을 읽을 수 없습니다");
    expect(screen.queryByText("조건에 맞는 행이 없습니다.")).toBeNull();
  });

  it("a count of loaded rows only is a lower bound while pages remain", async () => {
    useFilterStore.setState({ filters: { ...EMPTY_FILTERS, path: "n1.txt" } });
    installFetch({ "/files": files(false) });
    renderQ(<CardView />);
    const list = await screen.findByTestId("card-list");
    await waitFor(() => expect(list.getAttribute("aria-label")).toMatch(/건 이상$/));
  });

  it("a 유형 column text selects the same types as the grid", async () => {
    useFilterStore.setState({
      filters: { ...EMPTY_FILTERS, columns: [{ col: "type", op: ":", value: "wer" }] },
    });
    show({ id: "artifacts", kind: "windows-system" });
    const calls = installFetch({
      "/tree": () =>
        jsonResponse({
          run_id: "run-1",
          nodes: [
            {
              id: "artifacts:windows-system",
              label: "시스템",
              count: 1,
              collection: "artifacts",
              kind: "windows-system",
              artifact_type_counts: { "wer-report": 1, "other-row": 3 },
            },
          ],
        }),
      "/artifacts": pageOf("windows-system", 1, () => ({ artifact_type: "wer-report", details: {} })),
    });
    renderQ(<CardView />);
    await waitFor(() =>
      expect(
        calls.some((call) =>
          new URL(call.url, "http://x").searchParams.getAll("artifact_type").includes("wer-report"),
        ),
      ).toBe(true),
    );
  });
});

describe("row histogram", () => {
  it("a failed page is an error, not 'no rows'", async () => {
    useFilterStore.setState({ filters: { ...EMPTY_FILTERS, tags: ["없는태그"] } });
    installFetch({
      "/files": (url) =>
        Number(url.searchParams.get("offset")) >= PAGE_SIZE
          ? jsonResponse({ detail: "출력 파일을 읽을 수 없습니다" }, 422)
          : jsonResponse({
              candidates: Array.from({ length: PAGE_SIZE }, (_, i) => file(`n${i}.txt`)),
              total: PAGE_SIZE * 2,
            }),
    });
    renderQ(<HistogramView />);
    expect((await screen.findByRole("alert")).textContent).toContain("출력 파일을 읽을 수 없습니다");
  });
});
