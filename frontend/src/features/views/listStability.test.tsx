// biome-ignore-all lint/a11y: tests drive ARIA widgets through their DOM roles
/** WHY: evidence view: 썸네일·대화·시간 개요: what the analyst is on stays put while pages load, and a failed page is said. */
import { act, cleanup, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resetCommandRegistry } from "../../commands/registry";
import { resetAppStore, useAppStore } from "../../state/store";
import { useFilterStore } from "../filters/filterStore";
import { useGridLocalStore } from "../grid/adapter";
import { installFetch, jsonResponse, mockLayout, queryWrapper, resetGridStore } from "../grid/testSupport";
import { PAGE_SIZE } from "../grid/useCollectionQuery";
import { currentRowSource } from "../review/rowSource";
import { ChatView } from "./ChatView";
import { ThumbnailView } from "./ThumbnailView";
import { TimelineStrip } from "./TimelineStrip";

configure({ asyncUtilTimeout: 5000 });
let restoreLayout: () => void = () => {};

beforeEach(() => {
  resetCommandRegistry();
  resetAppStore();
  resetGridStore();
  useFilterStore.getState().patchFilters({ from: undefined, to: undefined });
  restoreLayout = mockLayout(800, 600);
});
afterEach(() => {
  cleanup();
  restoreLayout();
  resetCommandRegistry();
  vi.unstubAllGlobals();
});

function show(ui: React.ReactElement) {
  const { wrapper } = queryWrapper();
  return render(ui, { wrapper });
}

const thumb = () => new Response("thumb", { status: 200 });

/** WHY: evidence view: `/files` whose second page waits for `gate`; page 1 is z…jpg, page 2 a…jpg (sorted before it). */
function twoPages(second: () => Promise<Response> | Response) {
  return (url: URL) => {
    const offset = Number(url.searchParams.get("offset") ?? 0);
    if (offset >= PAGE_SIZE) return second();
    return jsonResponse({
      candidates: Array.from({ length: PAGE_SIZE }, (_, i) =>
        i < 3
          ? { path: `C:/case/z${i}.jpg`, name: `z${i}.jpg`, extension: "jpg" }
          : { path: `C:/case/n${i}.txt`, name: `n${i}.txt`, extension: "txt" },
      ),
      total: PAGE_SIZE + 2,
    });
  };
}

it("the picture under the cursor stays under it when later pages sort in before it", async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  installFetch({
    "/files": twoPages(async () => {
      await gate;
      return jsonResponse({
        candidates: ["a0", "a1"].map((n) => ({
          path: `C:/case/${n}.jpg`,
          name: `${n}.jpg`,
          extension: "jpg",
        })),
        total: PAGE_SIZE + 2,
      });
    }),
    "/artifacts": () => jsonResponse({ artifacts: { "media-image": { artifacts: [], total: 0 } } }),
    "/source-thumbnail": thumb,
  });
  show(<ThumbnailView />);
  const grid = await screen.findByRole("grid", { name: /이미지 3개/ });
  const second = await waitFor(() => {
    const cell = grid.querySelector<HTMLElement>('[data-thumb-index="1"]');
    expect(cell).not.toBeNull();
    return cell as HTMLElement;
  });
  act(() => second.focus());
  expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/z1.jpg");
  await act(async () => release());
  await screen.findByRole("grid", { name: /이미지 5개/ });
  expect(grid.querySelector("[data-active]")?.getAttribute("aria-label")).toContain("z1.jpg");
  await waitFor(() => expect(document.activeElement?.getAttribute("aria-label")).toContain("z1.jpg"));
  expect(currentRowSource()?.getFocusedRow?.()?.sourcePath).toBe("C:/case/z1.jpg");
  act(() => void currentRowSource()?.moveFocus?.({ step: 1, domFocus: false }));
  expect(useGridLocalStore.getState().target?.sourcePath).toBe("C:/case/z2.jpg");
});

it("scrolling a focused picture away and back never pulls focus out of a text box", async () => {
  installFetch({
    "/files": () =>
      jsonResponse({
        candidates: Array.from({ length: 200 }, (_, i) => {
          const name = `p${String(i).padStart(3, "0")}.jpg`;
          return { path: `C:/case/${name}`, name, extension: "jpg" };
        }),
        total: 200,
      }),
    "/artifacts": () => jsonResponse({ artifacts: { "media-image": { artifacts: [], total: 0 } } }),
    "/source-thumbnail": thumb,
  });
  show(
    <>
      <ThumbnailView />
      <textarea aria-label="메모" />
    </>,
  );
  const grid = await screen.findByRole("grid", { name: /이미지 200개/ });
  const tile = () => grid.querySelector<HTMLElement>('[data-thumb-index="1"]');
  await waitFor(() => expect(tile()).not.toBeNull());
  act(() => tile()?.focus());
  const scrollTo = async (top: number) => {
    for (let el: HTMLElement | null = grid; el; el = el.parentElement) {
      el.scrollTop = top;
      fireEvent.scroll(el);
    }
    await act(async () => {});
  };
  await scrollTo(4000);
  await waitFor(() => expect(tile()).toBeNull());
  const note = screen.getByRole("textbox", { name: "메모" });
  act(() => note.focus());
  await scrollTo(0);
  await waitFor(() => expect(tile()).not.toBeNull());
  expect(document.activeElement).toBe(note);
});

it("a page that fails while no picture is found yet ends the search with an error and a retry", async () => {
  let failing = true;
  installFetch({
    "/files": (url) => {
      if (Number(url.searchParams.get("offset")) >= PAGE_SIZE) {
        return failing
          ? jsonResponse({ detail: "출력 파일을 읽지 못했습니다" }, 400)
          : jsonResponse({
              candidates: [{ path: "C:/case/late.jpg", name: "late.jpg", extension: "jpg" }],
              total: PAGE_SIZE + 1,
            });
      }
      return jsonResponse({
        candidates: Array.from({ length: PAGE_SIZE }, (_, i) => ({
          path: `C:/n${i}.txt`,
          name: `n${i}.txt`,
        })),
        total: PAGE_SIZE + 1,
      });
    },
    "/artifacts": () => jsonResponse({ artifacts: { "media-image": { artifacts: [], total: 0 } } }),
    "/source-thumbnail": thumb,
  });
  show(<ThumbnailView />);
  expect(await screen.findByText(/출력 파일을 읽지 못했습니다/)).toBeTruthy();
  failing = false;
  fireEvent.click(screen.getByRole("button", { name: "다시 불러오기" }));
  expect(await screen.findByRole("grid", { name: /이미지 1개/ })).toBeTruthy();
});

it("pictures already shown do not hide that a later page failed", async () => {
  installFetch({
    "/files": twoPages(() => jsonResponse({ detail: "출력 파일을 읽지 못했습니다" }, 400)),
    "/artifacts": () => jsonResponse({ artifacts: { "media-image": { artifacts: [], total: 0 } } }),
    "/source-thumbnail": thumb,
  });
  show(<ThumbnailView />);
  await screen.findByRole("grid", { name: /이미지 3개/ });
  expect(await screen.findByText(/출력 파일을 읽지 못했습니다/)).toBeTruthy();
});

it("marking a picture that came from the image artifacts shows the verdict at once", async () => {
  let answer!: () => void;
  const gate = new Promise<void>((resolve) => {
    answer = resolve;
  });
  installFetch({
    "/files": () => jsonResponse({ candidates: [{ path: "C:/a.txt", name: "a.txt" }], total: 1 }),
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          "media-image": {
            total: 1,
            artifacts: [{ artifact_type: "media-image", path: "C:/case/p1.jpg", details: {} }],
          },
        },
      }),
    "/source-thumbnail": thumb,
    "/case-db/ensure": () => jsonResponse({ database: "D:/case.db", case_id: "c" }),
    "/review-batch": async () => {
      await gate;
      return jsonResponse({ ok: true });
    },
  });
  show(<ThumbnailView />);
  const grid = await screen.findByRole("grid", { name: /이미지 1개/ });
  const tile = await waitFor(() => {
    const cell = grid.querySelector<HTMLElement>('[role="gridcell"]');
    expect(cell).not.toBeNull();
    return cell as HTMLElement;
  });
  act(() => tile.focus());
  fireEvent.keyDown(tile, { key: " " });
  fireEvent.click(await screen.findByRole("button", { name: "관련 있음" }));
  await waitFor(() =>
    expect(grid.querySelector('[role="gridcell"]')?.getAttribute("aria-label")).toContain("관련 있음"),
  );
  await act(async () => answer());
});

function chatRow(room: string, time: string, text: string) {
  return {
    artifact_type: "mobile-message",
    path: "C:/export/chat.json",
    details: { conversation_id: room, message_text: text, timestamp: time, sender: "kim" },
  };
}

it("the conversation on screen does not switch when a later page brings a newer one", async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" } },
  }));
  installFetch({
    "/artifacts": async (url) => {
      const later = Number(url.searchParams.get("offset")) >= PAGE_SIZE;
      if (later) await gate;
      return jsonResponse({
        artifacts: {
          "mobile-export": {
            artifacts: later
              ? [chatRow("room-new", "2026-05-01T00:00:00Z", "새 대화")]
              : Array.from({ length: PAGE_SIZE }, (_, i) =>
                  chatRow("room-old", `2026-01-01T00:00:${String(i % 60).padStart(2, "0")}Z`, `옛 대화 ${i}`),
                ),
            total: PAGE_SIZE + 1,
          },
        },
      });
    },
  });
  show(<ChatView />);
  await screen.findByRole("region", { name: "room-old 대화" });
  await act(async () => release());
  await screen.findByRole("listbox", { name: "대화 목록, 2개" });
  expect(screen.getByRole("region", { name: "room-old 대화" })).toBeTruthy();
  expect(screen.getByRole("option", { selected: true }).textContent).toContain("room-old");
});

it("a sent message without a sender name is the device owner's, not from an unknown sender", async () => {
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: "windows-phone-link" } },
  }));
  const message = (second: number, direction: string) => ({
    artifact_type: "phone-link-message",
    path: "C:/phone.db",
    details: {
      conversation_title: "kim",
      sender: "",
      recipient: direction === "outgoing" ? "+8210" : "",
      direction,
      message_text: `m${second}`,
      timestamp: `2026-01-01T00:00:0${second}Z`,
    },
  });
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          "windows-phone-link": { artifacts: [message(1, "unknown"), message(2, "outgoing")], total: 2 },
        },
      }),
  });
  show(<ChatView />);
  const sent = await screen.findByRole("listitem", { name: /m2/ });
  expect(sent.textContent).toContain("기기 사용자(발신)");
  expect(screen.getByRole("listitem", { name: /m1/ }).textContent).toContain("발신자 미상");
});

it("message times read in the console's display zone, like the grid, with the source text on hover", async () => {
  useAppStore.setState({ timezone: "Asia/Seoul" });
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" } },
  }));
  installFetch({
    "/artifacts": () =>
      jsonResponse({
        artifacts: {
          "mobile-export": {
            artifacts: [chatRow("room", "2026-03-01T16:15:51.460000+00:00", "안녕")],
            total: 1,
          },
        },
      }),
  });
  show(<ChatView />);
  const bubble = await screen.findByRole("listitem", { name: /2026-03-02 01:15:51 KST/ });
  const time = bubble.querySelector("time");
  expect(time?.textContent).toBe("2026-03-02 01:15:51 KST");
  expect(time?.title).toContain("원문 2026-03-01T16:15:51.460000+00:00");
  expect(screen.getByRole("option").textContent).toContain("2026-03-02 01:15:51 KST");
  useAppStore.setState({ timezone: null });
});

it("a message page that fails does not search forever", async () => {
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: "mobile-export" } },
  }));
  installFetch({
    "/artifacts": (url) =>
      Number(url.searchParams.get("offset")) >= PAGE_SIZE
        ? jsonResponse({ detail: "산출물이 손상됐습니다" }, 400)
        : jsonResponse({
            artifacts: {
              "mobile-export": {
                artifacts: Array.from({ length: PAGE_SIZE }, () => ({
                  artifact_type: "app-inventory",
                  path: "x",
                })),
                total: PAGE_SIZE + 1,
              },
            },
          }),
  });
  show(<ChatView />);
  expect(await screen.findByText(/산출물이 손상됐습니다/)).toBeTruthy();
  expect(screen.queryByText(/메시지를 찾는 중/)).toBeNull();
});

it("a drag released outside the bars applies the range and stops following the pointer", async () => {
  const start = Date.parse("2026-10-01T10:00:00Z");
  installFetch({
    "/timeline-histogram": () =>
      jsonResponse({
        total_events: 6,
        parsed_events: 6,
        unparsed_events: 0,
        bucket_seconds: 3600,
        bucket_count: 3,
        range_start: new Date(start).toISOString(),
        range_end: null,
        sources: [],
        buckets: [1, 2, 3].map((count, index) => ({
          index,
          start: new Date(start + index * 3600_000).toISOString(),
          end: new Date(start + (index + 1) * 3600_000).toISOString(),
          count,
        })),
      }),
  });
  show(<TimelineStrip runId="r1" />);
  const group = await screen.findByRole("group", { name: /시간 막대/ });
  const cols = [...group.querySelectorAll<HTMLElement>("button")];
  fireEvent.mouseDown(cols[0] as HTMLElement, { button: 0 });
  fireEvent.mouseEnter(cols[1] as HTMLElement);
  fireEvent.mouseUp(document.body);
  await waitFor(() => expect(useFilterStore.getState().filters.from).toBe("2026-10-01T10:00:00.000Z"));
  expect(useFilterStore.getState().filters.to).toBe("2026-10-01T11:59:59.999Z");
  expect(group.querySelector("[data-selected]")).toBeNull();
});
