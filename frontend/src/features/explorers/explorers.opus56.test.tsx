import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { ExplorerTree } from "./ExplorerTree";
import type { ExplorerChildPage } from "./explorerTreeRows";
import { MediaExplorerPanel } from "./MediaExplorerPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const item = (id: string) => ({ id, label: id, hasChildren: false });

it("a folder page that failed can be loaded again, and keeps the rows it had", async () => {
  const pages: Array<ExplorerChildPage | Error> = [
    new Error("시간 초과"),
    { items: [item("Users")], nextAfter: "QQ", total: 2 },
    new Error("시간 초과"),
    { items: [item("Windows")], nextAfter: null, total: 2 },
  ];
  const asked: Array<string | null> = [];
  render(
    <ExplorerTree
      label="폴더"
      roots={[{ id: "dir:", label: "볼륨", hasChildren: true }]}
      loadChildren={async (_id, after) => {
        asked.push(after);
        const page = pages.shift();
        if (!page || page instanceof Error) throw page ?? new Error("없음");
        return page;
      }}
      selectedId={null}
      onOpen={() => {}}
      expandIds={["dir:"]}
      resetKey="r1"
    />,
  );
  fireEvent.click(await screen.findByRole("treeitem", { name: "다시 시도" }));
  fireEvent.click(await screen.findByRole("treeitem", { name: /더 보기/ }));
  fireEvent.click(await screen.findByRole("treeitem", { name: "다시 시도" }));
  expect(await screen.findByRole("treeitem", { name: "Windows" })).toBeTruthy();
  expect(screen.getAllByRole("treeitem", { name: "Users" })).toHaveLength(1);
  expect(asked).toEqual([null, null, "QQ", "QQ"]);
});

const panel = {
  runId: "r1",
  activePath: "C:/case/a.jpg",
  activeRefId: "0",
  activeName: "a.jpg",
  loadedKeys: new Set<string>(),
  onNarrow: () => {},
  onSelect: () => {},
  onFocusPath: () => false,
  onOpenRecord: () => {},
};

it("a cut list of similar images says so and heads the full count", async () => {
  installFetch({
    "/media/similar": () =>
      jsonResponse({
        run_id: "r1",
        items: [
          {
            path: "C:/n.jpg",
            name: "n.jpg",
            kind: "media-image",
            record_index: 2,
            distance: 3,
            same_hash: false,
          },
        ],
        counts: { indexed: 500, with_phash: 500, same_hash: 0, near: 240, matched: 240, returned: 1 },
      }),
    "/related-media": () => jsonResponse({ detail: "해시 색인을 읽지 못했습니다" }, 500),
  });
  renderWithClient(<MediaExplorerPanel {...panel} mode="related" />);
  expect(await screen.findByText(/pHash 근접\(≤ 8\) 240/)).toBeTruthy();
  expect(screen.getByText(/앞 1건만 받았습니다/)).toBeTruthy();
  await waitFor(() => expect(screen.getByText(/같은 해시 —/)).toBeTruthy());
});

it("a group larger than the server's path limit says which part the set holds", async () => {
  installFetch({
    "/media/groups": (url) =>
      jsonResponse({
        run_id: "r1",
        by: "camera",
        groups: [{ key: "", label: "카메라 정보 없음", count: 3000, sample_paths: [] }],
        ...(url.searchParams.has("key")
          ? { key: "", paths: ["C:/a.jpg", "C:/b.jpg"], path_total: 3000, paths_truncated: true }
          : {}),
      }),
  });
  renderWithClient(<MediaExplorerPanel {...panel} mode="groups" />);
  const list = await screen.findByRole("list", { name: "그룹" });
  fireEvent.click(within(list).getByRole("button"));
  expect(await screen.findByText(/3,000건 중 앞 2건만/)).toBeTruthy();
});
