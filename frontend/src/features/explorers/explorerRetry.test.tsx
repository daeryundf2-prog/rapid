// biome-ignore-all lint/a11y: tests drive the ARIA tree through its DOM roles
/** WHY: evidence completeness: 탐색 트리: a page that failed can be asked for again, and an unknown count is not 0. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { MediaGroups, RegistryKey } from "../../api/explorers";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import { ExplorerTree } from "./ExplorerTree";
import type { ExplorerChildPage, ExplorerTreeItem } from "./explorerTreeRows";
import { MediaExplorerPanel } from "./MediaExplorerPanel";
import { keyItem } from "./RegistryExplorer";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const item = (id: string, hasChildren = false): ExplorerTreeItem => ({ id, label: id, hasChildren });

function tree(loadChildren: (id: string, after: string | null) => Promise<ExplorerChildPage>) {
  render(
    <ExplorerTree
      label="트리"
      roots={[item("root", true)]}
      loadChildren={loadChildren}
      selectedId={null}
      onOpen={() => {}}
      resetKey="r"
    />,
  );
  const root = screen.getByRole("treeitem", { name: "root" });
  root.focus();
  fireEvent.keyDown(root, { key: "ArrowRight" });
}

it("a folder whose first page failed loads on a retry", async () => {
  let failing = true;
  tree(async () => {
    if (failing) throw new Error("연결 끊김");
    return { items: [item("child")], nextAfter: null, total: 1 };
  });
  const retry = await screen.findByRole("treeitem", { name: /다시 시도/ });
  expect(screen.getByText(/연결 끊김/)).toBeTruthy();
  failing = false;
  retry.focus();
  fireEvent.keyDown(retry, { key: "Enter" });
  expect(await screen.findByRole("treeitem", { name: "child" })).toBeTruthy();
  expect(screen.queryByText(/연결 끊김/)).toBeNull();
});

it("a failed next page keeps the loaded children and resumes after them", async () => {
  let failing = true;
  const asked: Array<string | null> = [];
  tree(async (_id, after) => {
    asked.push(after);
    if (after === null) return { items: [item("a")], nextAfter: "a", total: 2 };
    if (failing) throw new Error("시간 초과");
    return { items: [item("b")], nextAfter: null, total: 2 };
  });
  fireEvent.click(await screen.findByRole("treeitem", { name: /더 보기/ }));
  const retry = await screen.findByRole("treeitem", { name: /다시 시도/ });
  expect(screen.getByRole("treeitem", { name: "a" })).toBeTruthy();
  failing = false;
  fireEvent.click(retry);
  await waitFor(() => expect(screen.getByRole("treeitem", { name: "b" })).toBeTruthy());
  expect(screen.getAllByRole("treeitem", { name: "a" })).toHaveLength(1);
  expect(asked).toEqual([null, "a", "a"]);
});

it("a key whose value count was not collected is not read out as 0 values", () => {
  const key: RegistryKey = {
    name: "Run",
    key_path: "HKLM\\Run",
    last_written_at: null,
    value_count: null,
    subkey_count: 0,
    child_count: 0,
    has_children: false,
    record_index: null,
    synthetic: true,
    linked_row_count: 0,
  };
  expect(keyItem("h", key).description).not.toContain("값 0개");
  expect(keyItem("h", { ...key, value_count: 0 }).description).toContain("값 0개");
});

it("says when a camera group is larger than the images it can show or select", async () => {
  const groups: MediaGroups = {
    run_id: "r",
    by: "camera",
    groups: [{ key: "X100", label: "X100", count: 5000, sample_paths: [] }],
  };
  installFetch({
    "/media/groups": (url) =>
      jsonResponse(
        url.searchParams.has("key")
          ? {
              ...groups,
              key: "X100",
              paths: ["C:/a.jpg", "C:/b.jpg"],
              path_total: 5000,
              paths_truncated: true,
            }
          : groups,
      ),
  });
  renderWithClient(
    <MediaExplorerPanel
      runId="r"
      mode="groups"
      activePath={null}
      activeRefId={null}
      activeName=""
      loadedKeys={new Set(["c:/a.jpg"])}
      onNarrow={() => {}}
      onSelect={() => {}}
      onFocusPath={() => false}
      onOpenRecord={() => {}}
    />,
  );
  fireEvent.click(await screen.findByRole("button", { name: /X100/ }));
  expect(await screen.findByText(/5,000건 중 앞 2건/)).toBeTruthy();
});
