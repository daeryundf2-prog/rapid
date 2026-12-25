import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  fetchArtifactsPage,
  fetchFilesPage,
  fetchTimelinePage,
  resetArtifactCountsCache,
} from "../../api/collections";
import type { GridRow } from "../../contracts/collection";
import { resetAppStore, useAppStore } from "../../state/store";
import { ImportDialog } from "../case/ImportDialog";
import { COLLECTIONS } from "../grid/columns/index";
import { installFetch, jsonResponse, queryWrapper } from "../grid/testSupport";
import { useCollectionQuery } from "../grid/useCollectionQuery";
import { resetViewerAdapter, setViewerTarget, useViewerRowContext } from "./adapter";
import { resetArtifactRecords } from "./artifactRecordCache";
import { PARTIAL_COPY_REASON, useFullRecordStatus } from "./fullRecord";

const FULL_DETAILS = {
  file_name: "a.txt",
  mft_full_parser_profile: { stages: [{ name: "mft" }] },
  raw: { sender: "kim", nested: { a: 1 } },
};
const LIST_DETAILS = { file_name: "a.txt", raw: { sender: "kim" } };

function listRow(omitted: string[] | undefined, index = 42): GridRow {
  return COLLECTIONS.artifacts.mapRow(
    {
      artifact_type: "mft-entry",
      path: "C:/$MFT",
      details: LIST_DETAILS,
      record_index: index,
      _kind: "windows-filesystem",
      _index: index,
      ...(omitted ? { details_omitted: omitted } : {}),
    },
    0,
    { ref: { id: "artifacts", kind: "windows-filesystem" } },
  );
}

function show(row: GridRow): void {
  act(() => setViewerTarget({ ref: row.ref, runId: "run-1", sourcePath: row.sourcePath ?? null }, row));
}

beforeEach(() => {
  resetAppStore();
  resetViewerAdapter();
  resetArtifactCountsCache();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("view=list listing requests", () => {
  it("asks for lean artifact, files and timeline pages", async () => {
    const calls = installFetch({
      "/artifacts": () => jsonResponse({ artifacts: { "windows-filesystem": { artifacts: [], total: 0 } } }),
      "/files": () => jsonResponse({ candidates: [], pagination: { total: 0 } }),
      "/timeline": () => jsonResponse({ events: [], pagination: { total: 0 } }),
    });
    await fetchArtifactsPage("run-1", "windows-filesystem", 0, 100);
    await fetchFilesPage("run-1", 0, 100);
    await fetchTimelinePage("run-1", 0, 100);
    expect(calls.map((call) => new URL(call.url, "http://x").searchParams.get("view"))).toEqual([
      "list",
      "list",
      "list",
    ]);
  });

  it("keeps the dropped details keys on the grid row", () => {
    expect(listRow(["mft_full_parser_profile"]).fields.detailsOmitted).toEqual(["mft_full_parser_profile"]);
    expect(listRow(undefined).fields).not.toHaveProperty("detailsOmitted");
  });
});

describe("viewer full record", () => {
  it.each(["same-hash import", "changed-hash poll"])(
    "opens the replacement at the same index after a %s",
    async (change) => {
      const job = (hash: string) => ({
        run_id: "run-1",
        status: "completed",
        origin: "imported",
        transition_log_profile: { head_hash: hash },
      });
      resetAppStore({ runs: [job("first")] });
      let value = 1;
      const calls = installFetch({
        "/runs/import": () => jsonResponse(job("first")),
        "/artifacts": (url) => {
          const list = url.searchParams.get("view") === "list";
          const record = {
            record_index: 0,
            ...(list
              ? { details: { flat: value }, details_omitted: ["raw"] }
              : { details: { flat: value, raw: { nested: value } } }),
          };
          return jsonResponse({ artifacts: { kind: { artifacts: [record], total: 1 } } });
        },
      });
      const { wrapper } = queryWrapper();
      const grid = renderHook(
        () =>
          useCollectionQuery(
            { ref: { id: "artifacts", kind: "kind" }, offset: 0, limit: 50 },
            { runId: "run-1" },
          ),
        { wrapper },
      );
      const openRow = async () => {
        await waitFor(() =>
          expect(grid.result.current.loadedRows[0]?.fields.details).toEqual({ flat: value }),
        );
        const row = grid.result.current.loadedRows[0] as GridRow;
        expect(row.ref.locator).toBe("/artifacts/0");
        show(row);
        return renderHook(() => useViewerRowContext());
      };
      const first = await openRow();
      await waitFor(() =>
        expect(first.result.current?.fields.details).toEqual({ flat: 1, raw: { nested: 1 } }),
      );
      first.unmount();

      value = 2;
      if (change === "same-hash import") {
        render(<ImportDialog onClose={() => {}} />, { wrapper });
        fireEvent.change(screen.getByLabelText("완료된 처리 작업의 출력 폴더"), {
          target: { value: "/synthetic/run" },
        });
        fireEvent.click(screen.getByRole("button", { name: "불러오기" }));
      } else {
        act(() => useAppStore.getState().setRuns([job("second")]));
      }
      const second = await openRow();
      await waitFor(() =>
        expect(second.result.current?.fields.details).toEqual({ flat: 2, raw: { nested: 2 } }),
      );
      expect(
        calls.filter(({ url }) => url.includes("/artifacts?") && !url.includes("view=list")),
      ).toHaveLength(2);
    },
  );

  it("discards an outstanding response when the mounted record is invalidated and fetched again", async () => {
    const pending: Array<(response: Response) => void> = [];
    installFetch({ "/artifacts": () => new Promise<Response>((resolve) => pending.push(resolve)) });
    show(listRow(["raw"]));
    const { result } = renderHook(() => useViewerRowContext());
    await waitFor(() => expect(pending).toHaveLength(1));
    act(() => resetArtifactRecords());
    await waitFor(() => expect(pending).toHaveLength(2));
    const respond = async (request: number, value: number) => {
      await act(async () =>
        pending[request]?.(
          jsonResponse({
            artifacts: { "windows-filesystem": { artifacts: [{ record_index: 42, details: { value } }] } },
          }),
        ),
      );
    };
    await respond(0, 1);
    expect(result.current?.fields.details).toEqual(LIST_DETAILS);
    await respond(1, 2);
    await waitFor(() => expect(result.current?.fields.details).toEqual({ value: 2 }));
  });

  it("loads the full details of a list row once and swaps them in", async () => {
    const calls = installFetch({
      "/artifacts": () =>
        jsonResponse({
          artifacts: { "windows-filesystem": { artifacts: [{ record_index: 42, details: FULL_DETAILS }] } },
        }),
    });
    const row = listRow(["mft_full_parser_profile"]);
    show(row);
    const { result } = renderHook(() => useViewerRowContext());
    expect(result.current?.fields.details).toEqual(LIST_DETAILS);
    await waitFor(() => expect(result.current?.fields.details).toEqual(FULL_DETAILS));
    expect(result.current?.fields).not.toHaveProperty("detailsOmitted");
    expect(result.current?.title).toBe(row.title);
    expect(calls.map((call) => call.url)).toEqual([
      "/api/runs/run-1/artifacts?offset=42&limit=1&kind=windows-filesystem",
    ]);
    // Back to the same row: served from the cache, no second request.
    show(listRow(undefined, 7));
    show(row);
    await waitFor(() => expect(result.current?.fields.details).toEqual(FULL_DETAILS));
    expect(calls).toHaveLength(1);
  });

  it("requests nothing for a row that carries its whole details", () => {
    const calls = installFetch({});
    show(listRow(undefined));
    const { result } = renderHook(() => useViewerRowContext());
    expect(result.current?.fields.details).toEqual(LIST_DETAILS);
    expect(calls).toHaveLength(0);
  });

  it("reports the left-out keys until loaded, and a failure with a retry", async () => {
    let fail = true;
    const calls = installFetch({
      "/artifacts": () =>
        fail
          ? new Response("boom", { status: 500 })
          : jsonResponse({
              artifacts: {
                "windows-filesystem": { artifacts: [{ record_index: 42, details: FULL_DETAILS }] },
              },
            }),
    });
    const row = listRow(["mft_full_parser_profile", "raw.nested"]);
    const { result } = renderHook(() => useFullRecordStatus(row, "run-1"));
    expect(result.current).toMatchObject({
      status: "loading",
      omitted: ["mft_full_parser_profile", "raw.nested"],
    });
    await waitFor(() => expect(result.current?.status).toBe("failed"));
    fail = false;
    act(() => result.current?.retry());
    await waitFor(() => expect(result.current).toBeNull());
    expect(calls).toHaveLength(2);
    expect(PARTIAL_COPY_REASON).toContain("전체 레코드");
  });
});
