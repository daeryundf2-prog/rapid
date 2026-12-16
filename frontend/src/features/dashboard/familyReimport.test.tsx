import { act, cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { resetArtifactCountsCache } from "../../api/collections";
import { resetAppStore, useAppStore } from "../../state/store";
import { ImportDialog } from "../case/ImportDialog";
import { mockFetch, type RecordedCall, renderWithQuery } from "../case/testUtils";
import { useCollectionQuery } from "../grid/useCollectionQuery";
import { ArtifactFamilyChart } from "./ArtifactFamilyChart";

const runId = "sample";
const job = (revision: number) => ({
  run_id: runId,
  status: "completed",
  origin: "imported",
  transition_log_profile: { head_hash: String(revision) },
});

function FamilyRows() {
  const { loadedRows } = useCollectionQuery({ ref: { id: "artifacts" }, offset: 0, limit: 50 }, { runId });
  return <p>{loadedRows.map((row) => row.ref.locator).join(", ")}</p>;
}

function Console() {
  const collection = useAppStore((s) => s.route.collection);
  return (
    <>
      {collection === "artifacts" ? <FamilyRows /> : <ArtifactFamilyChart runId={runId} />}
      <ImportDialog runIsActive={false} onClose={() => {}} />
    </>
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetAppStore();
  resetArtifactCountsCache();
});

it.each(["import", "poll"] as const)(
  "refreshes the bars, rows and cursor after a same-ID %s",
  async (change) => {
    let count = 1;
    const { calls } = mockFetch({
      "POST /api/runs/import": () => job(1), // WHY: identical summary, changed JSONL artifact.
      "GET /api/runs/sample/review-map": { marks: [] },
      "GET /api/runs/sample/artifact-family-counts": () => ({
        total_rows: count,
        families: [{ id: "browser-visit", label: "브라우저", count }],
        unclassified_types: [],
      }),
      "GET /api/runs/sample/artifacts": ({ url }: RecordedCall) => {
        const params = new URL(url, window.location.origin).searchParams;
        expect(params.getAll("catalog_family")).toEqual(["browser-visit"]);
        const after = params.get("after");
        // WHY: revision one has a scan-capped artifact window before its first matching row.
        if (count === 1 && !after) {
          return { cross_kind: { order: [], next_after: "kind:6:0", truncated: true } };
        }
        const indices = count === 1 ? [7] : after ? [] : [0, 1];
        return {
          artifacts: { kind: { artifacts: indices.map((record_index) => ({ record_index })) } },
          cross_kind: { order: indices.map((index) => ["kind", index]), matched: indices.length },
        };
      },
    });
    const intake = { runId, collection: "intake" } as const;
    resetAppStore({ route: intake, runs: [job(1)] });
    renderWithQuery(<Console />);
    fireEvent.click(await screen.findByRole("button", { name: "브라우저 1행 열기" }));
    await screen.findByText("/artifacts/7");
    act(() => useAppStore.getState().navigate(intake));
    await screen.findByRole("button", { name: "브라우저 1행 열기" });
    const countRequests = () => calls.filter(({ url }) => url.endsWith("/artifact-family-counts")).length;
    expect(countRequests()).toBe(1);

    count = 2;
    if (change === "import") {
      fireEvent.change(screen.getByLabelText("완료된 처리 작업의 출력 폴더"), {
        target: { value: "/synthetic/run" },
      });
      fireEvent.click(screen.getByRole("button", { name: "불러오기" }));
    } else {
      act(() => useAppStore.getState().setRuns([job(2)]));
    }

    fireEvent.click(await screen.findByRole("button", { name: "브라우저 2행 열기" }));
    await screen.findByText("/artifacts/0, /artifacts/1");
    expect(countRequests()).toBe(2);
  },
);
