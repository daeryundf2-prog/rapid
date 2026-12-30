import { afterEach, describe, expect, it, vi } from "vitest";
import { useAppStore } from "../../state/store";

const fetchArtifactRecord = vi.hoisted(() => vi.fn());
vi.mock("../../api/collections", async (load) => ({
  ...(await load<typeof import("../../api/collections")>()),
  fetchArtifactRecord,
}));

import { openArtifactRow } from "./openArtifactRow";

const RAW = { artifact_type: "windows-computer-name", path: "C:/ev/SYSTEM", record_index: 7, details: {} };

afterEach(() => useAppStore.getState().navigate({ runId: null, collection: null }));

describe("openArtifactRow", () => {
  it("shows the record before the list has found its row", async () => {
    fetchArtifactRecord.mockResolvedValue(RAW);
    await openArtifactRow("r1", "windows-registry", "windows-computer-name", 7);
    const { route, viewerRow, viewerTarget } = useAppStore.getState();
    expect(route).toMatchObject({ kind: "windows-registry", types: ["windows-computer-name"] });
    expect(viewerRow?.ref.locator).toBe("/artifacts/7");
    expect(viewerTarget?.sourcePath).toBe("C:/ev/SYSTEM");
  });

  it("opens nothing when the analyst went elsewhere meanwhile", async () => {
    let answer: (raw: unknown) => void = () => {};
    fetchArtifactRecord.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    const opening = openArtifactRow("r1", "windows-registry", "windows-computer-name", 7);
    useAppStore.getState().navigate({ runId: "r1", collection: "artifacts", kind: "eventlog" });
    answer(RAW);
    await opening;
    expect(useAppStore.getState().route.kind).toBe("eventlog");
    expect(useAppStore.getState().viewerRow).toBeNull();
  });
});
