import { fetchArtifactRecord } from "../../api/collections";
import { sameEvidenceRow } from "../../contracts/rowRef";
import { useAppStore } from "../../state/store";
import { artifactsCollection } from "../grid/columns/artifacts";
import { buildViewerTarget } from "../grid/gridCommands";
import { artifactRowRoute } from "./pivots";

/** How long the list waits for the record: one alone takes about half a second in a list of 500,000. */
const HEAD_START_MS = 1500;

/**
 * Opens the artifact row `index` of `kind`: the list narrowed to its type, and the record in the viewer at once.
 *
 * WHY: evidence: on a large case the narrowed list takes a while to be found, and until then the viewer had no record.
 */
export async function openArtifactRow(
  runId: string,
  kind: string,
  type: string,
  index: number,
): Promise<void> {
  const route = artifactRowRoute(runId, `artifacts_${kind}`, index);
  if (!route?.row) return;
  const ref = route.row;
  const from = useAppStore.getState().route;
  const record = fetchArtifactRecord(runId, kind, index).catch(() => null);
  // WHY: evidence: the server finds the narrowed list by reading every row, and a record asked for beside that waits for it.
  await Promise.race([record, new Promise((resolve) => setTimeout(resolve, HEAD_START_MS))]);
  if (useAppStore.getState().route !== from) return;
  useAppStore.getState().navigate({ ...route, types: [type] });
  const raw = await record;
  const { route: shown, viewerRow, setViewerTarget } = useAppStore.getState();
  if (!raw || viewerRow || shown.runId !== runId || !shown.row || !sameEvidenceRow(shown.row, ref)) return;
  const row = artifactsCollection.mapRow(raw, index, { ref: { id: "artifacts", kind } });
  setViewerTarget(buildViewerTarget(runId, row), { row, syncUrl: false });
}
