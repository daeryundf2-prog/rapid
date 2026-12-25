import { useRunsPoll } from "../../api/runsProgress";
import { focusGridWhenReady } from "../../commands/paneFocus";
import type { CollectionId, ReviewStatus } from "../../contracts/collection";
import { isRunActive } from "../../state/slices/runs";
import { useAppStore } from "../../state/store";

export interface CaseRoute {
  runId: string;
  collection: CollectionId;
  /** Artifact kind (collection === "artifacts") or review status (collection === "review"). */
  kind?: string;
  status?: ReviewStatus;
  /** Artifact category node (collection === "artifacts", no kind): `?category=<id>`. */
  category?: string;
}

/** Push a route through the S1 router (keeps the viewer row within the same run, plan U1). */
export function navigate(route: CaseRoute): void {
  useAppStore.getState().openCollection(route.collection, {
    runId: route.runId,
    kind: route.kind,
    status: route.status,
    category: route.category,
  });
  // Tree / palette navigation lands in the grid: J and Enter work without a click.
  focusGridWhenReady();
}

// ---- live run progress ------------------------------------------------------

export interface RunLive {
  /** this run is queued/running. */
  active: boolean;
  completed: number | null;
}

/** Backed by the shell's single runs poller (api/runsProgress.ts, shared react-query entry). */
export function useRunLive(runId: string | null): RunLive {
  const rows = useRunsPoll().data ?? [];
  const mine = runId ? rows.find((r) => r.run_id === runId) : undefined;
  return {
    active: isRunActive(mine),
    completed: mine?.progress?.completed_count ?? null,
  };
}
