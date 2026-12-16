import type { Route } from "../router";
import { COLLECTION_LABEL, runDisplayName } from "./collections";

const BASE_TITLE = "RapidForensic";

export function routeDocumentTitle(
  route: Route,
  run: { run_id: string; request?: { root?: string; output_dir?: string } } | null,
): string {
  if (!route.runId) return BASE_TITLE;
  const collection = route.collection ?? "intake";
  const label = COLLECTION_LABEL[collection] || "접수";
  const detail = route.kind ? `${label} (${route.kind})` : label;
  const runName = run ? runDisplayName(run) : route.runId.slice(0, 8);
  return `${detail} · ${runName} — ${BASE_TITLE}`;
}
