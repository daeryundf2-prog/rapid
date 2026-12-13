import type { CollectionId } from "../contracts/collection";
import type { Route } from "../router";
import { COLLECTION_LABEL, runDisplayName } from "./collections";

const BASE_TITLE = "RapidForensic";

const EXTRA_COLLECTION_LABELS: Partial<Record<CollectionId, string>> = {
  analysis: "추가 분석",
  "user-activity": "사용자 행위",
  "installed-programs": "설치 프로그램",
};

export function routeDocumentTitle(
  route: Route,
  run: { run_id: string; request?: { root?: string; output_dir?: string } } | null,
): string {
  if (!route.runId) return BASE_TITLE;
  const collection = route.collection ?? "intake";
  const label = COLLECTION_LABEL[collection] || EXTRA_COLLECTION_LABELS[collection] || "접수";
  const detail = route.kind ? `${label} (${route.kind})` : label;
  const runName = run ? runDisplayName(run) : route.runId.slice(0, 8);
  return `${detail} · ${runName} — ${BASE_TITLE}`;
}
