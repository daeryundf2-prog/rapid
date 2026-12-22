import { COLLECTION_LABEL } from "../app/collections";
import { useCommandContext, useCommands } from "../commands/registry";
import { reviewScope } from "../commands/verdict";
import { STAGE_DEFS } from "../features/stages/stages";
import { stageHasViewer, stageOf } from "../router";
import { useAppStore } from "../state/store";

/** "탐색 › 타임라인" (the review collection reads 검토 보드, the stage's own word). */
export function whereText(collection: string | null): string {
  if (!collection) return "";
  const stage = STAGE_DEFS[stageOf({ collection: collection as never })];
  const label = (COLLECTION_LABEL as Record<string, string>)[collection];
  const name = collection === "review" ? "검토 보드" : (label ?? collection);
  return stage.label === name ? name : `${stage.label} › ${name}`;
}

export function ContextHint() {
  const ctx = useCommandContext();
  // WHY: the verdict scope reads the mounted list, which has no store of its own: a list registers its commands when it mounts.
  useCommands();
  // The scope reads the viewer row; subscribe so its label follows the row and its verdict.
  useAppStore((s) => s.viewerRow);
  const judging = useAppStore((s) => stageHasViewer(stageOf(s.route)));
  if (!ctx.runId) return null;
  const where = whereText(ctx.collection);
  const scope = reviewScope(ctx);
  return (
    <div className="status-hint" data-testid="status-hint">
      {where ? <span className="status-hint-where">{where}</span> : null}
      {judging && scope.kind !== "none" ? (
        <span className="status-hint-scope" data-testid="status-hint-scope" data-scope={scope.kind}>
          판정 대상 <strong>{scope.label}</strong>
        </span>
      ) : null}
    </div>
  );
}
