import { useMemo } from "react";
import type { RunTree } from "../../api/runs";
import type { CollectionRef } from "../../contracts/collection";
import { useFilterStore } from "../filters/filterStore";
import { flagsPartialNotice, flagsUnavailableReason, mergedKindNode, policyAbsences } from "../tree/model";

/** What the run tree adds to an artifacts grid: 특이사항 / policy notices and the channel group labels. */
export function useRunTreeNotices(ref: CollectionRef, tree: RunTree | undefined) {
  // 특이사항 notices (U-F4): a flag filter on a run without a flag set says so (never an empty
  // grid without a reason); policy-dependent sources with no records read "부재 ≠ 미발생".
  const routeFlagsActive = useFilterStore((s) => Boolean(s.filters.flags?.length || s.filters.flagGrade));
  const flagNotices = useMemo(() => {
    const out: Array<{ id: string; text: string }> = [];
    if (ref.id !== "artifacts" || !tree) return out;
    const unavailable = flagsUnavailableReason(tree);
    if (routeFlagsActive && unavailable) out.push({ id: "missing", text: unavailable });
    // A partial flag set (some sources unreadable / corrupt flags skipped): say so on every
    // artifact grid, filtered or not — an empty 특이사항 cell may mean "not read".
    const partial = flagsPartialNotice(tree);
    if (partial) out.push({ id: "partial", text: partial });
    if (routeFlagsActive || ref.kind === "eventlog") {
      for (const absent of policyAbsences(tree)) {
        out.push({ id: `policy-${absent.id}`, text: `${absent.label}: ${absent.note}` });
      }
    }
    return out;
  }, [ref.id, ref.kind, tree, routeFlagsActive]);

  // 채널 chip labels: the run's `/tree` channel groups (Korean labels of core/eventlog_channels.py).
  const channelGroupLabels = useMemo(() => {
    const groups = mergedKindNode(tree, "eventlog")?.channel_groups;
    return groups?.length ? Object.fromEntries(groups.map((group) => [group.id, group.label])) : undefined;
  }, [tree]);
  return { flagNotices, channelGroupLabels };
}
