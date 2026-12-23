import { MAIL_CATEGORY } from "../../../contracts/collection";
import { MAIL_TYPE_OF_KIND } from "../categories";
import { targetKey } from "../domains";
import { a } from "../domains/targets";
import { UNKNOWN_COUNT } from "./analysisCounts";
import { domainNodeCount } from "./domainCounts";
import type { DomainRoute, TreeModelInput, TreeModelNode } from "./types";

/**
 * WHY: the server sorts a whole evidence list only within one artifact kind, so the node opens the
 * kind when only one holds mails, else the category that lists the kinds together.
 */
export function mailNode(input: TreeModelInput): TreeModelNode {
  const sources = Object.entries(MAIL_TYPE_OF_KIND).map(([kind, type]) => ({
    kind,
    type,
    state: domainNodeCount(a(kind, [type]), input),
  }));
  const holding = sources.filter(({ state }) => state.count !== 0 && !state.live);
  const counts = holding.map(({ state }) => state.count);
  const known = counts.every((count) => typeof count === "number");
  const [first] = sources;
  const [only] = holding;
  const route: DomainRoute =
    only && holding.length > 1
      ? {
          collection: "artifacts",
          category: MAIL_CATEGORY,
          types: [...new Set(Object.values(MAIL_TYPE_OF_KIND))],
        }
      : { collection: "artifacts", kind: (only ?? first)?.kind, types: [(only ?? first)?.type as string] };
  const { live, disabledReason, marker } = (sources.find(({ state }) => state.live) ?? first)?.state ?? {};
  return {
    id: "mail",
    label: "메일",
    icon: "mail",
    count: known
      ? counts.reduce<number>((sum, count) => sum + (count as number), 0)
      : input.tree
        ? UNKNOWN_COUNT
        : undefined,
    route: {
      collection: route.collection,
      ...(route.kind ? { kind: route.kind } : {}),
      ...(route.category ? { category: route.category } : {}),
    },
    target: route,
    selectKey: targetKey(route),
    ...(live && marker ? { marker } : {}),
    ...(only ? {} : { disabledReason }),
  };
}
