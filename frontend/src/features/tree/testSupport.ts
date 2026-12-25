import { DOMAINS, flattenDomainNodes } from "./domains";
import type { DomainNodeDef } from "./domains/targets";

/** Every node, sub-nodes included. */
export const allNodes = (): Array<DomainNodeDef & { domain: string }> =>
  DOMAINS.flatMap((domain) =>
    flattenDomainNodes(domain.nodes).map((node) => ({ ...node, domain: domain.id })),
  );

export function domainNode(domain: string, id: string): DomainNodeDef {
  const found = allNodes().find((node) => node.domain === domain && node.id === id);
  if (!found) throw new Error(`${domain}/${id} missing`);
  return found;
}

/** Leaf nodes that are a type's home: not a cross-listing, a group or a column-filtered view. */
export function primaryNodes(kind: string, type: string) {
  return allNodes().filter(
    (node) =>
      node.target.collection === "artifacts" &&
      node.target.kind === kind &&
      node.target.types?.includes(type) &&
      !node.crossRef &&
      !node.children?.length &&
      !node.fieldChildren &&
      !node.target.fields &&
      !node.target.cf?.length,
  );
}
