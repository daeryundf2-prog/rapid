/** Top-level question nodes (실행, USB·장치, 로그인·계정 …) that open an evidence list of the domains. */

import type { IconName } from "../../../icons";
import { NON_EVIDENCE_NOTE } from "../domains/targets";
import { NO_DATA_REASON } from "./domainCounts";
import type { TreeModelNode } from "./types";

// WHY: Question nodes open evidence lists by `buildTreeModel` id: the first `open` candidate with rows is opened, `members` (a domain = its children) are listed under it.
export const TREE_QUESTIONS: ReadonlyArray<{
  id: string;
  label: string;
  icon: IconName;
  open: readonly string[];
  members: readonly string[];
}> = [
  {
    id: "exec",
    label: "실행",
    icon: "play",
    open: ["domain:execution:exec-all"],
    members: ["domain:execution"],
  },
  {
    id: "usb",
    label: "USB·장치",
    icon: "hard-drive",
    open: ["domain:devices:dev-usb-registry", "domain:devices:dev-usb-mounted", "domain:devices:dev-usb"],
    members: [
      "domain:devices:dev-usb-registry",
      "domain:devices:dev-usb-mounted",
      "domain:devices:dev-usb",
      "domain:devices:dev-amcache",
    ],
  },
  {
    id: "logon",
    label: "로그인·계정",
    icon: "user",
    open: ["domain:eventlog:evt-logon", "domain:os:os-accounts", "domain:os:os-linux-sessions"],
    members: [
      "domain:eventlog:evt-logon",
      "domain:os:os-accounts",
      "domain:os:os-profiles",
      "domain:os:os-linux-sessions",
      "domain:os:os-linux-lastlog",
      "domain:devices:dev-rdp",
    ],
  },
  {
    id: "hidden",
    label: "삭제·은닉",
    icon: "trash",
    open: ["domain:filesystem:fs-indx", "domain:registry:reg-recovery", "domain:anti-forensics:af-ads"],
    members: [
      "domain:filesystem:fs-indx",
      "domain:filesystem:fs-timestamp-mismatch-deleted",
      "domain:registry:reg-recovery",
      "domain:filesystem:fs-vss-shadow-copy",
      "domain:anti-forensics",
    ],
  },
  {
    id: "photo",
    label: "사진",
    icon: "image",
    open: ["domain:media:media-images"],
    members: ["domain:media:media-images", "domain:media:media-images-carved"],
  },
  {
    id: "docs",
    label: "문서",
    icon: "file-text",
    open: ["domain:media:media-doc-risk", "docs"],
    members: [
      "domain:media:media-doc-risk",
      "domain:media:media-doc-lock",
      "domain:registry:reg-office-mru",
      "domain:execution:exec-lnk",
      "domain:execution:exec-jumplist-entries",
      "docs",
    ],
  },
  { id: "browser", label: "브라우저", icon: "globe", open: ["domain:web:web-all"], members: ["domain:web"] },
  { id: "time", label: "시간대", icon: "clock", open: ["timeline"], members: [] },
];

export function findTreeNode(nodes: readonly TreeModelNode[], id: string): TreeModelNode | undefined {
  for (const node of nodes) {
    if (node.id === id) return node;
    const hit = node.children ? findTreeNode(node.children, id) : undefined;
    if (hit) return hit;
  }
  return undefined;
}

function cloneShown(node: TreeModelNode, prefix: string): TreeModelNode | undefined {
  if (node.hiddenReason || node.note === NON_EVIDENCE_NOTE) return undefined;
  const children = node.children?.flatMap((child) => cloneShown(child, prefix) ?? []);
  return {
    ...node,
    id: `${prefix}${node.id}`,
    children: children?.length ? children : undefined,
  };
}

// WHY: Examiners ask the same eight questions of every evidence set; a top-level node per question opens its list in one click, while the source domains stay complete one level down.
export function questionNodes(pool: readonly TreeModelNode[]): TreeModelNode[] {
  return TREE_QUESTIONS.map((question) => {
    const candidates = question.open.flatMap((id) => findTreeNode(pool, id) ?? []);
    const open =
      candidates.find((node) => typeof node.count === "number" && node.count > 0 && !node.disabledReason) ??
      candidates[0];
    const prefix = `question:${question.id}:`;
    const members = question.members
      .flatMap((id) => {
        const node = findTreeNode(pool, id);
        return node?.toggleOnly ? (node.children ?? []) : node ? [node] : [];
      })
      .filter((node) => node.id !== open?.id)
      .flatMap((node) => cloneShown(node, prefix) ?? []);
    return {
      id: `question:${question.id}`,
      label: question.label,
      icon: question.icon,
      count: open?.count,
      strongCount: true,
      route: open?.route ?? { collection: "artifacts" },
      ...(open?.target ? { target: open.target } : {}),
      ...(open?.selectKey ? { selectKey: open.selectKey } : {}),
      ...(open?.disabledReason ? { disabledReason: open.disabledReason } : {}),
      ...(open?.marker ? { marker: open.marker } : {}),
      ...(open?.dimmed ? { dimmed: true } : {}),
      ...(open?.flagCounts ? { flagCounts: open.flagCounts } : {}),
      note: open ? `누르면 ‘${open.label}’ 목록이 열립니다` : NO_DATA_REASON,
      ...(open ? { opens: open.label } : {}),
      ...(members.length ? { children: members } : {}),
    };
  });
}
