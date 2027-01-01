import type { RunSummary, RunTree } from "../../../api/runs";
import type { IconName } from "../../../icons";
import { targetKey } from "../domains";
import { NON_EVIDENCE_NOTE } from "../domains/targets";
import { UNKNOWN_COUNT } from "./analysisCounts";
import { NO_DATA_REASON, PARTIAL_ZERO_REASON } from "./domainCounts";
import { FILE_FLAG_LISTS } from "./flags";
import type { DomainRoute, TreeModelNode } from "./types";

/**
 * WHY: counts and lists of a question come from the server (api/app/questions.py) so that they cannot differ. `source` is
 * the evidence node whose state says why there is no answer, `members` the related lists under the question.
 */
export const TREE_QUESTIONS: ReadonlyArray<{
  id: string;
  label: string;
  caption: string;
  icon: IconName;
  source: string;
  members: readonly string[];
}> = [
  {
    id: "exec",
    label: "실행",
    caption: "프로그램을 실행한 기록(ShimCache·Amcache 제외)",
    icon: "play",
    source: "domain:execution:exec-all",
    members: ["domain:execution"],
  },
  {
    id: "usb",
    label: "USB·장치",
    caption: "연결했던 USB·저장 장치",
    icon: "hard-drive",
    source: "domain:devices:dev-usb-registry",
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
    caption: "로그온 기록과 사용자 계정",
    icon: "user",
    source: "domain:eventlog:evt-logon",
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
    caption: "휴지통, 숨은 스트림, 지워진 기록의 흔적",
    icon: "trash",
    source: "domain:filesystem:fs-recycle",
    members: [
      "domain:filesystem:fs-recycle",
      "domain:filesystem:fs-indx",
      "domain:filesystem:fs-timestamp-mismatch-deleted",
      "domain:registry:reg-recovery",
      "flags:rule:antiforensics.tool_present",
      "flags:rule:antiforensics.wiper_run_after_incident",
      "flags:rule:eventlog.log_cleared",
      "flags:rule:browser.history_cleared",
      "flags:rule:ntfs.mass_change",
      "domain:filesystem:fs-vss-shadow-copy",
      "domain:anti-forensics:af-ads",
      "domain:anti-forensics:af-vm",
      "domain:anti-forensics:af-crypto-wallets",
      "domain:anti-forensics:af-bitlocker-keys",
    ],
  },
  {
    id: "photo",
    label: "사진",
    caption: "사진 파일",
    icon: "image",
    source: "domain:media:media-images",
    members: [
      "domain:media:media-images",
      "domain:media:media-images-carved",
      "domain:media:media-images-cached",
    ],
  },
  {
    id: "docs",
    label: "문서",
    caption: "문서 파일과 메일 본문",
    icon: "file-text",
    source: "docs",
    members: [
      "domain:media:media-doc-risk",
      "domain:media:media-doc-lock",
      "domain:registry:reg-office-mru",
      "domain:execution:exec-lnk",
      "domain:execution:exec-jumplist-entries",
    ],
  },
  {
    id: "mail",
    label: "메일",
    caption: "주고받은 메일",
    icon: "mail",
    source: "domain:messaging:msg-email-messages",
    members: [],
  },
  {
    id: "browser",
    label: "브라우저",
    caption: "브라우저에 남은 기록",
    icon: "globe",
    source: "domain:web:web-all",
    members: ["domain:web"],
  },
  {
    id: "download",
    label: "다운로드",
    caption: "인터넷에서 받은 파일",
    icon: "download",
    source: "domain:web:web-downloads",
    members: [
      "domain:web:web-downloads",
      "domain:web:web-downloads-macos",
      "domain:anti-forensics:af-zone",
      "domain:os:os-macos-quarantine",
    ],
  },
  {
    id: "time",
    label: "타임라인",
    caption: "시각이 있는 모든 기록",
    icon: "clock",
    source: "timeline",
    members: [],
  },
];

const QUESTION_TASKS: Readonly<Record<string, readonly string[]>> = {
  exec: ["windows-execution"],
  usb: ["windows-registry", "windows-os-account", "windows-system"],
  logon: ["eventlog", "windows-os-account"],
  hidden: ["windows-filesystem", "windows-registry"],
  photo: ["media-image"],
  docs: ["docs"],
  mail: ["email", "email-clients", "cloud-export"],
  browser: ["browser"],
  download: ["browser", "windows-filesystem"],
  time: ["timeline"],
};
const NOT_RUN: ReadonlySet<string> = new Set(["skipped", "failed", "cancelled"]);
const GAP_LABEL = { unprocessed: "처리 안 함", partial: "일부만 처리" } as const;

export function planTaskStates(summary: RunSummary | undefined): ReadonlyMap<string, string> {
  const tasks = summary?.plan?.groups?.flatMap((group) => group.tasks ?? []) ?? [];
  return new Map(tasks.map((task) => [task.id, task.status]));
}

export function questionGap(
  id: string,
  tasks: ReadonlyMap<string, string>,
): keyof typeof GAP_LABEL | undefined {
  if (tasks.get("image-extract") === "partial") return "partial";
  const states = (QUESTION_TASKS[id] ?? []).flatMap((task) => tasks.get(task) ?? []);
  const notRun = states.filter((state) => NOT_RUN.has(state)).length;
  if (states.length > 0 && notRun === states.length) return "unprocessed";
  return notRun > 0 || states.includes("partial") ? "partial" : undefined;
}

const DELETED_FILES_CAPTION = "삭제된 파일";

export function findTreeNode(nodes: readonly TreeModelNode[], id: string): TreeModelNode | undefined {
  for (const node of nodes) {
    if (node.id === id) return node;
    const hit = node.children ? findTreeNode(node.children, id) : undefined;
    if (hit) return hit;
  }
  return undefined;
}

function cloneShown(node: TreeModelNode, prefix: string): TreeModelNode | undefined {
  if (node.hiddenReason || node.checkedEmpty || node.note === NON_EVIDENCE_NOTE) return undefined;
  const children = node.children?.flatMap((child) => cloneShown(child, prefix) ?? []);
  return {
    ...node,
    id: `${prefix}${node.id}`,
    children: children?.length ? children : undefined,
  };
}

function memberNodes(pool: readonly TreeModelNode[], id: string): TreeModelNode[] {
  if (id.startsWith("flags:rule:"))
    return [id, ...FILE_FLAG_LISTS.map((list) => `${id}:${list}`)].flatMap(
      (each) => findTreeNode(pool, each) ?? [],
    );
  const node = findTreeNode(pool, id);
  if (!node) return [];
  return node.toggleOnly ? (node.children ?? []) : [node];
}

const NOT_COUNTED_YET = "이 질문에 해당하는 기록을 아직 세는 중입니다. 숫자가 나온 뒤에 누르세요";

// WHY: Examiners ask the same questions of every evidence set; a top-level node per question opens its list in one click, while the source domains stay complete one level down.
export function questionNodes(
  tree: RunTree | undefined,
  pool: readonly TreeModelNode[],
  tasks: ReadonlyMap<string, string> = new Map(),
): TreeModelNode[] {
  return TREE_QUESTIONS.map((question) => {
    const answer = tree?.questions?.find((item) => item.id === question.id);
    const source = findTreeNode(pool, question.source);
    const target: DomainRoute = answer?.rows ?? { collection: "artifacts" };
    const selectKey = targetKey(target);
    const prefix = `question:${question.id}:`;
    const members = question.members
      .flatMap((id) => memberNodes(pool, id))
      .filter((node) => node.selectKey !== selectKey)
      .flatMap((node) => cloneShown(node, prefix) ?? []);
    const caption = target.collection === "files" ? DELETED_FILES_CAPTION : question.caption;
    const remark = answer?.remark;
    // WHY: while its artifact collector is still to run, no rows yet is not an answer.
    const waiting = !answer?.count && source?.count === undefined && Boolean(source?.disabledReason);
    // WHY: the server names a result file it cannot read; the evidence rows it held are unknown, not 0.
    const unread = !waiting && answer?.count === null && Boolean(remark);
    const count = waiting ? undefined : unread ? UNKNOWN_COUNT : (answer?.count ?? undefined);
    const empty = count === 0;
    const gap = empty && !waiting ? questionGap(question.id, tasks) : undefined;
    // WHY: evidence: until the server names the rows of a question, its list is that of every record, which are no answer.
    const reason = !tree
      ? NOT_COUNTED_YET
      : waiting
        ? source?.disabledReason
        : gap === "partial"
          ? [PARTIAL_ZERO_REASON, remark].filter(Boolean).join(". ")
          : empty
            ? remark
              ? `${caption} 없음. ${remark}`
              : (source?.disabledReason ?? NO_DATA_REASON)
            : undefined;
    const marker = waiting ? source?.marker : unread ? "확인 못 함" : gap && GAP_LABEL[gap];
    return {
      id: `question:${question.id}`,
      label: question.label,
      icon: question.icon,
      count,
      strongCount: true,
      route: {
        collection: target.collection,
        ...(target.kind ? { kind: target.kind } : {}),
        ...(target.category ? { category: target.category } : {}),
      },
      target,
      selectKey,
      caption: remark && !empty ? `${caption} (${remark})` : caption,
      ...(remark ? { remark } : {}),
      ...(reason ? { disabledReason: reason } : {}),
      ...(marker ? { marker } : {}),
      ...(source?.selectKey === selectKey && source.flagCounts ? { flagCounts: source.flagCounts } : {}),
      note: caption,
      ...(members.length ? { children: members } : {}),
    };
  });
}
