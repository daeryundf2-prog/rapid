/**
 * 탐색 domain tree (console-ia §4): forensic domains → nodes, one mapping line per node.
 *
 * A node maps to a collection view and its server filters: an artifact `kind`, repeated
 * `artifact_type` values of that kind (sent as `artifact_type=`; a typed node ALWAYS carries
 * its kind so the server pages one kind — a type emitted by two kinds gets one node per
 * kind), file extensions (`ext=`) or an
 * analysis node (job results, `#/case/{run}/explore/analysis/{node}`). Only nodes that map
 * to data the engine produces today are listed (P4 completes the table); a node whose
 * count is known to be 0 is dimmed with a reason, an unknown count shows "—".
 */

import { filesInventoryCategory } from "../../api/collections";
import { type ColumnFilter, type RecordFieldFilters, recordFieldsKey } from "../../contracts/collection";
import { CHANNEL_FILTER_COLUMN, CHANNEL_GROUP_FILTER_COLUMN } from "../filters/filterModel";
import { DEVICES_DOMAIN, MOBILE_DOMAIN } from "./domains/devices";
import { EVENTLOG_DOMAIN } from "./domains/eventlog";
import { EXECUTION_DOMAIN } from "./domains/execution";
import { FILESYSTEM_DOMAIN } from "./domains/filesystem";
import { CLOUD_DOMAIN, MEDIA_DOMAIN } from "./domains/media";
import { MESSAGING_DOMAIN } from "./domains/messaging";
import { OS_DOMAIN } from "./domains/os";
import { REGISTRY_DOMAIN } from "./domains/registry";
import {
  a,
  type DomainDef,
  type DomainNodeDef,
  type DomainTarget,
  derived,
  run,
  userActivity,
} from "./domains/targets";
import { WEB_DOMAIN } from "./domains/web";

export type { DomainNodeDef } from "./domains/targets";

/** WHY: fixed artifact-evidence category order (core/user_activity.py ACTION_CATEGORY_ORDER); 0-count kept. */
export const USER_ACTIVITY_CATEGORY_NODES: readonly DomainNodeDef[] = [
  { id: "ua-document-open", label: "문서 열람", target: userActivity("document-open") },
  { id: "ua-folder-open", label: "폴더 열람", target: userActivity("folder-open") },
  { id: "ua-program-execution", label: "프로그램 실행", target: userActivity("program-execution") },
  {
    id: "ua-program-presence",
    label: "프로그램 존재 흔적(실행 증거 아님)",
    target: userActivity("program-presence"),
  },
  { id: "ua-web-visit", label: "웹 방문", target: userActivity("web-visit") },
  { id: "ua-download", label: "다운로드", target: userActivity("download") },
  { id: "ua-usb-connect", label: "USB 연결", target: userActivity("usb-connect") },
  { id: "ua-logon", label: "로그온", target: userActivity("logon") },
  { id: "ua-file-delete", label: "파일 삭제", target: userActivity("file-delete") },
];

/**
 * The 15 forensic domains of console-ia §4 (증거 소스 is the evidence node built from the
 * dashboard). Domain ids match the server tree groups (`artifacts-group:<domain>`, api/app/tree.py
 * ARTIFACT_DOMAIN_TABLE): a kind whose types the server routes to another domain shows there as
 * `artifacts:<kind>@<domain>`; counts come from every kind node of the kind (model.ts).
 *
 * Every evidence type of the parser-quality r1 data model has exactly one primary node here
 * (domainMapping.test.ts); `crossRef` nodes repeat a type in a second domain.
 */
export const DOMAINS: readonly DomainDef[] = [
  {
    // 통합 보기 (axiom-adoption §3.2): derived tables across every family (`/tree` node `derived:<table>`).
    id: "derived",
    label: "통합 보기",
    icon: "link",
    nodes: [
      { id: "derived-people", label: "사람 식별자", target: derived("people") },
      { id: "derived-devices", label: "장치 식별자", target: derived("devices") },
      { id: "derived-paths", label: "접근 경로", target: derived("paths") },
      { id: "derived-attachments", label: "첨부", target: derived("attachments") },
      { id: "derived-credentials", label: "자격 증명/토큰", target: derived("credentials") },
      { id: "derived-urls", label: "URL 분류", target: derived("urls") },
      // --- R5 L3: map-URL location candidates (browser rows with latitude/longitude → 지도 대체 보기).
      {
        id: "derived-location-urls",
        label: "지도 URL 위치 후보",
        target: a("browser", ["location-url-candidate"]),
        note: "Google 지도·네이버 지도·카카오맵 URL이 가리킨 좌표·검색어·경로입니다. 지도 대체 보기로 열 수 있습니다. 좌표는 기기 위치가 아니라 URL의 지도 중심·장소입니다",
      },
    ],
  },
  {
    // WHY: artifact rows grouped by user/action (model §3); children open the activity grid pane.
    id: "user-activity",
    label: "사용자 행위",
    icon: "link",
    nodes: [...USER_ACTIVITY_CATEGORY_NODES],
  },
  {
    // WHY: registry Uninstall-key artifact rows joined with execution traces (core/installed_programs.py), its own pane.
    id: "installed-programs",
    label: "설치 프로그램",
    icon: "link",
    nodes: [
      { id: "installed-programs", label: "설치 프로그램", target: { collection: "installed-programs" } },
    ],
  },
  OS_DOMAIN,
  EXECUTION_DOMAIN,
  FILESYSTEM_DOMAIN,
  REGISTRY_DOMAIN,
  EVENTLOG_DOMAIN,
  WEB_DOMAIN,
  MESSAGING_DOMAIN,
  CLOUD_DOMAIN,
  MEDIA_DOMAIN,
  MOBILE_DOMAIN,
  DEVICES_DOMAIN,
  {
    id: "anti-forensics",
    label: "안티 포렌식",
    icon: "shield",
    nodes: [
      // R5 L2: VM configs, crypto wallet presence (no keys/seeds), McAfee detection logs.
      { id: "af-vm", label: "가상 머신 구성", target: a("windows-system", ["vm-config"]) },
      // R6 S2 lane A: AhnLab product folders, log candidates, quarantine folders (counts only).
      {
        id: "af-av-presence",
        label: "백신 제품 흔적",
        target: a("windows-system", ["av-product-presence"]),
        note: "현재 AhnLab V3만 수집합니다(로그 형식 미확인): 제품 폴더·로그 후보·격리 폴더(파일 수·크기만, 내용은 열지 않음)를 보여 줍니다",
      },
      {
        id: "af-av-logs",
        label: "백신 탐지 로그(McAfee·AhnLab)",
        target: a("windows-system", ["av-detection-log"]),
      },
      {
        id: "af-ads",
        label: "숨은 스트림(ADS)",
        target: a("windows-filesystem", ["ads-stream-candidate"]),
        typeLabels: { "ads-stream-candidate": "ADS 스트림 후보" },
      },
      {
        id: "af-crypto-wallets",
        label: "암호화폐 지갑(존재만)",
        target: a("windows-system", ["crypto-wallet-presence"]),
        note: "정책상 개인키·시드·키스토어 내용은 읽지 않습니다. 지갑의 존재·위치·크기·암호화 표시(평문 Electrum은 공개 주소)만 보여 줍니다",
      },
      {
        id: "af-zone",
        label: "인터넷에서 받은 표시(Zone.Identifier)",
        target: a("windows-filesystem", ["zone-identifier"]),
        typeLabels: { "zone-identifier": "Zone.Identifier(다운로드 출처)" },
      },
      // r3 O1: BitLocker recovery key files (key value never stored: masked value, identifier, hashes).
      {
        id: "af-bitlocker-keys",
        label: "BitLocker 복구 키 파일",
        target: a("windows-system", ["bitlocker-recovery-key-file"]),
      },
      {
        id: "af-defender",
        label: "Defender 정책·로그",
        target: a("windows-system", ["defender-policy-artifact", "defender-support-log"]),
        typeLabels: {
          "defender-policy-artifact": "Defender 정책",
          "defender-support-log": "Defender 지원 로그",
        },
      },
    ],
  },
  {
    id: "incident",
    label: "침해사고",
    icon: "alert",
    nodes: [
      { id: "ir-webshell", label: "웹셸", target: a("windows-system", ["webshell-source-candidate"]) },
      { id: "ir-weblog", label: "웹 서버 로그", target: a("windows-system", ["web-server-log"]) },
      {
        id: "ir-persistence",
        label: "자동 실행/지속성",
        target: a("windows-registry", ["registry-persistence-entry"]),
        crossRef: true,
      },
      {
        id: "ir-detections",
        label: "이벤트 로그 탐지",
        target: a("eventlog", ["eventlog-detection"]),
        crossRef: true,
      },
      // Label from the indicators summary `display_label` ("지표 후보" while no rule applied).
      { id: "ir-ioc", label: "IOC 일치", target: { collection: "indicators" } },
      { id: "ir-cross-case", label: "교차 케이스 지표", target: run("cross-case") },
      {
        id: "ir-bits",
        label: "BITS 작업",
        target: a("windows-system", ["bits-qmgr-transfer-candidate", "bits-qmgr-sqlite-job-candidate"]),
        typeLabels: {
          "bits-qmgr-transfer-candidate": "BITS 전송 후보",
          "bits-qmgr-sqlite-job-candidate": "BITS 작업 후보(qmgr.db)",
        },
      },
    ],
  },
  {
    id: "memory",
    label: "메모리",
    icon: "layers",
    nodes: [
      {
        id: "mem-volatility",
        label: "Volatility 정규화",
        target: a("memory-volatility", [
          "memory-process",
          "memory-network",
          "memory-cmdline",
          "memory-malfind",
          "memory-artifact",
        ]),
        typeLabels: {
          "memory-process": "메모리 프로세스",
          "memory-network": "메모리 네트워크 연결",
          "memory-cmdline": "메모리 명령줄",
          "memory-malfind": "메모리 malfind 후보",
          "memory-artifact": "메모리 기타 아티팩트",
        },
      },
      {
        id: "mem-dump",
        label: "메모리 덤프 지표",
        target: a("memory-volatility", ["memory-dump-indicators", "disk-memory-file-indicators"]),
        typeLabels: {
          "memory-dump-indicators": "메모리 덤프 지표",
          "disk-memory-file-indicators": "디스크 메모리 파일 지표(hiberfil·pagefile·swapfile)",
        },
      },
      // MDMP / WER crash dumps (stream header: time, PID, exception, modules), not Volatility.
      { id: "mem-crash", label: "크래시 덤프", target: a("memory-volatility", ["crash-dump-indicators"]) },
      {
        id: "mem-strings",
        label: "문자열 후보(증거 아님)",
        target: a("memory-volatility", ["process-string-candidate"]),
        nonEvidence: true,
      },
      { id: "mem-import", label: "메모리 분석 가져오기", target: run("memory-import") },
      { id: "mem-all", label: "메모리 전체", target: a("memory-volatility"), catchAll: true },
    ],
  },
  {
    id: "location",
    label: "위치·여행",
    icon: "map-pin",
    nodes: [
      { id: "loc-cloud", label: "클라우드 위치", target: a("cloud-export", ["cloud-location"]) },
      { id: "loc-mobile", label: "모바일 위치", target: a("mobile-export", ["mobile-location"]) },
    ],
  },
];

/** Every node of the table, sub-nodes included (pre-order: a group before its children). */
export function flattenDomainNodes(nodes: readonly DomainNodeDef[]): DomainNodeDef[] {
  return nodes.flatMap((node) => [node, ...flattenDomainNodes(node.children ?? [])]);
}

/** Analysis `details` keys whose column filters are server filters (and part of the selection key). */
const ANALYSIS_KEY_COLUMNS = new Set([
  "f:source",
  "f:signature_kind",
  "f:recovery_method",
  "f:deletion_state",
  "f:in_use",
]);

/**
 * Selection key of a target (and of a route): collection | kind | types | ext (+ the analysis
 * `details` server filters, so "타임스탬프 불일치" and "MFT/USN" are different selections).
 */
export function targetKey(
  target: Pick<DomainTarget, "collection" | "kind" | "types" | "ext"> & {
    category?: string;
    fileCategory?: string;
    fileScope?: "inventory";
    /** 특이사항 filters (U-F4): part of the key only when set. */
    flags?: string[];
    flagGrade?: string;
    /** Exact record-field filters (`browser=` / `service=`): part of the key only when set. */
    fields?: RecordFieldFilters;
    /** 파일 시스템 탐색기 folder / special node: the explorer view of files is its own node. */
    dir?: string;
    special?: string;
    /**
     * Column filters: part of the key only on event-log channel views (`evt_channel(_group)`) and
     * for the analysis `details` server filters (`f:source` / `f:signature_kind` / `f:recovery_method` / `f:in_use`).
     */
    cf?: readonly ColumnFilter[];
  },
): string {
  const fieldsPart = recordFieldsKey(target.fields);
  const cf = target.cf ?? [];
  // Only the channel filters themselves: a column filter typed on a channel view never changes
  // which node is selected.
  const channels = cf
    .filter((f) => f.col === CHANNEL_FILTER_COLUMN || f.col === CHANNEL_GROUP_FILTER_COLUMN)
    .map((f) => `${f.col}${f.op}${f.value}`);
  const flagPart = `${target.flagGrade ? `|g=${target.flagGrade}` : ""}${
    target.flags?.length ? `|f=${[...target.flags].sort().join(",")}` : ""
  }${fieldsPart ? `|r=${fieldsPart}` : ""}${channels.length ? `|ch=${channels.sort().join(",")}` : ""}`;
  const detailPart =
    target.collection === "analysis"
      ? (target.cf ?? [])
          .filter((filter) => ANALYSIS_KEY_COLUMNS.has(filter.col))
          .map((filter) => `|${filter.col}=${filter.value}`)
          .sort()
          .join("")
      : "";
  const fsExplorer = target.collection === "files" && (target.dir !== undefined || Boolean(target.special));
  const filesCategory = fsExplorer
    ? "|fs"
    : target.fileScope
      ? filesInventoryCategory(target.fileCategory)
      : (target.fileCategory ?? target.category ?? "");
  return (
    [
      target.collection,
      target.collection === "files" ? filesCategory : "",
      target.kind ?? "",
      [...(target.types ?? [])].sort().join(","),
      [...(target.ext ?? [])].sort().join(","),
    ].join("|") +
    flagPart +
    detailPart
  );
}
