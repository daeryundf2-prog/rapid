import { CHANNEL_GROUP_FILTER_COLUMN } from "../../filters/filterModel";
import {
  a,
  CARVED_KINDS,
  CARVED_LABEL,
  carved,
  type DomainDef,
  type DomainNodeDef,
  type DomainTarget,
} from "./targets";

/**
 * Event-log channel node: the server `channel_group=` filter (`cf=evt_channel_group:<id>`, group
 * ids of core/eventlog_channels.py) — exact on the server, so the node count is the page total.
 */
const channelNode = (group: string): DomainTarget => ({
  collection: "artifacts",
  kind: "eventlog",
  channelGroup: group,
  cf: [{ col: CHANNEL_GROUP_FILTER_COLUMN, op: ":", value: group }],
});

/** EVTX recovered-record position detail (eventlog.py `evtx_record_id_position`). */
export const EVTX_RECORD_ID_POSITION = "evtx_record_id_position";
export const EVTX_STALE_BELOW_FIRST = "stale-below-first";

/**
 * 이벤트 로그 › 채널별 › channel group nodes (core/eventlog_channels.py CHANNEL_GROUPS): Korean-sorted
 * (Hangul before Latin), then 기타 채널 and 채널 없음 last (the remainder buckets).
 */
export const EVENTLOG_CHANNEL_NODES: readonly DomainNodeDef[] = [
  // R5 L2: NetworkProfile/WLAN/DHCP/DNS/BITS/VPN client channels.
  { id: "evt-ch-networking", label: "네트워크", target: channelNode("networking") },
  // "(이벤트 채널)": the Windows Firewall EVTX channel, not 방화벽 로그 (pfirewall.log).
  { id: "evt-ch-firewall", label: "방화벽(이벤트 채널)", target: channelNode("firewall") },
  { id: "evt-ch-security", label: "보안", target: channelNode("security") },
  { id: "evt-ch-user-pnp", label: "사용자 PNP", target: channelNode("user-pnp") },
  // A view inside 시스템 (System rows of the Service Control Manager provider).
  { id: "evt-ch-services", label: "서비스(SCM)", target: channelNode("services") },
  { id: "evt-ch-storage", label: "스토리지", target: channelNode("storage") },
  { id: "evt-ch-system", label: "시스템", target: channelNode("system") },
  { id: "evt-ch-rdp", label: "원격 데스크톱", target: channelNode("rdp") },
  { id: "evt-ch-application", label: "응용 프로그램", target: channelNode("application") },
  { id: "evt-ch-task-scheduler", label: "작업 스케줄러", target: channelNode("task-scheduler") },
  { id: "evt-ch-office-alerts", label: "Office Alerts", target: channelNode("office-alerts") },
  { id: "evt-ch-powershell", label: "PowerShell", target: channelNode("powershell") },
  { id: "evt-ch-defender", label: "Windows Defender", target: channelNode("defender") },
  { id: "evt-ch-other", label: "기타 채널", target: channelNode("other") },
  // EVTX file/summary rows and records without a channel (detail: never in a total).
  { id: "evt-ch-none", label: "채널 없음", target: channelNode("none"), detail: true },
];

/** Channel groups that partition the event-log rows (서비스(SCM) is a view inside 시스템). */
export const EVENTLOG_PARTITION_GROUPS: readonly string[] = EVENTLOG_CHANNEL_NODES.map(
  (node) => node.target.channelGroup ?? "",
).filter((group) => group && group !== "services");

/**
 * 이벤트 로그 › 채널별: the group of the channel nodes. Its own view is every partition group (=
 * every event-log row) under the server group filter, so it is selected apart from 전체 이벤트 로그.
 */
export const EVENTLOG_CHANNELS_GROUP: DomainNodeDef = {
  id: "evt-channels",
  label: "채널별",
  target: {
    collection: "artifacts",
    kind: "eventlog",
    cf: [{ col: CHANNEL_GROUP_FILTER_COLUMN, op: ":", value: EVENTLOG_PARTITION_GROUPS.join("|") }],
  },
  note: "이벤트 로그 채널 그룹별 보기 — 하위 노드의 행 수는 /tree 채널 그룹 건수(서버 channel_group= 필터)입니다",
  children: [...EVENTLOG_CHANNEL_NODES],
};

export const EVENTLOG_DOMAIN: DomainDef = {
  id: "eventlog",
  label: "이벤트 로그",
  icon: "list",
  nodes: [
    { id: "evt-all", label: "전체 이벤트 로그(EVTX·ETL)", target: a("eventlog") },
    {
      id: "evt-journald",
      label: "Linux 시스템 저널",
      target: a("linux-journald", ["linux-journald-entry", "linux-journald-diagnostic"]),
      typeLabels: { "linux-journald-entry": "저널 항목", "linux-journald-diagnostic": "수집 진단" },
    },
    {
      id: "evt-linux-auth",
      label: "Linux 인증 로그(auth.log·secure)",
      target: a("linux-system", ["linux-auth-log-event"]),
    },
    {
      id: "evt-linux-auditd",
      label: "Linux 감사 기록(auditd)",
      target: a("linux-system", ["linux-auditd-event"]),
    },
    {
      id: "evt-macos-unified",
      label: "macOS 통합 로그",
      target: a("macos-unified-log", ["macos-unified-log-event", "macos-unified-log-diagnostic"]),
      typeLabels: { "macos-unified-log-event": "로그 이벤트", "macos-unified-log-diagnostic": "수집 진단" },
    },
    { id: "evt-events", label: "EVTX 이벤트", target: a("eventlog", ["eventlog-event"]) },
    { id: "evt-detections", label: "탐지 규칙 일치", target: a("eventlog", ["eventlog-detection"]) },
    { id: "evt-logon", label: "로그온 세션", target: a("eventlog", ["eventlog-logon-session"]) },
    {
      id: "evt-slack",
      label: "슬랙 복구 레코드",
      target: a("eventlog", ["eventlog-record-candidate"]),
    },
    {
      // Recovered records whose id is below the first live record (ring-buffer residue the live
      // log already overwrote): eventlog.py `evtx_record_id_position = "stale-below-first"`.
      id: "evt-stale",
      label: "오래된 레코드(첫 레코드 이전)",
      target: {
        ...a("eventlog", ["eventlog-event", "eventlog-record-candidate"]),
        cols: [`details.${EVTX_RECORD_ID_POSITION}`],
        cf: [{ col: `f:${EVTX_RECORD_ID_POSITION}`, op: ":", value: EVTX_STALE_BELOW_FIRST }],
        countField: "stale_below_first_record_count",
      },
    },
    {
      id: "evt-files",
      label: "EVTX 파일·요약",
      target: a("eventlog", ["eventlog-file", "eventlog-summary"]),
      detail: true,
      typeLabels: { "eventlog-file": "EVTX 파일", "eventlog-summary": "이벤트 로그 요약" },
    },
    { id: "evt-etl", label: "ETL 추적 파일", target: a("eventlog", ["etl-trace-file"]) },
    { id: "evt-firewall", label: "방화벽 로그", target: a("windows-system", ["firewall-log"]) },
    { id: "evt-carved", label: `EVTX ${CARVED_LABEL}`, target: carved([...CARVED_KINDS.eventlog]) },
    // 채널별 (plan r3-os-depth §3.2 O2): one group; counts from `/tree` `channel_groups`, rows
    // from the server `channel_group=` filter.
    EVENTLOG_CHANNELS_GROUP,
  ],
};
