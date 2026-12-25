import { describe, expect, it } from "vitest";
import type { RunTree, TreeNode } from "../../api/runs";
import { artifactTypeLabel } from "../filters/typeLabels";
import { DOMAINS, flattenDomainNodes, targetKey } from "./domains";
import { CLOUD_SYNC_CROSS_NOTE, type DomainNodeDef, NON_EVIDENCE_NOTE } from "./domains/targets";
import { buildTreeModel } from "./model";
import { domainNodeCount, NO_DATA_REASON, NO_INVENTORY_REASON, zeroReason } from "./model/domainCounts";
import { domainBadgeCount, domainTotal } from "./model/domainNodes";
import { findTreeNode } from "./model/questions";
import { docsCount, mergedKindNode } from "./model/serverTree";
import type { TreeModelNode } from "./model/types";

// Evidence types of the parser-quality r1 + r2 data model, per emitting kind (rapid-parsers branch:
// artifacts/windows/*.py, browser.py, generic.py, media.py, memory.py; api/app/tree.py).
const EVIDENCE: Record<string, string[]> = {
  "windows-execution": [
    "amcache-schema-row",
    "shimcache-schema-entry",
    "bam-schema-entry",
    "userassist-schema-entry",
    // r2: Amcache extended inventory sections (execution.py AMCACHE_EXTENDED_SECTIONS).
    "amcache-driver-binary",
    "amcache-driver-package",
    "amcache-device-pnp",
    "amcache-device-container",
    "amcache-application-shortcut",
    "amcache-device-census",
    // r3 O1: PCA text files (pca.py).
    "execution-pca",
  ],
  "windows-prefetch": ["prefetch-file", "prefetch-invalid-content"],
  "recent-files": [
    "recent-shortcut",
    "jumplist-entry",
    "shell-shortcut",
    "recent-shortcut-invalid-content",
    "shell-shortcut-invalid-content",
  ],
  "windows-registry": [
    "registry-key-tree-node",
    "windows-usb-device",
    "windows-mounted-device",
    "windows-service-config",
    "windows-timezone",
    "windows-computer-name",
    "windows-os-version",
    "windows-control-set",
    "windows-network-interface",
    "registry-network-card",
    "email-client-account",
    "windows-profile-list-entry",
    "windows-installed-program",
    "registry-persistence-entry",
    "registry-user-activity",
    // r3 O1: registry_depth.py row types.
    "registry-network-profile",
    "registry-network-share",
    "registry-wlan-profile",
    "registry-office-mru",
    "registry-known-dll",
    "registry-default-browser",
    "registry-install-state",
    "execution-pca",
    "execution-feature-usage",
  ],
  "windows-os-account": [
    "windows-sam-account",
    "windows-sam-group",
    "windows-mounted-device",
    "windows-service-config",
    "windows-user-profile",
  ],
  "windows-system": [
    "notification-database",
    "notification-row-candidate",
    "activities-cache-db",
    "activities-cache-row-candidate",
    "thumbnail-cache-file",
    "icon-cache-file",
    "thumbcache-entry",
    "thumbnail-cache-entry-candidate",
    "icon-cache-entry-candidate",
    // r3 O1: BitLocker recovery key files (antiforensics.py).
    "bitlocker-recovery-key-file",
    // hosts 파일: 이름 해석을 가로채는 가장 단순한 수단이고 디스크에 남는다.
    "hosts-entry",
    "hosts-file",
  ],
  "kakaotalk-windows": [
    "kakaotalk-windows-user-id-candidate",
    "kakaotalk-windows-app-database",
    "kakaotalk-windows-source-candidate",
    "kakaotalk-windows-crypto-material-candidate",
    // r2 M2: decrypted chat rows and saved / cached pictures.
    "kakaotalk-message",
    "kakaotalk-shared-picture",
  ],
  // r2 M2: Outlook PST/OST rows (pffexport/readpst) and ICS calendars.
  email: ["email-attachment", "contact", "calendar-event"],
  "windows-shellbags": ["shellbag-entry", "shellbag-hive-summary"],
  // r2 M1: artifacts/windows/messenger.py row types.
  "windows-messenger": ["chat-message", "chat-attachment", "chat-contact", "chat-app-inventory"],
  browser: [
    "browser-history",
    "browser-visit",
    "browser-download",
    "browser-search",
    "browser-cookie",
    "browser-login",
    "browser-autofill",
    "browser-credit-card",
    "browser-autofill-address",
    "browser-bookmark",
    "browser-omnibox-shortcut",
    "browser-top-site",
    "browser-session-tab",
    // 방문 기록을 지워도 Favicons 는 따로 남는다.
    "browser-favicon-mapping",
    "browser-extension",
    "browser-profile-account",
    "browser-acquisition-anomaly",
    "browser-parse-error",
    "browser-ai-usage",
    "browser-ai-conversation",
    "browser-storage-inventory",
    "browser-history-downloads",
    // r2 M3 (browser depth)
    "browser-cache-entry",
    "web-upload-candidate",
  ],
  "generic-documents": ["document-metadata-risk", "document-lock-owner", "archive-file-inventory"],
  "media-image": ["media-image", "media-video", "media-audio"],
  "memory-volatility": ["crash-dump-indicators"],
  eventlog: ["eventlog-detection", "eventlog-event", "etl-trace-file", "eventlog-file", "eventlog-summary"],
  "synthetic-media": ["synthetic-media-scan-status", "synthetic-media-scan-summary"],
  // R2 M4: desktop cloud sync clients (rapidtriage/artifacts/cloud_sync.py).
  "cloud-sync": ["cloud-sync-account", "cloud-sync-file", "cloud-sync-event", "cloud-sync-inventory"],
  // R5 L1: communication and media apps.
  "windows-phone-link": [
    "phone-link-message",
    "phone-link-call",
    "phone-link-contact",
    "phone-link-photo",
    "phone-link-device",
    "phone-link-parse-error",
  ],
  "media-player": ["media-player-recent", "media-player-inventory", "media-player-parse-error"],
  "network-capture": [
    "network-capture-file",
    "network-conversation",
    "network-dns-query",
    "network-http-request",
  ],
  "windows-search-index": [
    "email-message",
    "email-attachment",
    "windows-search-missing-file",
    "windows-search-indexed-file",
    "windows-search-indexed-page",
    "windows-search-indexed-note",
  ],
  "email-clients": [
    "email-message",
    "email-attachment",
    "contact",
    "calendar-event",
    "email-client-account",
    "email-client-profile",
    "email-client-store",
    "email-client-parse-error",
  ],
};

/** r2 types (and kinds) that must be reachable from the tree: a typed node or the kind's catch-all. */
const REACHABLE: Record<string, string[]> = {
  "windows-registry": [
    "registry-hive",
    "registry-hive-strings",
    "registry-summary",
    "registry-key",
    "registry-usb",
  ],
  "windows-os-account": [
    "windows-user-profile",
    "windows-os-account-summary",
    "windows-privilege-assignment",
  ],
  eventlog: ["eventlog-file", "eventlog-summary", "eventlog-chunk"],
  "generic-documents": ["archive-file-inventory", "sticky-note"],
  "windows-execution": ["amcache-hive", "amcache-inventory-row", "srum-schema-row"],
  browser: [
    "browser-history-downloads",
    "browser-ai-usage",
    "browser-storage-inventory",
    "browser-sync-inventory",
  ],
  "windows-system": ["thumbnail-cache-media-candidate", "notification-row-candidate", "print-spooler-job"],
  "windows-filesystem": ["mft-file", "usn-journal-file"],
  "synthetic-media": ["synthetic-media-image", "synthetic-media-scan-error"],
  "kakaotalk-windows": [
    "kakaotalk-windows-crypto-material-candidate",
    "kakaotalk-windows-correlation-summary",
    "kakaotalk-app-inventory",
  ],
  email: ["email-container-inventory", "email-message", "email-mailbox"],
  "memory-volatility": ["memory-process", "process-string-candidate"],
};

const MOBILE_NATIVE = [
  "mobile-message",
  "mobile-call",
  "mobile-contact",
  "mobile-app",
  "mobile-account",
  "mobile-media",
  "mobile-wifi",
  "mobile-bluetooth",
  "browser-visit",
  "browser-search",
];

const NON_EVIDENCE: Record<string, string[]> = {
  "windows-execution": ["amcache-string-candidate", "shimcache-string-candidate", "bam-string-candidate"],
  "windows-registry": ["registry-hive-string-candidate"],
};

/**
 * Types the r1 round removed or renamed: no node may still request them. (browser-history-downloads
 * is emitted again in r2 as the per-profile aggregate row: a detail node.)
 */
const REMOVED = [
  "amcache-entry",
  "shimcache-entry",
  "bam-entry",
  "userassist-entry",
  "shellbag-native-candidate",
  "document-pattern",
];

/** Every node, sub-nodes included. */
const allNodes = (): Array<DomainNodeDef & { domain: string }> =>
  DOMAINS.flatMap((domain) =>
    flattenDomainNodes(domain.nodes).map((node) => ({ ...node, domain: domain.id })),
  );

/** Leaf nodes that are a type's home: not a cross-listing, a group or a column-filtered view. */
function primaryNodes(kind: string, type: string) {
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

function reachingNodes(kind: string, type: string) {
  return allNodes().filter(
    (node) =>
      node.target.collection === "artifacts" &&
      node.target.kind === kind &&
      (!node.target.types?.length || node.target.types.includes(type)),
  );
}

describe("domain mapping table (parser-quality r1)", () => {
  for (const [kind, types] of Object.entries(EVIDENCE)) {
    for (const type of types) {
      it(`${kind} › ${type} resolves to exactly one primary evidence node`, () => {
        const nodes = primaryNodes(kind, type);
        expect(nodes.map((n) => `${n.domain}/${n.id}`)).toHaveLength(1);
        expect(nodes[0]?.nonEvidence).toBeFalsy();
      });
    }
  }

  it("rows of the phone databases read directly each have one primary node", () => {
    for (const type of MOBILE_NATIVE) {
      expect(primaryNodes("mobile-native", type), type).toHaveLength(1);
    }
  });

  it("string candidates resolve to one dimmed non-evidence node each", () => {
    for (const [kind, types] of Object.entries(NON_EVIDENCE)) {
      for (const type of types) {
        const nodes = primaryNodes(kind, type);
        expect(nodes, `${kind}/${type}`).toHaveLength(1);
        expect(nodes[0]?.nonEvidence).toBe(true);
        expect(nodes[0]?.label).toBe("문자열 후보(증거 아님)");
      }
    }
    // Every *-string-candidate type anywhere in the table is flagged.
    for (const node of allNodes()) {
      if (node.target.types?.some((type) => type.endsWith("-string-candidate"))) {
        expect(node.nonEvidence, node.id).toBe(true);
      }
    }
  });

  for (const [kind, types] of Object.entries(REACHABLE)) {
    it(`${kind}: every r2 type is reachable (typed node or kind-wide node)`, () => {
      for (const type of types)
        expect(reachingNodes(kind, type).length, `${kind}/${type}`).toBeGreaterThan(0);
    });
  }

  it("places the six Amcache types under 실행 흔적 › Amcache (드라이버/장치/바로가기/센서스)", () => {
    const amcache = DOMAINS.find((d) => d.id === "execution")?.nodes.find((n) => n.id === "exec-amcache");
    expect(amcache?.label).toBe("Amcache");
    expect(amcache?.children?.map((c) => [c.label, c.target.types])).toEqual([
      ["응용 프로그램 파일", ["amcache-schema-row"]],
      ["드라이버", ["amcache-driver-binary", "amcache-driver-package"]],
      ["장치", ["amcache-device-pnp", "amcache-device-container"]],
      ["바로가기", ["amcache-application-shortcut"]],
      ["센서스", ["amcache-device-census"]],
      ["하이브 파일", ["amcache-hive", "amcache-inventory-row"]],
    ]);
    // The group requests the union of its evidence leaves; ShimCache has its own node.
    expect(amcache?.target.types).toEqual(
      (amcache?.children ?? []).filter((c) => !c.detail).flatMap((c) => c.target.types ?? []),
    );
    for (const type of amcache?.target.types ?? []) {
      expect(primaryNodes("windows-execution", type)[0]?.domain).toBe("execution");
    }
    // The server tree routes PnP/container to 연결 장치 and DeviceCensus to 운영체제: cross-listed there.
    const cross = allNodes().filter((n) => n.crossRef && n.target.kind === "windows-execution");
    expect(cross.map((n) => [n.domain, n.target.types])).toEqual([
      ["os", ["amcache-device-census"]],
      ["devices", ["amcache-device-pnp", "amcache-device-container"]],
    ]);
  });

  it("places the desktop messenger types under 메신저·메일 › 데스크톱 메신저 in Korean order (r2 M1)", () => {
    const group = DOMAINS.find((d) => d.id === "messaging")?.nodes.find((n) => n.id === "msg-desktop");
    expect(group?.label).toBe("데스크톱 메신저(Windows)");
    // 대화 first, evidence then detail in Korean order, the per-app view last (orderGroup).
    expect(group?.children?.map((c) => [c.label, c.target.types])).toEqual([
      ["대화(메시지)", ["chat-message"]],
      ["연락처", ["chat-contact"]],
      ["첨부 파일", ["chat-attachment"]],
      ["앱 목록", ["chat-app-inventory"]],
      ["처리 오류", ["chat-parse-error"]],
      ["앱별 보기", ["chat-message", "chat-contact", "chat-attachment"]],
    ]);
    expect(group?.target.types).toEqual(
      (group?.children ?? [])
        .filter((c) => !c.detail && !c.fieldChildren)
        .flatMap((c) => c.target.types ?? []),
    );
    expect(group?.children?.find((c) => c.id === "msg-desktop-errors")?.detail).toBe(true);
    // m4: the per-app inventory is a detail node (never in the domain total).
    expect(group?.children?.find((c) => c.id === "msg-desktop-apps")?.detail).toBe(true);
    // m5: the 유형 names say which app family the rows are from.
    expect(artifactTypeLabel("chat-message")).toBe("메신저 대화");
    expect(artifactTypeLabel("chat-contact")).toBe("메신저 연락처");
    expect(artifactTypeLabel("chat-attachment")).toBe("메신저 첨부");
  });

  it("windows-network-interface lives under 시스템 정보 (server routes it to os now)", () => {
    const nodes = primaryNodes("windows-registry", "windows-network-interface");
    expect(nodes.map((n) => `${n.domain}/${n.id}`)).toEqual(["os/os-sysinfo"]);
    const devices = DOMAINS.find((d) => d.id === "devices")?.nodes ?? [];
    expect(devices.some((n) => n.target.types?.includes("windows-network-interface"))).toBe(false);
  });

  it("파일시스템 lists the inventory (후보 외 파일(인벤토리), 기타 (스캔 제외)) as scope=inventory routes", () => {
    const fs = DOMAINS.find((d) => d.id === "filesystem")?.nodes ?? [];
    const inv = fs.find((n) => n.id === "fs-inventory");
    const other = fs.find((n) => n.id === "fs-other");
    expect(inv).toMatchObject({
      label: "후보 외 파일(인벤토리)",
      target: { collection: "files", fileScope: "inventory" },
    });
    expect(other).toMatchObject({
      label: "기타 (스캔 제외)",
      target: { collection: "files", fileScope: "inventory", fileCategory: "other" },
    });
    expect(targetKey(other?.target ?? { collection: "files" })).toBe("files|inventory:other|||");
    expect(targetKey({ collection: "files", category: "inventory:other" })).toBe("files|inventory:other|||");
  });

  it("오래된 레코드 is a column-filtered eventlog view on evtx_record_id_position", () => {
    const stale = allNodes().find((n) => n.id === "evt-stale");
    expect(stale?.domain).toBe("eventlog");
    expect(stale?.target).toMatchObject({
      kind: "eventlog",
      cols: ["details.evtx_record_id_position"],
      cf: [{ col: "f:evtx_record_id_position", op: ":", value: "stale-below-first" }],
    });
  });

  it("removed junk types are no longer requested", () => {
    for (const node of allNodes()) {
      for (const gone of REMOVED) expect(node.target.types ?? [], `${node.id}`).not.toContain(gone);
    }
  });

  it("prefetch-reference and the key tree stay out of the main counts", () => {
    const refs = primaryNodes("windows-prefetch", "prefetch-reference");
    expect(refs).toHaveLength(1);
    expect(refs[0]?.detail).toBe(true);
    expect(primaryNodes("windows-registry", "registry-key-tree-node")[0]).toMatchObject({
      label: "키 트리",
      detail: true,
    });
    expect(primaryNodes("windows-prefetch", "prefetch-invalid-content")[0]?.label).toBe("읽지 못한 Prefetch");
    expect(primaryNodes("recent-files", "shell-shortcut-invalid-content")[0]?.label).toBe("비정상 바로가기");
  });

  it("cross-lists persistence and eventlog detections under 침해사고", () => {
    const incident = DOMAINS.find((d) => d.id === "incident")?.nodes ?? [];
    expect(incident.filter((n) => n.crossRef).map((n) => [n.target.kind, n.target.types?.[0]])).toEqual([
      ["windows-registry", "registry-persistence-entry"],
      ["eventlog", "eventlog-detection"],
    ]);
    expect(primaryNodes("windows-registry", "registry-persistence-entry")[0]?.domain).toBe("registry");
  });

  it("r2 M2 KakaoTalk / Outlook nodes: one group per app, status rows kept out of the totals", () => {
    const messaging = DOMAINS.find((d) => d.id === "messaging")?.nodes ?? [];
    // M8: 메시지 and 공유 사진 lead the KakaoTalk block; the registry traces are typed.
    const kakao = messaging.find((n) => n.id === "msg-kakao");
    expect(kakao?.children?.map((c) => c.label)).toEqual([
      "메시지",
      "공유 사진",
      "레지스트리 흔적(사용자 ID·DeviceInfo)",
      "앱 DB·원본 후보",
      "복호 상태",
      "상관 요약",
    ]);
    expect(kakao?.children?.find((c) => c.id === "msg-kakao-registry")?.target.types).toEqual([
      "kakaotalk-windows-user-id-candidate",
      "kakaotalk-windows-crypto-material-candidate",
    ]);
    // No kind-wide KakaoTalk node any more: every type has its typed home.
    expect(allNodes().some((n) => n.target.kind === "kakaotalk-windows" && !n.target.types?.length)).toBe(
      false,
    );
    // M3: 이메일 is a group — messages, attachments, contacts, calendar, then the PST/OST detail rows.
    const email = messaging.find((n) => n.id === "msg-email");
    expect(email?.children?.map((c) => [c.label, c.target.kind, c.target.types])).toEqual([
      ["메일", "email", ["email-message"]],
      ["메일 연락처(Outlook)", "email", ["contact"]],
      ["메일 첨부", "email", ["email-attachment"]],
      ["메일(클라우드 내보내기)", "cloud-export", ["cloud-mail"]],
      ["일정(Outlook·ICS)", "email", ["calendar-event"]],
      ["메일 컨테이너(PST/OST)", "email", ["email-container-inventory"]],
      ["메일함 문자열(PST/OST)", "email", ["email-mailbox"]],
    ]);
    expect(email?.children?.find((c) => c.id === "msg-email-cloud")?.crossRef).toBe(true);
    expect(primaryNodes("kakaotalk-windows", "kakaotalk-app-inventory")[0]?.detail).toBe(true);
    expect(primaryNodes("email", "email-container-inventory")[0]?.detail).toBe(true);
    expect(primaryNodes("email", "email-mailbox")[0]?.detail).toBe(true);
    expect(primaryNodes("email", "email-message")).toHaveLength(1);
    expect(artifactTypeLabel("kakaotalk-message")).toBe("카카오톡(Windows) 메시지");
    expect(artifactTypeLabel("email-message")).toBe("메일");
    expect(artifactTypeLabel("email-mailbox")).toBe("메일함 문자열(PST/OST)");
    // m5
    expect(artifactTypeLabel("contact")).toBe("메일 연락처(Outlook)");
    expect(artifactTypeLabel("calendar-event")).toBe("일정(Outlook·ICS)");
  });

  it("orders the whole 메신저·메일 domain per orderGroup with Korean collation (m6)", () => {
    const messaging = DOMAINS.find((d) => d.id === "messaging");
    const ko = new Intl.Collator("ko");
    const rank = (n: DomainNodeDef) =>
      n.lead ? 0 : n.fieldChildren || n.target.cf?.length || n.target.fields ? 3 : n.detail ? 2 : 1;
    const check = (nodes: readonly DomainNodeDef[]) => {
      for (let i = 1; i < nodes.length; i += 1) {
        const prev = nodes[i - 1] as DomainNodeDef;
        const next = nodes[i] as DomainNodeDef;
        expect(rank(prev) <= rank(next), `${prev.label} / ${next.label}`).toBe(true);
        if (rank(prev) === rank(next) && rank(prev) !== 0) {
          expect(ko.compare(prev.label, next.label) <= 0, `${prev.label} / ${next.label}`).toBe(true);
        }
      }
      for (const node of nodes) if (node.children) check(node.children);
    };
    check(messaging?.nodes ?? []);
    expect(messaging?.nodes.map((n) => n.label)).toEqual([
      "데스크톱 메신저(Windows)",
      "모바일 메시지",
      "이메일",
      "이메일 사본(Windows 검색 색인)",
      // R5 L1: desktop mail clients and the Phone Link SMS rows.
      "이메일 클라이언트(Thunderbird·Windows 메일·Outlook Express)",
      // kakaotalk-memory 종류를 받는 노드가 없어 그 행들이 트리로 도달되지 않았다.
      "카카오톡 메모리 분석",
      "카카오톡(macOS)",
      "카카오톡(Windows)",
      "휴대폰 원본 메시지",
      "휴대폰과 연결 문자(Phone Link)",
      "Outlook Express 계정(레지스트리)",
      // R3 O3: a server-filtered (rank 3) view of the carve analysis, after the evidence nodes.
      "이메일(EML) 복구됨(카빙)",
    ]);
  });

  it("labels crash dumps, kakaotalk traces and ETL apart from Volatility / EVTX", () => {
    expect(primaryNodes("memory-volatility", "crash-dump-indicators")[0]?.label).toBe("크래시 덤프");
    expect(primaryNodes("eventlog", "etl-trace-file")[0]?.label).toBe("ETL 추적 파일");
    const kakao = allNodes().find((n) => n.id === "msg-kakao-registry");
    expect(kakao?.label).toContain("레지스트리 흔적");
    expect(artifactTypeLabel("browser-credit-card")).toBe("저장된 카드(메타데이터)");
  });
});

const kindNode = (id: string, kind: string, count: number, extra: Partial<TreeNode> = {}): TreeNode => ({
  id,
  label: kind,
  count,
  collection: "artifacts",
  kind,
  ...extra,
});

const routedTree: RunTree = {
  run_id: "r1",
  root: {},
  nodes: [
    {
      id: "artifacts",
      label: "아티팩트",
      count: 40,
      children: [
        {
          id: "artifacts-group:registry",
          label: "레지스트리",
          count: 30,
          children: [
            kindNode("artifacts:windows-registry", "windows-registry", 30, {
              domain: "registry",
              artifact_type_counts: {
                "registry-key-tree-node": 20,
                "registry-persistence-entry": 4,
                "registry-hive-string-candidate": 2,
                "windows-usb-device": 3,
                "windows-timezone": 1,
              },
              domain_artifact_type_counts: {
                "registry-key-tree-node": 20,
                "registry-persistence-entry": 4,
                "registry-hive-string-candidate": 2,
              },
            }),
          ],
        },
        {
          id: "artifacts-group:devices",
          label: "연결 장치·원격",
          count: 3,
          children: [
            kindNode("artifacts:windows-registry@devices", "windows-registry", 3, {
              domain: "devices",
              artifact_type_counts: { "windows-usb-device": 3 },
              domain_artifact_type_counts: { "windows-usb-device": 3 },
            }),
          ],
        },
        {
          id: "artifacts-group:os",
          label: "운영체제·계정",
          count: 1,
          children: [
            kindNode("artifacts:windows-registry@os", "windows-registry", 1, {
              domain: "os",
              artifact_type_counts: { "windows-timezone": 1 },
              domain_artifact_type_counts: { "windows-timezone": 1 },
            }),
          ],
        },
        {
          id: "artifacts-group:execution",
          label: "실행 흔적",
          count: 6,
          children: [
            kindNode("artifacts:windows-prefetch", "windows-prefetch", 6, {
              artifact_type_counts: {
                "prefetch-file": 2,
                "prefetch-invalid-content": 1,
                "prefetch-reference": 3,
              },
            }),
            kindNode("artifacts:windows-shellbags", "windows-shellbags", 0, {
              collection_status: "skipped",
              collection_notes: ["NTUSER.DAT 없음"],
            }),
          ],
        },
      ],
    },
    { id: "docs", label: "문서", count: 3, collection: "docs", candidate_count: 41, match_count: 3 },
    { id: "indicators", label: "지표 후보", count: 7, collection: "indicators", rule_count: 0 },
  ],
};

describe("r2 tree: inventory, Amcache sub-nodes, stale records", () => {
  const r2Tree: RunTree = {
    run_id: "r2",
    root: {},
    nodes: [
      {
        id: "files",
        label: "파일",
        count: 10,
        collection: "files",
        inventory_count: 90,
        children: [
          { id: "files:documents", label: "문서", count: 10, collection: "files", category: "documents" },
          {
            id: "files:other",
            label: "기타",
            count: 70,
            collection: "files",
            category: "other",
            source: "inventory",
            inventory_only: true,
          },
          {
            id: "files:images",
            label: "이미지",
            count: 20,
            collection: "files",
            category: "images",
            source: "inventory",
            inventory_only: true,
          },
        ],
      },
      {
        id: "artifacts",
        label: "아티팩트",
        count: 30,
        children: [
          kindNode("artifacts:windows-execution", "windows-execution", 20, {
            artifact_type_counts: {
              "amcache-schema-row": 5,
              "amcache-driver-binary": 3,
              "amcache-driver-package": 1,
              "amcache-device-pnp": 4,
              "amcache-device-container": 2,
              "amcache-application-shortcut": 2,
              "amcache-device-census": 1,
              "amcache-hive": 1,
              "shimcache-schema-entry": 1,
            },
          }),
          kindNode("artifacts:eventlog", "eventlog", 10, {
            artifact_type_counts: { "eventlog-event": 8, "eventlog-record-candidate": 2 },
            stale_below_first_record_count: 2,
          }),
        ],
      },
    ],
  };
  const model = buildTreeModel({ tree: r2Tree });
  const find = (id: string): TreeModelNode | undefined => {
    const visit = (nodes: TreeModelNode[]): TreeModelNode | undefined => {
      for (const n of nodes) {
        if (n.id === id) return n;
        const hit = n.children ? visit(n.children) : undefined;
        if (hit) return hit;
      }
      return undefined;
    };
    return visit(model);
  };

  it("counts only inventory rows on inventory routes without changing the filesystem badge", () => {
    expect(find("domain:filesystem:fs-other")).toMatchObject({
      label: "기타 (스캔 제외)",
      count: 70,
      route: { collection: "files", category: "inventory:other" },
      selectKey: "files|inventory:other|||",
    });
    expect(find("domain:filesystem:fs-inventory")).toMatchObject({
      count: 90,
      route: { collection: "files", category: "inventory" },
    });
    expect(find("domain:filesystem")?.count).toBe(100);
    // A selected-category node whose server node is inventory-only opens the inventory too.
    expect(find("domain:filesystem:fs-images")?.route).toEqual({
      collection: "files",
      category: "inventory:images",
    });
    expect(find("domain:filesystem:fs-documents")?.route).toEqual({
      collection: "files",
      category: "documents",
    });
  });

  it.each([
    { name: "recorded empty inventory", count: 0, reason: "이 처리 작업에 기록된 후보 외 파일이 없습니다" },
    { name: "no recorded inventory", count: undefined, reason: NO_INVENTORY_REASON },
  ])("explains $name even when the run has candidates", ({ count, reason }) => {
    const files: TreeNode = { id: "files", label: "파일", count: 1, collection: "files" };
    if (count !== undefined) files.inventory_count = count;
    const tree: RunTree = { run_id: "empty-inventory", root: {}, nodes: [files] };
    const filesystem = findTreeNode(buildTreeModel({ tree }), "domain:filesystem");
    const inventory = filesystem?.children?.find((node) => node.id === "domain:filesystem:fs-inventory");
    expect(inventory).toMatchObject({
      count: 0,
      disabledReason: reason,
      hiddenReason: reason,
    });
  });

  it("Amcache group counts its evidence leaves; sub-nodes count their types", () => {
    const amcache = find("domain:execution:exec-amcache");
    expect(amcache?.count).toBe(18);
    expect(amcache?.children?.map((c) => [c.label, c.count])).toEqual([
      ["응용 프로그램 파일", 5],
      ["드라이버", 4],
      ["장치", 6],
      ["바로가기", 2],
      ["센서스", 1],
      ["하이브 파일", 1],
    ]);
    expect(find("domain:devices:dev-amcache")?.count).toBe(6);
    // 실행 흔적 total = the kind-wide node (20) minus the detail 하이브 파일 row (1): the group and
    // its leaves never add twice.
    expect(find("domain:execution")?.count).toBe(19);
  });

  it("오래된 레코드 takes the kind node's stale count and never adds to the eventlog total", () => {
    const stale = find("domain:eventlog:evt-stale");
    expect(stale).toMatchObject({ count: 2 });
    expect(stale?.target?.cf).toEqual([
      { col: "f:evtx_record_id_position", op: ":", value: "stale-below-first" },
    ]);
    expect(stale?.note).toContain("evtx_record_id_position");
    expect(find("domain:eventlog")?.count).toBe(10);
    const unknown = domainNodeCount(
      { collection: "artifacts", kind: "windows-execution", countField: "stale_below_first_record_count" },
      { tree: r2Tree },
    );
    expect(unknown.count).toBe("—");
  });
});

describe("domain counts over the r1 tree (routed kind nodes, zero reasons)", () => {
  const model = buildTreeModel({ tree: routedTree });
  const node = (id: string) => findTreeNode(model, id);

  it("merges artifacts:<kind> and artifacts:<kind>@<domain> into one kind count", () => {
    const merged = mergedKindNode(routedTree, "windows-registry");
    expect(merged?.count).toBe(34);
    expect(merged?.artifact_type_counts?.["windows-usb-device"]).toBe(3);
    expect(node("domain:devices:dev-usb-registry")?.count).toBe(3);
    expect(node("domain:os:os-sysinfo")?.count).toBe(1);
    expect(node("domain:incident:ir-persistence")?.count).toBe(4);
  });

  it("domain totals leave out key tree, string candidates and prefetch references", () => {
    expect(findTreeNode(model, "domain:registry")?.count).toBe(4);
    // Prefetch 2 + 손상 1 (참조 경로 3 excluded); recent-files etc. are absent from the run.
    expect(findTreeNode(model, "domain:execution")?.count).toBe(3);
    const strings = node("domain:registry:reg-strings");
    expect(strings).toMatchObject({ count: 2, dimmed: true, note: NON_EVIDENCE_NOTE });
    expect(strings?.disabledReason).toBeUndefined();
  });

  it("a kind-wide node minus its non-evidence nodes counts once", () => {
    const nodes: DomainNodeDef[] = [
      { id: "all", label: "전체", target: { collection: "artifacts", kind: "k" } },
      { id: "a", label: "A", target: { collection: "artifacts", kind: "k", types: ["a"] } },
      {
        id: "s",
        label: "S",
        target: { collection: "artifacts", kind: "k", types: ["s"] },
        nonEvidence: true,
      },
    ];
    expect(domainTotal(nodes, [10, 7, 3])).toBe(7);
    expect(domainTotal(nodes, [undefined, undefined, undefined])).toBeUndefined();
  });

  it("zero counts say 데이터 없음 or 제공자 건너뜀(사유)", () => {
    expect(node("domain:registry:reg-shellbags")).toMatchObject({
      count: 0,
      disabledReason: "제공자 건너뜀(NTUSER.DAT 없음)",
    });
    expect(node("domain:execution:exec-lnk")).toMatchObject({ count: 0, disabledReason: NO_DATA_REASON });
    // LNK 와 Jump List 항목은 서로 다른 계열이라 노드도 다르다: 한 노드에 섞으면 두 계열에
    // 걸쳐 familyForTypes 가 비고, 대상 경로·볼륨 시리얼 열이 요약 4열로 강등된다.
    expect(node("domain:execution:exec-jumplist-entries")).toMatchObject({ count: 0 });
    expect(zeroReason(kindNode("x", "x", 0, { collection_status: "failed-isolated" }))).toBe(
      "제공자 실패(사유 미기재)",
    );
    expect(
      zeroReason(kindNode("x", "x", 0, { skip_reasons: { "no-hive": 2 }, collection_status: "skipped" })),
    ).toBe("제공자 건너뜀(no-hive)");
    expect(
      domainNodeCount(
        { collection: "artifacts", kind: "windows-prefetch", types: ["prefetch-file"] },
        { tree: routedTree },
      ).count,
    ).toBe(2);
  });

  it("문서(메일 포함) counts every candidate; the indicators label comes from the server", () => {
    expect(docsCount({ tree: routedTree })).toBe(41);
    const views = model.find((n) => n.id === "views");
    expect(views?.children?.find((c) => c.id === "docs")?.count).toBe(41);
    expect(views?.children?.find((c) => c.id === "indicators")?.label).toBe("지표 후보");
    expect(node("domain:incident:ir-ioc")?.label).toBe("지표 후보");
  });
});

describe("R2 M4 cloud sync nodes", () => {
  const cloud = DOMAINS.find((domain) => domain.id === "cloud");

  it("lists the sync client nodes under 클라우드 in Korean order, the export node kept", () => {
    const labels = (cloud?.nodes ?? []).map((node) => node.label);
    expect(labels).toEqual([...labels].sort((left, right) => left.localeCompare(right, "ko")));
    expect(cloud?.nodes.map((node) => node.id)).toEqual([
      "cloud-sync-accounts",
      "cloud-sync-events",
      "cloud-sync-inventory",
      "cloud-sync-files",
      "cloud-sync-browser",
      "cloud-export",
    ]);
    // m10: the browser-side sync DB rows and the sync-client rows point at each other.
    const browserSide = cloud?.nodes.find((node) => node.id === "cloud-sync-browser");
    expect(browserSide?.crossRef).toBe(true);
    expect(browserSide?.note).toBe(CLOUD_SYNC_CROSS_NOTE);
    expect(allNodes().find((node) => node.id === "web-cloud-sync")?.note).toBe(CLOUD_SYNC_CROSS_NOTE);
    expect(cloud?.nodes.find((node) => node.id === "cloud-export")?.target).toEqual({
      collection: "artifacts",
      kind: "cloud-export",
    });
  });

  it("keeps the inventory rows out of the domain total and names every type in Korean", () => {
    const inventory = cloud?.nodes.find((node) => node.id === "cloud-sync-inventory");
    expect(inventory?.detail).toBe(true);
    for (const type of [
      "cloud-sync-account",
      "cloud-sync-file",
      "cloud-sync-event",
      "cloud-sync-inventory",
    ]) {
      expect(artifactTypeLabel(type), type).toMatch(/[가-힣]/);
    }
  });
});

describe("r3 O1 registry depth and anti-forensics nodes", () => {
  const nodesOf = (domain: string) => DOMAINS.find((d) => d.id === domain)?.nodes ?? [];
  const isSorted = (labels: string[]) =>
    expect(labels).toEqual([...labels].sort((x, y) => x.localeCompare(y, "ko")));

  it("adds a Korean-sorted registry block with the network group", () => {
    const ids = [
      "reg-default-browser",
      "reg-network",
      "reg-install-state",
      "reg-known-dlls",
      "reg-office-mru",
    ];
    const registry = nodesOf("registry");
    const block = ids.map((id) => registry.find((n) => n.id === id));
    expect(block.every(Boolean)).toBe(true);
    isSorted(block.map((n) => n?.label ?? ""));
    const network = registry.find((n) => n.id === "reg-network");
    isSorted((network?.children ?? []).map((c) => c.label));
    expect(network?.target.types).toEqual((network?.children ?? []).flatMap((c) => c.target.types ?? []));
    expect(primaryNodes("windows-registry", "registry-office-mru")[0]?.domain).toBe("registry");
    expect(artifactTypeLabel("registry-network-profile")).toBe("네트워크 프로필(NetworkList)");
  });

  it("lists PCA once per emitting kind and FeatureUsage under 실행 흔적", () => {
    const labels = ["exec-feature-usage", "exec-pca-files", "exec-pca-registry"].map(
      (id) => nodesOf("execution").find((n) => n.id === id)?.label ?? "",
    );
    isSorted(labels);
    expect(primaryNodes("windows-execution", "execution-pca").map((n) => n.domain)).toEqual(["execution"]);
    expect(primaryNodes("windows-registry", "execution-pca").map((n) => n.domain)).toEqual(["execution"]);
    expect(primaryNodes("windows-registry", "execution-feature-usage").map((n) => n.domain)).toEqual([
      "execution",
    ]);
  });

  it("places BitLocker recovery key files under 안티 포렌식", () => {
    const labels = nodesOf("anti-forensics").map((n) => n.label);
    isSorted(labels);
    expect(primaryNodes("windows-system", "bitlocker-recovery-key-file")[0]?.domain).toBe("anti-forensics");
  });
});

describe("R5 L1 communication and media nodes", () => {
  const domain = (id: string) => DOMAINS.find((item) => item.id === id);
  const nodes = (id: string) => flattenDomainNodes(domain(id)?.nodes ?? []);

  it("adds the mail client group after 이메일 and the Phone Link SMS cross-node under 메신저·메일", () => {
    const ids = (domain("messaging")?.nodes ?? []).map((node) => node.id);
    expect(ids.indexOf("msg-mail-clients")).toBeGreaterThan(ids.indexOf("msg-email"));
    expect(nodes("messaging").find((node) => node.id === "msg-phone-link")?.target).toEqual({
      collection: "artifacts",
      kind: "windows-phone-link",
      types: ["phone-link-message"],
    });
    // The shared email types keep the 이메일 group's names.
    expect(artifactTypeLabel("email-message")).toBe("메일");
    expect(artifactTypeLabel("contact")).toBe("메일 연락처(Outlook)");
  });

  it("keeps inventory / profile / error rows as detail nodes and names every new type in Korean", () => {
    for (const id of [
      "msg-mail-clients-profiles",
      "msg-mail-clients-stores",
      "msg-mail-clients-errors",
      "media-player-inventory",
      "mobile-phone-link-devices",
    ]) {
      const node = [...nodes("messaging"), ...nodes("media"), ...nodes("mobile")].find(
        (item) => item.id === id,
      );
      expect(node?.detail, id).toBe(true);
    }
    for (const type of [
      "phone-link-message",
      "phone-link-call",
      "phone-link-contact",
      "phone-link-photo",
      "phone-link-device",
      "phone-link-parse-error",
      "media-player-recent",
      "media-player-inventory",
      "media-player-parse-error",
      "email-client-account",
      "email-client-profile",
      "email-client-store",
      "email-client-parse-error",
    ]) {
      expect(artifactTypeLabel(type), type).toMatch(/[가-힣]/);
    }
  });
});

describe("0-row families fold into 결과 없는 계열 (F24)", () => {
  const emptyEventlog: RunTree = {
    run_id: "r1",
    root: {},
    nodes: [
      {
        id: "artifacts",
        label: "아티팩트",
        count: 0,
        children: [kindNode("artifacts:eventlog", "eventlog", 0)],
      },
    ],
  };

  it("a field / count-field view of an empty kind is 0 (not 건수 미상), so its domain hides", () => {
    const stale = domainNodeCount(
      { collection: "artifacts", kind: "eventlog", countField: "stale_below_first_record_count" },
      { tree: emptyEventlog },
    );
    expect(stale.count).toBe(0);
    const eventlog = findTreeNode(buildTreeModel({ tree: emptyEventlog }), "domain:eventlog");
    expect(eventlog?.count).toBe(0);
    expect(eventlog?.hiddenReason).toBeTruthy();
    expect(eventlog?.children?.every((child) => child.hiddenReason)).toBe(true);
  });

  it("a domain whose total leaves out catch-all views shows its largest child, never 0 over rows", () => {
    expect(domainBadgeCount(0, [{ count: 6 }, { count: 0 }, { count: "—" }])).toBe(6);
    expect(domainBadgeCount(0, [{ count: 0 }, { count: undefined }])).toBe(0);
    expect(domainBadgeCount(4, [{ count: 39 }])).toBe(4);
  });
});

it("labels thumbcache diagnostic and decoded rows without asserting image recovery", () => {
  expect(artifactTypeLabel("thumbcache-entry")).toBe("썸네일 캐시 항목");
});

describe("설치 프로그램 (installed-programs view) tree node", () => {
  it("lists its own domain, targeting the API-derived installed-programs collection", () => {
    const domain = DOMAINS.find((d) => d.id === "installed-programs");
    const node = domain?.nodes.find((n) => n.id === "installed-programs");
    expect(node?.label).toBe("설치 프로그램");
    expect(node?.target).toEqual({ collection: "installed-programs" });
  });
});
