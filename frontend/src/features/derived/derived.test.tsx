// biome-ignore-all lint/a11y: tests drive the ARIA grid through its DOM roles
/**
 * 통합 보기 (axiom-adoption §3.2): derived catalogue columns (event summary · RDP direction · EXIF
 * state · auto logon), the derived pane (keyboard, chips, search, original rows → family grid) and
 * the citation / route / tree contracts.
 */

import { act, cleanup, configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getCommand, resetCommandRegistry, runCommand } from "../../commands/registry";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { parseHash, serializeRoute } from "../../router";
import { useAppStore } from "../../state/store";
import { formatGridTime, zoneShort } from "../../utils/time";
import { familyById, setCatalog } from "../flags/catalog";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { catalogColumn } from "../grid/columns/families";
import { installFetch, jsonResponse, renderWithClient } from "../grid/testSupport";
import type { DomainNodeDef } from "../tree/domains";
import { domainNodeCount, NO_DERIVED_REASON } from "../tree/model/domainCounts";
import { domainTotal } from "../tree/model/domainNodes";
import { buildCitation } from "../viewer/citation";
import type { DerivedRow } from "./api";
import { registerDerivedCommands } from "./commands";
import { DerivedPane } from "./DerivedPane";
import {
  AUTO_LOGON_REASON,
  deriveColumn,
  EVENT_TEMPLATES,
  eventSummaryKo,
  exifStatus,
  RDP_INBOUND,
  RDP_OUTBOUND,
  rdpDirection,
} from "./derivedFields";
import { useDerivedStore } from "./store";
import { DERIVED_COLUMNS, derivedCitation, sampleRoute } from "./tables";

configure({ asyncUtilTimeout: 5000 });

const announceMock = vi.hoisted(() => vi.fn());
vi.mock("../../a11y", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../a11y")>()),
  announce: announceMock,
}));

const RUN = "run-1";

/** The 60 event IDs of plan §3.2 (41 is listed twice there: Kernel-Power and the RDP session manager). */
const PLAN_IDS =
  "4624/4625/4634/4647/4648/4672/4688/4698/4702/4720/4722/4724/4726/4728/4732/4756/4768/4769/4771/4776/4778/4779/1102/104/7045/7034/7036/4697/1149/21/22/23/24/25/40/41/1000/1001/6005/6006/6008/41/12/13/20001/20003/4100/4103/4104/400/403/800/1116/1117/5001/5007/5140/5145/4663/4656".split(
    "/",
  );

function security(id: string, extra: Record<string, unknown> = {}) {
  return {
    event_id: id,
    channel: "Security",
    provider_name: "Microsoft-Windows-Security-Auditing",
    ...extra,
  };
}

describe("event summary sentence (Q-X7)", () => {
  it("covers every event ID of the plan", () => {
    expect(PLAN_IDS).toHaveLength(60);
    const ids = EVENT_TEMPLATES.map((template) => template.id);
    for (const id of PLAN_IDS) expect(ids).toContain(id);
  });

  it("fills 4624/4625/4672/4688 from the row's own fields (top-level and EventData)", () => {
    expect(
      eventSummaryKo(
        security("4624", { target_user_name: "alice", logon_type: "10", source_ip: "203.0.113.7" }),
      ),
    ).toBe("계정 alice 로그온 성공 (로그온 유형 10: 원격 대화형(RDP)), 원격 203.0.113.7");
    expect(
      eventSummaryKo(
        security("4625", {
          event_data: { TargetUserName: "bob", LogonType: "3", IpAddress: "10.0.0.9", Status: "0xc000006d" },
        }),
      ),
    ).toBe(
      "계정 bob 로그온 실패 (로그온 유형 3: 네트워크), 원격 10.0.0.9: 상태 잘못된 사용자 이름 또는 인증 정보(0xc000006d)",
    );
    expect(eventSummaryKo(security("4672", { subject_user_name: "SYSTEM" }))).toBe(
      "계정 SYSTEM 로그온에 특수 권한 할당",
    );
    expect(
      eventSummaryKo(
        security("4688", {
          event_data: {
            NewProcessName: "C:\\Windows\\System32\\cmd.exe",
            ParentProcessName: "C:\\x\\explorer.exe",
            SubjectUserName: "alice",
          },
        }),
      ),
    ).toBe("프로세스 생성: C:\\Windows\\System32\\cmd.exe (부모 C:\\x\\explorer.exe): 계정 alice");
    // Missing fields read as unknown, never "undefined".
    expect(eventSummaryKo(security("4624"))).toBe("계정 (계정 미상) 로그온 성공");
  });

  it("picks the template of the event's channel; unknown IDs say so", () => {
    expect(eventSummaryKo(security("9999"))).toBe("요약 없음 (ID 9999)");
    expect(eventSummaryKo({ event_id: "21", channel: "Microsoft-Windows-Audio/PlaybackManager" })).toBe(
      "요약 없음 (ID 21)",
    );
    expect(
      eventSummaryKo({
        event_id: "21",
        channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        user_data: { User: "CORP\\alice", Address: "198.51.100.4" },
      }),
    ).toBe("원격 데스크톱 세션 로그온: CORP\\alice (주소 198.51.100.4)");
    expect(
      eventSummaryKo({ event_id: "41", channel: "System", provider_name: "Microsoft-Windows-Kernel-Power" }),
    ).toContain("정상 종료 없이");
    expect(
      eventSummaryKo({
        event_id: "41.0",
        channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
      }),
    ).toContain("세션 중재");
    expect(deriveColumn("event_summary_ko", {}, "eventlog-event")).toEqual({ missing: "이벤트 ID 없음" });
  });

  it("applies a template only for its provider, not for another provider on the same channel (D30-8)", () => {
    const other = {
      event_id: "7045",
      provider_name: "Synthetic-Example",
      channel: "System",
      event_label_ko: "일반 이벤트",
      event_description: "Unclassified event",
    };
    expect(eventSummaryKo(other)).not.toContain("서비스 설치");
    expect(
      eventSummaryKo({ ...other, provider_name: "Service Control Manager", service_name: "Demo" }),
    ).toContain("서비스");
    // Real provider names: 1102 is written by Microsoft-Windows-Eventlog on the Security channel.
    expect(
      eventSummaryKo({
        event_id: "1102",
        channel: "Security",
        provider_name: "Microsoft-Windows-Eventlog",
        SubjectUserName: "alice",
      }),
    ).toBe("보안 로그 지움: 계정 alice");
  });

  it("falls back to the backend's own event name / description, never a bare 요약 없음", () => {
    // 템플릿이 없는 ID: 백엔드가 모든 행에 주는 event_label_ko 로 적는다(7040 서비스 시작 유형 변경).
    expect(
      eventSummaryKo({
        event_id: "7040",
        channel: "System",
        provider_name: "Service Control Manager",
        event_label_ko: "서비스 시작 유형 변경",
        event_description: "Service start type changed",
      }),
    ).toBe("서비스 시작 유형 변경 (ID 7040)");
    // 포괄 이벤트명뿐이면 영문 설명이 더 말이 된다.
    expect(
      eventSummaryKo({
        event_id: "9999",
        channel: "System",
        event_label_ko: "일반 이벤트",
        event_description: "Windows event log record",
      }),
    ).toBe("Windows event log record (ID 9999)");
    // 설명조차 없으면 포괄 이벤트명이라도 쓴다.
    expect(eventSummaryKo({ event_id: "9999", channel: "System", event_label_ko: "일반 이벤트" })).toBe(
      "일반 이벤트 (ID 9999)",
    );
  });
});

describe("RDP direction · EXIF state · auto logon", () => {
  it("reads the direction from the channel and event", () => {
    expect(
      rdpDirection(
        {
          event_id: "1149",
          channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        },
        "eventlog-event",
      ),
    ).toBe(RDP_INBOUND);
    expect(
      rdpDirection(
        { event_id: "1024", channel: "Microsoft-Windows-TerminalServices-RDPClient/Operational" },
        "eventlog-event",
      ),
    ).toBe(RDP_OUTBOUND);
    expect(rdpDirection(security("4624", { logon_type: "10" }), "eventlog-event")).toBe(RDP_INBOUND);
    expect(rdpDirection(security("4624", { logon_type: "2" }), "eventlog-event")).toBeNull();
    expect(rdpDirection({}, "rdp-mru-entry")).toBe(RDP_OUTBOUND);
    expect(deriveColumn("rdp_direction", security("4688"), "eventlog-event")).toBeNull();
  });

  it("reports the EXIF state or why there is none", () => {
    expect(
      exifStatus({ exif_gps_profile: { status: "no-gps-ifd", exif_block_present: true } }, "media-image"),
    ).toMatchObject({ value: "완료" });
    expect(
      exifStatus({ exif_gps_profile: { status: "no-exif", has_exif: false } }, "media-image"),
    ).toMatchObject({ value: "없음" });
    expect(exifStatus({}, "media-image-unreadable")).toMatchObject({ value: "오류" });
    expect(exifStatus({}, "media-video")).toEqual({ missing: "동영상·오디오에는 EXIF 추출을 하지 않음" });
    expect(exifStatus({}, "media-image")).toEqual({ missing: "파서가 EXIF 추출 상태를 남기지 않음" });
    expect(deriveColumn("auto_logon", {}, "windows-sam-account")).toEqual({ missing: AUTO_LOGON_REASON });
  });

  it("the catalogue's derived columns render the value or '없음: 사유' (backend YAML)", () => {
    setCatalog(FALLBACK_CATALOG, "server");
    try {
      const sam = familyById("sam-account");
      const auto = sam?.core_columns.find((c) => c.derive === "auto_logon");
      expect(auto?.label).toBe("자동 로그온");
      const row = { fields: { details: {} }, artifactType: "windows-sam-account" } as unknown as GridRow;
      const column = catalogColumn(auto as NonNullable<typeof auto>);
      expect(column.format?.(row)).toBe(`없음: ${AUTO_LOGON_REASON}`);
      expect(column.sortKey).toBeUndefined();
      const event = familyById("eventlog-event")?.core_columns.find((c) => c.derive === "event_summary_ko");
      const eventRow = {
        fields: { details: security("4672", { subject_user_name: "admin" }) },
        artifactType: "eventlog-event",
      } as unknown as GridRow;
      expect(catalogColumn(event as NonNullable<typeof event>).format?.(eventRow)).toBe(
        "계정 admin 로그온에 특수 권한 할당",
      );
      expect(familyById("media-image")?.core_columns.some((c) => c.derive === "exif_status")).toBe(true);
      expect(familyById("rdp")?.core_columns.some((c) => c.derive === "rdp_direction")).toBe(true);
      // "실제 데이터가 들어있는 문서": 쪽 수·단어 수 decide whether to open one, so they are
      // default columns of the document family, not entries of the column menu.
      const documentCore = familyById("document")?.core_columns.map((c) => c.key) ?? [];
      expect(documentCore).toContain("page_count");
      expect(documentCore).toContain("word_count");
      expect(familyById("document")?.aux_columns.map((c) => c.key)).not.toContain("page_count");
      // 사진을 사건 성격으로 걸러내려면 숫자와 판정 후보가 기본 열에 있어야 한다: 가로·세로·용량은
      // 따로 서야 cf=width>1000 같은 숫자 필터가 되고, 위험 표시는 AI 생성·편집·GPS·스테가노
      // 후보를 한 칸에 모은다(artifacts/media.py media_review_risk_flags).
      const mediaCore = familyById("media-image")?.core_columns ?? [];
      const byKey = new Map(mediaCore.map((column) => [column.key, column]));
      for (const key of ["width", "height", "source_size", "risk_flags"]) {
        expect(byKey.has(key)).toBe(true);
      }
      expect(byKey.get("width")?.format).toBe("number");
      expect(byKey.get("height")?.format).toBe("number");
      expect(byKey.get("source_size")?.format).toBe("bytes");
      // 가로·세로가 한 칸에 합쳐져 있으면 숫자 필터를 걸 수 없다.
      expect(byKey.get("width")?.aliases ?? []).not.toContain("height");
      // WHY: 사진 질문의 증거 답인 위도·경도는 기본 열(브리프 6단계), 긴 해시는 보조; 의미 태그는 그대로 산다.
      const mediaAux = familyById("media-image")?.aux_columns ?? [];
      expect(byKey.get("gps_latitude")?.semantic).toBe("geo");
      expect(byKey.has("gps_longitude")).toBe(true);
      expect(mediaAux.some((c) => c.key === "gps_latitude")).toBe(false);
      expect(mediaAux.some((c) => c.key === "perceptual_hash")).toBe(true);
      expect(mediaCore.length).toBe(13);
      // Every family of the backend catalogue was reviewed for semantic tags: 54 + r2 M1 (3) + M4 (1) + M2 (6) + M3 (2)
      // + console fix (cloud-sync split 2, messenger-error 1) + r3 O1 (10)
      // + r3 O3 (3: ntfs-timestamp-mismatch, ntfs-logfile-transaction, carved-file)
      // + R5 L1 (11: phone-link 5, media-player 2, email-client 4)
      // + R5 L3 (11: location-url-candidate, browser-analytics-cookie, carved-url-candidate, 6 p2p, 2 android-backup).
      // + R5 L2 (15: startup, banner, Office x2, SSH x5, VM, wallet, AV, wallpaper, credential stores, NTFS volume)
      // + R6 S2 lane A (1: av-product-presence)
      // WHY: evidence rows: + 메모리 분석 행·페이지파일을 크래시 덤프에서 떼어낸 것 (3: memory-row, disk-memory-file, kakaotalk-memory) + Windows XP (2: network-card, msiecf) + network captures (4) + old files of shadow copies (2: vss-file, shadow-copy-record) + deleted SQLite rows (1).
      expect(FALLBACK_CATALOG.families).toHaveLength(189);
      // 메모리 행은 프로세스·PID·명령줄·연결 주소를 열로 갖고, 덤프 전용 예외 키는 갖지 않는다.
      const memoryCore = familyById("memory-row")?.core_columns.map((c) => c.key) ?? [];
      expect(memoryCore).toContain("process_name");
      expect(memoryCore).toContain("command_line");
      expect(memoryCore).toContain("foreign_address");
      expect(memoryCore).not.toContain("exception_code");
      // 페이지파일·하이버네이션: 어떤 파일인지와 안에서 찾은 후보 수가 열이어야 한다.
      const diskCore = familyById("disk-memory-file")?.core_columns.map((c) => c.key) ?? [];
      expect(diskCore).toContain("memory_file_kind");
      expect(diskCore).toContain("private_browsing_candidate_count");
      // 메모리에서 복원한 카카오톡 메시지: 본문과 대화방이 열이어야 한다.
      const kakaoCore = familyById("kakaotalk-memory")?.core_columns.map((c) => c.key) ?? [];
      expect(kakaoCore).toContain("message");
      expect(kakaoCore).toContain("chat_id");
      // + 백엔드는 파싱하는데 계열이 없던 브라우저 유형 (4: profile-account, session-tab,
      //   omnibox-shortcut, top-site).
      // 동기화 계정과 탭 복원은 수집기가 읽어 두고도 열이 없어 공백이었다.
      const accountCore = familyById("browser-profile-account")?.core_columns.map((c) => c.key) ?? [];
      expect(accountCore).toContain("account_emails");
      expect(accountCore).toContain("sync_has_setup_completed");
      const tabCore = familyById("browser-session-tab")?.core_columns.map((c) => c.key) ?? [];
      expect(tabCore).toContain("tab_id");
      expect(tabCore).toContain("navigation_index");
      expect(familyById("browser-omnibox-shortcut")?.core_columns[0]?.key).toBe("typed_text");
      // + hosts 파일 항목 (1: hosts-entry).
      // + R6 S2 lane A (1: av-product-presence).
      // + execution gaps (3: recent-apps, recent-apps-item, superfetch).
      // + R6 S2 lane A (1: av-product-presence) + $I30 index (1: indx).
      // + R6 S2 lane A (1: av-product-presence) + thumbcache entry decoding (1: thumbcache-entry).
      // + Favicons 매핑 (1: browser-favicon-mapping).
      // + 레지스트리 키 구조 (1: registry-key-tree-node).
      // + WMI 구독 영속화 (1: wmi-persistence).
      // + Linux (10: shell history, auth log, auditd, cron, systemd, SSH, package, container, user, journald).
      // + macOS (5: quarantine, TCC, LaunchAgent, user-profile, APFS snapshot)
      // + browser AI/storage (3: ai-usage, ai-conversation, storage-inventory).
      // + windows_depth.yaml (15: file-signature-mismatch, wifi-profile, sticky-note, remote-control,
      //   windows-privilege-assignment, windows-account-lifecycle, uwp-package, print-spooler-job,
      //   windows-recall, windows-search-index-entry, ntfs-journal-file, webcachev01-ese,
      //   desktop-cloud-sync, webshell-source, browser-error).
      // + R6 S2 lane A (1: av-product-presence) + VSS 발견 (2: vss-shadow-copy, vss-store-catalog).
      expect(familyById("sam-account")?.core_columns.find((c) => c.key === "user_name")?.semantic).toBe(
        "account",
      );
      // 클라우드 계열의 기본 열은 백엔드가 실제로 내보내는 키여야 한다. shared_with 와
      // photo_taken_time 은 어느 수집기도 내지 않아, 하나는 사람 이름 칸에 링크 개수가
      // 찍히고 하나는 영구 빈 열이었다.
      const cloudCore = familyById("cloud")?.core_columns.map((c) => c.key) ?? [];
      expect(cloudCore).toContain("sharing_link_count");
      expect(cloudCore).toContain("permission_count");
      expect(cloudCore).not.toContain("shared_with");
      expect(cloudCore).not.toContain("photo_taken_time");
    } finally {
      setCatalog(null);
    }
  });
});

describe("route · citation · tree contracts", () => {
  it("round-trips the derived route", () => {
    const route = parseHash("#/case/run-1/explore/derived/paths?q=cmd");
    expect(route).toMatchObject({ runId: "run-1", collection: "derived", kind: "paths", q: "cmd" });
    expect(serializeRoute(route)).toBe("#/case/run-1/explore/derived/paths?q=cmd");
  });

  it("routes a sample to its family grid with the row selected", () => {
    expect(
      sampleRoute(RUN, {
        kind: "eventlog",
        record_index: 42,
        field: "target_user_name",
        family: "eventlog-event",
        artifact_type: "eventlog-event",
        time: null,
        collection: "artifacts",
        locator: "/artifacts/42",
      }),
    ).toEqual({
      runId: RUN,
      collection: "artifacts",
      kind: "eventlog",
      row: { collection: "artifacts", kind: "eventlog", locator: "/artifacts/42" },
    });
    const inventory = sampleRoute(RUN, {
      kind: "files:inventory",
      record_index: 3,
      field: "path",
      family: "file",
      artifact_type: "file",
      time: null,
      collection: "files",
      scope: "inventory",
      locator: "/inventory/3",
    });
    expect(inventory).toMatchObject({
      collection: "files",
      category: "inventory",
      row: { locator: "/inventory/3" },
    });
  });

  it("cites a value as 통합:<표>/<정규화 값> and carries it into the viewer citation", () => {
    expect(derivedCitation("people", { normalized: "alice", count: 34 }, RUN)).toBe(
      "통합:사람 식별자/alice; 건수=34; 처리 작업=run-1",
    );
    const ref = { collection: "artifacts" as const, kind: "eventlog", locator: "/artifacts/7" };
    useDerivedStore.getState().rememberOrigin(RUN, ref, { table: "people", normalized: "alice" });
    const target = { runId: RUN, ref, sourcePath: "C:/x.evtx" } as unknown as ViewerTarget;
    expect(buildCitation(target, null)).toContain("통합=통합:사람 식별자/alice");
    const other = { runId: RUN, ref: { ...ref, locator: "/artifacts/8" } } as unknown as ViewerTarget;
    expect(buildCitation(other, null)).not.toContain("통합=");
  });

  it("forgets the 통합 origin as soon as the row is reached any other way (no stale provenance)", () => {
    useDerivedStore.setState({ active: null });
    const ref = { collection: "artifacts" as const, kind: "eventlog", locator: "/artifacts/7" };
    const route = { runId: RUN, collection: "artifacts" as const, kind: "eventlog", row: ref };
    const cite = () =>
      buildCitation({ runId: RUN, ref, sourcePath: "C:/x.evtx" } as unknown as ViewerTarget, null);
    // The pane remembers, then navigates to the family grid with the row selected.
    useDerivedStore.getState().rememberOrigin(RUN, ref, { table: "people", normalized: "alice" });
    useAppStore.getState().navigate(route);
    expect(cite()).toContain("통합=통합:사람 식별자/alice");
    // A filter / sort on the same grid keeps it (the path is still the same).
    useAppStore.getState().patchRoute({ q: "4624" });
    expect(cite()).toContain("통합=통합:사람 식별자/alice");
    // J/K to another row (grid publish from user navigation): gone …
    useAppStore.getState().setViewerTarget({
      runId: RUN,
      ref: { ...ref, locator: "/artifacts/8" },
      sourcePath: "C:/x.evtx",
    });
    expect(useDerivedStore.getState().active).toBeNull();
    // … and coming back to the same row later cites no 통합 value.
    useAppStore.getState().setViewerTarget({ runId: RUN, ref, sourcePath: "C:/x.evtx" });
    expect(cite()).not.toContain("통합=");

    // A route change that keeps the row (tree → another node) also clears it.
    useAppStore.getState().navigate({ runId: RUN, collection: "derived", kind: "people" });
    useDerivedStore.getState().rememberOrigin(RUN, ref, { table: "people", normalized: "alice" });
    useAppStore.getState().navigate(route);
    expect(cite()).toContain("통합=");
    useAppStore.getState().openCollection("timeline");
    expect(useAppStore.getState().route.row).toEqual(ref);
    expect(cite()).not.toContain("통합=");
  });

  it("the 통합 보기 domain header sums its tables' value counts", () => {
    const nodes = [
      { id: "people", label: "사람 식별자", target: { collection: "derived", kind: "people" } },
      { id: "paths", label: "접근 경로", target: { collection: "derived", kind: "paths" } },
      { id: "urls", label: "URL 분류", target: { collection: "derived", kind: "urls" } },
    ] as unknown as DomainNodeDef[];
    expect(domainTotal(nodes, [273, 1200, undefined])).toBe(1473);
    expect(domainTotal(nodes, [undefined, undefined, undefined])).toBeUndefined();
    expect(domainTotal(nodes, [0, 0, 0])).toBe(0);
  });

  it("counts the tree nodes from /tree and explains a run without a set", () => {
    const tree = {
      run_id: RUN,
      nodes: [
        {
          id: "derived",
          label: "통합 보기",
          count: 3,
          children: [{ id: "derived:people", label: "사람 식별자", count: 273 }],
        },
      ],
    } as never;
    expect(domainNodeCount({ collection: "derived", kind: "people" }, { tree })).toEqual({ count: 273 });
    expect(
      domainNodeCount(
        { collection: "derived", kind: "people" },
        { tree: { run_id: RUN, nodes: [] } as never },
      ),
    ).toEqual({
      count: 0,
      disabledReason: NO_DERIVED_REASON,
    });
  });
});

// ---- pane ------------------------------------------------------------------------------------

function row(normalized: string, count: number, extra: Partial<DerivedRow> = {}): DerivedRow {
  return {
    value: normalized.toUpperCase(),
    normalized,
    semantic: "account",
    semantics: { account: count },
    count,
    kinds: { eventlog: count - 1, "windows-os-account": 1 },
    families: { "eventlog-event": count - 1, "sam-account": 1 },
    first_seen: "2024-01-01T00:00:00+00:00",
    last_seen: "2024-05-01T00:00:00+00:00",
    sample_count: 2,
    ...extra,
  };
}

const META = {
  run_id: RUN,
  source: {
    status: "ready",
    analysis_id: "run-derived-1",
    source: "run-stage",
    generated_at: "2026-10-17T00:00:00Z",
    coverage: "complete",
  },
  tables: [
    {
      table: "people",
      label: "사람 식별자",
      rows: 3,
      occurrences: 40,
      capped: false,
      cap_reason: null,
      dropped_values: 0,
      by_kind: { eventlog: 37, "windows-os-account": 3 },
      by_semantic: { account: 40 },
    },
  ],
};

function page(rows: DerivedRow[], next: string | null = null, matched = rows.length) {
  return {
    run_id: RUN,
    table: "people",
    label: "사람 식별자",
    source: META.source,
    total: 3,
    matched,
    limit: 200,
    sort: "count",
    q: null,
    kind: null,
    rows,
    next_cursor: next,
  };
}

function openPane(hash = `#/case/${RUN}/explore/derived/people`) {
  window.location.hash = hash;
  useAppStore.getState().syncRouteFromLocation(parseHash(hash));
  return renderWithClient(<DerivedPane />);
}

describe("DerivedPane (Q-X5 / Q-X12)", () => {
  beforeEach(() => {
    resetCommandRegistry();
    announceMock.mockClear();
    useDerivedStore.setState({
      selected: null,
      loadMore: null,
      focusRows: null,
      rebuilding: {},
      active: null,
    });
    setCatalog(FALLBACK_CATALOG, "server");
  });
  afterEach(() => {
    cleanup();
    setCatalog(null);
    vi.unstubAllGlobals();
  });

  it("lists values; keyboard moves, Enter opens the original rows, a row opens the family grid selected", async () => {
    const calls = installFetch({
      "/derived/people/rows": () =>
        jsonResponse({
          ...row("alice", 34),
          run_id: RUN,
          table: "people",
          label: "사람 식별자",
          samples: [
            {
              kind: "eventlog",
              record_index: 12,
              field: "target_user_name",
              family: "eventlog-event",
              artifact_type: "eventlog-event",
              time: null,
              collection: "artifacts",
              locator: "/artifacts/12",
            },
            {
              kind: "windows-os-account",
              record_index: 0,
              field: "user_name",
              family: "sam-account",
              artifact_type: "windows-sam-account",
              time: null,
              collection: "artifacts",
              locator: "/artifacts/0",
            },
          ],
        }),
      "/derived/people": () => jsonResponse(page([row("alice", 34), row("bob", 5), row("carol", 1)])),
      "/derived": () => jsonResponse(META),
    });
    const { client } = openPane();
    registerDerivedCommands(client);
    const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
    // The header row renders first; wait for the three value rows.
    await waitFor(() => expect(within(grid).getAllByRole("row")).toHaveLength(4));
    const rows = within(grid).getAllByRole("row");
    expect(grid.getAttribute("aria-rowcount")).toBe("4");
    expect(rows[1]?.getAttribute("aria-label")).toContain("값 ALICE");
    expect(screen.getByRole("searchbox", { name: "값 검색" })).toBeTruthy();
    expect(announceMock).toHaveBeenCalledWith("사람 식별자: 값 3개");
    // Before a value is chosen the citation command says why.
    expect(getCommand("derived.copy-citation")?.disabledReason?.({} as never)).toBe(
      "통합 보기 표에서 값을 먼저 고르세요",
    );
    const first = rows[1] as HTMLElement;
    first.focus();
    fireEvent.keyDown(first, { key: "j" });
    expect(document.activeElement).toBe(rows[2]);
    fireEvent.keyDown(rows[2] as HTMLElement, { key: "k" });
    expect(document.activeElement).toBe(rows[1]);
    fireEvent.keyDown(first, { key: "Enter" });
    const panel = screen.getByTestId("derived-rows");
    const buttons = await within(panel).findAllByRole("button");
    expect(buttons).toHaveLength(2);
    await waitFor(() => expect(document.activeElement).toBe(buttons[0]));
    expect(first.getAttribute("aria-selected")).toBe("true");
    expect(buttons[1]?.getAttribute("aria-label")).toContain("SAM 계정");
    expect(calls.some((call) => call.url.includes("/derived/people/rows?value=alice"))).toBe(true);
    // Esc returns to the value.
    fireEvent.keyDown(buttons[0] as HTMLElement, { key: "Escape" });
    expect(document.activeElement).toBe(first);
    expect(getCommand("derived.copy-citation")?.disabledReason?.({} as never)).toBeUndefined();
    fireEvent.click(buttons[1] as HTMLElement);
    const route = useAppStore.getState().route;
    expect(route).toMatchObject({
      collection: "artifacts",
      kind: "windows-os-account",
      row: { locator: "/artifacts/0" },
    });
    expect(useDerivedStore.getState().active).toEqual({
      key: `${RUN}|artifacts|windows-os-account|/artifacts/0`,
      origin: { table: "people", normalized: "alice" },
      // Pinned to the family grid it was opened in.
      context: `${RUN}|artifacts|windows-os-account||`,
    });
  });

  it.each(["success", "failure"] as const)("keeps the load-more button busy until %s", async (outcome) => {
    let finishPage!: (response: Response) => void;
    const nextPage = new Promise<Response>((resolve) => {
      finishPage = resolve;
    });
    const calls = installFetch({
      "/derived/people/rows": () => jsonResponse({ samples: [] }),
      "/derived/people": (url) =>
        url.searchParams.get("after") === "c1" ? nextPage : jsonResponse(page([row("first", 1)], "c1")),
      "/derived": () => jsonResponse(META),
    });
    const { client } = openPane();
    registerDerivedCommands(client);
    const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
    fireEvent.click(await within(grid).findByText("FIRST"));
    const button = screen.getByRole("button", { name: "값 더 불러오기" });
    await act(async () => fireEvent.click(button));
    await waitFor(() => expect(grid.getAttribute("aria-busy")).toBe("true"));
    expect(calls.filter((call) => call.url.includes("after=c1"))).toHaveLength(1);
    expect(button.getAttribute("aria-busy")).toBe("true");
    expect(button.getAttribute("data-feedback")).toBe("pending");

    if (outcome === "success") {
      await act(async () => finishPage(jsonResponse(page([row("second", 1)], "c2"))));
      await within(grid).findByText("SECOND");
    } else {
      await act(async () => finishPage(jsonResponse({ detail: "sample page unavailable" }, 500)));
      expect(button.getAttribute("data-feedback")).toBe("failure");
    }
    expect(button.hasAttribute("aria-busy")).toBe(false);
  });

  it.each(["new cursor", "last page", "error"] as const)(
    "waits for the overlapping refresh before loading more values (%s)",
    async (outcome) => {
      let finishRefresh!: (response: Response) => void;
      const refresh = new Promise<Response>((resolve) => {
        finishRefresh = resolve;
      });
      let finishNext!: (response: Response) => void;
      const next = new Promise<Response>((resolve) => {
        finishNext = resolve;
      });
      const firstPage = vi
        .fn()
        .mockReturnValueOnce(jsonResponse(page([row("first", 1)], "old-cursor")))
        .mockReturnValueOnce(refresh);
      const cursors: string[] = [];
      installFetch({
        "/derived/people/rows": () => jsonResponse({ samples: [] }),
        "/derived/people": (url) => {
          const cursor = url.searchParams.get("after");
          if (cursor === null) return firstPage();
          cursors.push(cursor);
          return next;
        },
        "/derived": () => jsonResponse(META),
      });
      const { client } = openPane();
      registerDerivedCommands(client);
      const firstRow = await screen.findByRole("row", { name: /FIRST/ });
      fireEvent.click(firstRow);
      const button = screen.getByRole("button", { name: "값 더 불러오기" });
      void client.invalidateQueries({ queryKey: ["derived-page"] });
      expect(firstPage).toHaveBeenCalledTimes(2);
      fireEvent.click(button);
      expect(button.getAttribute("aria-busy")).toBe("true");

      const response =
        outcome === "error"
          ? jsonResponse({ detail: "refresh failed" }, 500)
          : jsonResponse(page([row("first", 1)], outcome === "last page" ? null : "fresh-cursor"));
      await act(async () => finishRefresh(response));
      if (outcome === "error") {
        expect(button.getAttribute("data-feedback")).toBe("failure");
        expect(cursors).toEqual([]);
        return;
      }
      if (outcome === "last page") {
        expect(screen.queryByRole("button", { name: "값 더 불러오기" })).toBeNull();
        expect(cursors).toEqual([]);
        return;
      }
      expect(cursors).toEqual(["fresh-cursor"]);
      expect(button.getAttribute("aria-busy")).toBe("true");
      fireEvent.keyDown(firstRow, { key: "End" });
      expect(cursors).toEqual(["fresh-cursor"]);
      await act(async () => finishNext(jsonResponse(page([row("second", 1)]))));
      expect(await screen.findByRole("row", { name: /SECOND/ })).toBeTruthy();
      expect(screen.queryByRole("button", { name: "값 더 불러오기" })).toBeNull();
    },
  );

  it("kind chips and the search box filter on the server; load more follows the cursor", async () => {
    const calls = installFetch({
      "/derived/people": (url) => {
        if (url.searchParams.get("after") === "c1") return jsonResponse(page([row("carol", 1)]));
        if (url.searchParams.get("kind")) return jsonResponse(page([row("alice", 34)], null, 1));
        return jsonResponse(page([row("alice", 34), row("bob", 5)], "c1"));
      },
      "/derived": () => jsonResponse(META),
    });
    const { client } = openPane();
    registerDerivedCommands(client);
    const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
    await within(grid).findByText("ALICE");
    await waitFor(() =>
      expect(getCommand("derived.load-more")?.disabledReason?.({} as never)).toBeUndefined(),
    );
    await act(async () => {
      await runCommand("derived.load-more");
    });
    await within(grid).findByText("CAROL");
    expect(calls.some((call) => call.url.includes("after=c1"))).toBe(true);
    const chips = screen.getByRole("group", { name: "출처 종류 필터" });
    // Korean label order: EVTX, OS 계정 (collator "ko").
    const labels = within(chips)
      .getAllByRole("button")
      .map((b) => b.textContent);
    expect(labels[0]).toBe("전체");
    fireEvent.click(within(chips).getByRole("button", { name: /OS 계정 3건만 보기/ }));
    await waitFor(() =>
      expect(calls.some((call) => call.url.includes("kind=windows-os-account"))).toBe(true),
    );
    fireEvent.change(screen.getByRole("searchbox", { name: "값 검색" }), { target: { value: "ali" } });
    await waitFor(() => expect(calls.some((call) => call.url.includes("q=ali"))).toBe(true));
    await waitFor(() => expect(useAppStore.getState().route.q).toBe("ali"));
  });

  it("switching tables starts with an empty search and never writes the old q into the new table's URL", async () => {
    const calls = installFetch({
      "/derived/people": () => jsonResponse(page([row("alice", 34)])),
      "/derived/paths": () =>
        jsonResponse({ ...page([row("c:/windows", 3)]), table: "paths", label: "접근 경로" }),
      "/derived": () =>
        jsonResponse({
          ...META,
          tables: [...META.tables, { ...META.tables[0], table: "paths", label: "접근 경로", by_kind: {} }],
        }),
    });
    openPane();
    await screen.findByRole("grid", { name: "사람 식별자 표" });
    fireEvent.change(screen.getByRole("searchbox", { name: "값 검색" }), { target: { value: "ali" } });
    await waitFor(() => expect(useAppStore.getState().route.q).toBe("ali"));
    fireEvent.click(within(screen.getByRole("navigation", { name: "통합 보기 표" })).getByText("접근 경로"));
    await screen.findByRole("grid", { name: "접근 경로 표" });
    expect((screen.getByRole("searchbox", { name: "값 검색" }) as HTMLInputElement).value).toBe("");
    // Past the debounce: the URL has no q and no request for the new table carried it.
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(useAppStore.getState().route).toMatchObject({ collection: "derived", kind: "paths" });
    expect(useAppStore.getState().route.q).toBeUndefined();
    expect(window.location.hash).not.toContain("q=");
    expect(calls.filter((call) => call.url.includes("/derived/paths") && call.url.includes("q="))).toEqual(
      [],
    );
  });

  it("shows the set's generation time in the chosen timezone (grid format), not the browser locale", async () => {
    installFetch({
      "/derived/people": () => jsonResponse(page([row("alice", 34)])),
      "/derived": () => jsonResponse(META),
    });
    openPane();
    await screen.findByRole("grid", { name: "사람 식별자 표" });
    const status = document.querySelector(".derived-status")?.textContent ?? "";
    const tz = useAppStore.getState().route.tz ?? useAppStore.getState().timezone ?? "local";
    expect(status).toContain(`생성 ${formatGridTime(META.source.generated_at, tz)}`);
    expect(status).not.toContain(new Date(META.source.generated_at).toLocaleString("ko-KR"));
  });

  it("the 원본 행 error stays with the 원본 행 mode, not the 연결 그래프 (r4 V3 review F10)", async () => {
    useDerivedStore.setState({ graphMode: false });
    installFetch({
      "/derived/people/rows": () => jsonResponse({ detail: "원본 행 목록을 읽지 못했습니다" }, 500),
      "/derived/people/graph": () => jsonResponse({ detail: "그래프 원본이 없습니다" }, 404),
      "/derived/people": () => jsonResponse(page([row("alice", 34)])),
      "/derived": () => jsonResponse(META),
    });
    const { client } = openPane();
    registerDerivedCommands(client);
    const grid = await screen.findByRole("grid", { name: "사람 식별자 표" });
    await waitFor(() => expect(within(grid).getAllByRole("row")).toHaveLength(2));
    fireEvent.keyDown(within(grid).getAllByRole("row")[1] as HTMLElement, { key: "Enter" });
    const panel = screen.getByTestId("derived-rows");
    expect((await within(panel).findByTestId("error-state")).textContent).toContain(
      "원본 행 목록을 읽지 못했습니다",
    );
    fireEvent.click(screen.getByRole("button", { name: "연결 그래프" }));
    expect((await within(panel).findByTestId("error-state")).textContent).toContain("그래프 원본이 없습니다");
    expect(within(panel).getAllByTestId("error-state")).toHaveLength(1);
    expect(panel.textContent).not.toContain("원본 행 목록을 읽지 못했습니다");
    useDerivedStore.setState({ graphMode: false });
  });

  it("a run without a set explains why and offers the rebuild command", async () => {
    const calls = installFetch({
      "/analyses": () => jsonResponse({ analysis_id: "a-1", kind: "derived", status: "queued" }, 202),
      "/derived": () =>
        jsonResponse({ run_id: RUN, source: null, reason: "통합 보기 결과가 없습니다.", tables: [] }),
    });
    const { client } = openPane();
    registerDerivedCommands(client);
    expect(await screen.findByText("통합 보기 결과가 없습니다.")).toBeTruthy();
    const button = screen.getByRole("button", { name: /통합 보기 만들기/ });
    fireEvent.click(button);
    await waitFor(() =>
      expect(calls.some((call) => call.method === "POST" && call.url.endsWith("/analyses"))).toBe(true),
    );
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({ kind: "derived", options: {} });
    await waitFor(() => expect(useDerivedStore.getState().rebuilding).toEqual({ [RUN]: "a-1" }));
    expect(getCommand("derived.rebuild")?.disabledReason?.({} as never)).toBe("통합 보기를 만드는 중입니다");
  });

  it("credentials show only the masked value, length and digest", async () => {
    installFetch({
      "/derived/credentials": () =>
        jsonResponse({
          ...page([
            row(`sha256:${"a".repeat(64)}`, 1, {
              value: "Su••••••••••••0",
              length: 27,
              sha256: "a".repeat(64),
              semantic: "credential",
            }),
          ]),
          table: "credentials",
        }),
      "/derived": () =>
        jsonResponse({
          ...META,
          tables: [{ ...META.tables[0], table: "credentials", label: "자격 증명/토큰" }],
        }),
    });
    openPane(`#/case/${RUN}/explore/derived/credentials`);
    const grid = await screen.findByRole("grid", { name: "자격 증명/토큰 표" });
    await within(grid).findByText("Su••••••••••••0");
    expect(within(grid).getByText("27")).toBeTruthy();
    expect(within(grid).getByText("a".repeat(64))).toBeTruthy();
    expect(
      within(grid)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual([
      "가린 값",
      "길이",
      "SHA-256",
      "건수",
      "출처 계열",
      // Time headers name the display zone once; the cells leave it out.
      `처음 본 시각 (${zoneShort("local", new Date())})`,
      `마지막 본 시각 (${zoneShort("local", new Date())})`,
    ]);
  });
});

describe("URL table: carved-only hosts", () => {
  it("marks a host seen only in URL carving with 카빙 in the 분류 column", () => {
    const column = DERIVED_COLUMNS.urls.find((item) => item.id === "class");
    const carved = row("pastebin.com", 1, {
      url_class: "paste",
      url_class_label: "붙여넣기",
      carved_only: true,
    });
    expect(column?.text(carved, "UTC")).toBe("붙여넣기 · 카빙");
    expect(column?.text(row("example.com", 2), "UTC")).toBe("분류 없음");
  });
});
