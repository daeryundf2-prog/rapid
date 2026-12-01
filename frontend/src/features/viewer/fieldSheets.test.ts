import { describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import {
  FIELD_SHEETS,
  type FieldSheet,
  fieldLabel,
  humanizeKey,
  isGovernanceKey,
  recordIdentifier,
  recordLayout,
  sheetForType,
} from "./fieldSheets";
import { makeRecordField } from "./record";
import { metaLabel } from "./views/metaLabels";

function artifact(
  type: string,
  details: Record<string, unknown>,
  kind = "k",
  extra: Record<string, unknown> = {},
): GridRow {
  return {
    rowKey: `artifacts:${kind}:/artifacts/1`,
    ref: { collection: "artifacts", kind, locator: "/artifacts/1" },
    title: "t",
    sourcePath: "C:/e/src.bin",
    timestamp: null,
    artifactType: type,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: { details, ...extra },
  };
}

/** A type the sheet resolves for: its first exact type, else prefix + "x", else "x" + suffix. */
function typeOf(sheet: FieldSheet): string {
  if (sheet.types?.length) return sheet.types[0] as string;
  if (sheet.prefixes?.length) return `${sheet.prefixes[0]}x`;
  return `x${sheet.suffixes?.[0] ?? ""}`;
}

const keysOf = (key: string | readonly string[]) => (typeof key === "string" ? [key] : [...key]);

describe("field sheets: every family", () => {
  it("resolves each sheet from its types / prefixes / suffixes", () => {
    for (const sheet of FIELD_SHEETS) {
      expect(sheetForType(typeOf(sheet))?.id, sheet.id).toBe(sheet.id);
    }
    // String scans of amcache/bam/shimcache are string candidates, not their families.
    expect(sheetForType("amcache-string-candidate")?.id).toBe("string-candidate");
    expect(sheetForType("windows-usb-device")?.id).toBe("usb");
    expect(sheetForType("registry-usb")?.id).toBe("usb");
    expect(sheetForType("registry-key-tree-node")?.id).toBe("registry");
    expect(sheetForType("unknown-type", "windows-registry")?.id).toBe("registry");
    expect(sheetForType("unknown-type")).toBeNull();
  });

  it("puts every core key of every family in 핵심, in sheet order", () => {
    for (const sheet of FIELD_SHEETS) {
      const details: Record<string, unknown> = {};
      const expected: string[] = [];
      for (const def of sheet.core) {
        const key = keysOf(def.key).find((k) => !(k in details));
        if (!key || expected.includes(key)) continue;
        details[key] = def.format === "time" ? "2025-05-29T14:25:26.427+00:00" : `값-${key}`;
        expected.push(key);
      }
      const layout = recordLayout(artifact(typeOf(sheet), details));
      expect(layout.sheet.id, sheet.id).toBe(sheet.id);
      const core = layout.core.map((entry) => entry.key);
      // Ordered, and nothing of the sheet falls out of 핵심.
      expect(core, sheet.id).toEqual(expected.filter((key) => core.includes(key)));
      expect(core.length, sheet.id).toBeGreaterThanOrEqual(Math.min(expected.length, sheet.core.length) - 2);
      for (const key of expected) {
        const placed = [...layout.core, ...layout.provenance, ...layout.other, ...layout.governance].some(
          (entry) => entry.key === key || entry.aliases.includes(key),
        );
        const inTable = layout.table?.key === key;
        expect(placed || inTable, `${sheet.id}/${key}`).toBe(true);
      }
    }
  });

  it("never hides unknown keys: they are listed under 기타 필드 with a humanised label", () => {
    const layout = recordLayout(
      artifact("eventlog-event", { event_id: "4624", danger_type_name: "x", visit_total_count: 3 }),
    );
    const other = layout.other.map((entry) => entry.key);
    expect(other).toContain("danger_type_name");
    expect(other).toContain("visit_total_count");
    expect(layout.other.find((e) => e.key === "visit_total_count")?.label).toBe("방문 합계 건수");
    expect(humanizeKey("last_visit_at")).toBe("마지막 방문 시각");
    expect(humanizeKey("payload_sha256")).toBe("payload SHA-256");
    expect(fieldLabel("source_path")).toBe("원본 경로");
  });

  it("folds only governance keys (commercial_* · validation_* · blockers · *_plan* · readiness · grade)", () => {
    const layout = recordLayout(
      artifact("prefetch-file", {
        executable_hint: "CMD.EXE",
        commercial_grade_ready: false,
        commercial_grade_blockers: ["x"],
        validation_required: true,
        prefetch_validation_matrix: {},
        browser_validation_checks: { a: 1 },
        recommended_validation: "diff",
        m365_export_report_grade_validation_plan: { a: 1 },
        court_report_ready: false,
        readiness: "blocked",
        grade: "B",
        blockers: ["y"],
        volume_count: 1,
      }),
    );
    const governance = layout.governance.map((e) => e.key);
    expect(governance).toEqual(
      expect.arrayContaining([
        "commercial_grade_ready",
        "commercial_grade_blockers",
        "validation_required",
        "browser_validation_checks",
        "recommended_validation",
        "m365_export_report_grade_validation_plan",
        "court_report_ready",
        "readiness",
        "grade",
        "blockers",
      ]),
    );
    // Evidence never lands in the governance fold.
    expect(governance).not.toContain("volume_count");
    expect(isGovernanceKey("source_path")).toBe(false);
    expect(isGovernanceKey("event_id")).toBe(false);
  });

  it("shows aliases once: event_id/eventId, detail vs message, sha256 vs source_hashes", () => {
    const layout = recordLayout(
      artifact(
        "eventlog-event",
        {
          event_id: "4624",
          event_message: "An account successfully logged on.",
          sha256: "AB",
          source_hashes: { sha256: "ab" },
        },
        "eventlog",
        { eventId: "4624", detail: "An account successfully logged on." },
      ),
    );
    const all = [...layout.core, ...layout.provenance, ...layout.other, ...layout.governance].map(
      (e) => e.key,
    );
    expect(all.filter((k) => k === "event_id")).toHaveLength(1);
    expect(all).not.toContain("eventId");
    expect(all).not.toContain("detail");
    expect(all).not.toContain("sha256");
    expect(layout.core.find((e) => e.key === "event_id")?.aliases).toContain("eventId");
    expect(layout.provenance.find((e) => e.key === "source_hashes")?.label).toBe("컨테이너 파일 해시");
  });

  it("EVTX: EventData is a table; top-level copies of its names are not listed twice", () => {
    const layout = recordLayout(
      artifact("eventlog-event", {
        event_id: "4624",
        logon_type: "10",
        event_data: { TargetUserName: "alice", IpAddress: "10.0.0.5", TargetLogonId: "0x3e7" },
        TargetUserName: "alice",
      }),
    );
    expect(layout.table?.label).toBe("EventData");
    expect(layout.table?.rows.map((r) => r.name)).toEqual(["TargetUserName", "IpAddress", "TargetLogonId"]);
    expect(layout.other.map((e) => e.key)).not.toContain("TargetUserName");
    // Fields only present in EventData are read from it (logon ID, source IP).
    const core = new Map(layout.core.map((e) => [e.label, e]));
    expect(core.get("로그온 ID")?.raw).toBe("0x3e7");
    expect(core.get("로그온 ID")?.key).toBe("event_data.TargetLogonId");
    expect(core.get("출발지 IP")?.raw).toBe("10.0.0.5");
    expect(core.get("로그온 유형")?.format).toBe("logonType");
  });

  it("detection: the rule object feeds 탐지 규칙 · 탐지 심각도 · MITRE, distinct from the event level", () => {
    const layout = recordLayout(
      artifact("eventlog-detection", {
        event_id: "4624",
        level: "0",
        rule: {
          title: "Remote interactive logon",
          id: "RT-1",
          level: "medium",
          mitre_tags: ["attack.t1021.001"],
        },
      }),
    );
    const byLabel = new Map(layout.core.map((e) => [e.label, e]));
    expect(byLabel.get("탐지 규칙")?.raw).toBe("Remote interactive logon");
    expect(byLabel.get("탐지 심각도")?.raw).toBe("medium");
    expect(byLabel.get("탐지 심각도")?.format).toBe("detectionSeverity");
    expect(byLabel.get("레벨")?.raw).toBe("0");
    expect(byLabel.get("레벨")?.format).toBe("eventLevel");
  });

  it("record identifiers for citations", () => {
    expect(recordIdentifier(artifact("eventlog-event", { record_id: "1001" }))).toEqual({
      label: "EventRecordID",
      value: "1001",
    });
    expect(recordIdentifier(artifact("registry-key", { key: "HKLM\\Run" }))).toEqual({
      label: "키 경로",
      value: "HKLM\\Run",
    });
    expect(recordIdentifier(artifact("task-scheduler-task", { task_uri: "\\Evil" }))?.value).toBe("\\Evil");
  });
  it("a 4624 without a logon ID still lists 로그온 ID as missing (absence is visible)", () => {
    const layout = recordLayout(artifact("eventlog-event", { event_id: "4624", logon_type: "10" }));
    const logonId = layout.core.find((e) => e.label === "로그온 ID");
    expect(logonId?.missing).toBe(true);
    expect(layout.core.find((e) => e.label === "출발지 IP")?.missing).toBe(true);
    expect(layout.core.find((e) => e.label === "로그온 유형")?.missing).toBeUndefined();
    // Not a logon event: nothing is invented.
    const other = recordLayout(artifact("eventlog-event", { event_id: "7045" }));
    expect(other.core.some((e) => e.missing)).toBe(false);
  });

  it("coding-agent turn: 본문 · 역할 · 도구 in 핵심 with Korean labels, the whole prompt kept", () => {
    // 8,192 characters is the parser's text limit (TEXT_LIMIT); the display clip is 600.
    const prompt = `${"프롬프트 본문 ".repeat(1000)}끝`.slice(0, 8192);
    const layout = recordLayout(
      artifact(
        "agent-message",
        {
          timestamp_utc: "2026-11-20T04:05:06+00:00",
          role: "user",
          attribution: "user",
          text: prompt,
          model: "claude-opus-4",
          tool_name: "Bash",
          command_line: "rg -n needle src",
          session_id: "5f0c",
          cwd: "/home/dori/work",
        },
        "claude-code",
      ),
    );
    expect(layout.sheet.id).toBe("ai-agent");
    const byKey = new Map(layout.core.map((e) => [e.key, e]));
    expect([...byKey].map(([key, entry]) => [key, entry.label])).toEqual([
      ["timestamp_utc", "시각"],
      ["role", "역할"],
      ["attribution", "입력 주체"],
      ["text", "본문"],
      ["tool_name", "도구"],
      ["command_line", "명령"],
      ["model", "모델"],
      ["session_id", "세션 ID"],
      ["cwd", "작업 폴더"],
    ]);
    expect(byKey.get("timestamp_utc")?.format).toBe("time");
    // The prompt is kept whole: the meta view folds it behind 전체 보기 (LongValue) instead of cutting it.
    expect(byKey.get("text")?.raw).toBe(prompt);
    const field = makeRecordField("text", byKey.get("text")?.raw);
    expect(field.truncated).toBe(true);
    expect(field.full).toBe(prompt);
    // The Korean labels come from META_LABELS too, for any agent key outside the sheet.
    expect(metaLabel("call_id")).toBe("도구 호출 ID");
    expect(metaLabel("use_count")).toBe("제출 횟수");
  });

  it("사진: 촬영 시각 · 가로·세로 · 위험 표시가 핵심에 한국어로 선다", () => {
    const layout = recordLayout(
      artifact(
        "media-image",
        {
          entry_name: "IMG_0417.jpg",
          exif_datetime_original: "2026-02-02T09:00:00+09:00",
          width: 4032,
          height: 3024,
          source_size: 3_201_544,
          content_format: "jpeg",
          risk_flags: ["ai-generation-metadata-candidate", "exif-gps-location-candidate"],
          exif_make: "Apple",
          exif_model: "iPhone 15 Pro",
          exif_software: "Adobe Photoshop 26.0",
          perceptual_hash: "f0e1d2c3b4a59687",
        },
        "media-image",
      ),
    );
    expect(layout.sheet.id).toBe("media");
    const byKey = new Map(layout.core.map((entry) => [entry.key, entry]));
    expect(byKey.get("exif_datetime_original")?.label).toBe("촬영 시각(EXIF)");
    expect(byKey.get("exif_datetime_original")?.format).toBe("time");
    expect(byKey.get("width")?.label).toBe("가로");
    expect(byKey.get("height")?.label).toBe("세로");
    expect(byKey.get("source_size")?.format).toBe("bytes");
    expect(byKey.get("exif_model")?.label).toBe("카메라 모델");
    expect(byKey.get("exif_software")?.label).toBe("편집 소프트웨어");
    // 합성·GPS 후보는 핵심에서 바로 보여야 한다 — 기타 필드에 영문 키로 묻히면 못 본다.
    expect(byKey.get("risk_flags")?.label).toBe("위험 표시");
    expect(layout.other.some((entry) => entry.key === "risk_flags")).toBe(false);
  });

  it("메신저·통화: 누가 누구에게 무엇을, 통화는 얼마나", () => {
    const chat = recordLayout(
      artifact(
        "chat-message",
        {
          timestamp: "2026-02-02T11:00:00+00:00",
          service: "kakaotalk",
          conversation_title: "영업2팀",
          sender: "김과장",
          recipient: "이대리",
          direction: "outgoing",
          message_text_preview: "파일 보냈습니다",
          deleted_state: "deleted",
        },
        "windows-messenger",
      ),
    );
    expect(chat.sheet.id).toBe("messenger");
    const chatKeys = new Map(chat.core.map((entry) => [entry.key, entry.label]));
    expect(chatKeys.get("conversation_title")).toBe("대화방");
    expect(chatKeys.get("sender")).toBe("보낸 사람");
    expect(chatKeys.get("message_text_preview")).toBe("본문");
    expect(chatKeys.get("deleted_state")).toBe("삭제 상태");

    const call = recordLayout(
      artifact(
        "mobile-call",
        {
          timestamp: "2026-02-02T12:00:00+00:00",
          contact_name: "박부장",
          phone_number: "010-0000-0000",
          call_type: "missed",
          duration_seconds: 0,
        },
        "mobile-export",
      ),
    );
    expect(call.sheet.id).toBe("mobile");
    const callKeys = new Map(call.core.map((entry) => [entry.key, entry.label]));
    expect(callKeys.get("call_type")).toBe("통화 구분");
    expect(callKeys.get("duration_seconds")).toBe("통화 시간(초)");
    expect(callKeys.get("contact_name")).toBe("상대");
  });

  it("오늘 추가한 유형도 자기 시트를 쓴다: 뷰어가 영한 혼합 라벨로 떨어지지 않는다", () => {
    // 시트가 없으면 GENERIC_SHEET 로 떨어지고 키는 humanizeKey 로 번역된다. 값은 살아
    // 있지만 "favicon 마지막 updated" · "불일치 class 라벨" 처럼 반쯤 영어로 나온다.
    // 그리드에는 한국어가 나오는데 상세 화면만 그러면 분석관이 두 번 배워야 한다.
    const cases: Array<[string, string, Record<string, unknown>, [string, string]]> = [
      ["hosts-entry", "hosts", { host_name: "av.test", address: "0.0.0.0" }, ["address", "가리키는 주소"]],
      [
        "browser-favicon-mapping",
        "favicon",
        { page_url: "https://x", favicon_last_updated: "2026-01-01T00:00:00+00:00" },
        ["favicon_last_updated", "아이콘 받은 시각"],
      ],
      [
        "thumbcache-entry",
        "thumbcache",
        { entry_hash: "a1", source_file_path_status: "not-stored-in-thumbcache" },
        ["source_file_path_status", "원본 경로 상태"],
      ],
      [
        "file-signature-mismatch",
        "file-signature-mismatch",
        { actual_extension: ".png", mismatch_class_label: "같은 갈래(흔한 혼동)" },
        ["mismatch_class_label", "불일치 갈래"],
      ],
      [
        "browser-session-tab",
        "browser-profile",
        { url: "https://x", tab_id: 3, navigation_index: 1 },
        ["navigation_index", "탐색 순번"],
      ],
    ];
    for (const [type, sheetId, details, [key, label]] of cases) {
      const layout = recordLayout(artifact(type, details));
      expect(layout.sheet.id, type).toBe(sheetId);
      expect(new Map(layout.core.map((entry) => [entry.key, entry.label])).get(key), type).toBe(label);
    }
  });
});
