// biome-ignore-all lint/a11y: tests drive a virtualized ARIA grid through its DOM roles
/**
 * 이벤트 로그 기본 열 (owner: "이벤트 로그가 ID·채널만 나온다. 누가/언제/무엇을 했는지가 안 보인다"):
 * 렌더된 메시지가 기본 열로 보이고, 좁은 폭에서는 계정·명령줄이 레코드 ID보다 오래 남으며,
 * 요약 템플릿이 없는 ID(7040)도 "요약 없음"이 아니라 백엔드가 준 이벤트명을 보인다.
 * 실제 카탈로그(families.fallback.json)를 쓴다.
 */
import { cleanup, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { familyById, setCatalog } from "../flags/catalog";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { useGridLocalStore } from "./adapter";
import { artifactColumnsForKind, artifactWidthPriority } from "./columns/artifacts";
import { familyColumnId } from "./columns/families";
import { DataGrid } from "./DataGrid";
import { installFetch, jsonResponse, mockLayout, renderWithClient, resetGridStore } from "./testSupport";

vi.mock("../../a11y", () => ({ announce: vi.fn() }));

const KIND = "eventlog";

/** 4624 로그온 · 4688 프로세스 생성 · 7040 (요약 템플릿 없음) */
const EVENTS = [
  {
    artifact_type: "eventlog-event",
    path: "C:/Windows/System32/winevt/Logs/Security.evtx",
    record_index: 0,
    details: {
      timestamp: "2026-02-01T01:00:00Z",
      channel: "Security",
      provider_name: "Microsoft-Windows-Security-Auditing",
      event_id: "4624",
      event_label_ko: "로그온 성공",
      event_description: "An account was successfully logged on",
      level: "Information",
      computer: "WS01",
      subject_user_name: "SYSTEM",
      target_user_name: "alice",
      user_name: "CORP\\alice",
      logon_type: "10",
      source_ip: "198.51.100.7",
      record_id: "101",
      event_message: "An account was successfully logged on. Account Name: alice",
    },
  },
  {
    artifact_type: "eventlog-event",
    path: "C:/Windows/System32/winevt/Logs/Security.evtx",
    record_index: 1,
    details: {
      timestamp: "2026-02-01T01:05:00Z",
      channel: "Security",
      provider_name: "Microsoft-Windows-Security-Auditing",
      event_id: "4688",
      event_label_ko: "프로세스 생성",
      event_description: "A new process has been created",
      level: "Information",
      computer: "WS01",
      subject_user_name: "bob",
      process_name: "C:\\Windows\\System32\\cmd.exe",
      command_line: "cmd.exe /c whoami",
      record_id: "102",
      event_message: "A new process has been created. New Process Name: cmd.exe",
    },
  },
  {
    artifact_type: "eventlog-event",
    path: "C:/Windows/System32/winevt/Logs/System.evtx",
    record_index: 2,
    details: {
      timestamp: "2026-02-01T01:09:00Z",
      channel: "System",
      provider_name: "Service Control Manager",
      event_id: "7040",
      event_label_ko: "서비스 시작 유형 변경",
      event_description: "Service start type changed",
      level: "Warning",
      computer: "WS01",
      record_id: "103",
      event_message: "The start type of the BITS service was changed from demand start to auto start.",
    },
  },
];

/** The grid measures its scroll area through ResizeObserver + clientWidth (both absent in jsdom). */
function mockGridWidth(width: number): () => void {
  const proto = HTMLElement.prototype;
  const original = Object.getOwnPropertyDescriptor(proto, "clientWidth");
  Object.defineProperty(proto, "clientWidth", { configurable: true, get: () => width });
  class RO {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  vi.stubGlobal("ResizeObserver", RO);
  return () => {
    if (original) Object.defineProperty(proto, "clientWidth", original);
    else delete (proto as unknown as Record<string, unknown>).clientWidth;
  };
}

const headers = () =>
  screen
    .getAllByRole("columnheader")
    .filter((h) => !h.classList.contains("grid-cell-select"))
    .map((h) => h.textContent ?? "");
const hasHeader = (name: string) => headers().some((text) => text.includes(name));
const rows = () => screen.queryAllByRole("row").filter((r) => r.hasAttribute("data-index"));
const cell = (index: number, columnId: string) =>
  rows()
    .find((r) => r.getAttribute("data-index") === String(index))
    ?.querySelector(`[data-col="${columnId}"]`)?.textContent ?? "";

let restoreLayout: () => void;
let restoreWidth: () => void;

beforeEach(() => {
  resetGridStore();
  window.localStorage.clear();
  setCatalog(FALLBACK_CATALOG, "server");
  useGridLocalStore.setState((s) => ({
    route: { ...s.route, collection: { id: "artifacts", kind: KIND }, q: "", rowRef: null },
  }));
  restoreLayout = mockLayout();
  restoreWidth = () => undefined;
});
afterEach(() => {
  cleanup();
  setCatalog(null);
  restoreLayout();
  restoreWidth();
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

async function renderEventlog(width: number) {
  restoreWidth = mockGridWidth(width);
  installFetch({
    "/artifacts": () => jsonResponse({ artifacts: { [KIND]: { artifacts: EVENTS, total: EVENTS.length } } }),
  });
  renderWithClient(<DataGrid />);
  await waitFor(() => expect(rows().length).toBe(EVENTS.length));
}

describe("eventlog default columns", () => {
  it("keeps 메시지 in the default (분석 기본) columns", () => {
    const message = artifactColumnsForKind(KIND).find((c) => c.id === "detail");
    expect(message?.header).toBe("메시지");
    expect(message?.presets).toContain("analysis");
    // 폭이 모자라면 420px 를 다 차지하지 않고 줄어든다.
    expect(message?.minWidth).toBe(200);
  });

  it("shows 누가(사용자)·레벨 as core columns and keeps 로그온 ID in 열 선택", () => {
    const columns = artifactColumnsForKind(KIND);
    const shown = (key: string) =>
      columns.find((c) => c.id === familyColumnId(key))?.presets.includes("analysis") ?? false;
    expect(shown("user_name")).toBe(true);
    expect(shown("level")).toBe(true);
    expect(shown("subject_user_name")).toBe(true);
    // 상호 참조용 번호는 보조 열로 내려갔다(열 선택 › 카탈로그 보조 열에는 남는다).
    expect(shown("logon_id")).toBe(false);
    expect(familyById("eventlog-event")?.aux_columns.map((c) => c.key)).toContain("logon_id");
  });

  it("orders the responsive priority by evidence value: 계정·명령줄 outlive 레코드 ID", () => {
    const priority = artifactWidthPriority(KIND) ?? [];
    const at = (id: string) => priority.indexOf(id);
    expect(at(familyColumnId("event_created_at"))).toBe(2); // 항목 · 특이사항 다음: 언제
    expect(at(familyColumnId("summary_ko"))).toBeLessThan(at(familyColumnId("subject_user_name")));
    const whoAndWhat = ["subject_user_name", "target_user_name", "user_name", "process_name"];
    for (const key of [...whoAndWhat, "command_line"]) {
      expect(at(familyColumnId(key)), key).toBeGreaterThan(-1);
      expect(at(familyColumnId(key)), key).toBeLessThan(at(familyColumnId("record_id")));
    }
    // 메시지는 계정·명령줄 뒤, 채널·이벤트 ID 앞.
    expect(at("detail")).toBeGreaterThan(at(familyColumnId("command_line")));
    expect(at("detail")).toBeLessThan(at(familyColumnId("channel")));
    expect(at(familyColumnId("channel"))).toBeLessThan(at(familyColumnId("record_id")));
  });
});

describe("eventlog grid rows", () => {
  it("shows the rendered message and a real 요약 문장 for an ID without a template", async () => {
    await renderEventlog(2000);
    expect(hasHeader("메시지")).toBe(true);
    expect(cell(0, "detail")).toContain("successfully logged on");
    expect(cell(0, familyColumnId("summary_ko"))).toContain("계정 alice 로그온 성공");
    expect(cell(1, familyColumnId("summary_ko"))).toContain("프로세스 생성");
    // 7040: 템플릿이 없어도 "요약 없음"이 아니라 백엔드가 준 이벤트명이 나온다.
    const summary7040 = cell(2, familyColumnId("summary_ko"));
    expect(summary7040).not.toContain("요약 없음");
    expect(summary7040).toBe("서비스 시작 유형 변경 (ID 7040)");
  });

  it("keeps 계정·명령줄 on a narrow grid while 레코드 ID goes", async () => {
    await renderEventlog(700);
    await waitFor(() => expect(hasHeader("레코드 ID")).toBe(false));
    expect(hasHeader("주체 계정")).toBe(true);
    expect(hasHeader("명령줄")).toBe(true);
    expect(hasHeader("요약 문장")).toBe(true);
  });
});
