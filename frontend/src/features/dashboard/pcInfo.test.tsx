import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { PcInfo, PcSource } from "../../api/pcInfo";
import { PcInfoView } from "./PcInfoCard";

afterEach(cleanup);

const source = (path: string, index: number, backup = false): PcSource => ({
  kind: "windows-registry",
  type: "windows-computer-name",
  index,
  path,
  key_path: "",
  backup,
});
const value = (text: string, sources: PcSource[], backup_only = false) => ({
  text,
  count: 0,
  backup_only,
  sources,
});
const fact = (id: string, label: string, values: ReturnType<typeof value>[] = [], time = false) => ({
  id,
  label,
  time,
  note: "",
  values,
});
const INFO: PcInfo = {
  windows: [
    {
      root: "C:/ev",
      facts: [
        fact("computer_name", "컴퓨터 이름", [
          value("KIM-PC", [source("C:/ev/Windows/System32/config/SYSTEM", 7)]),
          value("LEE-PC", [source("C:/ev/Windows/System32/config/RegBack/SYSTEM", 9, true)], true),
        ]),
        fact("domain", "도메인"),
      ],
      users: [
        {
          names: [],
          folders: [value("C:/Users/left", [source("C:/ev/Users/left", 3)])],
          sid: "",
          last_logon_at: "",
          logon_count: null,
          disabled: false,
          builtin: false,
          admin: false,
          account: false,
        },
      ],
    },
  ],
  not_collected: ["eventlog"],
  unreadable_outputs: [],
};

function show(info: PcInfo) {
  const onOpen = vi.fn();
  render(<PcInfoView info={info} runId="r1" onOpen={onOpen} />);
  return onOpen;
}

describe("PC 정보", () => {
  it("shows values that differ side by side, says what has no record, and opens the record of a value", () => {
    const onOpen = show(INFO);
    const card = screen.getByTestId("pc-info");
    expect(card.textContent).toContain("KIM-PC");
    expect(card.textContent).toMatch(/LEE-PC.*이전 값/);
    expect(screen.getByText("도메인").nextElementSibling?.textContent).toBe("기록 없음");
    expect(card.textContent).toContain("모으지 않은 기록: 이벤트 로그");

    const sources = screen.getByLabelText("KIM-PC의 근거 1곳").closest("details") as HTMLElement;
    fireEvent.click(within(sources).getByRole("button", { hidden: true }));
    expect(onOpen).toHaveBeenCalledWith(expect.objectContaining({ index: 7 }));
  });

  it("a user known by a folder only is not told as an account", () => {
    show(INFO);
    const row = within(screen.getByRole("table", { name: "이 PC의 사용자" })).getAllByRole("row")[1];
    expect(row?.textContent).toContain("이름 기록 없음");
    expect(row?.textContent).toContain("계정 기록 없음");
  });

  it("nothing found is told apart from nothing collected", () => {
    show({ windows: [], not_collected: [], unreadable_outputs: [] });
    expect(screen.getByText(/알려 주는 기록이 없습니다/)).toBeTruthy();
    cleanup();
    show({ windows: [], not_collected: ["windows-registry"], unreadable_outputs: [] });
    expect(screen.getByText(/알 수 없습니다/)).toBeTruthy();
  });
});
