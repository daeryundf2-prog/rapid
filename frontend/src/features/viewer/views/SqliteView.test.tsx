import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { installFetch, preview } from "../testSupport";
import { SqliteView } from "./SqliteView";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const TOTAL = 450;

function tablePage(url: URL) {
  const offset = Number(url.searchParams.get("offset"));
  const limit = Number(url.searchParams.get("limit"));
  const returned = Math.max(0, Math.min(limit, TOTAL - offset));
  const rows = Array.from({ length: returned }, (_, i) => ({
    row_number: offset + i + 1,
    rowid: offset + i + 1,
    values: { id: offset + i + 1, body: `메시지 ${offset + i + 1}` },
  }));
  const hasNext = offset + returned < TOTAL;
  return {
    table: url.searchParams.get("table"),
    columns: ["id", "body"],
    column_count: 2,
    primary_key_columns: ["id"],
    rows,
    pagination: {
      offset,
      limit,
      returned,
      total: TOTAL,
      has_next: hasNext,
      next_offset: hasNext ? offset + returned : null,
      max_page_rows: 500,
    },
  };
}

const sqlitePreview = (sidecar: Record<string, unknown> = {}) =>
  preview({
    path: "C:/e/sms.db",
    name: "sms.db",
    extension: ".db",
    preview_type: "sqlite",
    sqlite: {
      table_count: 10,
      tables: [
        { name: "messages", row_count: TOTAL },
        { name: "handles", row_count: 3 },
      ],
      sidecar_state_profile: sidecar,
    },
  });

describe("SqliteView", () => {
  it("names a table whose rows were not read", () => {
    installFetch({ "source-sqlite-table": tablePage });
    const source = sqlitePreview();
    source.sqlite?.tables?.push({ name: "loop", row_count: null, rows_status: "time-budget-exceeded" });
    render(<SqliteView runId="r1" preview={source} />);
    expect(screen.getByRole("button", { name: /loop/ }).textContent).toBe("loop읽지 못함");
    expect(screen.getByRole("button", { name: /handles/ }).textContent).toBe("handles3행");
  });

  it("says how a journal beside the database was read", () => {
    installFetch({ "source-sqlite-table": tablePage });
    const source = sqlitePreview({
      requires_wal_review: true,
      sidecars: { rollback_journal: { exists: true } },
    });
    const note = "SQLite DB 옆의 저널을 적용하지 않고 DB에 저장된 그대로 읽었습니다.";
    if (source.sqlite) source.sqlite.database_metadata = { sqlite_snapshot: { journal_note_ko: note } };
    render(<SqliteView runId="r1" preview={source} />);
    const banner = screen.getByTestId("sqlite-wal-banner");
    expect(banner.textContent).toContain(note);
    expect(banner.textContent).not.toContain("체크포인트 전 변경을 포함하지 않을 수");
  });

  it("lists tables and pages rows 200 at a time", async () => {
    const calls = installFetch({ "source-sqlite-table": tablePage });
    render(<SqliteView runId="r1" preview={sqlitePreview()} />);
    await waitFor(() => expect(screen.getByText("메시지 1")).toBeTruthy());
    expect(calls[0]?.url.searchParams.get("table")).toBe("messages");
    expect(calls[0]?.url.searchParams.get("limit")).toBe("200");
    expect(calls[0]?.url.searchParams.get("offset")).toBe("0");
    expect(screen.getAllByRole("columnheader").map((th) => th.textContent)).toEqual([
      "rowid",
      "id (PK)",
      "body",
    ]);
    expect(screen.getByText(/1–200/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "이전 200행" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/테이블 8개는/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "다음 200행" }));
    await waitFor(() => expect(screen.getByText("메시지 201")).toBeTruthy());
    expect(calls.at(-1)?.url.searchParams.get("offset")).toBe("200");

    fireEvent.click(screen.getByRole("button", { name: "다음 200행" }));
    await waitFor(() => expect(screen.getByText("메시지 450")).toBeTruthy());
    expect((screen.getByRole("button", { name: "다음 200행" }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: /handles/ }));
    await waitFor(() => expect(calls.at(-1)?.url.searchParams.get("table")).toBe("handles"));
    expect(calls.at(-1)?.url.searchParams.get("offset")).toBe("0");
  });

  it("says which WAL frames SQLite would not apply", async () => {
    const show = async (wal: object) => {
      installFetch({
        "source-sqlite-table": tablePage,
        "source-sqlite-wal-preview": () => ({ wal: { exists: true, ...wal } }),
      });
      const sidecars = { wal: { exists: true, header: { status: "parsed", page_size: 4096 } } };
      const { container, unmount } = render(
        <SqliteView
          runId="r1"
          preview={sqlitePreview({ requires_wal_review: true, detected_sidecars: ["wal"], sidecars })}
        />,
      );
      fireEvent.click(screen.getByRole("button", { name: "WAL 프레임 미리보기" }));
      await waitFor(() => expect(container.querySelector(".sqlite-wal-frames")).toBeTruthy());
      const frames = container.querySelector(".sqlite-wal-frames") as HTMLElement;
      const column = [...frames.querySelectorAll("th")].findIndex((th) => th.textContent === "체크섬 일치");
      const cells = [...frames.querySelectorAll("tbody tr")].map((row) => row.children[column]?.textContent);
      const text = frames.textContent ?? "";
      unmount();
      return { cells, text };
    };
    const frame = (frame_index: number, checksum_valid?: boolean) => ({
      frame_index,
      page_number: 1,
      is_commit_frame: true,
      salt_matches_header: true,
      checksum_valid,
    });
    const damaged = await show({
      header: { checksum_valid: true },
      frames: [frame(1, true), frame(2, false), frame(3)],
    });
    expect(damaged.cells).toEqual(["예", "아니오", "미확인"]);
    expect(damaged.text).toContain("체크섬이 맞지 않는 프레임부터는 SQLite가 적용하지 않습니다");
    const header = await show({ header: { checksum_valid: false }, frames: [frame(1, false)] });
    expect(header.text).toContain("WAL 헤더의 체크섬이 맞지 않아");
    const intact = await show({ header: { checksum_valid: true }, frames: [frame(1, true)] });
    expect(intact.text).not.toContain("체크섬이 맞지 않");
  });

  it("shows deleted rows apart from the table and names what is lost", async () => {
    installFetch({
      "source-sqlite-table": tablePage,
      "source-sqlite-deleted-rows": () => ({
        status: "read",
        rows: [
          {
            table_name: "cloud_entry",
            fitting_tables: ["cloud_entry"],
            columns_if_table: [],
            deleted_row_state: "deleted-or-changed",
            lost_columns: ["rowid", "id"],
            rowid: null,
            same_content_rowid: null,
            page_number: 2,
            source_offset: 1914,
            values: { id: null, filename: "happy_holiday.jpg" },
          },
          {
            table_name: "",
            fitting_tables: ["messages"],
            columns_if_table: ["id", "sender", "receiver"],
            deleted_row_state: "unknown-origin",
            lost_columns: [],
            rowid: 7,
            same_content_rowid: null,
            page_number: 3,
            source_offset: 2914,
            values: { "1번째 값": null, "2번째 값": "가나", "3번째 값": "다라" },
          },
        ],
        still_present_count: 0,
        unclear_count: 3,
        limits_ko: ["지운 행 상한"],
      }),
    });
    render(<SqliteView runId="r1" preview={sqlitePreview({})} />);
    fireEvent.click(screen.getByRole("button", { name: "지워진 행 찾기" }));
    await waitFor(() => expect(screen.getByText("happy_holiday.jpg")).toBeTruthy());
    const text = screen.getByLabelText("지워진 행").textContent ?? "";
    expect(text).toContain("일부만");
    expect(text).toContain("지워졌거나 값이 바뀐 행");
    expect(text).toContain("확인 불가(덮어써짐)");
    expect(text).toContain("모름모양이 맞는 표: messages (이 표라면 열 순서: id, sender, receiver)");
    expect(text).toContain("2번째 값가나");
    expect(text).toContain("흔적 3개는 넣지 않았습니다");
    expect(text).toContain("지운 행 상한");
  });

  it("shows the WAL banner and loads the WAL frame preview", async () => {
    const calls = installFetch({
      "source-sqlite-table": tablePage,
      "source-sqlite-wal-preview": () => ({
        wal: {
          exists: true,
          status: "parsed",
          estimated_frame_count: 2,
          frames: [{ frame_index: 1, page_number: 4, is_commit_frame: true, salt_matches_header: true }],
        },
        recovery_scope: { deleted_record_candidate_count: 0 },
      }),
    });
    render(
      <SqliteView
        runId="r1"
        preview={sqlitePreview({
          requires_wal_review: true,
          detected_sidecars: ["wal"],
          sidecars: { wal: { exists: true, header: { status: "parsed", page_size: 4096 } } },
        })}
      />,
    );
    expect(screen.getByTestId("sqlite-wal-banner").textContent).toContain("WAL/저널 사이드카가 있습니다");
    fireEvent.click(screen.getByRole("button", { name: "WAL 프레임 미리보기" }));
    await waitFor(() => expect(screen.getByText(/추정 프레임 2/)).toBeTruthy());
    expect(calls.some((c) => c.url.pathname.endsWith("source-sqlite-wal-preview"))).toBe(true);
  });
});
