import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ArchiveEntryRow } from "../../../api/viewer";
import { installFetch, preview } from "../testSupport";
import { ARCHIVE_PAGE, ArchiveView } from "./ArchiveView";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const ZIP = "C:/evidence/bundle.zip";

function entry(name: string, overrides: Partial<ArchiveEntryRow> = {}): ArchiveEntryRow {
  return {
    name,
    path: `${ZIP}::${name}`,
    is_directory: false,
    kind: "other",
    size: 2048,
    compressed_size: 512,
    modified_at: "2026-01-02T03:04:05+00:00",
    encrypted: false,
    nested_archive: false,
    openable: true,
    refusal_reason: "",
    ...overrides,
  };
}

function page(
  entries: ArchiveEntryRow[],
  total = entries.length,
  offset = 0,
  extra: Record<string, unknown> = {},
) {
  return {
    total,
    archive_total: total,
    kind_counts: entries.reduce<Record<string, number>>((counts, item) => {
      counts[item.kind] = (counts[item.kind] ?? 0) + 1;
      return counts;
    }, {}),
    encrypted_count: entries.filter((item) => item.encrypted).length,
    offset,
    returned: entries.length,
    has_next: offset + entries.length < total,
    entries,
    ...extra,
  };
}

const zipPreview = preview({ path: ZIP, name: "bundle.zip", extension: ".zip" });

describe("ArchiveView", () => {
  it("lists name, sizes, the recorded time and why a member does not open", async () => {
    installFetch({
      "source-archive-entries": () =>
        page([
          entry("docs/report.pdf"),
          entry("secret/locked.txt", {
            encrypted: true,
            openable: false,
            refusal_reason: "암호화된 ZIP 항목은 열 수 없습니다",
          }),
          entry("bomb.bin", { openable: false, refusal_reason: "압축률이 비정상적으로 높아 열지 않습니다" }),
          entry("inner.zip", { nested_archive: true }),
        ]),
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    const rows = await screen.findAllByRole("row");
    expect(screen.getByText("항목 4개")).toBeTruthy();
    const pdf = within(rows[1] as HTMLElement);
    expect(pdf.getByRole("button", { name: "docs/report.pdf" })).toBeTruthy();
    expect(pdf.getByText("2,048")).toBeTruthy();
    expect(pdf.getByText("512")).toBeTruthy();
    expect(pdf.getByText("2026-01-02 03:04:05")).toBeTruthy();
    const locked = within(rows[2] as HTMLElement);
    expect(locked.queryByRole("button")).toBeNull();
    expect(locked.getByText("암호화됨 · 열 수 없음")).toBeTruthy();
    expect(within(rows[3] as HTMLElement).getByText(/압축률이 비정상적으로/)).toBeTruthy();
    expect(within(rows[4] as HTMLElement).getByText("압축 파일(바이트만 표시)")).toBeTruthy();
  });

  it("opens a member by its archive path", async () => {
    installFetch({ "source-archive-entries": () => page([entry("images/dot.png")]) });
    const onOpenPath = vi.fn();
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={onOpenPath} />);
    fireEvent.click(await screen.findByRole("button", { name: "images/dot.png" }));
    expect(onOpenPath).toHaveBeenCalledWith(`${ZIP}::images/dot.png`);
  });

  it("lists every member when a ZIP repeats a name, without duplicate row keys", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const ambiguous = {
      openable: false,
      refusal_reason: "이름이 일치하는 ZIP 항목이 여러 개여서 원본을 특정할 수 없습니다",
    };
    installFetch({
      "source-archive-entries": () =>
        page([entry("invoice.exe", ambiguous), entry("invoice.exe", { ...ambiguous, size: 7 })]),
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    await waitFor(() => expect(screen.getAllByText("invoice.exe")).toHaveLength(2));
    expect(errors.mock.calls.flat().join(" ")).not.toMatch(/same key/);
    errors.mockRestore();
  });

  it("pages through a large archive", async () => {
    const calls = installFetch({
      "source-archive-entries": (url) => {
        const offset = Number(url.searchParams.get("offset"));
        return page([entry(`file-${offset}.txt`)], ARCHIVE_PAGE + 1, offset);
      },
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: `다음 ${ARCHIVE_PAGE}개` }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: `file-${ARCHIVE_PAGE}.txt` })).toBeTruthy(),
    );
    expect(calls.map((c) => c.url.searchParams.get("path"))).toEqual([ZIP, ZIP]);
  });

  it("shows the server's reason when the list cannot be read", async () => {
    installFetch({
      "source-archive-entries": () =>
        new Response(JSON.stringify({ detail: "ZIP 형식으로 읽을 수 없는 파일입니다" }), { status: 422 }),
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    expect(await screen.findByText(/ZIP 형식으로 읽을 수 없는/)).toBeTruthy();
  });

  it("안에 뭐가 있나: kind counts over the whole archive, each one a filter", async () => {
    const calls = installFetch({
      "source-archive-entries": (url) => {
        const kind = url.searchParams.get("kind") ?? "";
        const rows = [
          entry("photos/a.jpg", { kind: "image" }),
          entry("photos/b.png", { kind: "image" }),
          entry("docs/plan.docx", { kind: "document" }),
          entry("tool.exe", { kind: "executable" }),
        ];
        const kept = kind ? rows.filter((row) => row.kind === kind) : rows;
        return {
          ...page(kept, kept.length),
          archive_total: rows.length,
          kind_counts: { image: 2, document: 1, executable: 1 },
        };
      },
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    const kinds = await screen.findByTestId("archive-kinds");
    // The counts say what is inside before anything is filtered, biggest first.
    expect(kinds.textContent).toContain("전체 4");
    expect(kinds.textContent).toContain("사진 2");
    expect(kinds.textContent).toContain("문서 1");
    expect(kinds.textContent).toContain("실행 파일 1");

    fireEvent.click(within(kinds).getByRole("button", { name: "사진 2" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "tool.exe" })).toBeNull());
    await waitFor(() => expect(calls.at(-1)?.url.searchParams.get("kind")).toBe("image"));
    expect(screen.getByRole("button", { name: /photos\/\s*a\.jpg/ })).toBeTruthy();
    // The filter is the server's, so a 10,000-member archive is not paged through in the browser.
    expect(calls.at(-1)?.url.searchParams.get("kind")).toBe("image");
    await waitFor(() =>
      expect(
        within(screen.getByTestId("archive-kinds"))
          .getByRole("button", { name: "사진 2" })
          .getAttribute("aria-pressed"),
      ).toBe("true"),
    );
  });

  it("keeps the focused search field mounted while a new filter is loading", async () => {
    const calls = installFetch({ "source-archive-entries": () => page([entry("plan.txt")]) });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    await screen.findByRole("button", { name: "plan.txt" });
    const input = screen.getByRole("searchbox", { name: "이름으로 찾기" });
    input.focus();
    fireEvent.change(input, { target: { value: "p" } });
    expect(document.activeElement === input).toBe(true);
    fireEvent.change(input, { target: { value: "pl" } });
    await waitFor(() => expect(calls.at(-1)?.url.searchParams.get("name_contains")).toBe("pl"));
    expect(await screen.findByRole("button", { name: "plan.txt" })).toBeTruthy();
    expect(document.activeElement === input).toBe(true);
  });

  it("이름으로 찾기: the search goes to the server and says how many of the whole it matched", async () => {
    const calls = installFetch({
      "source-archive-entries": (url) => {
        const needle = (url.searchParams.get("name_contains") ?? "").toLowerCase();
        const rows = [
          entry("docs/plan.docx", { kind: "document" }),
          entry("photos/a.jpg", { kind: "image" }),
        ];
        const kept = needle ? rows.filter((row) => row.name.toLowerCase().includes(needle)) : rows;
        return { ...page(kept, kept.length), archive_total: 12044, kind_counts: { document: 1, image: 1 } };
      },
    });
    render(<ArchiveView runId="r1" preview={zipPreview} onOpenPath={() => undefined} />);
    await screen.findByRole("button", { name: /docs\/\s*plan\.docx/ });
    fireEvent.change(screen.getByTestId("archive-search"), { target: { value: "PLAN" } });
    await waitFor(() => expect(calls.at(-1)?.url.searchParams.get("name_contains")).toBe("PLAN"));
    await waitFor(() => expect(screen.queryByRole("button", { name: /photos\/\s*a\.jpg/ })).toBeNull());
    expect(calls.at(-1)?.url.searchParams.get("name_contains")).toBe("PLAN");
    expect(screen.getByText("1개 / 전체 12,044개")).toBeTruthy();

    fireEvent.change(screen.getByTestId("archive-search"), { target: { value: "없는이름" } });
    expect(await screen.findByTestId("archive-no-match")).toBeTruthy();
  });
});
