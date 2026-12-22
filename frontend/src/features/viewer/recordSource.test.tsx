import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { COLLECTIONS } from "../grid/columns";
import { buildViewerTarget } from "../grid/gridCommands";
import { resetViewerAdapter, setViewerTarget } from "./adapter";
import { type FetchCall, installFetch, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";
import { EvidenceTail, TAIL_REASONS } from "./views/meta/EvidenceTail";

// D30 viewer findings: a record opens on itself, never on another record of its container.

beforeEach(resetViewerAdapter);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const dbPath = "/synthetic/history.db";

function artifact(index: number, kind: string, path: string, details: Record<string, unknown>) {
  return COLLECTIONS.artifacts.mapRow(
    { _kind: kind, _index: index, artifact_type: "agent-message", path, details },
    index,
    {
      ref: { id: "artifacts", kind },
    },
  );
}

function publish(row: GridRow) {
  act(() => setViewerTarget(buildViewerTarget("run-1", row), row));
}

function serveDb() {
  return installFetch({
    "source-preview": () =>
      preview({
        path: dbPath,
        name: "history.db",
        extension: ".db",
        preview_type: "sqlite",
        sqlite: {
          table_count: 2,
          tables: [
            { name: "first", row_count: 1 },
            { name: "history", row_count: 2 },
          ],
        },
      }),
    "source-metadata": () => metadata(dbPath, 8192),
    "source-sqlite-table": (url) => {
      const table = url.searchParams.get("table");
      const rows =
        table === "first"
          ? [{ row_number: 1, rowid: 1, values: { body: "first-table cell" } }]
          : [
              { row_number: 1, rowid: 1, values: { body: "session-A raw marker" } },
              { row_number: 2, rowid: 2, values: { body: "session-B turn" } },
            ];
      return {
        table,
        columns: ["body"],
        rows,
        pagination: { offset: 0, limit: 200, returned: rows.length, total: rows.length, has_next: false },
      };
    },
  });
}

const tableRequests = (calls: FetchCall[]) =>
  calls
    .filter((c) => c.url.pathname.endsWith("source-sqlite-table"))
    .map((c) => c.url.searchParams.get("table"));

it("a record in an SQLite database opens on the record, not on the database's other rows (D30-3)", async () => {
  const calls = serveDb();
  render(<Viewer />);
  publish(
    artifact(1, "omp-pi", dbPath, {
      role: "user",
      text: "B [가림]",
      source_table: "history",
      source_rowid: 2,
    }),
  );
  await waitFor(() => expect(screen.getByRole("tab", { name: "SQLite" })).toBeTruthy());
  await act(async () => new Promise((resolve) => setTimeout(resolve, 50)));
  expect(screen.getByRole("tab", { name: "메타" }).getAttribute("aria-selected")).toBe("true");
  expect(tableRequests(calls)).toEqual([]);
  expect(screen.queryByText("session-A raw marker")).toBeNull();
});

it("the SQLite tab opens the record's own table and row, per record (D30-2)", async () => {
  const calls = serveDb();
  render(<Viewer />);
  publish(artifact(0, "omp-pi", dbPath, { text: "A", table: "first", rowid: 1 }));
  fireEvent.click(await screen.findByRole("tab", { name: "SQLite" }));
  expect(await screen.findByText("first-table cell")).toBeTruthy();
  publish(artifact(1, "omp-pi", dbPath, { text: "B", source_table: "history", source_rowid: 2 }));
  fireEvent.click(await screen.findByRole("tab", { name: "SQLite" }));
  const selected = await screen.findByText("session-B turn");
  expect(selected.closest("tr")?.className).toBe("is-hl-row");
  expect(document.querySelectorAll("tr.is-hl-row")).toHaveLength(1);
  expect(tableRequests(calls)).toEqual(["first", "history"]);
  expect(screen.queryByTestId("sqlite-record-unlocated")).toBeNull();
});

it("a record without a locatable row says so on the SQLite tab", async () => {
  serveDb();
  render(<Viewer />);
  publish(artifact(2, "omp-pi", dbPath, { text: "no locator" }));
  fireEvent.click(await screen.findByRole("tab", { name: "SQLite" }));
  expect((await screen.findByTestId("sqlite-record-unlocated")).textContent).toContain("기록되지 않았습니다");
  publish(artifact(3, "omp-pi", dbPath, { text: "missing row", source_table: "history", source_rowid: 99 }));
  fireEvent.click(await screen.findByRole("tab", { name: "SQLite" }));
  expect((await screen.findByTestId("sqlite-record-unlocated")).textContent).toContain("rowid 99");
});

const mboxPath = "/synthetic/synthetic.mbox";
function mailPreview() {
  const messages = Array.from({ length: 10 }, (_, i) => ({
    index: i + 1,
    subject: `Sample ${String(i + 1).padStart(2, "0")}`,
    body_preview: `Body marker ${String(i + 1).padStart(2, "0")}`,
    attachments: [],
  }));
  return preview({
    path: mboxPath,
    name: "synthetic.mbox",
    extension: ".mbox",
    preview_type: "email",
    email: { message_count: 10, messages, parse_diagnostics: { message_limit_reached: true } },
  });
}
function mail(index: number, subject: string) {
  return artifact(index, "email", mboxPath, { source_format: "mbox", source_index: index, subject });
}

it("a mailbox record beyond the preview never shows other messages' bodies (D30-22)", async () => {
  installFetch({ "source-preview": mailPreview, "source-metadata": () => metadata(mboxPath, 4000) });
  render(<Viewer />);
  publish(mail(10, "Sample 11"));
  fireEvent.click(await screen.findByRole("tab", { name: "이메일" }));
  expect((await screen.findByTestId("email-selection")).textContent).toContain("11번째");
  expect(screen.queryAllByRole("article")).toHaveLength(0);
  expect(screen.queryByText(/Body marker/)).toBeNull();
});

it("a mailbox record inside the preview opens on its own message only", async () => {
  installFetch({ "source-preview": mailPreview, "source-metadata": () => metadata(mboxPath, 4000) });
  render(<Viewer />);
  publish(mail(1, "Sample 02"));
  expect(await screen.findByText("Body marker 02")).toBeTruthy();
  expect(screen.getAllByRole("article")).toHaveLength(1);
  // Same position, different message (subject mismatch): not shown in its place.
  publish(mail(2, "Another subject"));
  fireEvent.click(await screen.findByRole("tab", { name: "이메일" }));
  expect((await screen.findByTestId("email-selection")).textContent).toContain("일치하지 않습니다");
  expect(screen.queryAllByRole("article")).toHaveLength(0);
});

it("a whole-mailbox record (no message position) opens on every parsed message", async () => {
  installFetch({ "source-preview": mailPreview, "source-metadata": () => metadata(mboxPath, 4000) });
  render(<Viewer />);
  publish(artifact(0, "email", mboxPath, { source_format: "mbox", subject: "synthetic.mbox — 메일함" }));
  expect(await screen.findByText("Body marker 01")).toBeTruthy();
  expect(screen.getAllByRole("article")).toHaveLength(10);
  expect(screen.queryByTestId("email-selection")).toBeNull();
});

it.each([
  ["a file row", () => act(() => setViewerTarget(target({ sourcePath: "/synthetic/pages.pdf" })))],
  [
    "a record row",
    () => publish(artifact(0, "generic-documents", "/synthetic/pages.pdf", { title: "pages" })),
  ],
])("no automatic hash while a document preview is still resolving: %s (D30-20)", async (_label, select) => {
  let release: (value: unknown) => void = () => {};
  const gate = {
    promise: new Promise<unknown>((resolve) => (release = resolve)),
    resolve: (v: unknown) => release(v),
  };
  let hashed = 0;
  installFetch({
    "source-preview": () => gate.promise,
    "source-metadata": (url) => {
      if (url.searchParams.get("hash")) hashed += 1;
      return metadata("/synthetic/pages.pdf", 10);
    },
  });
  render(<Viewer />);
  select();
  await act(async () => new Promise((resolve) => setTimeout(resolve, 800)));
  expect(hashed).toBe(0);
  await act(async () =>
    gate.resolve(
      preview({
        path: "/synthetic/pages.pdf",
        name: "pages.pdf",
        extension: ".pdf",
        preview_type: "binary",
        size: 10,
      }),
    ),
  );
  await waitFor(() =>
    expect(screen.getByRole("tab", { name: "문서" }).getAttribute("aria-selected")).toBe("true"),
  );
  expect(hashed).toBe(0);
});

it("a run's partition never stands beside another run's evidence; a pathless row keeps its reason (D30-4, D30-21)", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["run-dashboard", "A"], {
    evidence_source: { selected_partition: 77, partitions: [{ number: 77, filesystem: "demo" }] },
  });
  installFetch({ "run-dashboard": () => new Response("{}", { status: 500 }) });
  const pane = (runId: string) => (
    <QueryClientProvider client={client}>
      <EvidenceTail target={target({ runId, sourcePath: null })} row={null} onOpenHex={() => {}} />
    </QueryClientProvider>
  );
  const view = render(pane("A"));
  expect(screen.getByText("파티션 77 (DEMO)")).toBeTruthy();
  expect(screen.getByText(TAIL_REASONS.source)).toBeTruthy();
  view.rerender(pane("B"));
  expect(screen.queryByText("파티션 77 (DEMO)")).toBeNull();
  expect(await screen.findAllByText(new RegExp(TAIL_REASONS.partitionError))).not.toHaveLength(0);
  expect(screen.queryByText("파티션 77 (DEMO)")).toBeNull();
});
