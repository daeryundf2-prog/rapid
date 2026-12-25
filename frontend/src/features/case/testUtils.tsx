import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { vi } from "vitest";
import type { CaseEvidence } from "../../api/cases";
import type { CommandContext } from "../../contracts/command";

export interface RecordedCall {
  method: string;
  url: string;
  body: unknown;
}

type Responder = unknown | ((call: RecordedCall) => unknown);

/** Route table keyed `"METHOD /path-without-query"`; longest key wins by exact match then prefix. */
export function mockFetch(routes: Record<string, Responder>) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const call: RecordedCall = {
      method,
      url,
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const path = url.split("?")[0] ?? url;
    const key = `${method} ${path}`;
    const hit = routes[key] ?? routes[`${method} ${url}`];
    if (hit === undefined) {
      return new Response(JSON.stringify({ detail: `unmocked ${key}` }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    }
    const payload = await (typeof hit === "function" ? (hit as (c: RecordedCall) => unknown)(call) : hit);
    if (payload instanceof Response) return payload;
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

export function caseEvidence(overrides: Partial<CaseEvidence> = {}): CaseEvidence {
  return {
    citation_id: "C-EVID-000001",
    case_id: "case-1",
    evidence_number: "E-01",
    display_name: "disk.E01",
    source_type: "e01",
    path: "/ev/disk.E01",
    size_bytes: 1024,
    hash_verify: true,
    hash_expected: "",
    hash_status: "not-requested",
    hash_status_label: "해시 검증 안 함",
    hash_message: "",
    hashes: {},
    added_at: null,
    runs: [],
    ...overrides,
  };
}

export function commandContext(overrides: Partial<CommandContext> = {}): CommandContext {
  return {
    runId: "r1",
    collection: null,
    selectedRowKeys: [],
    focusedRowKey: null,
    viewerHasTarget: false,
    runIsActive: false,
    ...overrides,
  };
}

export function renderWithQuery(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 0 } } });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}
