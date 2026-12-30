import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CutCaches } from "./CutCaches";

const api = vi.hoisted(() => vi.fn());
vi.mock("../../api/client", async (load) => ({ ...(await load<object>()), api }));

afterEach(cleanup);

it("names a cache that was not read to its end, and not one that is only a long file", async () => {
  const cache = (name: string, profile: object) => ({
    path: `C:/ev/${name}`,
    details: { thumbcache_entry_profile: profile },
  });
  const artifacts = [
    cache("cut.db", { entries_truncated: true, scan_truncated: false }),
    cache("long.db", { entries_truncated: false, scan_truncated: true }),
    { path: "C:/ev/old.db", details: {} },
  ];
  api.mockResolvedValue({ artifacts: { "windows-system": { artifacts } } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <CutCaches runId="r1" />
    </QueryClientProvider>,
  );
  await waitFor(() => expect(screen.getByText(/캐시 파일 1개\(cut\.db\)/)).toBeTruthy());
});
