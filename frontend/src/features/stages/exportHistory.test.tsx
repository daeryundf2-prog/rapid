import { cleanup, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useExportCount } from "../case/exports";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { BundleHash, ExportHistory } from "./ExportHistory";

const bundle = {
  name: "bundle.zip",
  type: "reviewer-bundle",
  label: "리뷰어 번들",
  created_at: null,
  size: 1,
  status: "완료",
  download_url: "/x",
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("shows the recorded SHA-256 of the bundle whole, and nothing for a bundle without one", async () => {
  const sha256 = "ab".repeat(32);
  mockFetch({ "GET /api/runs/r1/dashboard": { exports: [{ ...bundle, sha256 }] } });
  renderWithQuery(<BundleHash runId="r1" />);
  expect((await screen.findByText(sha256)).tagName).toBe("CODE");
  cleanup();
  const { calls } = mockFetch({ "GET /api/runs/r1/dashboard": { exports: [{ ...bundle, sha256: null }] } });
  const { container } = renderWithQuery(<BundleHash runId="r1" />);
  await vi.waitFor(() => expect(calls).toHaveLength(1));
  expect(container.childElementCount).toBe(0);
});

it("marks the file that was just exported, in words, and nothing of another run", async () => {
  const report = (name: string) => ({ ...bundle, name, type: "case-report", label: "보고서" });
  mockFetch({ "GET /api/runs/r1/dashboard": { exports: [report("r.html"), report("r.pdf"), bundle] } });
  useExportCount.setState({ count: 1, last: { runId: "r1", kind: "case-report", file: "r.pdf" } });
  renderWithQuery(<ExportHistory runId="r1" />);
  const row = (await screen.findByText(/방금 내보냄/)).closest("tr");
  expect(row?.textContent).toContain("r.pdf");
  expect(row?.className).toBe("selected");
  cleanup();
  mockFetch({ "GET /api/runs/r1/dashboard": { exports: [bundle] } });
  useExportCount.setState({ count: 1, last: { runId: "r2", kind: "reviewer-bundle", file: "bundle.zip" } });
  renderWithQuery(<ExportHistory runId="r1" />);
  await screen.findByText("bundle.zip");
  expect(screen.queryByText(/방금 내보냄/)).toBeNull();
  useExportCount.setState({ count: 0, last: null });
});
