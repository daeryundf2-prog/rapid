import { cleanup, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { mockFetch, renderWithQuery } from "../case/testUtils";
import { BundleHash } from "./ExportHistory";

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
