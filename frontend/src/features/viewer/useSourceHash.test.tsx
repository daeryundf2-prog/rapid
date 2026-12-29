import { act, renderHook } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { fetchSourceMetadata, type SourceMetadata } from "../../api/viewer";
import { useSourceHash } from "./useSourceHash";

vi.mock("../../api/viewer", () => ({ fetchSourceMetadata: vi.fn() }));

it("shares a digest within an opening, but re-reads after leaving and returning", async () => {
  const metadata = vi.mocked(fetchSourceMetadata);
  const props = (path: string) => ({ runId: "run", path, fileKey: path, preview: null, loaded: null });
  const hook = renderHook(useSourceHash, { initialProps: props("1.txt") });
  const cite = async (expected: string) => {
    metadata.mockResolvedValueOnce({ hashes: { sha256: expected } } as SourceMetadata);
    await act(async () => {
      const ensure = hook.result.current.ensureSha256;
      expect(await Promise.all([ensure(), ensure()])).toEqual([expected, expected]);
    });
    expect(await hook.result.current.ensureSha256()).toBe(expected);
  };
  for (let n = 1; n <= 10; n++) {
    hook.rerender(props(`${n}.txt`));
    await cite(`digest-${n}`);
  }
  expect(metadata).toHaveBeenCalledTimes(10);
  hook.rerender(props("other.txt"));
  hook.rerender(props("10.txt"));
  await cite("changed");
  expect(metadata).toHaveBeenCalledTimes(11);
});
