import { useEffect, useReducer, useRef } from "react";
import { fetchHexRange } from "../../../api/viewer";
import { bytesFromHexRows, CHUNK_BYTES, ROWS_PER_CHUNK, type SignatureHit, scanSignatures } from "../hex";
import { errorText } from "../useAsync";

type Chunk =
  | { status: "loading" }
  | { status: "ok"; bytes: Uint8Array; hits: SignatureHit[] }
  | { status: "error"; error: string };

export function useHexChunks(
  runId: string,
  path: string,
  size: number,
  renderStart: number,
  renderEnd: number,
) {
  const chunks = useRef(new Map<number, Chunk>());
  const [, bump] = useReducer((value: number) => value + 1, 0);

  useEffect(() => {
    if (size === 0) return;
    const firstChunk = Math.floor(renderStart / ROWS_PER_CHUNK);
    const lastChunk = Math.floor(Math.max(renderStart, renderEnd - 1) / ROWS_PER_CHUNK);
    for (let index = firstChunk; index <= lastChunk; index++) {
      // WHY: a failed byte block keeps showing 읽기 실패, but the next scroll asks the evidence file again; one transient error must not hide that 4 KiB range until a remount.
      const known = chunks.current.get(index);
      if (known && known.status !== "error") continue;
      chunks.current.set(index, { status: "loading" });
      const offset = index * CHUNK_BYTES;
      const length = Math.min(CHUNK_BYTES, size - offset);
      if (length <= 0) continue;
      fetchHexRange(runId, path, offset, length).then(
        (range) => {
          const bytes = bytesFromHexRows(range.rows);
          chunks.current.set(index, { status: "ok", bytes, hits: scanSignatures(bytes, offset) });
          bump();
        },
        (error: unknown) => {
          chunks.current.set(index, { status: "error", error: errorText(error) });
          bump();
        },
      );
    }
  }, [renderStart, renderEnd, runId, path, size]);

  const byteAt = (offset: number): number | null | "error" => {
    const chunk = chunks.current.get(Math.floor(offset / CHUNK_BYTES));
    if (!chunk || chunk.status === "loading") return null;
    if (chunk.status === "error") return "error";
    const value = chunk.bytes[offset % CHUNK_BYTES];
    return value === undefined ? null : value;
  };

  // Chunk map is a mutable ref; recompute on every render (cheap: ≤ 2–3 chunks).
  const visibleHits: SignatureHit[] = [];
  for (
    let index = Math.floor(renderStart / ROWS_PER_CHUNK);
    index <= Math.floor(Math.max(renderStart, renderEnd - 1) / ROWS_PER_CHUNK);
    index++
  ) {
    const chunk = chunks.current.get(index);
    if (chunk?.status === "ok") visibleHits.push(...chunk.hits);
  }
  return { byteAt, hits: visibleHits };
}
