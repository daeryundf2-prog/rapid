import { useEffect, useReducer, useRef, useState } from "react";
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
  staticBytes: Uint8Array | null,
  renderStart: number,
  renderEnd: number,
) {
  const chunks = useRef(new Map<number, Chunk>());
  const [, bump] = useReducer((value: number) => value + 1, 0);
  const [attempt, setAttempt] = useState(0);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  if (staticBytes && !chunks.current.has(0)) {
    chunks.current.set(0, { status: "ok", bytes: staticBytes, hits: scanSignatures(staticBytes, 0) });
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: attempt asks for the dropped chunks again
  useEffect(() => {
    if (staticBytes || size === 0) return;
    const firstChunk = Math.floor(renderStart / ROWS_PER_CHUNK);
    const lastChunk = Math.floor(Math.max(renderStart, renderEnd - 1) / ROWS_PER_CHUNK);
    for (let index = firstChunk; index <= lastChunk; index++) {
      if (chunks.current.has(index)) continue;
      chunks.current.set(index, { status: "loading" });
      const offset = index * CHUNK_BYTES;
      const length = Math.min(CHUNK_BYTES, size - offset);
      if (length <= 0) continue;
      fetchHexRange(runId, path, offset, length).then(
        (range) => {
          if (!alive.current) return;
          const bytes = bytesFromHexRows(range.rows);
          chunks.current.set(index, { status: "ok", bytes, hits: scanSignatures(bytes, offset) });
          bump();
        },
        (error: unknown) => {
          if (!alive.current) return;
          chunks.current.set(index, { status: "error", error: errorText(error) });
          bump();
        },
      );
    }
  }, [renderStart, renderEnd, runId, path, size, staticBytes, attempt]);

  const byteAt = (offset: number): number | null | "error" => {
    const chunk = chunks.current.get(Math.floor(offset / CHUNK_BYTES));
    if (!chunk || chunk.status === "loading") return null;
    if (chunk.status === "error") return "error";
    const value = chunk.bytes[offset % CHUNK_BYTES];
    return value === undefined ? null : value;
  };

  // Chunk map is a mutable ref; recompute on every render (cheap: ≤ 2–3 chunks).
  const visibleHits: SignatureHit[] = [];
  let error: string | null = null;
  for (
    let index = Math.floor(renderStart / ROWS_PER_CHUNK);
    index <= Math.floor(Math.max(renderStart, renderEnd - 1) / ROWS_PER_CHUNK);
    index++
  ) {
    const chunk = chunks.current.get(index);
    if (chunk?.status === "ok") visibleHits.push(...chunk.hits);
    else if (chunk?.status === "error") error = chunk.error;
  }
  const retry = () => {
    for (const [index, chunk] of chunks.current) if (chunk.status === "error") chunks.current.delete(index);
    setAttempt((value) => value + 1);
  };
  return { byteAt, hits: visibleHits, error, retry };
}
