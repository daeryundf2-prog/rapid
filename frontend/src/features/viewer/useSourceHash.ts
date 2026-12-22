import { useCallback, useEffect, useRef, useState } from "react";
import { fetchSourceMetadata, type SourceMetadata, type SourcePreview } from "../../api/viewer";
import { errorText } from "./useAsync";

export function useSourceHash({
  runId,
  path,
  fileKey,
  preview,
  loaded,
}: {
  runId: string;
  path: string | null;
  fileKey: string | null;
  preview: SourcePreview | null;
  loaded: SourceMetadata | null;
}) {
  const [hashed, setHashed] = useState<{
    key: string;
    data: SourceMetadata | null;
    busy: boolean;
    error?: string;
  }>({ key: "", data: null, busy: false });
  const hashedForFile = hashed.key === fileKey ? hashed : null;
  const metadata = hashedForFile?.data ?? loaded;
  const freeSha =
    preview?.image?.hashes?.sha256 ||
    preview?.media?.source_hashes?.sha256 ||
    metadata?.hashes?.sha256 ||
    null;
  const hashPromise = useRef<{ key: string; promise: Promise<string | null> } | null>(null);
  const hashAbort = useRef<AbortController | null>(null);
  const currentFileKey = useRef<string | null>(fileKey);
  currentFileKey.current = fileKey;

  useEffect(() => {
    return () => {
      hashAbort.current?.abort();
      hashAbort.current = null;
      if (hashPromise.current?.key === fileKey) hashPromise.current = null;
    };
  }, [fileKey]);

  const ensureSha256 = useCallback(async (): Promise<string | null> => {
    if (!fileKey || !path) return null;
    if (freeSha && !preview?.container_path) return freeSha;
    if (hashedForFile?.data?.hashes?.sha256) return hashedForFile.data.hashes.sha256;
    if (hashPromise.current?.key === fileKey) return hashPromise.current.promise;
    const reqKey = fileKey;
    hashAbort.current?.abort();
    const controller = new AbortController();
    hashAbort.current = controller;
    setHashed({ key: reqKey, data: null, busy: true });
    const promise = fetchSourceMetadata(runId, path, { hash: true, signal: controller.signal }).then(
      (data) => {
        if (hashAbort.current === controller) hashAbort.current = null;
        if (hashPromise.current?.promise === promise) hashPromise.current = null;
        if (controller.signal.aborted || currentFileKey.current !== reqKey) {
          return data.hashes?.sha256 ?? null;
        }
        setHashed({ key: reqKey, data, busy: false });
        return data.hashes?.sha256 ?? null;
      },
      (error: unknown) => {
        if (hashAbort.current === controller) hashAbort.current = null;
        if (hashPromise.current?.promise === promise) hashPromise.current = null;
        if (!controller.signal.aborted && currentFileKey.current === reqKey) {
          setHashed({ key: reqKey, data: null, busy: false, error: errorText(error) });
        }
        throw error;
      },
    );
    hashPromise.current = { key: reqKey, promise };
    return promise;
  }, [fileKey, path, runId, freeSha, preview?.container_path, hashedForFile]);

  return {
    metadata,
    hashBusy: Boolean(hashedForFile?.busy),
    hashError: hashedForFile?.error ?? null,
    ensureSha256,
  };
}
