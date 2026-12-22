import { useCallback, useEffect, useRef, useState } from "react";
import { announce } from "../../a11y/announcer";
import { type SourceSearchMatch, type SourceSearchPage, searchSourceFile } from "../../api/viewer";
import { formatBytes } from "../grid/columns/common";
import { viewerSession } from "./session";
import { errorText } from "./useAsync";

export const FIND_HITS_PER_RUN = 500;

export interface WholeFileFind {
  key: string;
  keyword: string;
  status: "running" | "done" | "paused" | "cut" | "cancelled" | "error";
  hits: SourceSearchMatch[];
  searchedBytes: number;
  size: number;
  resumeToken?: string;
  encodings: string[];
  guessed: boolean;
  undecodableBytes: number;
  firstUndecodable: number | null;
  error?: string;
}

export function findKey(source: { runId: string; path: string }): string {
  return `${source.runId}|${source.path}`;
}

function addPage(find: WholeFileFind, page: SourceSearchPage, stopAt: number): WholeFileFind {
  const { summary } = page;
  const hits = [...find.hits, ...page.matches];
  const resumeToken = summary.file_resume_token;
  const next: WholeFileFind = {
    ...find,
    hits,
    size: page.size,
    searchedBytes: summary.file_scan_end_offset ?? page.size,
    resumeToken,
    encodings: [...new Set([...find.encodings, ...(summary.file_text_encodings ?? [])])],
    guessed: find.guessed || summary.file_text_encoding_guessed === true,
    undecodableBytes: find.undecodableBytes + (summary.file_undecodable_byte_count ?? 0),
    firstUndecodable: find.firstUndecodable ?? summary.file_first_undecodable_offset ?? null,
  };
  if (!page.searchable) return { ...next, status: "error", searchedBytes: 0, error: page.message };
  if (resumeToken) return { ...next, status: hits.length >= stopAt ? "paused" : "running" };
  return { ...next, status: page.truncated ? "cut" : "done" };
}

export function findSentence(find: WholeFileFind, scope: string): string {
  const count = find.hits.length.toLocaleString("ko-KR");
  const word = `‘${find.keyword}’`;
  const covered = `${formatBytes(find.size)} 중 앞 ${formatBytes(find.searchedBytes)} 확인`;
  switch (find.status) {
    case "running":
      return `${word} 찾는 중 · ${find.size ? `${covered} · ` : ""}일치 ${count}건`;
    case "done":
      return `${scope}에서 ${word} 일치 ${find.hits.length ? `${count}건` : "없음"} · 파일 ${formatBytes(find.size)}를 끝까지 확인`;
    case "paused":
      return `${word} 일치 ${count}건에서 멈췄습니다 · ${covered} · 더 보려면 계속 찾기를 누르세요`;
    case "cut":
      return find.hits.length >= FIND_HITS_PER_RUN
        ? `${word} 일치가 많아 처음 ${count}건만 표시합니다 · 검색어를 더 길게 입력하세요`
        : `${word} 일치 ${count}건 · 서버가 앞부분만 확인했습니다 · 나머지는 원본 열기로 확인하세요`;
    case "cancelled":
      return `${word} 찾기를 멈췄습니다 · ${find.size ? `${covered} · ` : ""}일치 ${count}건 · 나머지는 확인하지 않았습니다`;
    default:
      return `${word} 찾기를 끝내지 못했습니다: ${find.error} · ${find.searchedBytes ? covered : "확인한 부분 없음"} · 다시 시도하세요`;
  }
}

export function useWholeFileFind(source: { runId: string; path: string; scope: string }) {
  const { runId, path, scope } = source;
  const key = findKey(source);
  const [find, setFind] = useState<WholeFileFind | null>(() => {
    const last = viewerSession().find;
    return last?.key === key ? last : null;
  });
  const request = useRef<AbortController | null>(null);
  const save = useCallback((next: WholeFileFind) => {
    viewerSession().find = next;
    setFind(next);
  }, []);

  const run = useCallback(
    async (from: WholeFileFind) => {
      request.current?.abort();
      const controller = new AbortController();
      request.current = controller;
      const stopAt = from.hits.length + FIND_HITS_PER_RUN;
      let current: WholeFileFind = { ...from, status: "running", error: undefined };
      save(current);
      while (current.status === "running") {
        try {
          const page = await searchSourceFile(runId, path, current.keyword, {
            limit: FIND_HITS_PER_RUN,
            resumeToken: current.resumeToken,
            signal: controller.signal,
          });
          if (controller.signal.aborted) return;
          current = addPage(current, page, stopAt);
        } catch (error) {
          if (controller.signal.aborted) return;
          current = { ...current, status: "error", error: errorText(error) };
        }
        save(current);
      }
      announce(findSentence(current, scope));
    },
    [runId, path, scope, save],
  );

  const start = useCallback(
    (keyword: string) =>
      void run({
        key,
        keyword,
        status: "running",
        hits: [],
        searchedBytes: 0,
        size: 0,
        encodings: [],
        guessed: false,
        undecodableBytes: 0,
        firstUndecodable: null,
      }),
    [key, run],
  );

  const stop = useCallback(() => {
    request.current?.abort();
    const last = viewerSession().find;
    if (last?.key !== key || last.status !== "running") return;
    const stopped: WholeFileFind = { ...last, status: "cancelled" };
    save(stopped);
    announce(findSentence(stopped, scope));
  }, [key, save, scope]);

  useEffect(
    () => () => {
      request.current?.abort();
      const last = viewerSession().find;
      if (last?.key === key && last.status === "running") {
        viewerSession().find = { ...last, status: "cancelled" };
      }
    },
    [key],
  );

  return { find, start, stop, resume: run };
}
