import { useQuery } from "@tanstack/react-query";
import { type HashList, listHashLists } from "../../api/hashLists";
import { DEFAULT_SEARCH_OPTIONS } from "../../api/keywordPacks";
import { focusGridWhenReady } from "../../commands/paneFocus";
import { useAppStore } from "../../state/store";
import { useSearchState } from "../case/searchState";

export const HASH_LISTS_KEY = "hash-lists";
const HASH_LIST_TERM = /hashset:(hs-[0-9a-f]{12})/g;

export function hashListsQuery(enabled = true) {
  return {
    queryKey: [HASH_LISTS_KEY] as const,
    queryFn: ({ signal }: { signal: AbortSignal }) => listHashLists(signal),
    enabled,
    retry: false,
  };
}

export function usesHashList(search: string): boolean {
  return search.search(HASH_LIST_TERM) >= 0;
}

export function useHashListNames(needed: boolean) {
  const { data, isError } = useQuery(hashListsQuery(needed));
  const nameOf = (id: string) => {
    if (!data) return isError ? "이름을 읽지 못한 목록" : "이름 확인 중";
    return data.find((list) => list.id === id)?.name ?? "지운 목록";
  };
  return {
    nameOf,
    searchText: (search: string) =>
      search.replace(HASH_LIST_TERM, (_term, id: string) => `해시 목록: ${nameOf(id)}`),
  };
}

export function searchHashList(runId: string, list: HashList): void {
  const state = useSearchState.getState();
  const q = `hashset:${list.id}`;
  // WHY: a path, a scope or the regex mode of an earlier search would leave evidence files of the list out.
  state.patchOptions({ ...DEFAULT_SEARCH_OPTIONS, hideHashLists: state.options.hideHashLists });
  state.submitQuery(q, runId);
  useAppStore.getState().openCollection("search", { q });
  focusGridWhenReady();
}

export function setHashListHidden(id: string, hidden: boolean): void {
  const { options, patchOptions } = useSearchState.getState();
  const others = options.hideHashLists.filter((item) => item !== id);
  patchOptions({ hideHashLists: hidden ? [...others, id] : others });
}
