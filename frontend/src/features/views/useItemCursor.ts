import { useMemo, useState } from "react";

/**
 * WHY: evidence view: The list position the analyst is on, kept by the item itself: a page that sorts in before it moves
 * its number, not the cursor. An item that leaves the list hands its place to the one now there.
 */
export function useItemCursor<T>(
  items: readonly T[],
  keyOf: (item: T) => string,
): [index: number, moveTo: (index: number, within?: readonly T[]) => void] {
  const [cursor, setCursor] = useState<{ index: number; key: string | null }>({ index: 0, key: null });
  const index = useMemo(() => {
    const here = items[cursor.index];
    if (cursor.key !== null && !(here !== undefined && keyOf(here) === cursor.key)) {
      const at = items.findIndex((item) => keyOf(item) === cursor.key);
      if (at >= 0) return at;
    }
    return Math.min(cursor.index, Math.max(items.length - 1, 0));
  }, [items, cursor, keyOf]);
  const moveTo = (next: number, within: readonly T[] = items) => {
    const item = within[next];
    setCursor({ index: next, key: item === undefined ? null : keyOf(item) });
  };
  return [index, moveTo];
}
