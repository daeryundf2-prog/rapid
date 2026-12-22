/** Width breakpoints of the console frame and the hook that follows one. */

import { useEffect, useState } from "react";

/** Below this width the viewer becomes an overlay drawer (plan §4.1). */
export const DRAWER_QUERY = "(max-width: 1199.98px)";
/**
 * Below this width the stage's left panel (tree) becomes a drawer too: beside a 240px tree the
 * grid kept two columns at 720px and one at 500px (the desktop window's minimum).
 */
export const TREE_DRAWER_QUERY = "(max-width: 899.98px)";
/**
 * Phones (F23, review X8): the viewer drawer is a full-width detail screen with 목록으로, and
 * tapping a row opens it (list ↔ detail).
 */
export const PHONE_QUERY = "(max-width: 599.98px)";

export function useMediaQuery(query: string): boolean {
  const get = () =>
    typeof window !== "undefined" && window.matchMedia ? window.matchMedia(query).matches : false;
  const [matches, setMatches] = useState(get);
  useEffect(() => {
    if (!window.matchMedia) return;
    const list = window.matchMedia(query);
    const onChange = () => setMatches(list.matches);
    onChange();
    list.addEventListener?.("change", onChange);
    return () => list.removeEventListener?.("change", onChange);
  }, [query]);
  return matches;
}
