import { type Dispatch, type SetStateAction, useCallback, useId, useRef, useState } from "react";

type Anchor = { x: number; y: number } | null;

/** Which row's menu is open and where; its ⋯ button toggles it. */
export function useRowMenuState(setFocusIdx: Dispatch<SetStateAction<number>>) {
  const [menuAnchor, setMenuAnchor] = useState<Anchor>(null);
  /** Row index whose menu is open (trigger aria-expanded / aria-controls). */
  const [menuRow, setMenuRow] = useState<number | null>(null);
  const menuId = useId();
  const openMenu = (index: number, anchor: { x: number; y: number }) => {
    setMenuRow(index);
    setMenuAnchor(anchor);
  };
  const closeMenu = () => {
    setMenuAnchor(null);
    setMenuRow(null);
  };
  const menuOpenRow = useRef<number | null>(null);
  menuOpenRow.current = menuAnchor !== null ? menuRow : null;
  const onMenuButton = useCallback(
    (index: number, target: HTMLElement) => {
      if (menuOpenRow.current === index) {
        // Same trigger again: toggle closed (aria-expanded true → false).
        setMenuAnchor(null);
        setMenuRow(null);
        return;
      }
      setFocusIdx(index);
      setMenuRow(index);
      const rect = target.getBoundingClientRect();
      setMenuAnchor({ x: rect.left, y: rect.bottom });
    },
    [setFocusIdx],
  );
  return { menuAnchor, menuRow, menuId, openMenu, closeMenu, onMenuButton };
}
