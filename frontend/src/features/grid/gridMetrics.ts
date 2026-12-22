/** Checkbox 16 + gap 2 + verdict glyph slot 14 + gap 2 + row-menu button 20 + padding 2×4 (F2: the
 *  verdict lives in this sticky cell so width-priority column hiding can never drop it). 62, not
 *  the roomier 76: 1280px beside the viewer (grid ≈ 512px) keeps 이름 · 수정 · 크기 (review #99). */
export const SELECT_COL_WIDTH = 62;
/** The header row is 32px at every density (visual-polish U-V4); rows follow the density. */
export const HEADER_HEIGHT = 32;
/** AXIOM preset (X13): the tag/status chip column is pinned right after the select cell. */
export const AXIOM_PINNED = "tagstatus";

export type SortingState = { id: string; desc: boolean }[];
export type VisibilityState = Record<string, boolean>;
export type ColumnSizingState = Record<string, number>;
