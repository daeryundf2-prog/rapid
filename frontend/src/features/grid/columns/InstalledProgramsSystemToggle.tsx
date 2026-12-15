// WHY: one-line toggle text per the installed-programs view schema (hidden-by-default system-component source records).
export function installedProgramsSystemToggleText(hiddenCount: number, isHidden: boolean): string {
  return isHidden
    ? `시스템 구성요소 ${hiddenCount.toLocaleString("ko-KR")}개 숨김 · 보기`
    : "시스템 구성요소 숨기기";
}

// WHY: the line states how many system-component evidence rows the default filter hides, and one click shows them.
export function InstalledProgramsSystemToggle({
  hiddenCount,
  isHidden,
  onToggle,
}: {
  hiddenCount: number;
  isHidden: boolean;
  onToggle: () => void;
}) {
  if (hiddenCount === 0) return null;
  return (
    <button
      type="button"
      className="installed-programs-system-toggle"
      data-testid="installed-programs-system-toggle"
      onClick={onToggle}
    >
      {installedProgramsSystemToggleText(hiddenCount, isHidden)}
    </button>
  );
}
