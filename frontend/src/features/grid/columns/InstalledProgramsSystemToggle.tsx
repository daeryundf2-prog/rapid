import { useMemo, useState } from "react";

interface GridRowLike {
  fields: { details?: Record<string, unknown> };
}

// WHY: the installed-program-summary source record sets is_system_component (rapidtriage/artifacts/windows/installed_programs.py:is_system_component); those rows start hidden here, revealed via InstalledProgramsSystemToggle.
export function useInstalledProgramsVisibleRows<T extends GridRowLike>(
  rows: readonly T[],
): { visibleRows: T[]; hiddenCount: number; showSystem: boolean; setShowSystem: (value: boolean) => void } {
  const [showSystem, setShowSystem] = useState(false);
  const hiddenCount = useMemo(
    () => rows.filter((row) => row.fields.details?.is_system_component === true).length,
    [rows],
  );
  const visibleRows = useMemo(
    () => (showSystem ? [...rows] : rows.filter((row) => row.fields.details?.is_system_component !== true)),
    [rows, showSystem],
  );
  return { visibleRows, hiddenCount, showSystem, setShowSystem };
}

// WHY: one-line toggle text per the installed-programs view schema (hidden-by-default system-component source records).
export function InstalledProgramsSystemToggle({
  hiddenCount,
  showSystem,
  onToggle,
}: {
  hiddenCount: number;
  showSystem: boolean;
  onToggle: () => void;
}) {
  if (hiddenCount === 0) return null;
  const count = hiddenCount.toLocaleString("ko-KR");
  return (
    <button type="button" className="installed-programs-system-toggle" onClick={onToggle}>
      {showSystem ? `시스템 구성요소 ${count}개 숨김` : `시스템 구성요소 ${count}개 숨김 · 보기`}
    </button>
  );
}
