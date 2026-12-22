import { useMemo } from "react";
import type { GridRow } from "../../../../contracts/collection";
import { useFilterStore } from "../../../filters/filterStore";
import { useGridLocalStore } from "../../../grid/adapter";
import { defaultFieldHeaders } from "../../../grid/columns/artifacts";
import { usePromotedFields } from "../../../grid/usePromotedFields";
import type { ColumnToggle } from "./EntryList";

export function usePromotedColumns(row: GridRow | null): ColumnToggle | undefined {
  // "열로 표시" only on artifact rows of one kind (the grid can show that kind's fields as columns).
  const artifactKind = row?.ref.collection === "artifacts" ? row.ref.kind : undefined;
  const promotedFields = usePromotedFields(artifactKind);
  const gridKind = useGridLocalStore((s) =>
    s.route.collection.id === "artifacts" ? s.route.collection.kind : undefined,
  );
  const gridVisible = useGridLocalStore((s) => s.visibleColumnIds);
  const visibleIds = gridKind === artifactKind ? gridVisible : null;
  const filterTypes = useFilterStore((s) => s.filters.types);
  const defaultHeaders = useMemo(
    () => defaultFieldHeaders(artifactKind, visibleIds, filterTypes),
    [artifactKind, visibleIds, filterTypes],
  );
  const columns = useMemo(
    () => ({ ...promotedFields, defaults: defaultHeaders }),
    [promotedFields, defaultHeaders],
  );
  return artifactKind ? columns : undefined;
}
