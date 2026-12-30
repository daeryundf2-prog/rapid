import type { DocumentLook } from "../../api/documentLook";

type Cells = Pick<DocumentLook, "columns" | "rows">;

/** WHY: evidence: the cells as the program shows them, with the numbers of their rows and columns, so that a hidden one is missed in the row. */
export function SheetGrid({ look, label }: { look: Cells; label?: string }) {
  return (
    <span className="sheet-look" aria-hidden={label ? undefined : true}>
      <table aria-label={label}>
        <thead>
          <tr>
            <th />
            {look.columns?.map((column) => (
              <th key={column} scope="col">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {look.rows?.map((row) => (
            <tr key={row.number}>
              <th scope="row">{row.number}</th>
              {row.cells.map((cell, at) => (
                <td
                  key={look.columns?.[at]}
                  data-number={/^[-\d.,%]+$/.test(cell) || undefined}
                  title={cell || undefined}
                >
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </span>
  );
}
