import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { DeletedNotice } from "./DeletedNotice";

afterEach(cleanup);

const row = (fields: Record<string, unknown>) => ({ fields }) as GridRow;

describe("DeletedNotice", () => {
  it("states what the shown content is not, and the path before the deletion", () => {
    render(
      <DeletedNotice
        target={null}
        row={row({
          deletion: "deleted",
          originalPath: "Users/a/plan.docx",
          recoveryInfo: {
            limitations: [
              "삭제된 파일입니다. 저장 위치 전체를 지금 다른 파일이 쓰고 있어 추출한 내용은 이 파일의 것이 아닙니다.",
            ],
          },
        })}
      />,
    );
    const text = screen.getByTestId("viewer-deleted").textContent;
    expect(text).toContain("삭제됨 저장 위치 전체를");
    expect(text).toContain("삭제 전 경로: Users/a/plan.docx");
  });

  it("covers the timeline events of a deleted file and no other row", () => {
    const { rerender } = render(<DeletedNotice row={row({ fileDeleted: true })} target={null} />);
    expect(screen.getByTestId("viewer-deleted").textContent).toBe("삭제됨");
    rerender(<DeletedNotice row={row({ fileDeleted: true, contentState: "reused" })} target={null} />);
    expect(screen.getByTestId("viewer-deleted").textContent).toContain("이 파일의 것이 아닐 수 있습니다");
    for (const fields of [{ deletion: "allocated" }, { deletion: "unknown" }, {}]) {
      rerender(<DeletedNotice row={row(fields)} target={null} />);
      expect(screen.queryByTestId("viewer-deleted")).toBeNull();
    }
  });
});
