import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { GridNotices } from "./GridNotices";

afterEach(cleanup);

it("folds the sources without records into one line and keeps every other notice in sight", () => {
  render(
    <GridNotices
      sortStatus={undefined}
      statusLines={[]}
      fold={undefined}
      flagNotices={[
        { id: "partial", text: "일부 원본을 읽지 못했습니다" },
        { id: "policy-a", label: "프로세스 생성 감사", text: "프로세스 생성 감사: 기본값이 꺼져 있습니다" },
        { id: "policy-b", label: "Sysmon", text: "Sysmon: 별도 설치가 필요합니다" },
      ]}
      narrowedColumns={[]}
      onShowColumns={() => {}}
      reviewMapError={null}
      onRetryReviewMap={() => {}}
    />,
  );
  expect(screen.getByTestId("grid-flag-partial").closest("details")).toBeNull();
  const folded = screen.getByTestId("grid-absent") as HTMLDetailsElement;
  expect(folded.open).toBe(false);
  expect(folded.querySelector("summary")?.textContent).toContain("2가지: 프로세스 생성 감사, Sysmon");
  expect(folded.textContent).toContain("기본값이 꺼져 있습니다");
});
