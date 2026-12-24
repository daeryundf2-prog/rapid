import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CommandContext } from "../../contracts/command";
import { resetAppStore } from "../../state/store";
import { BaselineHistogram } from "../review/BaselineHistogram";
import { TagManagerDialog } from "../review/TagManagerDialog";
import { EvidenceTree } from "../tree/EvidenceTree";
import { TextLines } from "../viewer/views/SourceView";
import { BatchBar } from "./BatchBar";
import { ColumnFilterRow } from "./ColumnFilterRow";
import { installFetch, jsonResponse, renderWithClient } from "./testSupport";
import type { ColumnSpec } from "./types";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const composing = (key: string) => ({ key, isComposing: true, keyCode: 229 });

describe("keys that belong to the Hangul composition", () => {
  it("Escape keeps a batch note that is being typed", () => {
    render(
      <BatchBar
        selectedCount={3}
        visible
        context={{} as CommandContext}
        onDisabled={() => {}}
        onClear={() => {}}
        onTag={() => {}}
        onNote={() => {}}
        tagPromptOpen={false}
        onTagPromptChange={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "메모" }));
    const box = screen.getByRole("textbox");
    fireEvent.change(box, { target: { value: "압수물 확" } });
    fireEvent.keyDown(box, composing("Escape"));
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe("압수물 확");
    fireEvent.keyDown(box, { key: "Escape" });
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("Enter and Escape in a column filter do not apply or clear a half-typed word", () => {
    const onChange = vi.fn();
    const spec: ColumnSpec = { id: "title", label: "이름", width: 100, value: () => "" } as never;
    render(
      <ColumnFilterRow
        specs={[spec]}
        widths={[100]}
        lefts={[undefined]}
        selectWidth={30}
        height={28}
        rowIndex={2}
        filters={[]}
        onChange={onChange}
      />,
    );
    const box = screen.getAllByRole("textbox")[0] as HTMLInputElement;
    fireEvent.change(box, { target: { value: "급여대자" } });
    fireEvent.keyDown(box, composing("Enter"));
    expect(onChange).not.toHaveBeenCalled();
    fireEvent.keyDown(box, composing("Escape"));
    expect(box.value).toBe("급여대자");
    fireEvent.keyDown(box, { key: "Enter" });
    expect(onChange).toHaveBeenCalledTimes(1);
  });

  it("Enter does not step to the next match while the search word is composed", () => {
    Element.prototype.scrollIntoView = vi.fn();
    render(<TextLines text={"급여 급여 급여"} terms={[]} label="fixture.txt" />);
    const box = screen.getByTestId("text-find");
    fireEvent.change(box, { target: { value: "급여" } });
    fireEvent.keyDown(box, composing("Enter"));
    expect(screen.getByTestId("text-find-count").textContent).toBe("1 / 3");
    fireEvent.keyDown(box, composing("Escape"));
    expect(screen.getByTestId("text-find-count").textContent).toBe("1 / 3");
  });

  it("Escape keeps the panel search and the baseline name", async () => {
    resetAppStore({ route: { runId: "r1", collection: "files" } });
    installFetch({ "/review-counts": () => jsonResponse({ exists: false }) });
    renderWithClient(<EvidenceTree runId="r1" />);
    const search = screen.getByRole("searchbox", { name: "왼쪽 패널에서 찾기" }) as HTMLInputElement;
    fireEvent.change(search, { target: { value: "이벤" } });
    fireEvent.keyDown(search, composing("Escape"));
    expect(search.value).toBe("이벤");
    cleanup();

    renderWithClient(
      <BaselineHistogram runId="r1">
        <p>chart</p>
      </BaselineHistogram>,
    );
    fireEvent.click(screen.getByRole("button", { name: /기준선으로 저장/ }));
    const form = screen.getByRole("form", { name: "기준선 저장" });
    fireEvent.keyDown(within(form).getByLabelText("기준선 이름"), composing("Escape"));
    expect(screen.queryByRole("form", { name: "기준선 저장" })).toBeTruthy();
  });

  it("Escape keeps the tag form open while its name is composed", async () => {
    installFetch({
      "/review-counts": () => jsonResponse({ run_id: "r1", case_id: "run-r1", exists: true, by_status: {} }),
      "/tags": () => jsonResponse({ case_id: "run-r1", exists: true, tags: [] }),
    });
    renderWithClient(<TagManagerDialog runId="r1" onClose={() => {}} />);
    fireEvent.click(await screen.findByTestId("tag-new"));
    const box = within(screen.getByRole("form", { name: "새 태그" })).getByLabelText(
      "이름",
    ) as HTMLInputElement;
    fireEvent.change(box, { target: { value: "유출 후" } });
    fireEvent.keyDown(box, composing("Escape"));
    expect(screen.getByRole("form", { name: "새 태그" }).contains(box)).toBe(true);
    expect(box.value).toBe("유출 후");
    fireEvent.keyDown(box, { key: "Escape" });
    expect(screen.queryByRole("form", { name: "새 태그" })).toBeNull();
  });
});

it("a baseline list that could not be read is not an empty list", async () => {
  installFetch({ "/review-counts": () => jsonResponse({ detail: "케이스 DB 읽기 실패" }, 500) });
  renderWithClient(
    <BaselineHistogram runId="r1">
      <p>chart</p>
    </BaselineHistogram>,
  );
  await waitFor(() => expect(screen.getByText(/저장된 기준선을 불러오지 못했습니다/)).toBeTruthy());
});
