import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CaseWizard } from "./CaseWizard";
import { mockFetch, renderWithQuery } from "./testUtils";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("asks once before what was typed is lost, and closes an empty form at once", () => {
  mockFetch({});
  const onClose = vi.fn();
  renderWithQuery(<CaseWizard onClose={onClose} />);
  const number = screen.getByLabelText(/사건 번호/);
  fireEvent.change(number, { target: { value: "2026-1" } });
  fireEvent.keyDown(number, { key: "Escape" });
  expect(onClose).not.toHaveBeenCalled();
  expect(screen.getByText("닫으면 입력한 내용이 사라집니다.")).toBeTruthy();
  fireEvent.keyDown(number, { key: "Escape" });
  expect(onClose).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "계속 입력" }));
  expect(screen.queryByText("닫으면 입력한 내용이 사라집니다.")).toBeNull();
  const cancel = screen.getByRole("button", { name: "취소" });
  cancel.focus();
  fireEvent.click(cancel);
  expect(document.activeElement?.textContent).toBe("계속 입력");
  expect(onClose).not.toHaveBeenCalled();
  fireEvent.input(number, { target: { value: "2026-12" } });
  expect(screen.queryByText("닫으면 입력한 내용이 사라집니다.")).toBeNull();
  fireEvent.keyDown(number, { key: "Escape" });
  fireEvent.click(screen.getByRole("button", { name: "버리고 닫기" }));
  expect(onClose).toHaveBeenCalledTimes(1);

  fireEvent.change(number, { target: { value: "" } });
  fireEvent.keyDown(number, { key: "Escape" });
  expect(onClose).toHaveBeenCalledTimes(2);
});
