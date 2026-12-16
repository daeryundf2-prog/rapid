import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LINE_WINDOW, TextLines } from "./SourceView";

const scrolled = vi.fn();

beforeEach(() => {
  scrolled.mockClear();
  Element.prototype.scrollIntoView = scrolled;
});
afterEach(cleanup);

function show(text: string, terms: string[] = []) {
  const outerKey = vi.fn();
  render(
    // biome-ignore lint/a11y/noStaticElementInteractions: stands in for the console's global key handler
    <div onKeyDown={outerKey}>
      <TextLines text={text} terms={terms} label="fixture.txt" />
    </div>,
  );
  return { box: screen.getByTestId("text-find"), outerKey };
}

const count = () => screen.getByTestId("text-find-count").textContent;
const currentPlace = () => document.querySelector<HTMLElement>('mark[aria-current="true"]')?.dataset.find;

describe("find in the viewer's text", () => {
  it("counts matches over every line, ignoring case, and treats the query as plain text", () => {
    const { box } = show("Alpha a.b\nalpha axb\nbeta ALPHA");
    expect(count()).toBe("");
    expect((screen.getByTestId("text-find-next") as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(box, { target: { value: "alpha" } });
    expect(count()).toBe("1 / 3");
    expect(document.querySelectorAll("mark.viewer-find")).toHaveLength(3);
    fireEvent.change(box, { target: { value: "a.b" } });
    expect(count()).toBe("1 / 1");
    fireEvent.change(box, { target: { value: "gamma" } });
    expect(count()).toBe("일치 없음");
  });

  it("steps forward and back with the buttons and Enter, wrapping at both ends", () => {
    const { box, outerKey } = show("one two\ntwo\nthree two");
    fireEvent.change(box, { target: { value: "two" } });
    expect(currentPlace()).toBe("0");
    fireEvent.click(screen.getByTestId("text-find-next"));
    expect(count()).toBe("2 / 3");
    fireEvent.keyDown(box, { key: "Enter" });
    expect(currentPlace()).toBe("2");
    fireEvent.keyDown(box, { key: "Enter" });
    expect(count()).toBe("1 / 3");
    fireEvent.keyDown(box, { key: "Enter", shiftKey: true });
    expect(count()).toBe("3 / 3");
    fireEvent.click(screen.getByTestId("text-find-prev"));
    expect(currentPlace()).toBe("1");
    expect(outerKey).not.toHaveBeenCalled();
    expect(scrolled).toHaveBeenCalled();
  });

  it("clears the query on Escape without closing the viewer, and lets a second Escape through", () => {
    const { box, outerKey } = show("one two");
    fireEvent.change(box, { target: { value: "two" } });
    fireEvent.keyDown(box, { key: "Escape" });
    expect((box as HTMLInputElement).value).toBe("");
    expect(outerKey).not.toHaveBeenCalled();
    fireEvent.keyDown(box, { key: "Escape" });
    expect(outerKey).toHaveBeenCalledTimes(1);
  });

  it("opens the line window as far as a match that is past it", () => {
    const lines = Array.from({ length: LINE_WINDOW + 5 }, (_, index) => `line ${index}`);
    lines[LINE_WINDOW + 2] = "needle here";
    const { box } = show(lines.join("\n"));
    expect(document.querySelectorAll(".viewer-line")).toHaveLength(LINE_WINDOW);
    fireEvent.change(box, { target: { value: "needle" } });
    expect(count()).toBe("1 / 1");
    expect(currentPlace()).toBe("0");
    expect(document.querySelectorAll(".viewer-line")).toHaveLength(LINE_WINDOW + 5);
  });

  it("keeps the search-term highlight beside the find marks", () => {
    const { box } = show("invoice paid, invoice due", ["invoice"]);
    fireEvent.change(box, { target: { value: "paid" } });
    expect(document.querySelectorAll("mark.viewer-hit")).toHaveLength(2);
    expect(document.querySelectorAll("mark.viewer-find")).toHaveLength(1);
  });
});
