import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import type { CommandContext } from "../../contracts/command";
import { RowMenu } from "./RowMenu";

afterEach(cleanup);

const context: CommandContext = {
  runId: "run-1",
  collection: "files",
  selectedRowKeys: [],
  focusedRowKey: null,
  viewerHasTarget: false,
  runIsActive: false,
};

it("Home and End move to the first and the last entry of the row menu", () => {
  render(<RowMenu anchor={{ x: 0, y: 0 }} context={context} onClose={() => {}} onDisabled={() => {}} />);
  const items = screen.getAllByRole("menuitem");
  const press = (key: string) => fireEvent.keyDown(document.activeElement as Element, { key });
  expect(document.activeElement).toBe(items[0]);
  press("End");
  expect(document.activeElement).toBe(items.at(-1));
  press("Home");
  expect(document.activeElement).toBe(items[0]);
  press("ArrowUp");
  expect(document.activeElement).toBe(items.at(-1));
  press("Home");
  expect(document.activeElement).toBe(items[0]);
});
