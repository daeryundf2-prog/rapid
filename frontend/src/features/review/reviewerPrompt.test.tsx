import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockFetch } from "../case/testUtils";

let author: typeof import("./author");
let Prompt: typeof import("./ReviewerPrompt").ReviewerPrompt;

const nobody = { "GET /api/whoami": { actor: null, source: null, per_user_tokens: false } };

beforeEach(async () => {
  localStorage.clear();
  vi.resetModules();
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  author = await import("./author");
  Prompt = (await import("./ReviewerPrompt")).ReviewerPrompt;
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function firstVerdict() {
  const written = vi.fn();
  act(() => void author.nameReviewerOnce().then(() => written(author.currentReviewer())));
  return written;
}

describe("reviewer name prompt", () => {
  it("is absent until a verdict is written, then holds that verdict for the name and never asks again", async () => {
    mockFetch(nobody);
    render(<Prompt />);
    expect(screen.queryByRole("dialog")).toBeNull();
    const written = firstVerdict();
    const input = await screen.findByRole("textbox", { name: "검토자 이름" });
    await waitFor(() => expect(document.activeElement).toBe(input));
    expect(screen.getByRole("dialog").getAttribute("aria-modal")).toBeNull();
    expect(written).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { value: "김검토" } });
    fireEvent.click(screen.getByRole("button", { name: "이름 저장" }));
    await waitFor(() => expect(written).toHaveBeenCalledWith("김검토"));
    expect(screen.queryByRole("dialog")).toBeNull();
    const second = firstVerdict();
    await waitFor(() => expect(second).toHaveBeenCalled());
  });

  it("lets the examiner decline once with Escape", async () => {
    mockFetch(nobody);
    render(<Prompt />);
    const written = firstVerdict();
    const input = await screen.findByRole("textbox", { name: "검토자 이름" });
    await waitFor(() => expect(document.activeElement).toBe(input));
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(written).toHaveBeenCalledWith(author.DEFAULT_REVIEWER));
    const second = firstVerdict();
    await waitFor(() => expect(second).toHaveBeenCalled());
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each([
    ["the server names the actor", { "GET /api/whoami": { actor: "kim", source: "env" } }, true],
    ["the server cannot be asked", {}, true],
    ["the examiner is looking at another window", nobody, false],
  ])("does not ask when %s", async (_when, routes, focused) => {
    vi.mocked(document.hasFocus).mockReturnValue(focused);
    mockFetch(routes);
    render(<Prompt />);
    const written = firstVerdict();
    await waitFor(() => expect(written).toHaveBeenCalled());
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
