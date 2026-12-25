// Status-bar recorded name (#92 P3): `GET /api/whoami` names who the server records; never a token.

import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Whoami } from "../api/support";
import { renderWithClient, WAIT_FOR } from "../features/grid/testSupport";
import { ServerActor, serverActorText } from "./ServerActor";

function renderWith(body: Whoami | null, status = 200) {
  const fetchMock = vi.fn(
    async () =>
      new Response(JSON.stringify(body ?? { detail: "x" }), {
        status,
        headers: { "content-type": "application/json" },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  renderWithClient(<ServerActor />);
  return fetchMock;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("server actor in the status bar", () => {
  it("names the per-user token's owner", async () => {
    const fetchMock = renderWith({ actor: "kim", source: "token", per_user_tokens: true });
    const label = await screen.findByTestId("status-actor");
    expect(label.textContent).toBe("검토자 kim");
    // WHY: only the name each verdict records yields with "…" on a tight bar; "검토자" stays whole (#121 review P2).
    expect(label.querySelector(".status-actor-value")?.textContent).toBe("kim");
    expect(label.getAttribute("title")).toBe(
      "검토자 kim\n내 토큰의 이름입니다. 검토 표시·메모·북마크·보고서에 이 이름이 남습니다.",
    );
    expect(fetchMock).toHaveBeenCalledWith("/api/whoami", expect.anything());
  });

  it("folds into a person button named by the record name, whose popover shows it (#121 P3)", async () => {
    renderWith({ actor: "kim.minsu-analyst", source: "env", per_user_tokens: false });
    const trigger = await screen.findByRole("button", { name: "검토자 kim.minsu-analyst" });
    expect(trigger.getAttribute("aria-haspopup")).toBe("dialog");
    expect(trigger.getAttribute("title")).toMatch(/^검토자 kim.minsu-analyst\n서버 설정/);
    expect(screen.queryByRole("dialog")).toBeNull();

    fireEvent.click(trigger);
    const popover = screen.getByRole("dialog", { name: "검토자 kim.minsu-analyst" });
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(trigger.getAttribute("aria-controls")).toBe(popover.id);
    expect(screen.getByTestId("status-actor-name").textContent).toBe("kim.minsu-analyst");
    expect(popover.textContent).toContain("RAPIDTRIAGE_REVIEWER");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("names an unset record name in the button and popover", async () => {
    renderWith({ actor: null, source: null, per_user_tokens: false });
    fireEvent.click(await screen.findByRole("button", { name: "검토자 미지정" }));
    expect(screen.getByTestId("status-actor-name").textContent).toBe("미지정");
    expect(screen.getByRole("dialog").textContent).toContain("local-user");
  });

  it("says when the server names nobody", () => {
    expect(serverActorText({ actor: null, source: null, per_user_tokens: false })?.text).toBe(
      "검토자 미지정",
    );
    expect(serverActorText({ actor: "park", source: "env", per_user_tokens: false })?.title).toContain(
      "RAPIDTRIAGE_REVIEWER",
    );
    expect(serverActorText(undefined)).toBeNull();
  });

  it("shows nothing when the request fails", async () => {
    const fetchMock = renderWith(null, 401);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled(), WAIT_FOR);
    expect(screen.queryByTestId("status-actor")).toBeNull();
  });
});
