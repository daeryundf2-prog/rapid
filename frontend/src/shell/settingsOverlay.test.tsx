import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { THEME_KEY } from "../state/slices/prefs";
import { resetAppStore, useAppStore } from "../state/store";
import { SettingsOverlay } from "./SettingsOverlay";

const s = () => useAppStore.getState();

beforeEach(() => {
  window.localStorage.clear();
  resetAppStore({ theme: null, systemTheme: "dark", settingsOpen: true });
});

afterEach(() => {
  cleanup();
  delete document.documentElement.dataset.theme;
});

describe("화면 설정 (colour mode)", () => {
  it("lists 시스템 설정 따르기 and the six modes as one radio group, focusing the current choice", () => {
    render(<SettingsOverlay />);
    const dialog = screen.getByRole("dialog", { name: "화면 설정" });
    const group = screen.getByRole("group", { name: "색상 모드" });
    expect(dialog.contains(group)).toBe(true);
    const radios = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(radios.map((r) => r.value)).toEqual([
      "system",
      "dark",
      "light",
      "hc-dark",
      "hc-light",
      "cvd",
      "dim",
    ]);
    expect(new Set(radios.map((r) => r.name)).size).toBe(1);
    const system = screen.getByRole("radio", { name: /시스템 설정 따르기/ }) as HTMLInputElement;
    expect(system.checked).toBe(true);
    expect(document.activeElement).toBe(system);
    // The OS preference is named so "following" is never a guess.
    expect(system.closest("label")?.textContent).toContain("지금: 다크");
  });

  it("choosing a mode applies it at once and remembers it; 시스템 설정 따르기 forgets it", () => {
    render(<SettingsOverlay />);
    fireEvent.click(screen.getByRole("radio", { name: /고대비 라이트/ }));
    expect(s().theme).toBe("hc-light");
    expect(document.documentElement.dataset.theme).toBe("hc-light");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("hc-light");
    act(() => s().setSystemTheme("light"));
    fireEvent.click(screen.getByRole("radio", { name: /시스템 설정 따르기/ }));
    expect(s().theme).toBeNull();
    expect(window.localStorage.getItem(THEME_KEY)).toBeNull();
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("Esc and the close button close the dialog", () => {
    render(<SettingsOverlay />);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    expect(s().settingsOpen).toBe(false);
    act(() => s().setOverlay("settings", true));
    fireEvent.click(screen.getByRole("button", { name: "닫기" }));
    expect(s().settingsOpen).toBe(false);
  });
});
