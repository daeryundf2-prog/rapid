import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error the contrast gate is an untyped Node script
import { contrast, parseThemes } from "../../scripts/check-contrast.mjs";

const read = (path: string) => readFileSync(resolve(__dirname, path), "utf8");
const tokens = read("tokens.css");
const controls = read("controls.css");

describe("shared button tokens", () => {
  it.each(["dark", "light"])("keeps edges, focus and state foregrounds readable in %s", (theme) => {
    const palette = parseThemes(tokens)[theme];
    function color(name: string): string {
      const value = palette[name];
      const alias = /^var\((--[\w-]+)\)$/.exec(value);
      return alias?.[1] ? color(alias[1]) : value;
    }
    for (const foreground of [
      "--button-delete-edge",
      "--button-review-edge",
      "--focus",
      "--text",
      "--disabled-text",
    ]) {
      for (const background of ["--surface-0", "--surface-1", "--surface-2", "--surface-3"]) {
        expect(
          contrast(color(foreground), color(background)),
          `${foreground} on ${background}`,
        ).toBeGreaterThanOrEqual(3);
      }
    }
    for (const fill of ["--accent", "--accent-hover", "--key"]) {
      expect(contrast(color("--on-accent"), color(fill)), fill).toBeGreaterThanOrEqual(3);
    }
  });

  it.each(["hc-dark", "hc-light"])("draws the button edge in %s", (theme) => {
    const palette = parseThemes(tokens)[theme];
    expect(palette["--button-edge"]).toBe("var(--quiet-edge)");
    expect(palette["--quiet-edge"]).toBe("var(--line)");
    for (const background of ["--surface-0", "--surface-1", "--surface-2", "--surface-3"]) {
      expect(contrast(palette["--line"], palette[background]), background).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("keeps the text in layout and preserves the primary button's width inputs while busy", () => {
    const style = document.createElement("style");
    style.textContent = controls;
    const button = document.createElement("button");
    button.className = "button primary";
    button.dataset.command = "test.save";
    const label = document.createElement("span");
    label.textContent = "저장";
    button.append(label);
    document.head.append(style);
    document.body.append(button);
    try {
      const sizeInputs = () => {
        const css = getComputedStyle(button);
        return [
          css.fontWeight,
          css.paddingInlineStart,
          css.paddingInlineEnd,
          css.borderLeftWidth,
          css.borderRightWidth,
        ];
      };
      const idle = sizeInputs();
      button.setAttribute("aria-busy", "true");
      button.setAttribute("aria-disabled", "true");
      button.dataset.feedback = "pending";
      const mark = document.createElement("span");
      mark.className = "button-feedback";
      button.append(mark);
      expect(sizeInputs()).toEqual(idle);
      expect(getComputedStyle(mark).position).toBe("absolute");
      expect(getComputedStyle(label).opacity).toBe("0");
      expect(getComputedStyle(label).display).not.toBe("none");
    } finally {
      button.remove();
      style.remove();
    }
  });

  it("removes progress motion and transitions when reduced motion is selected", () => {
    const style = document.createElement("style");
    style.textContent = tokens + controls;
    document.head.append(style);
    try {
      function activeRules(rules: CSSRuleList, reduced: boolean): CSSStyleRule[] {
        return Array.from(rules).flatMap((rule) => {
          if (rule instanceof CSSStyleRule) return [rule];
          if (!(rule instanceof CSSMediaRule)) return [];
          const preference = reduced ? "reduce" : "no-preference";
          return rule.conditionText === `(prefers-reduced-motion: ${preference})`
            ? activeRules(rule.cssRules, reduced)
            : [];
        });
      }
      const sheet = style.sheet;
      if (!sheet) throw new Error("Button stylesheet did not load");
      const motion = (rule: CSSStyleRule) => rule.style.animation?.includes("button-progress");
      expect(activeRules(sheet.cssRules, false).some(motion)).toBe(true);
      const reduced = activeRules(sheet.cssRules, true);
      expect(reduced.some(motion)).toBe(false);
      expect(
        reduced.some(
          (rule) =>
            rule.style.getPropertyValue("transition-duration") === "0s" &&
            rule.style.getPropertyPriority("transition-duration") === "important",
        ),
      ).toBe(true);
      expect(
        reduced
          .filter((rule) => rule.selectorText.includes(".button"))
          .every((rule) => !rule.style.transform || rule.style.transform === "none"),
      ).toBe(true);
      expect(Number(/--button-press:\s*(\d+)ms/.exec(tokens)?.[1])).toBeLessThanOrEqual(100);
    } finally {
      style.remove();
    }
  });
});
