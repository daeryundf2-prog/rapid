import { useId, useRef } from "react";
import { announce, useEscape, useFocusTrap } from "../a11y";
import { Icon } from "../icons";
import { THEME_HINT, THEME_LABEL, THEMES, type Theme, themeAnnouncement } from "../state/slices/prefs";
import { useAppStore } from "../state/store";

/**
 * 화면 설정 (colour mode): one radio group, "시스템 설정 따르기" first. The choice applies at once
 * and is remembered per browser (prefs THEME_KEY). Opened from the top bar's colour-mode menu
 * (화면 설정…) or the palette (app.settings).
 */
export function SettingsOverlay() {
  const open = useAppStore((s) => s.settingsOpen);
  if (!open) return null;
  return <SettingsDialog />;
}

const SYSTEM = "system";

function SettingsDialog() {
  const setOverlay = useAppStore((s) => s.setOverlay);
  const theme = useAppStore((s) => s.theme);
  const system = useAppStore((s) => s.systemTheme);
  const setTheme = useAppStore((s) => s.setTheme);
  const ref = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const checkedRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const name = useId();
  const close = () => setOverlay("settings", false);
  useFocusTrap(ref, { active: true, initialFocus: checkedRef });
  useEscape(close);

  const choose = (value: Theme | null) => {
    setTheme(value);
    announce(themeAnnouncement(value, system));
  };

  const options: { value: Theme | typeof SYSTEM; label: string; hint: string }[] = [
    {
      value: SYSTEM,
      label: "시스템 설정 따르기",
      hint: `운영체제의 밝기 설정을 따릅니다 (지금: ${THEME_LABEL[system]})`,
    },
    ...THEMES.map((value) => ({ value, label: THEME_LABEL[value], hint: THEME_HINT[value] })),
  ];
  const current = theme ?? SYSTEM;

  return (
    <div className="overlay-scrim" data-testid="settings-overlay-scrim">
      <div
        ref={ref}
        className="help-dialog settings-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-testid="settings-overlay"
      >
        <div className="dialog-head">
          <h2 id={titleId}>화면 설정</h2>
          <button
            ref={closeRef}
            type="button"
            className="button icon-only ghost"
            aria-label="닫기"
            onClick={close}
          >
            <Icon name="close" />
          </button>
        </div>
        <fieldset className="settings-modes">
          <legend>색상 모드</legend>
          {options.map((option) => (
            <label key={option.value} className="settings-mode" data-mode={option.value}>
              <input
                ref={option.value === current ? checkedRef : undefined}
                type="radio"
                name={name}
                value={option.value}
                checked={option.value === current}
                onChange={() => choose(option.value === SYSTEM ? null : option.value)}
              />
              <span className="settings-mode-text">
                <span className="settings-mode-label">{option.label}</span>
                <span className="settings-mode-hint">{option.hint}</span>
              </span>
            </label>
          ))}
        </fieldset>
        <p className="help-foot">
          이 브라우저에 저장됩니다. 판정은 색과 함께 모양·글자로도 표시되며, 인쇄는 항상 밝은 색으로 나갑니다.
        </p>
      </div>
    </div>
  );
}
