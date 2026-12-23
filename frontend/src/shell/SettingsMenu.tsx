import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";
import { announce } from "../a11y";
import {
  fetchVersion,
  fetchWhoami,
  getTelemetrySettings,
  putTelemetrySettings,
  type TelemetrySettings,
} from "../api/support";
import { Popover } from "../components/Popover";
import { SupportFile } from "../components/SupportFile";
import { currentReviewer, DEFAULT_REVIEWER, REVIEWER_MAX, setReviewer } from "../features/review/author";
import { Icon } from "../icons";
import { THEME_LABEL, THEMES, type Theme, themeAnnouncement } from "../state/slices/prefs";
import { useAppStore } from "../state/store";
import "./settings.css";

const TELEMETRY_KEY = ["telemetry-settings"];

function ThemeSection() {
  const theme = useAppStore((s) => s.theme);
  const system = useAppStore((s) => s.systemTheme);
  const setTheme = useAppStore((s) => s.setTheme);
  const name = useId();
  const choices: Array<[Theme | null, string]> = [
    [null, `시스템 설정 따르기 (${THEME_LABEL[system]})`],
    ...THEMES.map((value): [Theme, string] => [value, THEME_LABEL[value]]),
  ];
  return (
    <fieldset className="popover-section">
      <legend className="popover-title">색상 모드</legend>
      <div className="settings-themes">
        {choices.map(([value, label]) => (
          <label key={value ?? "system"}>
            <input
              type="radio"
              name={name}
              checked={theme === value}
              data-testid={`settings-theme-${value ?? "system"}`}
              onChange={() => {
                setTheme(value);
                announce(themeAnnouncement(value, system));
              }}
            />
            {label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function ReviewerSection() {
  const who = useQuery({ queryKey: ["whoami"], queryFn: fetchWhoami, retry: false });
  const [name, setName] = useState(() => (currentReviewer() === DEFAULT_REVIEWER ? "" : currentReviewer()));
  const nameId = useId();
  const helpId = useId();
  const serverName = who.data?.actor;
  return (
    <section className="popover-section">
      <label htmlFor={nameId} className="popover-title">
        검토자 이름
      </label>
      <input
        id={nameId}
        type="text"
        value={serverName ?? name}
        readOnly={Boolean(serverName)}
        maxLength={REVIEWER_MAX}
        placeholder="이름 없음"
        aria-describedby={helpId}
        data-testid="settings-reviewer"
        onChange={(event) => {
          setName(event.target.value);
          setReviewer(event.target.value);
        }}
      />
      <p id={helpId} className="settings-help">
        {serverName ? "서버가 정한 이름으로 기록합니다." : "앞으로 남기는 판정과 메모에 기록합니다."}
      </p>
    </section>
  );
}

function UsageRecordSection() {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: TELEMETRY_KEY, queryFn: getTelemetrySettings, retry: false });
  const helpId = useId();
  const change = useMutation({
    mutationFn: putTelemetrySettings,
    onSuccess: (state: TelemetrySettings) => {
      queryClient.setQueryData(TELEMETRY_KEY, state);
      announce(state.reason);
    },
    onError: (error) => announce(error.message, { politeness: "assertive" }),
  });
  const state = settings.data;
  const blocked = !state || state.locked || change.isPending;
  const failure = change.error ?? settings.error;
  return (
    <section className="popover-section">
      <h2 className="popover-title">사용 기록</h2>
      <label className="settings-switch">
        <input
          type="checkbox"
          role="switch"
          checked={state?.recording ?? false}
          aria-checked={state?.recording ?? false}
          aria-disabled={blocked || undefined}
          aria-describedby={helpId}
          data-testid="settings-telemetry"
          onChange={(event) => {
            if (!blocked) change.mutate(event.target.checked);
          }}
        />
        사용 기록 남기기
      </label>
      <p id={helpId} className="settings-help" data-testid="settings-telemetry-state">
        {failure ? failure.message : (state?.reason ?? "확인하는 중입니다.")}
        {state && !state.recording ? " 켜도 기록은 이 PC에만 남고 밖으로 보내지 않습니다." : ""}
      </p>
    </section>
  );
}

function HelpSection() {
  const runId = useAppStore((s) => s.route.runId);
  const version = useQuery({ queryKey: ["version"], queryFn: fetchVersion, retry: false });
  return (
    <section className="popover-section">
      <h2 className="popover-title">도움과 지원</h2>
      <p className="settings-version">
        <span data-testid="settings-version">
          {version.data
            ? `버전 ${version.data}`
            : version.isError
              ? "버전을 확인하지 못했습니다"
              : "버전 확인 중"}
        </span>
        <a href="/manual" target="_blank" rel="noreferrer" data-testid="settings-manual">
          사용 설명서 (새 창)
        </a>
      </p>
      <SupportFile runId={runId ?? undefined} />
    </section>
  );
}

export function SettingsMenu() {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  return (
    <span className="popover-anchor">
      <button
        ref={trigger}
        type="button"
        className="button ghost icon-only"
        aria-label="설정"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        title="설정"
        data-testid="settings-button"
        onClick={() => setOpen((value) => !value)}
      >
        <Icon name="settings" />
      </button>
      <Popover
        id={popoverId}
        open={open}
        onClose={() => setOpen(false)}
        triggerRef={trigger}
        label="설정"
        align="end"
        className="settings-popover"
        initialFocus="input[type=radio]:checked"
      >
        <ThemeSection />
        <ReviewerSection />
        <UsageRecordSection />
        <HelpSection />
      </Popover>
    </span>
  );
}
