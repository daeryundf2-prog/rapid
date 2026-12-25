import { type KeyboardEvent, useEffect, useId, useMemo, useRef, useState } from "react";
import { CommandButton } from "../commands/CommandButton";
import { Popover } from "../components/Popover";
import { Icon } from "../icons";
import { useRoute, useRuns, useTimezone } from "../state/hooks";
import { type CaseOption, casePickerOptions, caseStatusLabel, moveActiveIndex } from "./casePicker";

export function CasePickerCombobox() {
  const { runs } = useRuns();
  const { route, navigate } = useRoute();
  const { timezone } = useTimezone();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeId, setActiveId] = useState<string | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  const listId = useId();
  const optionPrefix = useId();

  const options = useMemo(() => casePickerOptions(runs, timezone, query), [runs, timezone, query]);
  const current = runs.find((run) => run.run_id === route.runId);
  const currentOption = current ? casePickerOptions([current], timezone)[0] : undefined;
  const found = options.findIndex((o) => o.runId === activeId);
  const activeIndex = found >= 0 ? found : options.length ? 0 : -1;
  const activeOption = activeIndex >= 0 ? options[activeIndex] : undefined;

  // Each opening starts on the current case (or the first row).
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset once per opening
  useEffect(() => {
    if (!open) return;
    const currentRow = query ? undefined : options.find((o) => o.runId === route.runId);
    setActiveId(currentRow?.runId ?? options[0]?.runId ?? null);
  }, [open]);

  const close = () => {
    setOpen(false);
    setQuery("");
  };
  const choose = (option: CaseOption) => {
    navigate({ runId: option.runId, collection: "intake" });
    close();
    triggerRef.current?.focus();
  };

  const onInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = moveActiveIndex(activeIndex, event.key === "ArrowDown" ? 1 : -1, options.length);
      setActiveId(options[next]?.runId ?? null);
    } else if (event.key === "Home" && options.length) {
      event.preventDefault();
      setActiveId(options[0]?.runId ?? null);
    } else if (event.key === "End" && options.length) {
      event.preventDefault();
      setActiveId(options[options.length - 1]?.runId ?? null);
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (activeOption) choose(activeOption);
    }
  };

  const label = currentOption
    ? `${currentOption.name} · ${currentOption.mode}`
    : runs.length
      ? "케이스 선택…"
      : "케이스 없음";

  return (
    <div className="case-picker popover-anchor">
      <button
        ref={triggerRef}
        type="button"
        className="case-picker-trigger"
        data-testid="case-picker"
        aria-label={`케이스: ${label}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        title={label}
        onClick={() => {
          if (open) close();
          else setOpen(true);
        }}
        onKeyDown={(event) => {
          if (open) return;
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            setOpen(true);
          } else if (
            event.key.length === 1 &&
            event.key !== " " &&
            !event.ctrlKey &&
            !event.metaKey &&
            !event.altKey
          ) {
            // Typeahead: the first character starts the search.
            event.preventDefault();
            setQuery(event.key);
            setOpen(true);
          }
        }}
      >
        <span className="case-picker-name">{label}</span>
        <Icon name="chevron-down" className="case-picker-chevron" />
      </button>
      <Popover
        id={popoverId}
        open={open}
        onClose={close}
        triggerRef={triggerRef}
        label="케이스 선택"
        className="case-picker-popover"
      >
        <input
          type="search"
          role="combobox"
          className="case-picker-search"
          aria-label="케이스 검색"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={activeOption ? `${optionPrefix}-${activeOption.runId}` : undefined}
          placeholder="케이스 이름·모드·처리 ID"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            // WHY: the first match by its run ID, so that a run list refreshed at any timestamp does not change what Enter opens.
            setActiveId(casePickerOptions(runs, timezone, event.target.value)[0]?.runId ?? null);
          }}
          onKeyDown={onInputKeyDown}
        />
        <div id={listId} role="listbox" aria-label="케이스" className="case-picker-list">
          {options.length === 0 ? (
            <p className="case-picker-empty">{runs.length ? "일치하는 케이스가 없습니다." : "케이스 없음"}</p>
          ) : (
            options.map((option, index) => (
              // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard is handled by the search combobox (aria-activedescendant)
              <div
                key={option.runId}
                id={`${optionPrefix}-${option.runId}`}
                role="option"
                tabIndex={-1}
                aria-selected={index === activeIndex}
                aria-current={option.runId === route.runId ? "true" : undefined}
                className={`case-picker-option${index === activeIndex ? " active" : ""}${option.runId === route.runId ? " is-current" : ""}`}
                onMouseMove={() => setActiveId(option.runId)}
                onClick={() => choose(option)}
              >
                {/* The open case: a check in the accent ink (the tint is the keyboard/hover row). */}
                <span className="case-picker-current" aria-hidden="true">
                  {option.runId === route.runId ? <Icon name="check" /> : null}
                </span>
                <span className="case-picker-option-text">
                  <span className="case-picker-option-name">{option.name}</span>
                  <span className="case-picker-option-meta">
                    {[option.mode, option.date].filter(Boolean).join(" · ")} ·{" "}
                    <span className="mono">{option.runId}</span>
                  </span>
                </span>
                <span
                  className={`status-dot${option.tone ? ` ${option.tone}` : ""}`}
                  role="img"
                  aria-label={caseStatusLabel(option.status)}
                  title={caseStatusLabel(option.status)}
                />
              </div>
            ))
          )}
        </div>
        {/* biome-ignore lint/a11y/noStaticElementInteractions lint/a11y/useKeyWithClickEvents: the buttons inside own the action; this only closes the popover behind them */}
        <div
          className="case-picker-actions"
          onClickCapture={() => {
            close();
            triggerRef.current?.focus();
          }}
        >
          <CommandButton command="case.create" label="케이스 만들기…" variant="ghost" />
          <CommandButton command="case.import" label="불러오기…" variant="ghost" />
          <CommandButton command="case.switch" label="전환/삭제…" variant="ghost" />
        </div>
      </Popover>
    </div>
  );
}
