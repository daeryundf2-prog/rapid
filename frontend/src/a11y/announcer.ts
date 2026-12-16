export type Politeness = "polite" | "assertive";

export interface AnnounceOptions {
  politeness?: Politeness;
  /** WHY: lets the producer withdraw a polite live-region message before it is read (https://www.w3.org/TR/wai-aria-1.2/#aria-live). */
  politeOwner?: symbol;
  /** WHY: a held message stays long enough to be read; a stage switch (true) outranks a range (https://www.w3.org/TR/wai-aria-1.2/#aria-live). */
  hold?: boolean | "range";
}

/** Live regions announce short sentences only; longer text is truncated. */
export const MAX_ANNOUNCE_LENGTH = 200;
export const ANNOUNCE_DEBOUNCE_MS: Record<Politeness, number> = { polite: 150, assertive: 50 };
export const ANNOUNCE_HOLD_MS = 800;

type PoliteAnnouncement = (() => void) & { isPending: () => boolean; wasPublished: () => boolean };

type Snapshot = { polite: string; assertive: string };
const politePriorities = ["stage", "range", "ordinary"] as const;
type PolitePriority = (typeof politePriorities)[number];
type Message = { text: string; owner?: symbol; readyAt: number; published: boolean };

let snapshot: Snapshot = { polite: "", assertive: "" };
let displayedPoliteOwner: symbol | undefined;
const pending: Partial<Record<PolitePriority, Message>> = {};
const listeners = new Set<() => void>();
let politeTimer: ReturnType<typeof setTimeout> | undefined;
let assertiveTimer: ReturnType<typeof setTimeout> | undefined;
let holdUntil = 0;
const toggles: Record<Politeness, boolean> = { polite: false, assertive: false };

function emit() {
  for (const l of listeners) l();
}

export function subscribeAnnouncer(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getAnnouncerSnapshot(): Snapshot {
  return snapshot;
}

function publish(politeness: Politeness, text: string) {
  // WHY: screen readers can skip a live-region update whose text did not change (https://www.w3.org/TR/wai-aria-1.2/#aria-live).
  toggles[politeness] = !toggles[politeness];
  const value = text === "" || toggles[politeness] ? text : `${text} `;
  snapshot = { ...snapshot, [politeness]: value };
  emit();
}

function schedulePolite() {
  clearTimeout(politeTimer);
  for (const priority of politePriorities) {
    const next = pending[priority];
    if (!next) continue;
    const readyAt = priority === "stage" ? next.readyAt : Math.max(holdUntil, next.readyAt);
    politeTimer = setTimeout(
      () => {
        delete pending[priority];
        next.published = true;
        displayedPoliteOwner = next.owner;
        holdUntil = priority === "ordinary" ? 0 : Date.now() + ANNOUNCE_HOLD_MS;
        publish("polite", next.text);
        schedulePolite();
      },
      Math.max(0, readyAt - Date.now()),
    );
    return;
  }
}

/** WHY: polite bursts are debounced per priority so assertive feedback never waits behind them (https://www.w3.org/TR/wai-aria-1.2/#aria-live). */
export function announce(text: string, options: AnnounceOptions & { politeness: "assertive" }): void;
export function announce(text: string, options?: AnnounceOptions): PoliteAnnouncement | undefined;
export function announce(text: string, options: AnnounceOptions = {}): PoliteAnnouncement | undefined {
  const clean = text.replace(/\s+/g, " ").trim().slice(0, MAX_ANNOUNCE_LENGTH);
  if (options.politeness === "assertive") {
    clearTimeout(assertiveTimer);
    assertiveTimer = setTimeout(() => publish("assertive", clean), ANNOUNCE_DEBOUNCE_MS.assertive);
    return;
  }
  const priority = options.hold === true ? "stage" : options.hold === "range" ? "range" : "ordinary";
  const owner = options.politeOwner ?? Symbol();
  const message = {
    text: clean,
    owner,
    readyAt: Date.now() + ANNOUNCE_DEBOUNCE_MS.polite,
    published: false,
  };
  pending[priority] = message;
  schedulePolite();
  return Object.assign(() => withdrawPolite(owner), {
    isPending: () => pending[priority] === message,
    wasPublished: () => message.published,
  });
}

export function withdrawPolite(owner: symbol): void {
  for (const priority of politePriorities) {
    if (pending[priority]?.owner === owner) delete pending[priority];
  }
  if (displayedPoliteOwner === owner) {
    displayedPoliteOwner = undefined;
    holdUntil = 0;
    snapshot = { ...snapshot, polite: "" };
    emit();
  }
  schedulePolite();
}

export function resetAnnouncer(): void {
  clearTimeout(politeTimer);
  clearTimeout(assertiveTimer);
  for (const priority of politePriorities) delete pending[priority];
  holdUntil = 0;
  displayedPoliteOwner = undefined;
  snapshot = { polite: "", assertive: "" };
  emit();
}
