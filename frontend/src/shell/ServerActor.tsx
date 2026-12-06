// Status-bar name the server records for this console's writes (`GET /api/whoami`): with
// per-user tokens it is the token's owner, else RAPIDTRIAGE_REVIEWER. The reviewer/author
// inputs are only a display value when the server names someone, so the console shows it.

import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import { Popover } from "../components/Popover";
import { Icon } from "../icons";

export interface Whoami {
  actor: string | null;
  source: "token" | "env" | null;
  per_user_tokens: boolean;
}

export const fetchWhoami = () => api<Whoami>("/api/whoami");

export function serverActorText(who: Whoami | undefined): { text: string; title: string } | null {
  if (!who) return null;
  if (who.actor) {
    return {
      text: `기록 이름 ${who.actor}`,
      title:
        who.source === "token"
          ? "내 토큰의 이름입니다. 검토 표시·메모·북마크·보고서에 이 이름이 남습니다."
          : "서버 설정(RAPIDTRIAGE_REVIEWER)의 이름입니다. 모든 기록에 이 이름이 남습니다.",
    };
  }
  return {
    text: "기록 이름 미지정",
    title: "서버가 이름을 정하지 않았습니다. 입력한 검토자 이름(없으면 local-user)이 기록됩니다.",
  };
}

/**
 * WHY: the name every verdict mark, note and report records (its provenance) must stay findable at
 * every width. Asked once per mount; a failed request (401, offline) shows nothing. Wide bars show
 * the text (it yields with an ellipsis, the tooltip keeps the whole name); on phones (≤720 px, F22)
 * it folds into a person button named "기록 이름 …" whose popover shows the name and what it means.
 */
export function ServerActor() {
  const [who, setWho] = useState<Whoami>();
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  useEffect(() => {
    let live = true;
    fetchWhoami()
      .then((value) => {
        if (live) setWho(value);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  const label = serverActorText(who);
  if (!label) return null;
  const tooltip = `${label.text}\n${label.title}`;
  return (
    <>
      {/* WHY: "기록 이름" stays whole and only the recorded name of each verdict yields with "…"; the tooltip keeps it. */}
      <span className="status-actor" data-testid="status-actor" title={tooltip}>
        <span>기록 이름 </span>
        <span className="status-actor-value">
          <span>{who?.actor || "미지정"}</span>
        </span>
      </span>
      <span className="status-actor-compact">
        <button
          ref={triggerRef}
          type="button"
          className="button ghost icon-only status-actor-trigger"
          data-testid="status-actor-trigger"
          aria-haspopup="dialog"
          aria-expanded={open}
          aria-controls={open ? popoverId : undefined}
          aria-label={label.text}
          title={tooltip}
          onClick={() => setOpen((value) => !value)}
        >
          <Icon name="user" size={14} />
        </button>
        <Popover
          id={popoverId}
          open={open}
          onClose={() => setOpen(false)}
          triggerRef={triggerRef}
          label={label.text}
          align="end"
          className="popover-above status-actor-popover"
        >
          <h2 className="popover-title">기록 이름</h2>
          <p className="status-actor-name" data-testid="status-actor-name">
            {who?.actor ?? "미지정"}
          </p>
          <p className="status-actor-note">{label.title}</p>
        </Popover>
      </span>
      <span className="status-sep status-actor-sep" aria-hidden="true" />
    </>
  );
}
