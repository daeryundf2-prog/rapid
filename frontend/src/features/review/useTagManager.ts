import { useEffect, useRef, useState } from "react";
import { announce } from "../../a11y";
import type { CaseTag, TagColorToken } from "../../api/reviewTools";
import { currentReviewer } from "./author";
import { removeTag, saveNewTag, saveTagChanges, sortTags, useCaseTags } from "./tagStore";

export const SYSTEM_TAG_REASON = "기본 태그는 이름을 바꾸거나 삭제할 수 없습니다";

export interface Draft {
  id: number | null;
  name: string;
  color: TagColorToken;
  shortcut: number | null;
  description: string;
  system: boolean;
}

const EMPTY_DRAFT: Draft = {
  id: null,
  name: "",
  color: "tag-5",
  shortcut: null,
  description: "",
  system: false,
};

/** Why the draft cannot be saved (Korean), or undefined. */
export function draftReason(draft: Draft, tags: readonly CaseTag[]): string | undefined {
  const name = draft.name.replace(/\s+/g, " ").trim();
  if (!name) return "태그 이름을 입력하세요";
  if (name.length > 60) return "태그 이름은 60자 이하여야 합니다";
  const clash = tags.find(
    (tag) => tag.id !== draft.id && tag.name.toLocaleLowerCase() === name.toLocaleLowerCase(),
  );
  if (clash) return `같은 이름의 태그가 이미 있습니다: ${clash.name}`;
  if (draft.shortcut !== null) {
    const owner = tags.find((tag) => tag.id !== draft.id && tag.shortcut === draft.shortcut);
    if (owner) return `단축키 ${draft.shortcut}은(는) 이미 '${owner.name}' 태그에 지정되어 있습니다`;
  }
  if (draft.description.length > 500) return "설명은 500자 이하여야 합니다";
  return undefined;
}

/** State and requests of the 태그 관리 dialog: the edit form's draft, the delete confirmation and focus. */
export function useTagManager(runId: string) {
  const state = useCaseTags(runId);
  const tags = sortTags(state.tags);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<CaseTag | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [author, setAuthor] = useState(() => (currentReviewer() === "web-ui" ? "" : currentReviewer()));
  // Focus: into the form when it opens; back to the control that opened it (else 새 태그) when the
  // form or the delete confirmation closes, so Esc/저장 never drop focus on the page body.
  const newButtonRef = useRef<HTMLButtonElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const restoreFocus = useRef(false);
  const formOpen = draft !== null;
  const remember = () => {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  };
  const closeForm = () => {
    restoreFocus.current = true;
    setDraft(null);
  };
  const closeConfirm = () => {
    restoreFocus.current = true;
    setConfirmDelete(null);
  };
  useEffect(() => {
    if (formOpen) nameRef.current?.focus();
  }, [formOpen]);
  useEffect(() => {
    if (!restoreFocus.current || draft || confirmDelete) return;
    restoreFocus.current = false;
    const target = returnFocus.current?.isConnected ? returnFocus.current : newButtonRef.current;
    target?.focus();
  }, [draft, confirmDelete]);

  const startEdit = (tag: CaseTag | null) => {
    remember();
    setError(null);
    setConfirmDelete(null);
    setDraft(
      tag
        ? {
            id: tag.id,
            name: tag.name,
            color: tag.color_token,
            shortcut: tag.shortcut,
            description: tag.description,
            system: tag.kind === "system",
          }
        : { ...EMPTY_DRAFT },
    );
  };

  const run = async (work: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    try {
      announce(await work());
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };

  const save = () => {
    if (!draft) return;
    const input = {
      name: draft.name.replace(/\s+/g, " ").trim(),
      color_token: draft.color,
      shortcut: draft.shortcut,
      description: draft.description.trim(),
    };
    void run(async () => {
      if (draft.id === null) {
        const tag = await saveNewTag(runId, input);
        closeForm();
        return `태그 '${tag.name}'을(를) 만들었습니다`;
      }
      const { name, ...rest } = input;
      const tag = await saveTagChanges(runId, draft.id, draft.system ? rest : { name, ...rest });
      closeForm();
      return `태그 '${tag.name}'을(를) 저장했습니다`;
    });
  };

  const remove = (tag: CaseTag) => {
    void run(async () => {
      const removed = await removeTag(runId, tag.id);
      closeConfirm();
      return `태그 '${tag.name}'을(를) 삭제했습니다. ${removed.toLocaleString("ko-KR")}개 행에서 뺐습니다`;
    });
  };

  const askDelete = (tag: CaseTag) => {
    remember();
    setDraft(null);
    setConfirmDelete(tag);
  };

  const saveReason = draft
    ? (draftReason(draft, tags) ?? (busy ? "저장하는 중입니다" : undefined))
    : undefined;
  const takenBy = (digit: number) => tags.find((tag) => tag.shortcut === digit && tag.id !== draft?.id);

  return {
    state,
    tags,
    draft,
    setDraft,
    confirmDelete,
    error,
    busy,
    author,
    setAuthor,
    closeForm,
    closeConfirm,
    startEdit,
    askDelete,
    save,
    remove,
    saveReason,
    takenBy,
    nameRef,
    newButtonRef,
  };
}
