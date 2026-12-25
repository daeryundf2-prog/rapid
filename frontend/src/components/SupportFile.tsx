import { useMutation } from "@tanstack/react-query";
import { useId } from "react";
import { announce } from "../a11y";
import { downloadSupportFile } from "../api/support";
import "./runFailure.css";
import { pushToast } from "./toastStore";

export function supportFileContent(withRun: boolean): string {
  const run = withRun ? ", 이 처리 작업의 단계와 건수" : "";
  return `버전, 프로그램 로그, 오류 보고서${run}만 넣고 증거 내용과 증거 파일 이름은 넣지 않습니다.`;
}

export function SupportFile({ runId }: { runId?: string }) {
  const contentId = useId();
  const download = useMutation({
    mutationFn: () => downloadSupportFile(runId),
    onSuccess: (name) => {
      const text = `${name} 내려받기를 요청했습니다. 보내기 전에 열어서 내용을 확인하세요.`;
      announce(text);
      pushToast(text);
    },
    onError: (error) => {
      const text = `지원 파일을 만들지 못했습니다: ${error.message}`;
      announce(text, { politeness: "assertive" });
      pushToast(text, "error");
    },
  });
  return (
    <div className="support-file">
      <button
        type="button"
        className="button"
        data-testid="support-file"
        aria-describedby={contentId}
        aria-disabled={download.isPending || undefined}
        onClick={() => {
          if (!download.isPending) download.mutate();
        }}
      >
        {download.isPending ? "지원 파일 만드는 중…" : "지원 파일 받기"}
      </button>
      <p id={contentId}>{supportFileContent(Boolean(runId))}</p>
    </div>
  );
}
