import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ApiError } from "../../api/client";
import { checkRunOutput, type RunOutputCheck } from "../../api/runs";

const TYPING_PAUSE_MS = 400;
const RANK: Record<RunOutputCheck["level"], number> = { ok: 0, warn: 1, block: 2 };

export type OutputVerdict = Pick<RunOutputCheck, "level" | "message">;

export interface OutputCheckInput {
  roots: string[];
  outputDir: string;
  mode: string;
  readOnly: boolean;
  overwrite: boolean;
  readImageOnDemand: boolean;
}

async function checkOne(root: string, input: OutputCheckInput): Promise<OutputVerdict> {
  try {
    return await checkRunOutput({
      root,
      output_dir: input.outputDir || null,
      mode: input.mode,
      read_only: input.readOnly,
      overwrite: input.overwrite,
      read_image_on_demand: input.readImageOnDemand,
    });
  } catch (error) {
    if (error instanceof ApiError && (error.status === 400 || error.status === 422))
      return { level: "block", message: error.message };
    return {
      level: "warn",
      message: "출력 폴더를 미리 확인하지 못했습니다. 시작할 때 서버가 다시 확인합니다.",
    };
  }
}

async function checkAll(input: OutputCheckInput): Promise<OutputVerdict> {
  const verdicts = await Promise.all(input.roots.map((root) => checkOne(root, input)));
  return verdicts.reduce((worst, next) => (RANK[next.level] > RANK[worst.level] ? next : worst));
}

const keyOf = (input: OutputCheckInput) => ["run-output-check", input] as const;

export function useOutputCheck(input: OutputCheckInput) {
  const queryClient = useQueryClient();
  const text = JSON.stringify(input);
  const [settled, setSettled] = useState(text);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(text), TYPING_PAUSE_MS);
    return () => window.clearTimeout(timer);
  }, [text]);
  const checked = JSON.parse(settled) as OutputCheckInput;
  const query = useQuery({
    queryKey: keyOf(checked),
    queryFn: () => checkAll(checked),
    enabled: checked.roots.length > 0,
    retry: false,
  });
  return {
    verdict: settled === text ? query.data : undefined,
    verify: async (): Promise<boolean> => {
      if (input.roots.length === 0) return true;
      setSettled(text);
      const now = await queryClient.fetchQuery({
        queryKey: keyOf(input),
        queryFn: () => checkAll(input),
        staleTime: 0,
      });
      return now.level !== "block";
    },
  };
}

export const OUTPUT_BLOCKED_REASON = "출력 폴더를 바꾸세요. 이유는 출력 폴더 입력란 아래에 있습니다";
