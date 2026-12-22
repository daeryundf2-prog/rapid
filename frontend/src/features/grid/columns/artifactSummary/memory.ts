import { formatBytes, str } from "../common";
import { type ArtifactSummary, clip, type Details, dot } from "./values";

/** Volatility output and memory-dump rows. */
export function memorySummary(type: string, details: Details, name: string): ArtifactSummary | undefined {
  // 메모리 — memory.py L165-190(Volatility 출력 한 행)·L331-340(플러그인별 artifact_type):
  // pslist.json 한 파일이 프로세스 수백 건을 내는데 전부 그 파일 이름만 보였다.
  if (
    type === "memory-process" ||
    type === "memory-cmdline" ||
    type === "memory-network" ||
    type === "memory-malfind" ||
    type === "memory-artifact"
  ) {
    // normalize_row L345-375: process_name · pid · command_line · local/foreign_address · offset.
    const pid = str(details.pid);
    const who = dot(str(details.process_name), pid ? `PID ${pid}` : "");
    if (type === "memory-network") {
      const ends = [str(details.local_address), str(details.foreign_address)].filter(Boolean);
      return {
        title: ends.join(" → ") || who || name,
        detail: dot(str(details.state), who, str(details.source_plugin)),
      };
    }
    if (type === "memory-cmdline") {
      return {
        title: clip(str(details.command_line) || who || name),
        detail: dot(who, str(details.source_plugin)),
      };
    }
    const offset = str(details.offset);
    return {
      title: who || name,
      detail: dot(
        clip(str(details.command_line), 80),
        offset ? `오프셋 ${offset}` : "",
        str(details.source_plugin),
      ),
    };
  }
  if (
    type === "memory-dump-indicators" ||
    type === "crash-dump-indicators" ||
    type === "disk-memory-file-indicators"
  ) {
    // collect_memory_dump_indicators L209-240: 덤프 파일마다 한 행 — 부제가 종류·크기·지표 수.
    return {
      title: name,
      detail: dot(
        str(details.memory_file_kind),
        formatBytes(details.source_size),
        Array.isArray(details.indicator_pivots) ? `지표 ${details.indicator_pivots.length}건` : "",
        str(details.triage_recommendation),
      ),
    };
  }
  return undefined;
}
