import { baseName } from "../common";
import { cloudMobileSummary } from "./cloudMobile";
import { documentSummary } from "./documents";
import { macosSummary } from "./macos";
import { mailSummary } from "./mail";
import { memorySummary } from "./memory";
import { messengerSummary } from "./messengers";
import { networkSummary } from "./network";
import { p2pRemoteSummary } from "./p2pRemote";
import { systemLogSummary } from "./systemLogs";
import { traceSummary } from "./traces";
import { type ArtifactSummary, type Details, firstStr } from "./values";
import { windowsSummary } from "./windows";

// WHY: first match wins; exact artifact types come before the prefix rules of the later groups.
const SUMMARIZERS = [
  windowsSummary,
  mailSummary,
  macosSummary,
  p2pRemoteSummary,
  networkSummary,
  messengerSummary,
  cloudMobileSummary,
  memorySummary,
  documentSummary,
  traceSummary,
  systemLogSummary,
];

/** Summarise one artifact row by artifact_type; defaults to the path basename. */
export function summarizeArtifact(
  artifactType: string | null,
  details: Details,
  path: string | null,
): ArtifactSummary {
  const type = artifactType ?? "";
  const name = baseName(path);
  for (const summarize of SUMMARIZERS) {
    const summary = summarize(type, details, name);
    if (summary) return summary;
  }
  const generic = firstStr(details, [
    "title",
    "name",
    "entry_name",
    "file_name",
    "user_name",
    "app_name",
    "cache_name",
    "summary",
    "message",
  ]);
  return { title: generic ?? name, detail: generic && name !== generic ? name : "" };
}
