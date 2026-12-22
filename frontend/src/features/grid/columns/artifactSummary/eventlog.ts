import { isRecord, str, strOrNull } from "../common";
import { type Details, firstStr } from "./values";

export function eventChannel(details: Details): string {
  const tags = Array.isArray(details.event_tags) ? details.event_tags.map(str) : [];
  const tag = tags.find((t) => t.startsWith("channel:"));
  if (tag) return tag.slice("channel:".length);
  const fromMessage = /channel=([^|]+?)\s*(?:\||$)/.exec(str(details.event_message));
  return fromMessage?.[1]?.trim() ?? "";
}

// WHY: native_evtx_message_preview writes these tool prefixes (not evidence) in this order from indicators.
const PREVIEW_LABELS = [
  ["provider", "provider_name"],
  ["channel", "channel"],
  ["computer", "computer"],
  ["command", "command_line"],
  ["process", "process_name"],
  ["source_ip", "source_ip"],
  ["user", "user_name"],
] as const;

// WHY: summaries abbreviate this legacy header; the message column keeps the source record (provenance).
const LEGACY_PREVIEW_HEADER =
  /^provider=[^|]* \| channel=[^|]* \| (?:computer=[^|]* \| )?(?:command=[^|]* \| )?(?:process=[^|]* \| )?(?:source_ip=[^|]* \| )?(?:user=[^|]* \| )?/;

export function eventMessage(details: Details, view: "message" | "summary"): string {
  const rendered = firstStr(details, ["message", "rendered_message"]);
  if (rendered) return rendered;

  const raw = str(details.event_message);
  const source = isRecord(details.message_rendering) ? details.message_rendering.message_source : null;
  if (details.evtx_binxml_status === "decoded" || (source && source !== "binxml-rendered-preview")) {
    return raw;
  }
  if (source === "binxml-rendered-preview" || details.parser === "windows-eventlog-evtx-native") {
    const indicators = isRecord(details.native_indicators) ? details.native_indicators : details;
    let body = raw;
    for (const [label, key] of PREVIEW_LABELS) {
      const value = strOrNull(indicators[key]);
      const prefix = `${label}=${value} | `;
      if (value && body.startsWith(prefix)) body = body.slice(prefix.length);
    }
    return body;
  }
  if (view === "summary" && !details.parser && !details.source_format) {
    return raw.replace(LEGACY_PREVIEW_HEADER, "");
  }
  return raw;
}
