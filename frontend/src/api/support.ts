import { api, downloadFile } from "./client";

export interface Whoami {
  actor: string | null;
  source: "token" | "env" | null;
  per_user_tokens: boolean;
}

export const fetchWhoami = () => api<Whoami>("/api/whoami");

export async function fetchVersion(): Promise<string> {
  return (await api<{ version: string }>("/api/health")).version;
}

export interface TelemetrySettings {
  recording: boolean;
  reason: string;
  locked: boolean;
}

export const getTelemetrySettings = () => api<TelemetrySettings>("/api/telemetry/settings");

export const putTelemetrySettings = (enabled: boolean) =>
  api<TelemetrySettings>("/api/telemetry/settings", { method: "PUT", body: JSON.stringify({ enabled }) });

export function downloadSupportFile(runId?: string): Promise<string> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
  return downloadFile(`/api/support-bundle${query}`, "rapidtriage-support.zip");
}
