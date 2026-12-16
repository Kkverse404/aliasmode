import { useEffect, useRef } from "react";
import type { IpRiskLevel, ProxyPoolNodeView } from "./api.ts";
import { readPref } from "./shell-prefs.ts";
import type {
  ProxyCheckView,
  ProxyHealth,
  ProxyProgressEvent,
  ProxyScope,
} from "../proxy-tools-types.ts";

/** Shared module-level collator singleton (avoids recreating ICU collators on every comparison). */
export const NATURAL_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export class ProxyToolsError extends Error {}

export type ProxyFilter = "all" | "working" | "problem" | "auth" | "unchecked" | "missing" | "saved";
export type SortDir = "asc" | "desc";

const PAGE_SIZE = 50;
const CHECK_STATUSES = ["working", "failed", "unstable", "unavailable", "missing", "invalid", "unsupported", "unchecked"] as const;

export function compareNullableNumber(a: number | null | undefined, b: number | null | undefined, dir: SortDir): number {
  const aValid = typeof a === "number" && Number.isFinite(a);
  const bValid = typeof b === "number" && Number.isFinite(b);
  if (!aValid && !bValid) return 0;
  if (!aValid) return 1;
  if (!bValid) return -1;
  return dir === "asc" ? a! - b! : b! - a!;
}

export function compareNullableString(a: string | undefined, b: string | undefined, dir: SortDir): number {
  const aVal = (a ?? "").trim();
  const bVal = (b ?? "").trim();
  if (!aVal && !bVal) return 0;
  if (!aVal) return 1;
  if (!bVal) return -1;
  const cmp = NATURAL_COLLATOR.compare(aVal, bVal);
  return dir === "asc" ? cmp : -cmp;
}

export function getRiskLevelLabel(t: (key: string) => string, level: IpRiskLevel | ""): string {
  if (level === "low") return t("Low risk");
  if (level === "medium") return t("Medium risk");
  if (level === "high") return t("High risk");
  return "";
}

export function sortNodesForPicker(nodes: ProxyPoolNodeView[]): ProxyPoolNodeView[] {
  const tier = (status: ProxyPoolNodeView["lastStatus"]): number => {
    if (status === "working") return 0;
    if (status === "unstable") return 1;
    if (status === "") return 2;
    if (status === "unavailable") return 3;
    return 4;
  };
  return [...nodes].sort((a, b) => (
    tier(a.lastStatus) - tier(b.lastStatus)
    || compareNullableNumber(a.lastRiskScore, b.lastRiskScore, "asc")
    || compareNullableNumber(a.lastLatencyMs, b.lastLatencyMs, "asc")
    || NATURAL_COLLATOR.compare(a.name, b.name)
  ));
}

export function formatPoolPickerOption(node: ProxyPoolNodeView, t: (key: string) => string): string {
  const prefix = `[${node.type.toUpperCase()}] ${node.name}`;
  if (node.lastStatus === "failed") {
    return `${prefix} · ${t("Dead")}`;
  }
  const parts: string[] = [];
  if (node.lastCountry) parts.push(node.lastCountry);
  if (node.lastLatencyMs != null) parts.push(`${node.lastLatencyMs}ms`);
  if (node.lastRiskScore != null && node.lastRiskLevel) {
    parts.push(`${getRiskLevelLabel(t, node.lastRiskLevel)} ${node.lastRiskScore}`);
  }
  if (!parts.length) return `${prefix} (${node.host}:${node.port})`;
  return `${prefix} · ${parts.join(" · ")}`;
}

export function proxyScope(all: boolean, groups: string[], ids?: string[]): ProxyScope {
  return { ...(all ? { all: true } : { groups: [...new Set(groups)] }), ...(ids ? { ids: [...new Set(ids)] } : {}) };
}

export function proxyResultPage<T>(rows: T[], requestedPage: number) {
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const page = Math.min(Math.max(0, requestedPage), pages - 1);
  return { items: rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE), page, pages, total: rows.length };
}

export function proxyRequest(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  return fetch(`/ui/api/proxies/${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
}

export async function readProxyProgress(
  response: Response, onEvent: (event: ProxyProgressEvent) => void, t: (key: string) => string, signal?: AbortSignal,
): Promise<void> {
  if (!response.ok || !response.body || !response.headers.get("content-type")?.includes("application/x-ndjson")) {
    throw new ProxyToolsError(t("The proxy operation could not start. Check your connection and server version."));
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  let done = false;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener("abort", abort, { once: true });
  const accept = (line: string) => {
    if (!line.trim()) return;
    let event: ProxyProgressEvent;
    try { event = JSON.parse(line); } catch { throw new ProxyToolsError(t("The proxy operation returned incomplete data.")); }
    if (!event || typeof event !== "object" || done) throw new ProxyToolsError(t("The proxy operation returned invalid data."));
    switch (event.type) {
      case "progress":
        if (!["loading", "checking", "applying"].includes(event.phase) || !Number.isFinite(event.completed) || !Number.isFinite(event.total)) throw new ProxyToolsError(t("Invalid proxy progress."));
        break;
      case "summary":
        if (![event.selectedProfiles, event.uniqueProxies, event.duplicatesSkipped].every(Number.isFinite)) throw new ProxyToolsError(t("Invalid proxy summary."));
        break;
      case "check":
        if (!event.row || !(CHECK_STATUSES as readonly string[]).includes(event.row.status) || !Array.isArray(event.row.profiles)) throw new ProxyToolsError(t("Invalid proxy check result."));
        break;
      case "replacement":
        if (!event.row || !Number.isInteger(event.row.index) || !["ready", "updated", "unchanged", "missing", "skipped", "failed"].includes(event.row.status)) throw new ProxyToolsError(t("Invalid proxy replacement result."));
        break;
      case "done": done = true; break;
      case "error": throw new ProxyToolsError(t("The proxy operation failed. Completed results remain available."));
      default: throw new ProxyToolsError(t("The proxy operation returned invalid data."));
    }
    onEvent(event);
  };
  try {
    while (true) {
      if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
      const chunk = await reader.read();
      if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
      if (chunk.done) break;
      pending += decoder.decode(chunk.value, { stream: true });
      let end: number;
      while ((end = pending.indexOf("\n")) !== -1) {
        accept(pending.slice(0, end));
        pending = pending.slice(end + 1);
      }
    }
    pending += decoder.decode();
    if (pending.trim()) accept(pending);
    if (!done) throw new ProxyToolsError(t("The proxy operation was interrupted. Some rows were not completed."));
  } finally {
    signal?.removeEventListener("abort", abort);
    if (!done) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

/** Proxies with a problem among these profiles. A proxy that failed its last check counts once, however many
 *  profiles share it; a proxy the app could not read counts for each profile, as it does in the proxy list. */
export function proxyProblemCount(profiles: ReadonlyArray<{ id: string; proxyError?: string }>, health: ProxyHealth["profiles"]): number {
  const failed = new Set<string>();
  let unreadable = 0;
  for (const profile of profiles) {
    if (profile.proxyError) unreadable += 1;
    else if (health[profile.id]) failed.add(health[profile.id]!.proxy);
  }
  return failed.size + unreadable;
}

/** How often the app checks the proxies by itself, in hours. 0 is off. */
export const AUTO_CHECK_KEY = "aliasmode.proxies.autoCheckHours";
export const AUTO_CHECK_CHOICES: readonly number[] = [0, 1, 6, 24];
export const AUTO_CHECK_DEFAULT = 6;
const AUTO_CHECK_START_MS = 8000;
const AUTO_CHECK_TURN_MS = 10 * 60_000;

export function autoCheckHours(raw: string | null): number {
  const hours = raw === null || raw === "" ? AUTO_CHECK_DEFAULT : Number(raw);
  return AUTO_CHECK_CHOICES.includes(hours) ? hours : AUTO_CHECK_DEFAULT;
}

/** A background check is due when it is on and the chosen time has passed since the last one. */
export function autoCheckDue(hours: number, lastRun: number, now: number): boolean {
  return hours > 0 && now - lastRun >= hours * 3_600_000;
}

/**
 * Checks the proxies in the background: soon after the start, then each time the
 * chosen number of hours has passed. The server leaves a proxy alone when its
 * last result is newer than that, so a restart does not check everything again.
 */
export function useProxyAutoCheck(ready: boolean, account: string, onDone: () => void): void {
  const done = useRef(onDone);
  done.current = onDone;
  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    let last = 0, running = false;
    const turn = async () => {
      const hours = autoCheckHours(readPref(AUTO_CHECK_KEY));
      if (running || !autoCheckDue(hours, last, Date.now())) return;
      running = true;
      try {
        await readProxyProgress(await proxyRequest("check", { scope: proxyScope(true, []), pool: true, olderThanMs: hours * 3_600_000 }, controller.signal), () => {}, (key) => key, controller.signal);
        last = Date.now();
        done.current();
      } catch { /* the next turn tries again */ }
      finally { running = false; }
    };
    const first = window.setTimeout(() => void turn(), AUTO_CHECK_START_MS);
    const timer = window.setInterval(() => void turn(), AUTO_CHECK_TURN_MS);
    return () => { controller.abort(); window.clearTimeout(first); window.clearInterval(timer); };
  }, [ready, account]);
}

export type { ProxyCheckView };
