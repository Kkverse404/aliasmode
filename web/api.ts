/** Typed client for the local dashboard's /ui/api/* endpoints. */

import type {
  ScriptLanguage,
  ScriptRecord,
  ScriptRun,
  ScriptSummary,
} from "../scripts.ts";
import type { PythonRuntimeStatus } from "../python-runtime.ts";
import type { RuntimeDownload } from "../runtime-download.ts";
import type { FolderInfo } from "../folders.ts";
import type { ThemeChoice } from "./theme.ts";

export type { RuntimeDownload } from "../runtime-download.ts";

export interface UiProfile {
  id: string;
  name: string;
  /** Browser family. Legacy profiles without a value are Chromium. */
  engine: "chromium" | "firefox";
  /** "aliasmode" is the opt-in Chromium 155 beta; absent is CloakBrowser. */
  chromiumRuntime?: "aliasmode";
  group: string;
  /** Canonical account platform domain, or "" (none). */
  platform: string;
  /** Free-form custom tags. */
  tags: string[];
  proxy: string | null;
  proxyError?: string;
  timezone: string;
  cookieCount: number;
  seeded: boolean;
  screen: string;
  mobilePersona?: boolean;
  has2fa: boolean;
  /** Store serial (SQLite rowid). */
  serial?: number | null;
  /** Creation time, ms. 0 or absent when unknown. */
  createdAt?: number;
  /** Most recent launch, ms. 0 or absent when never opened here. */
  lastOpenAt?: number;
  /** Operator-chosen "custom NO."; "" when the serial is used instead. */
  customNo?: string;
  running: boolean;
  /** The open browser runs with an older proxy or fingerprint than the saved one. */
  restartPending?: boolean;
  /** Cookies added while closed; the next start sets them. */
  pendingCookieCount?: number;
  debugPort?: number;
  startedAt?: number;
  /**
   * Whether the last launch's measured fingerprint still matches the one an
   * import claimed. Null when nothing was imported to check against.
   */
  fpVerdict?: FingerprintVerdict | null;
  /** ISO-8601 instant of the last measurement; "" if never launched. */
  fpCapturedAt?: string;
}

export interface FingerprintDifference {
  field: string;
  expected: string;
  observed: string;
}

export interface FingerprintVerdict {
  verdict: "match" | "mismatch";
  differences: FingerprintDifference[];
}

export interface UiRoster {
  profiles: UiProfile[];
  groups: string[];
  folders?: FolderInfo[];
}

export interface DiagnoseReport {
  generatedAt: number;
  analysis: { verdicts: string[] };
}

export interface HealthResult { ok: boolean; version: string; root: string; logDir?: string; }

export interface AppModeConfig {
  version: 1;
  mode: "local";
  localAnalytics: boolean;
  /** Set when this host runs every Chromium profile on one runtime, so there is no version to choose. */
  chromiumRuntime?: "aliasmode";
  /** Set when this computer can run Chromium 155: the New profile dialog then starts on it. */
  defaultChromiumRuntime?: "aliasmode";
  /** The engine of new profiles on this computer: Chromium on Windows, Firefox on macOS and Linux. */
  defaultEngine?: "chromium" | "firefox";
}

export async function fetchAppMode(): Promise<AppModeConfig> {
  const path = "/ui/api/app-mode";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  return {
    version: 1,
    mode: "local",
    localAnalytics: false,
    ...(body.chromiumRuntime === "aliasmode" ? { chromiumRuntime: "aliasmode" as const } : {}),
    ...(body.defaultChromiumRuntime === "aliasmode" ? { defaultChromiumRuntime: "aliasmode" as const } : {}),
    ...(body.defaultEngine === "chromium" || body.defaultEngine === "firefox" ? { defaultEngine: body.defaultEngine } : {}),
  };
}

export async function fetchShellLanguage(): Promise<string | null> {
  const path = "/ui/api/shell-language";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  return typeof body.language === "string" && body.language.length > 0 ? body.language : null;
}

export async function saveShellLanguage(language: string): Promise<void> {
  const path = "/ui/api/shell-language";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ language }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save language preference");
}

export async function fetchShellTheme(): Promise<ThemeChoice | null> {
  const path = "/ui/api/shell-theme";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  return body.theme === "system" || body.theme === "light" || body.theme === "dark" ? body.theme : null;
}

export async function saveShellTheme(theme: ThemeChoice): Promise<void> {
  const path = "/ui/api/shell-theme";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ theme }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save theme preference");
}

/** Browser runtimes downloading now, with the bytes received so far. */
export async function fetchRuntimeDownloads(): Promise<RuntimeDownload[]> {
  const path = "/ui/api/runtime-downloads";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || !Array.isArray(body.downloads)) throw new Error("Browser downloads returned invalid data");
  return body.downloads as RuntimeDownload[];
}

export async function fetchLogs(): Promise<{ file: string; content: string }> {
  const path = "/ui/api/logs";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (body.ok !== true) throw new Error(body.error || "logs are unavailable");
  return { file: String(body.file), content: String(body.content ?? "") };
}

export async function fetchHealth(): Promise<HealthResult> {
  const path = "/ui/api/health";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (body.ok !== true) throw new Error(body.error || "AliasMode health check failed");
  return { ok: true, version: String(body.version ?? "unknown"), root: String(body.root ?? ""), ...(typeof body.logDir === "string" ? { logDir: body.logDir } : {}) };
}

export interface DiskSpace { freeBytes: number | null; low: boolean }

export async function fetchDiskSpace(): Promise<DiskSpace> {
  const path = "/ui/api/disk-space";
  const body = await apiJson(await fetch(path), path);
  return { freeBytes: typeof body.freeBytes === "number" ? body.freeBytes : null, low: body.low === true };
}

async function apiJson(response: Response, path: string): Promise<any> {
  const text = await response.text();
  try {
    return text.trim() ? JSON.parse(text) : {};
  } catch {
    const contentType = response.headers.get("content-type") || "unknown content type";
    const guidance = response.status >= 500
      ? "The local server failed before it could return JSON; check aliasmode.log, restart AliasMode, then reload this page."
      : "The dashboard and local server may be on different versions; stop AliasMode, update it, restart it, then reload this page.";
    throw new Error(
      `AliasMode API ${path} returned non-JSON (${response.status}, ${contentType}). ` +
      guidance,
    );
  }
}

async function post(path: string): Promise<any> {
  const r = await fetch(path, { method: "POST" });
  return apiJson(r, path);
}

export async function fetchProfiles(): Promise<UiRoster> {
  const path = "/ui/api/profiles";
  const r = await fetch(path);
  const body = await apiJson(r, path);
  if (!Array.isArray(body.profiles)) throw new Error(body.error || "AliasMode API returned no profile roster");
  return {
    profiles: body.profiles.map((profile: UiProfile) => {
      const engine = profile.engine === "firefox" ? "firefox" : "chromium";
      if (engine === "firefox") {
        const { debugPort: _debugPort, ...firefoxProfile } = profile;
        return { ...firefoxProfile, engine };
      }
      return { ...profile, engine };
    }),
    groups: Array.isArray(body.groups) ? body.groups.filter((name: unknown) => typeof name === "string") : [],
    ...(Array.isArray(body.folders) ? { folders: body.folders } : {}),
  };
}

export function serialLoader(run: () => Promise<void>): { load: () => Promise<void>; poll: () => void } {
  let active: { running: Promise<void>; next: Promise<void> | null } | null = null;
  const load = (): Promise<void> => {
    if (active) return active.next ??= active.running.then(load, load);
    const running = run().finally(() => { active = null; });
    active = { running, next: null };
    return running;
  };
  return { load, poll: () => { if (!active) void load().catch(() => {}); } };
}

export interface ProfileCookieInput {
  name: string;
  value: string;
  domain: string;
  path: string;
}

export async function addProfileCookies(
  ids: string[],
  input: ProfileCookieInput | { text: string },
): Promise<{ ok: boolean; count?: number; live?: number; nextStart?: number; error?: string; errors?: Array<{ id: string; error: string }> }> {
  const path = "/ui/api/profiles/cookies";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids, ...input }),
  });
  return apiJson(response, path);
}

export async function fetchPendingCookies(id: string): Promise<{ ok: boolean; cookies?: Array<{ domain: string; name: string }>; error?: string }> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/pending-cookies`;
  return apiJson(await fetch(path), path);
}

export async function clearPendingCookies(id: string): Promise<{ ok: boolean; removed?: number; error?: string }> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/pending-cookies/clear`;
  return apiJson(await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }), path);
}

export const openProfile = (id: string) => post(`/ui/api/profiles/${encodeURIComponent(id)}/open`);
export const closeProfile = (id: string) => post(`/ui/api/profiles/${encodeURIComponent(id)}/close`);
export async function restartProfile(id: string): Promise<any> {
  const closed = await closeProfile(id);
  if (closed?.ok === false) return closed;
  const opened = await openProfile(id);
  return opened?.ok === false || opened?.warning ? opened : closed;
}
export const raiseProfile = (id: string) => post(`/ui/api/profiles/${encodeURIComponent(id)}/raise`);
export async function checkFingerprint(id: string, page: string): Promise<any> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/check-fingerprint`;
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ page }) });
  return apiJson(response, path);
}
export const importInbox = () => post("/ui/api/import");

// ---- Extensions registry ----------------------------------------------------
export interface Extension { id: string; name: string; engine: "chromium" | "firefox"; }
export const extensionEngine = (id: string): Extension["engine"] => /@|^\{.*\}$/.test(id) ? "firefox" : "chromium";
export async function fetchExtensions(): Promise<Extension[]> {
  const path = "/ui/api/extensions";
  const r = await fetch(path);
  const b = await apiJson(r, path);
  return b.ok ? b.extensions : [];
}
export async function installWebStoreExtension(source: string): Promise<any> {
  const path = "/ui/api/extensions/web-store";
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source }),
  });
  return apiJson(r, path);
}
export async function uploadExtensions(files: FileList | File[]): Promise<any> {
  const form = new FormData();
  for (const f of Array.from(files)) form.append("files", f);
  const path = "/ui/api/extensions/upload";
  const r = await fetch(path, { method: "POST", body: form });
  return apiJson(r, path);
}
export async function removeExtension(id: string): Promise<any> {
  const r = await fetch("/ui/api/extensions/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id }),
  });
  return apiJson(r, "/ui/api/extensions/delete");
}

export async function assignExtensionBulk(ids: string[], extensionId: string, op: "add" | "remove"): Promise<any> {
  const r = await fetch("/ui/api/profiles/extensions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids, extensionId, op }),
  });
  return apiJson(r, "/ui/api/profiles/extensions");
}

export interface GroupExtensionDefaults {
  name: string;
  extensions: string[];
  permission: "view" | "edit";
}

export async function fetchGroupExtensionDefaults(): Promise<GroupExtensionDefaults[]> {
  const path = "/ui/api/groups/extensions";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true || !Array.isArray(body.groups)) {
    throw new Error(body.error || "group extension defaults are unavailable");
  }
  return body.groups;
}

export async function setGroupExtensionDefaults(group: string, extensions: string[]): Promise<any> {
  const path = "/ui/api/groups/extensions";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ group, extensions }),
  });
  return apiJson(response, path);
}

export async function uploadExports(
  files: FileList | File[],
  assign?: { group?: string; platform?: string },
): Promise<any> {
  const form = new FormData();
  for (const f of Array.from(files)) form.append("files", f);
  if (assign?.group) form.append("group", assign.group);
  if (assign?.platform) form.append("platform", assign.platform);
  const path = "/ui/api/import/upload";
  const r = await fetch(path, { method: "POST", body: form });
  return apiJson(r, path);
}

export async function moveProfiles(ids: string[], group: string): Promise<any> {
  const r = await fetch("/ui/api/profiles/move", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids, group }),
  });
  return apiJson(r, "/ui/api/profiles/move");
}

export async function deleteProfiles(ids: string[]): Promise<any> {
  const r = await fetch("/ui/api/profiles/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids }),
  });
  return apiJson(r, "/ui/api/profiles/delete");
}

export interface ProxyCheckInput {
  type?: string;
  host?: string;
  port?: string;
  user?: string;
  pass?: string;
  uri?: string;
  label?: string;
  mode?: "local-clash";
  preProxy?: ProxyCheckInput | null;
}

export type IpRiskLevel = "low" | "medium" | "high";
export type IpNetworkType = "residential" | "mobile" | "datacenter" | "vpn" | "proxy" | "tor" | "unknown";

export type ProxyCheckStatus = "working" | "unstable" | "failed" | "unavailable";
export type ProxyCheckReason =
  | "authentication_failed"
  | "timeout"
  | "dns_failed"
  | "unreachable"
  | "connection_failed"
  | "intermittent"
  | "proxy_bypassed"
  | "check_unavailable";

export interface ProxyCheckResult {
  status: ProxyCheckStatus;
  attempts: number;
  successes: number;
  reason?: ProxyCheckReason;
  ip?: string;
  country?: string;
  region?: string;
  city?: string;
  isp?: string;
  asn?: string;
  ipType?: IpNetworkType;
  riskScore?: number;
  riskLevel?: IpRiskLevel;
  riskFlags?: string[];
  latencyMs?: number;
  rotating?: boolean;
}

const PROXY_CHECK_STATUSES = new Set<ProxyCheckStatus>(["working", "unstable", "failed", "unavailable"]);
const PROXY_CHECK_REASONS = new Set<ProxyCheckReason>([
  "authentication_failed",
  "timeout",
  "dns_failed",
  "unreachable",
  "connection_failed",
  "intermittent",
  "proxy_bypassed",
  "check_unavailable",
]);
const IP_RISK_LEVELS = new Set<IpRiskLevel>(["low", "medium", "high"]);
const IP_NETWORK_TYPES = new Set<IpNetworkType>(["residential", "mobile", "datacenter", "vpn", "proxy", "tor", "unknown"]);

function proxyCheckResult(body: any): ProxyCheckResult {
  if (
    !PROXY_CHECK_STATUSES.has(body?.status)
    || !Number.isInteger(body?.attempts)
    || body.attempts < 1
    || !Number.isInteger(body?.successes)
    || body.successes < 0
    || body.successes > body.attempts
    || (body.reason !== undefined && !PROXY_CHECK_REASONS.has(body.reason))
    || ["ip", "country", "region", "city", "isp", "asn"].some((field) => body[field] !== undefined && typeof body[field] !== "string")
    || (body.ipType !== undefined && !IP_NETWORK_TYPES.has(body.ipType))
    || (body.riskLevel !== undefined && !IP_RISK_LEVELS.has(body.riskLevel))
    || (body.riskScore !== undefined && (typeof body.riskScore !== "number" || !Number.isFinite(body.riskScore)))
    || (body.riskFlags !== undefined && (!Array.isArray(body.riskFlags) || body.riskFlags.some((f: unknown) => typeof f !== "string")))
    || (body.latencyMs !== undefined && (typeof body.latencyMs !== "number" || !Number.isFinite(body.latencyMs)))
    || (body.rotating !== undefined && typeof body.rotating !== "boolean")
  ) {
    throw new Error("Proxy check returned invalid data");
  }
  return {
    status: body.status,
    attempts: body.attempts,
    successes: body.successes,
    ...(body.reason ? { reason: body.reason } : {}),
    ...(body.ip ? { ip: body.ip } : {}),
    ...(body.country ? { country: body.country } : {}),
    ...(body.region ? { region: body.region } : {}),
    ...(body.city ? { city: body.city } : {}),
    ...(body.isp ? { isp: body.isp } : {}),
    ...(body.asn ? { asn: body.asn } : {}),
    ...(body.ipType ? { ipType: body.ipType } : {}),
    ...(typeof body.riskScore === "number" ? { riskScore: body.riskScore } : {}),
    ...(body.riskLevel ? { riskLevel: body.riskLevel } : {}),
    ...(Array.isArray(body.riskFlags) && body.riskFlags.length ? { riskFlags: body.riskFlags } : {}),
    ...(typeof body.latencyMs === "number" ? { latencyMs: body.latencyMs } : {}),
    ...(body.rotating !== undefined ? { rotating: body.rotating } : {}),
  };
}

export class ProxyCheckError extends Error {
  constructor(readonly kind: "invalid" | "unavailable") {
    super("Proxy check failed");
    this.name = "ProxyCheckError";
  }
}

export async function checkProxy(proxy: ProxyCheckInput): Promise<ProxyCheckResult> {
  const path = "/ui/api/proxy/check";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proxy }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) {
    throw new ProxyCheckError(response.status === 400 ? "invalid" : "unavailable");
  }
  return proxyCheckResult(body);
}

export async function checkSavedProfileProxy(
  id: string,
  overrides: Record<string, unknown> = {},
): Promise<ProxyCheckResult> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/check-proxy`;
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(overrides),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) {
    throw new ProxyCheckError(response.status === 400 ? "invalid" : "unavailable");
  }
  return proxyCheckResult(body);
}

export interface NewProfileInput {
  name?: string;
  engine?: "chromium" | "firefox";
  chromiumRuntime?: "aliasmode" | "cloakbrowser";
  group?: string;
  platform?: string;
  proxy?: ProxyCheckInput | null;
  screen?: string;
  platformOs?: string;
  customNo?: string;
  username?: string;
  password?: string;
  email?: string;
  emailPassword?: string;
  twofa?: string;
}

export async function createProfile(input: NewProfileInput): Promise<any> {
  const r = await fetch("/ui/api/profiles", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  return apiJson(r, "/ui/api/profiles");
}

export async function fetchDiagnose(): Promise<DiagnoseReport | null> {
  const path = "/ui/api/diagnose/latest";
  const r = await fetch(path);
  return (await apiJson(r, path)).report;
}

// ---- Edit one profile (full detail, incl. secrets — loopback-only) ----------
export interface EditProfile {
  id: string;
  name: string;
  engine: "chromium" | "firefox";
  chromiumRuntime?: "aliasmode";
  hardware?: { gpu?: string; cores?: number };
  group: string;
  platform: string;
  proxyMode?: "direct" | "local-clash" | "node";
  proxyType: string;
  proxy: string;
  preProxyMode?: "none" | "local-clash" | "node";
  preProxyType?: string;
  preProxy?: string;
  proxyError?: string;
  username: string;
  password: string;
  email: string;
  emailPassword: string;
  twofa: string;
  resolution: string;
  platformOs: string;
  extensions: string[];
  tags: string;
  customNo?: string;
  timezone: string;
  locale?: string;
  timezoneManual?: boolean;
  cores?: string;
  fingerprintSeed?: string;
  cookieCount: number;
  seeded: boolean;
  mobilePersona: boolean;
  desktopConversion?: {
    platform: "windows" | "macos";
    resolution: string;
    screenChanged: boolean;
  };
}

export interface TotpResult { code: string | null; secondsRemaining?: number; period?: number; }
export async function fetchTotp(id: string): Promise<TotpResult> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/totp`;
  const r = await fetch(path);
  const body = await apiJson(r, path);
  if (!body.ok) throw new Error(body.error || "2FA failed");
  return { code: body.code, secondsRemaining: body.secondsRemaining, period: body.period };
}

export async function fetchProfileEdit(id: string): Promise<EditProfile> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}`;
  const r = await fetch(path);
  const body = await apiJson(r, path);
  if (!body.ok) throw new Error(body.error || "load failed");
  return body.profile;
}

export async function updateProfile(id: string, set: Record<string, unknown>): Promise<any> {
  const r = await fetch(`/ui/api/profiles/${encodeURIComponent(id)}/update`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ set }),
  });
  const body = await apiJson(r, `/ui/api/profiles/${encodeURIComponent(id)}/update`);
  return { ...body, status: r.status };
}

export async function refreshProfileTimezone(id: string): Promise<{ timezone: string; locale: string }> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/timezone`;
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true || typeof body.timezone !== "string") {
    throw new Error(body.error || "timezone lookup failed");
  }
  return { timezone: body.timezone, locale: typeof body.locale === "string" ? body.locale : "" };
}

export async function convertMobileProfile(id: string): Promise<any> {
  return post(`/ui/api/profiles/${encodeURIComponent(id)}/convert-mobile`);
}

export type ExportFormat = "csv" | "txt" | "xlsx";
export interface ExportProgress { completed: number; total: number; }

export async function exportProfiles(
  ids: string[], format: ExportFormat, onProgress?: (progress: ExportProgress) => void,
): Promise<void> {
  const path = "/ui/api/profiles/export";
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids, format, stream: true }),
  });
  if (!r.ok) {
    const body = await apiJson(r, path);
    throw new Error(body.error || "export failed");
  }
  let blob: Blob | undefined;
  if (r.headers.get("content-type")?.includes("application/x-ndjson")) {
    const reader = r.body!.getReader();
    const decoder = new TextDecoder();
    let pending = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        pending += decoder.decode(value, { stream: true });
        let end: number;
        while ((end = pending.indexOf("\n")) !== -1) {
          const record = JSON.parse(pending.slice(0, end));
          pending = pending.slice(end + 1);
          if (record.type === "error") throw new Error(record.error);
          if (record.type === "progress") onProgress?.({ completed: record.completed, total: record.total });
          if (record.type === "file") {
            blob = new Blob([Uint8Array.from(atob(record.data), (char) => char.charCodeAt(0))], { type: record.mime });
          }
        }
      }
      if (!blob || pending.trim()) throw new Error("Export interrupted before the file was complete. Please try again.");
    } finally {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  } else {
    blob = await r.blob();
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `aliasmode-export.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function updateFromFile(files: FileList | File[]): Promise<any> {
  const form = new FormData();
  for (const f of Array.from(files)) form.append("files", f);
  const path = "/ui/api/profiles/update-file";
  const r = await fetch(path, { method: "POST", body: form });
  return apiJson(r, path);
}

export async function createGroup(name: string, parentName?: string | null): Promise<any> {
  const r = await fetch("/ui/api/groups/create", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, parentName }),
  });
  return apiJson(r, "/ui/api/groups/create");
}

export async function renameGroup(from: string, to: string): Promise<any> {
  const r = await fetch("/ui/api/groups/rename", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ from, to }),
  });
  return apiJson(r, "/ui/api/groups/rename");
}

export async function moveGroup(name: string, parentName: string | null): Promise<any> {
  const path = "/ui/api/groups/move";
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, parentName }),
  });
  return apiJson(r, path);
}

export async function deleteGroup(name: string): Promise<any> {
  const r = await fetch("/ui/api/groups/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
  return apiJson(r, "/ui/api/groups/delete");
}

// ---- Local scripts ------------------------------------------------------------
export type { ScriptLanguage, ScriptRecord, ScriptRun, ScriptSummary };

type ScriptInvoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

export function scriptsDesktopAvailable(): boolean {
  return typeof window !== "undefined" &&
    typeof (window as any).__TAURI_INTERNALS__?.invoke === "function";
}

async function scriptRequest(path: string, init: RequestInit = {}, feature = "Scripts"): Promise<any> {
  const invoke = (window as any).__TAURI_INTERNALS__?.invoke as ScriptInvoke | undefined;
  if (!invoke) throw new Error(`${feature} require the desktop app.`);
  const capability = await invoke("script_capability");
  if (typeof capability !== "string" || !capability) throw new Error(`${feature} are unavailable in this desktop app.`);
  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${capability}`);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || `${feature} request failed`);
  return body;
}

export interface ScriptLibraryInfo {
  scripts: ScriptSummary[];
}

export async function fetchScriptLibraryInfo(): Promise<ScriptLibraryInfo> {
  const body = await scriptRequest("/ui/api/scripts");
  if (!Array.isArray(body.scripts)) {
    throw new Error("Scripts returned invalid data");
  }
  return {
    scripts: body.scripts as ScriptSummary[],
  };
}

export async function fetchScripts(): Promise<ScriptSummary[]> {
  return (await fetchScriptLibraryInfo()).scripts;
}

export async function fetchScript(id: string): Promise<ScriptRecord> {
  const body = await scriptRequest(`/ui/api/scripts/${encodeURIComponent(id)}`);
  if (!body.script || typeof body.script !== "object") throw new Error("Script returned invalid data");
  return body.script as ScriptRecord;
}

export async function createScript(input: Pick<ScriptRecord, "name" | "description" | "language" | "source">): Promise<ScriptRecord> {
  return (await scriptRequest("/ui/api/scripts", { method: "POST", body: JSON.stringify(input) })).script as ScriptRecord;
}

export async function updateScript(id: string, input: Pick<ScriptRecord, "name" | "description" | "language" | "source" | "revision">): Promise<ScriptRecord> {
  const { name, description, language, source, revision: expectedRevision } = input;
  return (await scriptRequest(`/ui/api/scripts/${encodeURIComponent(id)}`, {
    method: "PATCH", body: JSON.stringify({ name, description, language, source, expectedRevision }),
  })).script as ScriptRecord;
}

export async function deleteScript(id: string, expectedRevision: number): Promise<void> {
  await scriptRequest(`/ui/api/scripts/${encodeURIComponent(id)}`, {
    method: "DELETE", body: JSON.stringify({ expectedRevision }),
  });
}

export async function fetchScriptRun(): Promise<ScriptRun | null> {
  const body = await scriptRequest("/ui/api/scripts/run");
  return body.run === null ? null : body.run as ScriptRun;
}

export async function startScriptRun(input: { scriptId: string; profileIds: string[]; inputs: object; useCredentials: boolean; concurrency?: number }): Promise<ScriptRun> {
  return (await scriptRequest("/ui/api/scripts/run", { method: "POST", body: JSON.stringify(input) })).run as ScriptRun;
}

export async function stopScriptRun(): Promise<ScriptRun> {
  return (await scriptRequest("/ui/api/scripts/stop", { method: "POST", body: "{}" })).run as ScriptRun;
}

function pythonRuntimeStatus(body: any): PythonRuntimeStatus | null {
  if (body.python === null) return null;
  if (!body.python || typeof body.python.state !== "string" || !Number.isFinite(body.python.totalBytes)) {
    throw new Error("Python runtime returned invalid data");
  }
  return body.python as PythonRuntimeStatus;
}

export async function fetchPythonRuntime(): Promise<PythonRuntimeStatus | null> {
  return pythonRuntimeStatus(await scriptRequest("/ui/api/scripts/python-runtime"));
}

export async function downloadPythonRuntime(): Promise<PythonRuntimeStatus | null> {
  return pythonRuntimeStatus(await scriptRequest("/ui/api/scripts/python-runtime", { method: "POST", body: "{}" }));
}

export async function fetchScriptLog(runId: string, offset: number): Promise<{ text: string; nextOffset: number }> {
  const body = await scriptRequest(`/ui/api/scripts/log?runId=${encodeURIComponent(runId)}&offset=${offset}`);
  if (typeof body.text !== "string" || !Number.isFinite(body.nextOffset)) throw new Error("Script log returned invalid data");
  return { text: body.text, nextOffset: body.nextOffset };
}

// ---- Local 3-mode network routing (Direct / Local Clash / Proxy Node) ------------

export interface LocalNetworkSettingsView {
  localClashUrl: string;
  routeNodesViaMihomo: boolean;
}

export interface DetectedLocalProxyView {
  port: number;
  url: string;
  hint: string;
}

export async function fetchLocalNetwork(): Promise<{
  settings: LocalNetworkSettingsView;
  clashTunRules: string;
  clashVergeScript: string;
}> {
  const path = "/ui/api/network";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Network settings unavailable");
  return {
    settings: body.settings as LocalNetworkSettingsView,
    clashTunRules: String(body.clashTunRules ?? ""),
    clashVergeScript: String(body.clashVergeScript ?? ""),
  };
}

export async function saveLocalNetwork(
  patch: Partial<LocalNetworkSettingsView>,
): Promise<{
  settings: LocalNetworkSettingsView;
  clashTunRules: string;
  clashVergeScript: string;
}> {
  const path = "/ui/api/network";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save network settings");
  return {
    settings: body.settings as LocalNetworkSettingsView,
    clashTunRules: String(body.clashTunRules ?? ""),
    clashVergeScript: String(body.clashVergeScript ?? ""),
  };
}

export async function detectLocalClash(): Promise<DetectedLocalProxyView[]> {
  const path = "/ui/api/network/detect-clash";
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Port scan failed");
  return Array.isArray(body.detected) ? body.detected : [];
}
