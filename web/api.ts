/** Typed client for the dashboard's /ui/api/* endpoints. */

import type { EpisodeAgeReview } from "../app-plugins/maitian/review.ts";
import type { ThemeChoice } from "./theme.ts";
import type {
  AccountAnalyticsPayload,
  AccountFollowerAnalytics,
  Cohort72hBand,
  MatrixTodoItem,
} from "../app-plugins/maitian/analytics.ts";
import type { LoginHealthStatus, MaitianScanResult, LegacyImportResultItem } from "../app-plugins/maitian/types.ts";

import type {
  AiUsageResponse,
  CreateSupportRequest,
  CreateSupportResponse,
  Supporter,
  SupportTier,
  UpdateSupportProfileRequest,
  PublishScriptInput,
  PublishedScript,
  PublishedScriptSummary,
  ScriptLanguage,
  ScriptRecord,
  ScriptSummary,
} from "../contracts/cloud-v1.ts";
import type { ScriptRun } from "../scripts.ts";
import type { ScheduleJob, ScheduleState } from "../scheduler.ts";
import type { AgentConversation, AgentConversationSummary, AgentMessage, AgentSettingsView } from "../agent-runner.ts";
import type { PythonRuntimeStatus } from "../python-runtime.ts";
import type { ServicesResult } from "../services-directory.ts";
import type { RuntimeDownload } from "../runtime-download.ts";
import type { FolderInfo } from "../folders.ts";
import {
  CLOUD_DIAGNOSTIC_TYPES,
  type CloudDiagnosticEvent,
} from "../cloud-diagnostics.ts";

export type { CloudDiagnosticEvent } from "../cloud-diagnostics.ts";
export type { RuntimeDownload } from "../runtime-download.ts";

export type HealthStatus = "suspended" | "alive" | "no_data";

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
  /** Store serial (SQLite rowid). Absent in Cloud mode, where the roster is remote. */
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
  /** Local mode: cookies added while closed; the next start sets them. */
  pendingCookieCount?: number;
  debugPort?: number;
  startedAt?: number;
  /** Remote (hub) mode only: who currently has it open elsewhere, if anyone. */
  lockedBy?: string | null;
  permission?: "view" | "edit";
  version?: number;
  hasSession?: boolean;
  /** Cloud mode: a session Cloud refused that is still recoverable from this device. */
  parkedSession?: { savedAt: number; reason: string | null };
  /** Cloud mode: since when Cloud holds an older copy (uploads keep failing, or it closed without its final capture). */
  cloudUnsavedSince?: number;
  healthStatus?: HealthStatus;
  healthObservedAt?: number | null;
  /**
   * Whether the last launch's measured fingerprint still matches the one an
   * import claimed. Null when nothing was imported to check against — that is
   * "unknown", not "verified".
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

export interface HealthSource {
  sourceId: string;
  lastSnapshotAt: number;
  stale: boolean;
}

export interface UiRoster {
  profiles: UiProfile[];
  healthSources: HealthSource[];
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
  mode: "unconfigured" | "local" | "cloud";
  cloudUrl?: string;
  localAnalytics: boolean;
  /** The user hid the Services page from the sidebar. */
  servicesHidden?: boolean;
  /** Built-in optional plugins explicitly installed by the user. */
  installedPlugins?: string[];
  restartRequired?: boolean;
  legacyRemote?: boolean;
  /** Set when this host runs every Chromium profile on one runtime, so there is no version to choose. */
  chromiumRuntime?: "aliasmode";
  /** Set when this computer can run Chromium 155: the New profile dialog then starts on it. */
  defaultChromiumRuntime?: "aliasmode";
  /** The engine of new profiles on this computer: Chromium on Windows, Firefox on macOS and Linux. Absent in legacy Remote mode. */
  defaultEngine?: "chromium" | "firefox";
  /** This computer's operating system, which new profiles match unless the user picks another. Absent in legacy Remote mode. */
  hostOs?: "windows" | "macos" | "linux";
}

export async function fetchAppMode(): Promise<AppModeConfig> {
  const path = "/ui/api/app-mode";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (body.mode !== "unconfigured" && body.mode !== "local" && body.mode !== "cloud") {
    throw new Error(body.error || "AliasMode returned an invalid application mode");
  }
  return body as AppModeConfig;
}

/** Shell UI language (BCP47 tag), persisted server-side: localStorage is
 *  origin-scoped and the desktop shell serves the UI from a random loopback
 *  port each launch. */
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

export async function fetchServices(): Promise<ServicesResult> {
  const path = "/ui/api/services";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!Array.isArray(body.services)) throw new Error(body.error || "The services list could not be loaded");
  return body as ServicesResult;
}

export async function saveServicesHidden(hidden: boolean): Promise<void> {
  const path = "/ui/api/services/visibility";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ hidden }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save the Services setting");
}

export async function selectAppMode(mode: "local" | "cloud"): Promise<any> {
  const path = "/ui/api/app-mode";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save AliasMode mode");
  return body;
}

export async function fetchCloudEvents(): Promise<CloudDiagnosticEvent[]> {
  const path = "/ui/api/cloud-events";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || !Array.isArray(body.events)) {
    throw new Error("Cloud diagnostics are unavailable");
  }
  const knownTypes = new Set<string>(CLOUD_DIAGNOSTIC_TYPES);
  return body.events.map((event: unknown) => {
    if (!event || typeof event !== "object") throw new Error("Cloud diagnostics returned invalid data");
    const keys = Object.keys(event as object).sort();
    const timestamp = (event as any).timestamp;
    const type = (event as any).type;
    if (
      keys.join(",") !== "timestamp,type" ||
      !Number.isFinite(timestamp) ||
      !Number.isFinite(new Date(timestamp).getTime()) ||
      !knownTypes.has(type)
    ) {
      throw new Error("Cloud diagnostics returned invalid data");
    }
    return { timestamp, type } as CloudDiagnosticEvent;
  });
}

/** Browser runtimes downloading now, with the bytes received so far. */
export async function fetchRuntimeDownloads(): Promise<RuntimeDownload[]> {
  const path = "/ui/api/runtime-downloads";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || !Array.isArray(body.downloads)) throw new Error("Browser downloads returned invalid data");
  return body.downloads as RuntimeDownload[];
}

export interface CloudLegalState {
  current: { terms: string; privacy: string; acceptableUse: string };
  accepted: ({ terms: string; privacy: string; acceptableUse: string; acceptedAt: number }) | null;
}

export interface CloudAuthState {
  authenticated: boolean;
  expiresAt?: number;
  user?: { id: string; email?: string };
  workspace?: { id: string; name: string; ownerAccountId: string; role: "owner" | "admin" | "member" };
  legal?: CloudLegalState;
}

export function cloudSessionContextReady(state: CloudAuthState): boolean {
  return state.authenticated && !!state.workspace && !!state.legal;
}

export function cloudWorkspaceReady(state: CloudAuthState | null): boolean {
  const legal = state?.legal;
  return state?.authenticated === true && !!legal?.accepted &&
    legal.accepted.terms === legal.current.terms &&
    legal.accepted.privacy === legal.current.privacy &&
    legal.accepted.acceptableUse === legal.current.acceptableUse;
}

export async function fetchCloudAuth(): Promise<CloudAuthState> {
  const path = "/ui/api/cloud-auth";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Cloud authentication is unavailable");
  return {
    authenticated: body.authenticated === true,
    expiresAt: body.expiresAt,
    user: body.user,
    workspace: body.workspace,
    legal: body.legal,
  };
}

export type CloudRestoreStage = "auth_refresh" | "cloud_status" | "lifecycle_resume";
export type CloudRestoreCategory = "network" | "service" | "authentication";
export type CloudRestoreCode =
  | "network_unavailable"
  | "service_unavailable"
  | "authentication_invalid"
  | "authentication_required"
  | "email_not_verified"
  | "device_revoked"
  | "membership_revoked"
  | "response_invalid";

export class CloudSessionRestoreError extends Error {
  constructor(
    message: string,
    readonly stage: CloudRestoreStage,
    readonly retryable: boolean,
    readonly category: CloudRestoreCategory,
    readonly code: CloudRestoreCode,
  ) {
    super(message);
    this.name = "CloudSessionRestoreError";
  }
}

const CLOUD_RESTORE_STAGES = new Set<CloudRestoreStage>(["auth_refresh", "cloud_status", "lifecycle_resume"]);
const CLOUD_RESTORE_CATEGORIES = new Set<CloudRestoreCategory>(["network", "service", "authentication"]);
const CLOUD_RESTORE_CODES = new Set<CloudRestoreCode>([
  "network_unavailable",
  "service_unavailable",
  "authentication_invalid",
  "authentication_required",
  "email_not_verified",
  "device_revoked",
  "membership_revoked",
  "response_invalid",
]);

async function cloudAuthAction(action: string, input: Record<string, string | boolean>): Promise<any> {
  const path = `/ui/api/cloud-auth/${action}`;
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) {
    if (
      action === "restore"
      && typeof body.error === "string"
      && CLOUD_RESTORE_STAGES.has(body.stage)
      && typeof body.retryable === "boolean"
      && CLOUD_RESTORE_CATEGORIES.has(body.category)
      && CLOUD_RESTORE_CODES.has(body.code)
    ) {
      throw new CloudSessionRestoreError(body.error, body.stage, body.retryable, body.category, body.code);
    }
    throw new CloudAuthError(body.error || "Cloud authentication failed", typeof body.code === "string" ? body.code : undefined);
  }
  return body;
}

/** A failed Cloud auth action; `code` is the Auth error code, such as email_not_confirmed. */
export class CloudAuthError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
    this.name = "CloudAuthError";
  }
}

export const signUpCloud = (email: string, password: string) =>
  cloudAuthAction("signup", { email, password });
export const resendCloudSignUp = (email: string) => cloudAuthAction("resend-signup", { email });
export const verifyCloudSignUp = (email: string, code: string) => cloudAuthAction("verify-signup", { email, code });
export const requestCloudPasswordReset = (email: string) => cloudAuthAction("forgot-password", { email });
export const signInCloud = (email: string, password: string, queueKey?: string) =>
  cloudAuthAction("signin", { email, password, ...(queueKey ? { queueKey } : {}) });
export const restoreCloudSession = (
  refreshToken: string,
  deviceCredential: string,
  queueKey: string,
  resumeLifecycle = false,
) => cloudAuthAction("restore", {
  refreshToken,
  deviceCredential,
  queueKey,
  ...(resumeLifecycle ? { resumeLifecycle: true } : {}),
});
export const forgetCloudSession = () => cloudAuthAction("forget", {});
export const signOutCloud = () => cloudAuthAction("signout", {});
export const acceptCloudLegal = () => cloudAuthAction("accept-legal", {});
export const acceptCloudInvitation = (code: string) => cloudAuthAction("accept-invitation", { code });

export type CloudConnectorState = "active" | "revoked" | "missing" | "disabled";

export interface CloudConnectorResult {
  ok: true;
  state: CloudConnectorState;
  connectorId?: string;
  deviceId?: string;
  url?: string;
  token?: string;
}

async function cloudConnectorAction(
  action: "create" | "status" | "revoke",
  connectorId?: string,
): Promise<CloudConnectorResult> {
  const path = "/ui/api/cloud-connector";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...(connectorId ? { connectorId } : {}) }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Remote MCP settings are unavailable");
  return body as CloudConnectorResult;
}

export const createCloudConnector = () => cloudConnectorAction("create");
export const fetchCloudConnector = (connectorId: string) => cloudConnectorAction("status", connectorId);
export const revokeCloudConnector = (connectorId: string) => cloudConnectorAction("revoke", connectorId);

export interface CloudTeamState {
  folders: Array<FolderInfo & {
    archivedAt: number | null;
    permission: "view" | "edit";
    extensionDefaults: string[];
  }>;
  members: Array<{
    accountId: string; email: string; role: "owner" | "admin" | "member"; joinedAt: number;
    grants: Array<{ folderName: string; accountId: string; permission: "view" | "edit" }>;
    profileGrants?: Array<{ profileId: string; accountId: string; permission: "view" | "edit" }>;
  }>;
  invitations: Array<{
    id: string; email: string; role: "admin" | "member"; expiresAt: number;
    acceptedAt: number | null; revokedAt: number | null; createdAt: number;
    grants?: Array<{ folderName: string; permission: "view" | "edit" }>;
  }>;
}

export async function fetchCloudTeam(): Promise<CloudTeamState> {
  const path = "/ui/api/cloud-workspace";
  const response = await fetch(path);
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Cloud team is unavailable");
  return { folders: body.folders, members: body.members, invitations: body.invitations };
}

export async function cloudWorkspaceAction(action: string, input: Record<string, unknown>): Promise<any> {
  const path = "/ui/api/cloud-workspace";
  const response = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...input }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Cloud workspace action failed");
  return body;
}

/** `available: false`: this AliasMode Cloud has no support yet. */
export type SupportStatus =
  | { available: false }
  | { available: true; tiers: SupportTier[]; supporter: Supporter | null; canMonthly: boolean };

/** A failed support request: the Cloud error code (for example `insufficient_balance`) and the HTTP status. */
export class SupportRequestError extends Error {
  constructor(message: string, readonly code: string | undefined, readonly status: number) { super(message); }
}

async function supportRequest(path: string, init?: RequestInit): Promise<any> {
  let response: Response;
  try {
    response = await fetch(path, init ?? { cache: "no-store" });
  } catch {
    throw new SupportRequestError("AliasMode Cloud could not be reached", "network", 0);
  }
  let body: any = null;
  try { body = await response.json(); } catch {}
  if (!response.ok || body?.ok !== true) throw new SupportRequestError(body?.error || "Support request failed", body?.code, response.status);
  return body;
}

export async function fetchSupport(): Promise<SupportStatus> {
  const body = await supportRequest("/ui/api/cloud-support");
  if (body.available !== true || !Array.isArray(body.tiers)) return { available: false };
  return { available: true, tiers: body.tiers, supporter: body.supporter ?? null, canMonthly: body.canMonthly === true };
}

export async function createSupport(request: CreateSupportRequest): Promise<CreateSupportResponse> {
  return supportRequest("/ui/api/cloud-support", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request),
  });
}

export async function updateSupportProfile(fields: UpdateSupportProfileRequest): Promise<Supporter> {
  const body = await supportRequest("/ui/api/cloud-support/profile", {
    method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(fields),
  });
  return body.supporter;
}

/** Cancels monthly support; the perks stay until they lapse. */
export async function cancelSupportMonthly(): Promise<Supporter> {
  const body = await supportRequest("/ui/api/cloud-support/monthly", {
    method: "DELETE", headers: { "Content-Type": "application/json" }, body: "{}",
  });
  return body.supporter;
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

/** Never leak an HTML fallback into a raw JSON.parse SyntaxError. A dashboard
 * bundle and its local server can briefly differ after an update/restart. */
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
    healthSources: Array.isArray(body.healthSources) ? body.healthSources : [],
    groups: Array.isArray(body.groups) ? body.groups.filter((name: unknown) => typeof name === "string") : [],
    ...(Array.isArray(body.folders) ? { folders: body.folders } : {}),
  };
}

/** Runs `run` one call at a time. `load` resolves after a run that started
 *  after the call (callers waiting meanwhile share one follow-up run), so an
 *  action still sees its own result; `poll` skips while a run is in flight. */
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

/**
 * Add one cookie, or pasted cookies (`text`: JSON export or cookies.txt), to profiles. Open
 * browsers get them now; closed profiles get them at their next start.
 */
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

/** Local mode: the cookies a closed profile sets at its next start (domain and name only). */
export async function fetchPendingCookies(id: string): Promise<{ ok: boolean; cookies?: Array<{ domain: string; name: string }>; error?: string }> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/pending-cookies`;
  return apiJson(await fetch(path), path);
}

export async function clearPendingCookies(id: string): Promise<{ ok: boolean; removed?: number; error?: string }> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/pending-cookies/clear`;
  return apiJson(await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }), path);
}

export const openProfile = (id: string, force = false) =>
  post(`/ui/api/profiles/${encodeURIComponent(id)}/open${force ? "?force=1" : ""}`);
export const closeProfile = (id: string) => post(`/ui/api/profiles/${encodeURIComponent(id)}/close`);
/** Close and open again, so saved proxy and fingerprint changes apply. */
export async function restartProfile(id: string): Promise<any> {
  const closed = await closeProfile(id);
  if (closed?.ok === false) return closed;
  const opened = await openProfile(id);
  return opened?.ok === false || opened?.warning ? opened : closed;
}
export const raiseProfile = (id: string) => post(`/ui/api/profiles/${encodeURIComponent(id)}/raise`);
/** Delete a profile's cookies, logins and history and give it a new fingerprint. An open profile opens again. */
export async function newProfileIdentity(id: string): Promise<any> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/new-identity`;
  return apiJson(await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }), path);
}
/** Opens the AliasMode fingerprint test (`page`: en, ru or zh-cn) in a new tab of a running profile. */
export async function checkFingerprint(id: string, page: string): Promise<any> {
  const path = `/ui/api/profiles/${encodeURIComponent(id)}/check-fingerprint`;
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ page }) });
  return apiJson(response, path);
}
export const restoreParkedSession = (id: string) =>
  post(`/ui/api/profiles/${encodeURIComponent(id)}/restore-session`);
export const importInbox = () => post("/ui/api/import");

// ---- Extensions registry ----------------------------------------------------
export interface Extension { id: string; name: string; engine: "chromium" | "firefox"; }
/** Firefox add-on IDs are `name@domain` or `{uuid}`; Chrome IDs never contain `@` or braces. */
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

/** Bulk add/remove one extension across the selected profiles. */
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

export interface MihomoKernelStatusView {
  installed: boolean;
  version: string;
  path: string | null;
  source: "env" | "managed" | "path" | null;
  supported: boolean;
  installing: boolean;
  verified?: boolean;
}

export interface ProxySubscriptionView {
  id: string;
  name: string;
  url: string;
  hasUrl?: boolean;
  nodeCount: number;
  affectedProfiles?: number;
  lastUpdatedAt: number;
  lastError: string;
  userInfo?: { upload?: number; download?: number; total?: number; expire?: number };
  createdAt: number;
}

export interface ProxyPoolNodeView {
  id: string;
  name: string;
  subscriptionId: string;
  type: string;
  host: string;
  port: string;
  summary: string;
  hasChain: boolean;
  tags: string[];
  lastStatus: "" | "working" | "unstable" | "failed" | "unavailable";
  lastReason: string;
  lastIp: string;
  lastCountry: string;
  lastCity: string;
  lastIsp: string;
  lastIpType: "" | IpNetworkType;
  lastRiskScore: number | null;
  lastRiskLevel: "" | IpRiskLevel;
  lastRiskFlags: string[];
  lastLatencyMs: number | null;
  lastCheckedAt: number;
  createdAt: number;
}

export interface ProxyPoolState {
  kernel: MihomoKernelStatusView;
  subscriptions: ProxySubscriptionView[];
  nodes: ProxyPoolNodeView[];
}

export async function fetchProxyPool(): Promise<ProxyPoolState> {
  const path = "/ui/api/proxy-pool";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Proxy pool is unavailable");
  return {
    kernel: body.kernel as MihomoKernelStatusView,
    subscriptions: Array.isArray(body.subscriptions) ? body.subscriptions : [],
    nodes: Array.isArray(body.nodes) ? body.nodes : [],
  };
}

export async function installMihomoKernel(): Promise<MihomoKernelStatusView> {
  const path = "/ui/api/proxy-pool/kernel/install";
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Mihomo install failed");
  return body.kernel as MihomoKernelStatusView;
}

export async function addProxySubscription(input: { name?: string; url: string; useLocalClash?: boolean }): Promise<{
  subscription: ProxySubscriptionView;
  imported: number;
  skipped: number;
  format: string;
}> {
  const path = "/ui/api/proxy-pool/subscriptions";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not add subscription");
  return body;
}

export async function refreshProxySubscription(id: string, useLocalClash = false): Promise<{
  subscription: ProxySubscriptionView;
  imported: number;
  preserved?: number;
  skipped: number;
  format: string;
}> {
  const path = `/ui/api/proxy-pool/subscriptions/${encodeURIComponent(id)}/refresh`;
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(useLocalClash ? { useLocalClash: true } : {}),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not refresh subscription");
  return body;
}

export async function deleteProxySubscription(id: string): Promise<void> {
  const path = `/ui/api/proxy-pool/subscriptions/${encodeURIComponent(id)}`;
  const response = await fetch(path, { method: "DELETE", headers: { "Content-Type": "application/json" }, body: "{}" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not delete subscription");
}

export async function revealProxyPoolNode(id: string): Promise<{ value: string; type: string; label?: string; mihomo?: Record<string, unknown> }> {
  const path = `/ui/api/proxy-pool/nodes/${encodeURIComponent(id)}/reveal`;
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true || typeof body.value !== "string") {
    throw new Error(body.error || "Could not reveal proxy node");
  }
  return {
    value: body.value,
    type: typeof body.type === "string" ? body.type : "http",
    ...(typeof body.label === "string" && body.label.trim() ? { label: body.label.trim() } : {}),
    ...(body.mihomo && typeof body.mihomo === "object" ? { mihomo: body.mihomo as Record<string, unknown> } : {}),
  };
}

export async function importProxyPoolNodes(input: string, tags?: string[]): Promise<{
  imported: number;
  duplicates: number;
  skipped: number;
  format: string;
}> {
  const path = "/ui/api/proxy-pool/nodes/import";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input, ...(tags?.length ? { tags } : {}) }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not import nodes");
  return body;
}

export async function deleteProxyPoolNodes(ids: string[]): Promise<number> {
  const path = "/ui/api/proxy-pool/nodes/delete";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ids }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not delete nodes");
  return Number(body.deleted ?? 0);
}

export interface ProxyPoolCheckResultItemView {
  id: string;
  status: ProxyPoolNodeView["lastStatus"];
  reason: string;
  ip: string;
  country: string;
  city: string;
  isp: string;
  ipType: "" | IpNetworkType;
  riskScore: number | null;
  riskLevel: "" | IpRiskLevel;
  riskFlags: string[];
  latencyMs: number | null;
  checkedAt: number;
}

export type ProxyPoolCheckStreamEventView =
  | { type: "progress"; completed: number; total: number }
  | { type: "result"; item: ProxyPoolCheckResultItemView }
  | { type: "done"; completed: number; total: number; cancelled: boolean }
  | { type: "error"; error: string };

export async function checkProxyPoolNodes(
  ids?: string[],
  preProxyNodeId?: string,
  includeRisk = true,
): Promise<ProxyPoolCheckResultItemView[]> {
  const path = "/ui/api/proxy-pool/nodes/check";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...(ids?.length ? { ids } : {}),
      ...(preProxyNodeId ? { preProxyNodeId } : {}),
      includeRisk,
    }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not check nodes");
  return body.results ?? [];
}

/** Stream NDJSON node pool check progress and per-node results with AbortSignal cancellation. */
export async function streamCheckProxyPoolNodes(
  input: { ids?: string[]; preProxyNodeId?: string; includeRisk?: boolean },
  onEvent: (event: ProxyPoolCheckStreamEventView) => void,
  signal?: AbortSignal,
): Promise<void> {
  const path = "/ui/api/proxy-pool/nodes/check";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/x-ndjson" },
    body: JSON.stringify({
      ...(input.ids?.length ? { ids: input.ids } : {}),
      ...(input.preProxyNodeId ? { preProxyNodeId: input.preProxyNodeId } : {}),
      includeRisk: input.includeRisk !== false,
      stream: true,
    }),
    signal,
  });
  if (!response.ok) {
    const body = await apiJson(response, path);
    throw new Error(body.error || "Could not check nodes");
  }
  if (!response.body || !response.headers.get("content-type")?.includes("application/x-ndjson")) {
    const body = await apiJson(response, path);
    if (body.ok !== true) throw new Error(body.error || "Could not check nodes");
    const list: ProxyPoolCheckResultItemView[] = Array.isArray(body.results) ? body.results : [];
    list.forEach((item, idx) => {
      onEvent({ type: "result", item });
      onEvent({ type: "progress", completed: idx + 1, total: list.length });
    });
    onEvent({ type: "done", completed: list.length, total: list.length, cancelled: false });
    return;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  let done = false;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener("abort", abort, { once: true });
  const accept = (line: string) => {
    if (!line.trim()) return;
    const event = JSON.parse(line) as ProxyPoolCheckStreamEventView;
    if (event.type === "error") throw new Error(event.error || "Node check failed");
    if (event.type === "done") done = true;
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
    if (!done) {
      throw new Error("Node check stream ended unexpectedly before completion");
    }
  } finally {
    signal?.removeEventListener("abort", abort);
    if (!done) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function assignProxyPoolNodes(input: {
  scope: { all?: boolean; groups?: string[]; ids?: string[] };
  nodeIds: string[];
  preProxyNodeId?: string;
  profilesPerNode?: number;
  skipFailed?: boolean;
}): Promise<{ assigned: number; skipped: number; failed: number; skippedFailedNodes?: number }> {
  const path = "/ui/api/proxy-pool/assign";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not assign proxy nodes");
  return body;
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
  /** Browser family selected for a new Local profile. */
  engine?: "chromium" | "firefox";
  /** Chromium runtime of a new Chromium profile: Chromium 155 or CloakBrowser. */
  chromiumRuntime?: "aliasmode" | "cloakbrowser";
  group?: string;
  platform?: string;
  proxy?: ProxyCheckInput | null;
  screen?: string;
  /** Fingerprint OS override: "windows" | "macos" | "linux". Omitted → host OS. */
  platformOs?: string;
  /** Operator-chosen serial shown in the roster and the browser window title. */
  customNo?: string;
  /** IANA timezone that stays when the proxy changes. Empty/omitted → the proxy's or this computer's. */
  timezone?: string;
  /** BCP-47 language that stays when the proxy changes. Empty/omitted → automatic. */
  locale?: string;
  /** Processor count, e.g. "8". Empty/omitted → automatic. */
  cores?: string;
  /** Save proxy traffic: no images, no autoplay. */
  blockMedia?: boolean;
  username?: string;
  password?: string;
  email?: string;
  emailPassword?: string;
  twofa?: string;
}

// ---- Fingerprint presets (saved on this computer) ----------------------------
export interface FingerprintPresetSettings {
  screen?: string;
  platformOs?: string;
  timezone?: string;
  locale?: string;
  cores?: string;
  blockMedia?: true;
}

export interface FingerprintPreset {
  name: string;
  settings: FingerprintPresetSettings;
  isDefault: boolean;
}

async function presetRequest(path: string, init?: RequestInit): Promise<FingerprintPreset[]> {
  const r = await fetch(path, init);
  const body = await apiJson(r, path);
  if (!body.ok) throw new Error(body.error || "preset request failed");
  return body.presets as FingerprintPreset[];
}

export const fetchFingerprintPresets = () => presetRequest("/ui/api/fingerprint-presets");

export const saveFingerprintPreset = (preset: FingerprintPreset) => presetRequest("/ui/api/fingerprint-presets", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(preset),
});

export const deleteFingerprintPreset = (name: string) => presetRequest("/ui/api/fingerprint-presets/delete", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ name }),
});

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
  /** Hardware the profile is set to report on every computer. Absent values are chosen by the engine. */
  hardware?: { gpu?: string; cores?: number };
  group: string;
  platform: string;
  proxyMode?: "direct" | "local-clash" | "node";
  proxyType: string;
  /** Full "host:port[:user:pass]" or Mihomo share URI. */
  proxy: string;
  preProxyMode?: "none" | "local-clash" | "node";
  preProxyType?: string;
  /** Optional upstream transit proxy ("host:port[:user:pass]" or Mihomo share URI). */
  preProxy?: string;
  proxyError?: string;
  username: string;
  password: string;
  email: string;
  emailPassword: string;
  twofa: string;
  /** "1920*1080". */
  resolution: string;
  /** Fingerprint OS: "windows" | "macos" | "linux", or "" for automatic. */
  platformOs: string;
  /** Ids of extensions assigned to this profile. */
  extensions: string[];
  /** Comma-separated custom tags. */
  tags: string;
  /** Operator-chosen "custom NO."; "" falls back to the store serial. Local mode only. */
  customNo?: string;
  /** Stored timezone; blank uses the browser default. */
  timezone: string;
  /** Stored language tag, e.g. "en-GB"; blank when unset. */
  locale?: string;
  /** The user typed the timezone; launches keep it. */
  timezoneManual?: boolean;
  /** The user typed the language. */
  localeManual?: boolean;
  blockMedia?: boolean;
  /** Processor count the profile reports, or "" when the engine chooses. */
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
  /** Present only for Cloud profiles and required for optimistic saves. */
  expectedVersion?: number;
  /** Cloud profile open on THIS device: edits apply to the local cached copy
      and sync to Cloud with the running session (no expectedVersion needed). */
  liveEdit?: boolean;
}

// ---- 2FA authenticator: current TOTP code (never the secret) ----------------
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

export async function updateProfile(id: string, set: Record<string, unknown>, expectedVersion?: number): Promise<any> {
  const r = await fetch(`/ui/api/profiles/${encodeURIComponent(id)}/update`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ set, ...(expectedVersion === undefined ? {} : { expectedVersion }) }),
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

// ---- Export selected → download a CSV / .txt / Excel workbook ----------------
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

// ---- File-based bulk update (re-upload an edited export) ---------------------
export async function updateFromFile(files: FileList | File[]): Promise<any> {
  const form = new FormData();
  for (const f of Array.from(files)) form.append("files", f);
  const path = "/ui/api/profiles/update-file";
  const r = await fetch(path, { method: "POST", body: form });
  return apiJson(r, path);
}

// ---- Group create / rename / delete -----------------------------------------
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
export type { ScheduleJob, ScheduleState, ScriptLanguage, ScriptRecord, ScriptRun, ScriptSummary };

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
  canPublish: boolean;
  publicationDefaults?: { authorName: string };
}

export async function fetchScriptLibraryInfo(): Promise<ScriptLibraryInfo> {
  const body = await scriptRequest("/ui/api/scripts");
  if (!Array.isArray(body.scripts)) {
    throw new Error("Scripts returned invalid data");
  }
  if (body.publicationDefaults !== undefined && (
    !body.publicationDefaults || typeof body.publicationDefaults.authorName !== "string"
  )) {
    throw new Error("Scripts returned invalid publication defaults");
  }
  return {
    scripts: body.scripts as ScriptSummary[],
    canPublish: body.canPublish === true,
    ...(body.publicationDefaults ? { publicationDefaults: body.publicationDefaults } : {}),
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

export async function fetchPublishedScripts(input: {
  q?: string;
  language?: ScriptLanguage;
  offset?: number;
} = {}): Promise<{ scripts: PublishedScriptSummary[]; nextOffset: number | null }> {
  const query = new URLSearchParams();
  if (input.q) query.set("q", input.q);
  if (input.language) query.set("language", input.language);
  if (input.offset) query.set("offset", String(input.offset));
  const suffix = query.size ? `?${query}` : "";
  const body = await scriptRequest(`/ui/api/scripts/library${suffix}`);
  if (!Array.isArray(body.scripts) || (body.nextOffset !== null && !Number.isFinite(body.nextOffset))) {
    throw new Error("Public library returned invalid data");
  }
  return { scripts: body.scripts as PublishedScriptSummary[], nextOffset: body.nextOffset };
}

export async function fetchPublishedScript(id: string): Promise<PublishedScript> {
  const body = await scriptRequest(`/ui/api/scripts/library/${encodeURIComponent(id)}`);
  if (!body.script || typeof body.script !== "object" || typeof body.script.source !== "string") {
    throw new Error("Public script returned invalid data");
  }
  return body.script as PublishedScript;
}

export async function importPublishedScript(id: string): Promise<ScriptRecord> {
  const body = await scriptRequest(`/ui/api/scripts/library/${encodeURIComponent(id)}/import`, { method: "POST", body: "{}" });
  if (!body.script || typeof body.script !== "object") throw new Error("Imported script returned invalid data");
  return body.script as ScriptRecord;
}

export async function publishScript(id: string, input: PublishScriptInput): Promise<PublishedScript> {
  const body = await scriptRequest(`/ui/api/scripts/${encodeURIComponent(id)}/publication`, {
    method: "PUT", body: JSON.stringify(input),
  });
  if (!body.script || typeof body.script !== "object") throw new Error("Published script returned invalid data");
  return body.script as PublishedScript;
}

export async function unpublishScript(id: string): Promise<void> {
  await scriptRequest(`/ui/api/scripts/${encodeURIComponent(id)}/publication`, { method: "DELETE", body: "{}" });
}

export async function fetchScriptRun(): Promise<ScriptRun | null> {
  const body = await scriptRequest("/ui/api/scripts/run");
  return body.run === null ? null : body.run as ScriptRun;
}

export async function startScriptRun(input: { scriptId: string; profileIds: string[]; inputs: object; useCredentials: boolean; headless?: boolean; concurrency?: number }): Promise<ScriptRun> {
  return (await scriptRequest("/ui/api/scripts/run", { method: "POST", body: JSON.stringify(input) })).run as ScriptRun;
}

export async function stopScriptRun(): Promise<ScriptRun> {
  return (await scriptRequest("/ui/api/scripts/stop", { method: "POST", body: "{}" })).run as ScriptRun;
}

export type ScheduleJobInput = Pick<ScheduleJob, "name" | "scriptId" | "profileIds" | "inputs" | "useCredentials" | "headless" | "everyHours" | "dailyAt" | "enabled">;

export async function fetchSchedules(): Promise<ScheduleState> {
  const { ok: _ok, ...state } = await scriptRequest("/ui/api/scripts/schedules");
  return state as ScheduleState;
}

export async function saveSchedule(input: ScheduleJobInput, id?: string): Promise<ScheduleJob> {
  return (await scriptRequest(id ? `/ui/api/scripts/schedules/${encodeURIComponent(id)}` : "/ui/api/scripts/schedules", {
    method: id ? "PUT" : "POST", body: JSON.stringify(input),
  })).job as ScheduleJob;
}

export async function deleteSchedule(id: string): Promise<void> {
  await scriptRequest(`/ui/api/scripts/schedules/${encodeURIComponent(id)}`, { method: "DELETE", body: "{}" });
}

/** The script that runs after the profile opens from the dashboard; null clears it. */
export async function setOnOpenScript(profileId: string, scriptId: string | null): Promise<void> {
  const path = `/ui/api/scripts/on-open/${encodeURIComponent(profileId)}`;
  await scriptRequest(path, scriptId ? { method: "PUT", body: JSON.stringify({ scriptId }) } : { method: "DELETE", body: "{}" });
}

function pythonRuntimeStatus(body: any): PythonRuntimeStatus | null {
  if (body.python === null) return null;
  if (!body.python || typeof body.python.state !== "string" || !Number.isFinite(body.python.totalBytes)) {
    throw new Error("Python runtime returned invalid data");
  }
  return body.python as PythonRuntimeStatus;
}

/** The downloaded Python runtime of Python scripts; null when this app does not download one. */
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

// ---- AI agent -------------------------------------------------------------------
export type { AgentConversation, AgentConversationSummary, AgentMessage, AgentSettingsView };

/** The desktop window sends its script capability; the dashboard in a browser (source checkout) needs none. */
async function agentRequest(path: string, init: RequestInit = {}): Promise<any> {
  if (scriptsDesktopAvailable()) return scriptRequest(path, init, "Agent features");
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Agent request failed");
  return body;
}

export async function fetchAgent(): Promise<{ settings: AgentSettingsView; conversations: AgentConversationSummary[] }> {
  const body = await agentRequest("/ui/api/agent");
  return { settings: body.settings, conversations: body.conversations };
}

/** Free allowance and wallet for AliasMode credits; null in Local mode or on an older Cloud. */
export async function fetchAgentUsage(): Promise<AiUsageResponse | null> {
  return (await agentRequest("/ui/api/agent/usage")).usage ?? null;
}

export async function saveAgentSettings(input: { source: "aliasmode" | "own"; baseUrl?: string; model?: string; apiKey?: string }): Promise<AgentSettingsView> {
  return (await agentRequest("/ui/api/agent/settings", { method: "POST", body: JSON.stringify(input) })).settings;
}

export async function startAgentConversation(prompt: string): Promise<AgentConversation> {
  return (await agentRequest("/ui/api/agent/conversations", { method: "POST", body: JSON.stringify({ prompt }) })).conversation;
}

export async function fetchAgentConversation(id: string): Promise<AgentConversation> {
  return (await agentRequest(`/ui/api/agent/conversations/${encodeURIComponent(id)}`)).conversation;
}

export async function sendAgentMessage(id: string, prompt: string): Promise<AgentConversation> {
  return (await agentRequest(`/ui/api/agent/conversations/${encodeURIComponent(id)}/messages`, { method: "POST", body: JSON.stringify({ prompt }) })).conversation;
}

export async function resumeAgentConversation(id: string): Promise<AgentConversation> {
  return (await agentRequest(`/ui/api/agent/conversations/${encodeURIComponent(id)}/resume`, { method: "POST", body: "{}" })).conversation;
}

export async function stopAgentConversation(id: string): Promise<AgentConversation> {
  return (await agentRequest(`/ui/api/agent/conversations/${encodeURIComponent(id)}/stop`, { method: "POST", body: "{}" })).conversation;
}

export async function deleteAgentConversation(id: string): Promise<void> {
  await agentRequest(`/ui/api/agent/conversations/${encodeURIComponent(id)}`, { method: "DELETE", body: "{}" });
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

// ---- Self-hosted encrypted WebDAV sync ------------------------------------------

export interface WebDavSyncPublicConfigView {
  enabled: boolean;
  configured: boolean;
  url: string;
  username: string;
  hasPassword: boolean;
  hasPassphrase: boolean;
  deviceName: string;
  lastSyncAt: number;
  lastSyncMessage: string;
}

export interface WebDavSyncConfigPatchInput {
  enabled?: boolean;
  url?: string;
  username?: string;
  password?: string;
  passphrase?: string;
  deviceName?: string;
  clearCredentials?: boolean;
}

export type SyncItemActionView =
  | "push_create"
  | "push_update"
  | "push_delete"
  | "pull_create"
  | "pull_update"
  | "pull_delete"
  | "conflict"
  | "unchanged";

export interface SyncProfileDiffItemView {
  id: string;
  name: string;
  group: string;
  action: SyncItemActionView;
  localExists: boolean;
  remoteExists: boolean;
  remoteDeleted?: boolean;
  localOpen?: boolean;
  remoteName?: string;
  remoteUpdatedAt?: number;
  remoteDevice?: string;
}

export interface SyncProxyPoolDiffView {
  action: "push" | "pull" | "conflict" | "unchanged";
  localSubscriptions: number;
  localNodes: number;
  remoteSubscriptions: number;
  remoteNodes: number;
  remoteUpdatedAt?: number;
  remoteDevice?: string;
}

export interface WebDavSyncPreviewView {
  ok: true;
  remoteInitialized: boolean;
  remoteUpdatedAt: number;
  remoteUpdatedBy: string;
  profiles: SyncProfileDiffItemView[];
  proxyPool: SyncProxyPoolDiffView;
  summary: { push: number; pull: number; conflicts: number; unchanged: number };
}

export type SyncConflictChoiceView = "local" | "remote" | "skip";
export type WebDavSyncModeView = "merge" | "push" | "pull";

export interface WebDavSyncRunResultView {
  ok: true;
  mode: WebDavSyncModeView;
  pushed: number;
  pulled: number;
  deletedLocal: number;
  deletedRemote: number;
  proxyPoolAction: "pushed" | "pulled" | "unchanged" | "skipped";
  skippedOpen: string[];
  unresolvedConflicts: string[];
  syncedAt: number;
  message: string;
  config: WebDavSyncPublicConfigView;
}

export async function fetchWebDavSync(): Promise<{ config: WebDavSyncPublicConfigView; deployGuide: string }> {
  const path = "/ui/api/webdav";
  const response = await fetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "WebDAV config unavailable");
  return {
    config: body.config as WebDavSyncPublicConfigView,
    deployGuide: String(body.deployGuide ?? ""),
  };
}

export async function saveWebDavSync(
  patch: WebDavSyncConfigPatchInput,
): Promise<{ config: WebDavSyncPublicConfigView; deployGuide: string }> {
  const path = "/ui/api/webdav";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Could not save WebDAV settings");
  return {
    config: body.config as WebDavSyncPublicConfigView,
    deployGuide: String(body.deployGuide ?? ""),
  };
}

export async function testWebDavSync(
  patch: WebDavSyncConfigPatchInput,
): Promise<{ ok: true; remoteInitialized: boolean; profileCount: number; remoteUpdatedAt: number; remoteUpdatedBy: string }> {
  const path = "/ui/api/webdav/test";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "WebDAV connection test failed");
  return body;
}

export async function previewWebDavSyncApi(captureLive = true): Promise<WebDavSyncPreviewView> {
  const path = "/ui/api/webdav/preview";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ captureLive }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "WebDAV diff preview failed");
  return body;
}

export async function runWebDavSyncApi(input: {
  mode: WebDavSyncModeView;
  resolutions?: Record<string, SyncConflictChoiceView>;
  proxyPoolResolution?: SyncConflictChoiceView;
}): Promise<WebDavSyncRunResultView> {
  const path = "/ui/api/webdav/sync";
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "WebDAV sync failed");
  return body;
}

// ---- Built-in Plugins & Maitian Multi-Account Operations Center -------------

export interface BuiltInPluginItemView {
  id: string;
  routeSlug: string;
  name: string;
  version: string;
  navLabel: string;
  description: string;
  highlights: string[];
  installed: boolean;
  running: boolean;
  summary?: Record<string, any>;
}

async function pluginFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (scriptsDesktopAvailable()) {
    const invoke = (window as any).__TAURI_INTERNALS__?.invoke as ScriptInvoke | undefined;
    if (!invoke) throw new Error("Plugins require the desktop app.");
    const capability = await invoke("script_capability");
    if (typeof capability !== "string" || !capability) throw new Error("Plugin capability is unavailable in this desktop app.");
    headers.set("Authorization", `Bearer ${capability}`);
  }
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  return fetch(path, { ...init, headers });
}

export async function fetchBuiltInPlugins(): Promise<{
  installedPlugins: string[];
  plugins: BuiltInPluginItemView[];
}> {
  const path = "/ui/api/plugins";
  const response = await pluginFetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to load plugins");
  return {
    installedPlugins: Array.isArray(body.installedPlugins) ? body.installedPlugins : [],
    plugins: Array.isArray(body.plugins) ? body.plugins : [],
  };
}

export async function installBuiltInPlugin(
  id: string,
  options?: { pluginDir?: string },
): Promise<{ plugin: BuiltInPluginItemView; installedPlugins: string[] }> {
  const path = `/ui/api/plugins/${encodeURIComponent(id)}/install`;
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify(options ?? {}),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Plugin installation failed");
  return {
    plugin: body.plugin as BuiltInPluginItemView,
    installedPlugins: Array.isArray(body.installedPlugins) ? body.installedPlugins : [],
  };
}

export async function uninstallBuiltInPlugin(
  id: string,
  purgeData: boolean,
): Promise<{ plugin: BuiltInPluginItemView; installedPlugins: string[] }> {
  const path = `/ui/api/plugins/${encodeURIComponent(id)}/uninstall`;
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify({ purgeData }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Plugin uninstall failed");
  return {
    plugin: body.plugin as BuiltInPluginItemView,
    installedPlugins: Array.isArray(body.installedPlugins) ? body.installedPlugins : [],
  };
}

export interface MaitianAccountConfigView {
  id: string;
  name: string;
  profileId: string;
  rootPath: string;
  platforms: string[];
  batches: string[][];
  autoPlatforms: string[];
  manualPlatforms: string[];
  keepAlivePlatforms: string[];
  keepAliveMinutes: number;
  sampleHours: number;
  autoCollect: boolean;
  autoCloseBrowser: boolean;
  feishuWebhook: string;
  xHandle: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface MaitianPlatformHealthView {
  platform: string;
  name: string;
  status: LoginHealthStatus;
  keptHours: number | null;
  checkedAt: number;
  lastError: string;
}

export interface MaitianActiveJobView {
  jobId: string;
  accountId: string;
  op: string;
  label: string;
  startedAt: string;
  done: boolean;
  ok: boolean | null;
  tail: string[];
  error?: string;
}

export interface MaitianEpisodeTaskView {
  platform: string;
  name: string;
  state: string;
  stateCn: string;
  detail: string;
  url: string;
  updatedAt: string;
  publishedAt?: string;
  auditStatus?: string;
  auditReason?: string;
  auditAcked?: boolean;
  auditAckedAt?: string;
  auditFingerprint?: string;
  syncMissCount?: number;
  metric: {
    day: string;
    views: number | null;
    likes: number | null;
    comments: number | null;
    favorites: number | null;
    shares: number | null;
    extra?: Record<string, unknown>;
  } | null;
  copy?: {
    title: string;
    shortTitle: string;
    body: string;
    topics: string[];
    covers: string[];
  };
  hasShot?: boolean;
}

export type {
  AccountAnalyticsPayload,
  AccountFollowerAnalytics,
  AccountInsightItem,
  Cohort72hBand,
  DailyTrafficRow,
  EpisodeRankItem,
  MatrixTodoItem,
  PlatformFunnelSummary,
} from "../app-plugins/maitian/analytics.ts";

export interface MaitianEpisodeView {
  id: string;
  episode: number | null;
  name: string;
  short: string;
  nick: string;
  schedule: string | null;
  createdAt: string;
  dir: string;
  dirExists: boolean;
  covers: string[];
  durationSec: number;
  tasks: MaitianEpisodeTaskView[];
  views: number;
  interactions: number;
  logs?: Array<{ id: number; ts: string; episodeId: string; platform: string; action: string; result: string }>;
  metricsHistory?: Array<{
    day: string;
    platform: string;
    views: number | null;
    likes: number | null;
    comments: number | null;
    favorites: number | null;
    shares: number | null;
    extra?: Record<string, unknown>;
    collectedAt: string;
  }>;
  samplesHistory?: Array<{
    ts: string;
    platform: string;
    views: number | null;
    likes: number | null;
    comments: number | null;
    favorites: number | null;
    shares: number | null;
  }>;
  cohort72h?: Cohort72hBand;
  snapshotAt?: string | null;
  reviews?: EpisodeAgeReview[];
}

export interface MaitianMatrixAccountCardView {
  account: MaitianAccountConfigView;
  profile: {
    id: string;
    name: string;
    serial: number | null;
    customNo: string;
    engine: "chromium" | "firefox";
    running: boolean;
    debugPort: number | null;
  } | null;
  rootPathExists: boolean;
  warnings: string[];
  auditWarningCount?: number;
  ackedAuditCount?: number;
  auditFingerprint?: string;
  xhsDataPermission?: string;
  platformHealth: MaitianPlatformHealthView[];
  fans: Omit<AccountFollowerAnalytics, "series" | "dailyNet">;
  traffic: {
    totalViews: number;
    totalInteractions: number;
    interactionRate: number | null;
    views7d: number;
    interactions7d: number;
    platformViews: Record<string, number>;
    views7dDaily: Array<{ day: string; views: number; interactions: number }>;
  };
  latestEpisode: {
    id: string;
    episode: number | null;
    name: string;
    short: string;
    nick: string;
    schedule: string | null;
    coverKey?: string;
    views: number;
    interactions: number;
    tasks: MaitianEpisodeTaskView[];
  } | null;
  episodeCount: number;
  publishedCount?: number;
  failedTaskCount: number;
  runningTaskCount: number;
  metricsDay: string;
  activeJob: MaitianActiveJobView | null;
}

export interface MaitianMatrixOverview {
  ok: true;
  settings: {
    pluginDir: string;
    schedulerEnabled: boolean;
    autoCloseBrowser: boolean;
    idleCloseBrowserMinutes: number;
    nightPublishGuard: boolean;
    staggerMinutes: number;
  };
  adapter: {
    found: boolean;
    dir: string | null;
    version: string | null;
    source: "configured" | "auto" | "extension" | null;
    adapters: string[];
    error?: string;
  };
  legacyCandidates: string[];
  kpi: {
    accountCount: number;
    enabledAccountCount: number;
    totalFans: number;
    todayFans: number | null;
    weekFans: number | null;
    weekFansCoverageNote?: string;
    totalViews: number;
    totalInteractions: number;
    interactionRate: number | null;
    views7d: number;
    interactions7d: number;
    warningCount: number;
    activeJobCount: number;
    runningBrowserCount?: number;
    idleBrowserCount?: number;
  };
  todoItems: MatrixTodoItem[];
  platformTotals: Record<string, { views: number; interactions: number; fans: number }>;
  matrixDaily: Array<{
    day: string;
    views: number;
    interactions: number;
    fansNet: number;
    byPlatform: Record<string, number>;
    byAccount: Record<string, number>;
  }>;
  accounts: MaitianMatrixAccountCardView[];
  recentJobs: MaitianActiveJobView[];
  now: string;
}

export interface MaitianAccountOverview {
  ok: true;
  account: MaitianAccountConfigView;
  profile: MaitianMatrixAccountCardView["profile"];
  rootPathExists: boolean;
  warnings: string[];
  auditWarningCount?: number;
  ackedAuditCount?: number;
  auditFingerprint?: string;
  xhsDataPermission?: string;
  metricsDay?: string;
  platformHealth: MaitianPlatformHealthView[];
  fans: AccountFollowerAnalytics;
  episodes: MaitianEpisodeView[];
  feed: Array<{ id: number; ts: string; episodeId: string; platform: string; action: string; result: string }>;
  activeJob: MaitianActiveJobView | null;
  recentJobs: MaitianActiveJobView[];
  now: string;
}

export async function fetchMaitianMatrix(): Promise<MaitianMatrixOverview> {
  const path = "/ui/api/plugins/maitian/matrix";
  const response = await pluginFetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Maitian matrix unavailable");
  return body as MaitianMatrixOverview;
}

export async function saveMaitianSettings(patch: {
  pluginDir?: string;
  schedulerEnabled?: boolean;
  autoCloseBrowser?: boolean;
  idleCloseBrowserMinutes?: number;
  nightPublishGuard?: boolean;
  staggerMinutes?: number;
}): Promise<{ settings: MaitianMatrixOverview["settings"]; adapter: MaitianMatrixOverview["adapter"] }> {
  const path = "/ui/api/plugins/maitian/settings";
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify(patch),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to save Maitian settings");
  return { settings: body.settings, adapter: body.adapter };
}

export interface MaitianLegacyImportResult {
  ok: boolean;
  imported: LegacyImportResultItem[];
  failures: Array<{ dir: string; error: string }>;
}

export async function importMaitianLegacy(input: {
  dirs?: string[];
  dir?: string;
  profileId?: string;
}): Promise<MaitianLegacyImportResult> {
  const path = "/ui/api/plugins/maitian/import-legacy";
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok) throw new Error(body.error || "Legacy Maitian import failed");
  return body as MaitianLegacyImportResult;
}

export async function triggerMaitianMatrixAction(type: "scan"): Promise<{ ok: true; scanned: Array<{ accountId: string; name: string } & MaitianScanResult> }>;
export async function triggerMaitianMatrixAction(type: "keepalive" | "doctor" | "followers" | "metrics" | "close-idle-browsers"): Promise<{ ok: true; started: MaitianActiveJobView[]; skippedBusy: string[] }>;
export async function triggerMaitianMatrixAction(type: "scan" | "keepalive" | "doctor" | "followers" | "metrics" | "close-idle-browsers"): Promise<any>;
export async function triggerMaitianMatrixAction(type: "scan" | "keepalive" | "doctor" | "followers" | "metrics" | "close-idle-browsers"): Promise<any> {
  const path = "/ui/api/plugins/maitian/matrix/action";
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify({ type }),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Matrix batch action failed");
  return body;
}

export async function createMaitianAccount(input: Record<string, unknown>): Promise<{ account: MaitianAccountConfigView; scan: MaitianScanResult }> {
  const path = "/ui/api/plugins/maitian/accounts";
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify(input),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to create Maitian account");
  return body as { account: MaitianAccountConfigView; scan: MaitianScanResult };
}

export async function updateMaitianAccount(
  accountId: string,
  patch: Record<string, unknown>,
): Promise<MaitianAccountConfigView> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}`;
  const response = await pluginFetch(path, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to update Maitian account");
  return body.account as MaitianAccountConfigView;
}

export async function deleteMaitianAccount(accountId: string): Promise<void> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}`;
  const response = await pluginFetch(path, {
    method: "DELETE",
    body: "{}",
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to delete Maitian account");
}

export class MaitianAccountNotFoundError extends Error {}

export async function fetchMaitianAccountOverview(accountId: string): Promise<MaitianAccountOverview> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}/overview`;
  const response = await pluginFetch(path, { cache: "no-store" });
  if (response.status === 404) throw new MaitianAccountNotFoundError("运营账号不存在或已移除");
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to load account overview");
  return body as MaitianAccountOverview;
}

export async function fetchMaitianAccountAnalytics(
  accountId: string,
  days = 30,
): Promise<AccountAnalyticsPayload> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}/analytics?days=${encodeURIComponent(String(days))}`;
  const response = await pluginFetch(path, { cache: "no-store" });
  if (response.status === 404) throw new MaitianAccountNotFoundError("运营账号不存在或已移除");
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to load account analytics");
  return body.analytics as AccountAnalyticsPayload;
}

export async function fetchMaitianEpisodeDetail(
  accountId: string,
  episodeId: string,
): Promise<MaitianEpisodeView> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}/episodes/${encodeURIComponent(episodeId)}`;
  const response = await pluginFetch(path, { cache: "no-store" });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new Error(body.error || "Failed to load episode detail");
  return body.episode as MaitianEpisodeView;
}

export class MaitianActionError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

export async function triggerMaitianAccountAction(accountId: string, payload: { type: "plan"; dir?: never }): Promise<{ ok: true } & MaitianScanResult>;
export async function triggerMaitianAccountAction(accountId: string, payload: Record<string, unknown>): Promise<any>;
export async function triggerMaitianAccountAction(
  accountId: string,
  payload: Record<string, unknown>,
): Promise<any> {
  const path = `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}/action`;
  const response = await pluginFetch(path, {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const body = await apiJson(response, path);
  if (!response.ok || body.ok !== true) throw new MaitianActionError(body.error || "Action failed", response.status);
  return body;
}

export function maitianMediaUrl(
  accountId: string,
  params: { episodeId: string; kind?: "cover" | "shot"; key?: string; platform?: string },
): string {
  const q = new URLSearchParams({ episodeId: params.episodeId });
  if (params.kind) q.set("kind", params.kind);
  if (params.key) q.set("key", params.key);
  if (params.platform) q.set("platform", params.platform);
  return `/ui/api/plugins/maitian/accounts/${encodeURIComponent(accountId)}/media?${q.toString()}`;
}

export async function fetchMaitianMediaBlob(url: string, signal?: AbortSignal): Promise<Blob | null> {
  const response = await pluginFetch(url, { signal });
  if (!response.ok) return null;
  return response.blob();
}
