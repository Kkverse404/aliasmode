/**
 * Dashboard API — the `/ui/api/*` namespace consumed by the web UI.
 *
 * Kept entirely separate from the AdsPower-compatible API (server.ts /
 * handleRequest) so the `/api/v1|v2/*` compatibility contract is never touched.
 *
 * SECURITY: responses are redacted. They expose profile metadata (proxy
 * host:port, cookie COUNT, group, etc.) but NEVER secrets — no password, 2FA,
 * cookie values, or proxy credentials. Same rule the `inspect` command follows.
 */

import { BrowserLaunchError, defaultSetCookies, launchIdentityChanged, type Launcher } from "./launcher.ts";
import type { ProfileStore } from "./store.ts";
import type { AppConfigStore } from "./app-config.ts";
import type { StatePaths } from "./paths.ts";
import type { ChromiumRuntime, FingerprintVerdict, Profile, CookieRecord, ProxySpec } from "./types.ts";
import { checkProxy as runProxyCheck, type ProxyCheckResult } from "./proxy-check.ts";
import { handleProxyToolsRequest } from "./proxy-tools.ts";
import { handleProxyPoolRequest, proxyHealth } from "./proxy-pool.ts";
import { handleTrashRequest } from "./trash.ts";
import { importInbox, importBuffers, ProfileImportError, type ImportOverrides } from "./inbox.ts";
import { hostChromiumRuntime, supportsChromium155Host } from "./aliasmode-chromium.ts";
import { buildNewProfile, defaultProfileEngine, type NewProfileInput } from "./create.ts";
import { waitForHostGpu } from "./host-gpu.ts";
import { firefoxGraphicsRenderer } from "./firefox-config.ts";
import { attachTimezones, lookupExitLocation, type ExitLocation, type FetchLike } from "./geoip.ts";
import { creationFingerprintEdits, normalizePresetName, normalizePresetSettings } from "./fingerprint-presets.ts";
import { localeAfterProxyExit, localeForCountry, localeForTimezone, normalizeProfileLocale } from "./profile-locale.ts";
import { parseUpdateFile, rowsToUpdates, serializeCsv, serializeAdsTxt, serializeXlsxRows, parseStrictProxy, parseStrictResolution, parseStrictPlatformOs, parseStrictTimezone, parseStrictCustomNo, parseStrictCores, parseStrictSeed, decodeText, parseCookieText, cookiesForEngine } from "./parse.ts";
import type { ProfileExport } from "./parse.ts";
import { writeXlsx, readXlsx } from "./xlsx.ts";
import { generateTotp } from "./totp.ts";
import {
  installAmoAddon,
  installExtension,
  installFirefoxAddon,
  installWebStoreExtension,
  isAmoSource,
  isFirefoxAddonId,
  parseAmoSlug,
  parseWebStoreExtensionId,
  removeExtensionFiles,
  type ExtensionFetch,
} from "./extensions.ts";
import { normalizeMihomoScheme } from "./mihomo-uri.ts";
import { isSafeProfileId, PROFILE_ID_ERROR } from "./profile-id.ts";
import { isMihomoProxy, normalizeProxySpec, parseProxySpec, proxyDisplaySummary, proxyHostPort, proxyIdentityKey, proxyLegacyString, type ProxyInput } from "./proxy.ts";
import {
  buildClashTunRules,
  buildClashVergeScript,
  buildLocalClashProxySpec,
  detectLocalClashProxies,
  readLocalNetworkSettings,
  redactLocalNetworkSettings,
  writeLocalNetworkSettings,
} from "./local-network.ts";
import {
  buildVpsWebDavDeployGuide,
  executeWebDavSync,
  previewWebDavSync,
  readWebDavConfig,
  saveWebDavConfig,
  testWebDavConnection,
  toPublicWebDavConfig,
  type SyncConflictChoice,
  type WebDavSyncConfigPatch,
  type WebDavSyncMode,
} from "./webdav-sync.ts";
import { convertMobilePersonaToDesktop, editedProfileHardware, hostPlatformOs, isMobileUserAgent } from "./fingerprint.ts";
import { setFirefoxScreen, syncFirefoxTimezone } from "./firefox-config.ts";
import { join, resolve, dirname } from "node:path";
import { readdirSync, readFileSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { validAgentAuthorization } from "./agent-control.ts";
import { ScriptError, prefetchPythonFor, type ScriptLibrary, type ScriptSupervisor } from "./scripts.ts";
import type { Scheduler } from "./scheduler.ts";
import { AgentError, type AgentRunner } from "./agent-runner.ts";
import type { PythonRuntime } from "./python-runtime.ts";
import { runtimeDownloads } from "./runtime-download.ts";
import { BuiltInPluginHost } from "./app-plugins/registry.ts";
import { BUILTIN_PLUGIN_DEFINITIONS } from "./app-plugins/maitian/engine.ts";
import { newIdentityErrorStatus, startNewIdentity } from "./new-identity.ts";

/** Readiness metadata supplied by the desktop parent process. */
export interface UiHealthMetadata {
  version: string;
  root: string;
  instance: string;
}

/** Redacted, dashboard-safe view of a profile + its live status. */
export interface UiProfile {
  id: string;
  name: string;
  /** Browser family. Legacy profiles without a value are Chromium. */
  engine: "chromium" | "firefox";
  /** Present only for the opt-in Chromium 155 beta. */
  chromiumRuntime?: ChromiumRuntime;
  group: string;
  /** Account platform: "x.com", "telegram.org", or "" (none). */
  platform: string;
  /** "host:port" only — never user/pass. Null when the profile has no proxy. */
  proxy: string | null;
  /** Safe validation message for a quarantined legacy proxy. */
  proxyError?: string;
  timezone: string;
  cookieCount: number;
  seeded: boolean;
  screen: string;
  mobilePersona?: boolean;
  /** Whether a 2FA secret is stored (drives the row's authenticator button). */
  has2fa: boolean;
  /** Store serial (SQLite rowid) — the roster's default "No." for this profile. */
  serial: number | null;
  /** Creation time, ms. 0 for rows imported before the column existed. */
  createdAt: number;
  /** Most recent launch, ms. 0 when this profile has never been opened here. */
  lastOpenAt: number;
  /** Operator-chosen "custom NO.", or "" when the serial is used instead. */
  customNo: string;
  running: boolean;
  /** The open browser runs with an older proxy or fingerprint than the saved one. */
  restartPending?: boolean;
  /** Cookies added while the profile was closed; the next start sets them. */
  pendingCookieCount?: number;
  debugPort?: number;
  startedAt?: number;
  /**
   * Whether the last launch's measured fingerprint still matches the one an
   * import claimed. Null when nothing was imported to check against — that is
   * "unknown", not "verified", and the dashboard must render it as neither.
   */
  fpVerdict: FingerprintVerdict | null;
  /** ISO-8601 instant of the last measurement; "" if never launched. */
  fpCapturedAt: string;
}

function resolveManualPreProxyType(rawType: unknown, rawValue: unknown): unknown {
  if (typeof rawValue !== "string") return rawType;
  const trimmed = rawValue.trim();
  if (!trimmed || /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return rawType;
  const candidate = String(rawType ?? "").trim().toLowerCase();
  return normalizeMihomoScheme(candidate) ? "http" : rawType;
}

function profileEngine(profile: unknown): "chromium" | "firefox" {
  return typeof profile === "object" && profile !== null && "engine" in profile && profile.engine === "firefox"
    ? "firefox"
    : "chromium";
}

function openResponse(
  profile: unknown,
  result: { port?: number; warning?: string },
): Response {
  const engine = profileEngine(profile);
  return Response.json({
    ok: true,
    ...(engine === "firefox"
      ? { engine, capabilities: { cdp: false, pdf: false, chromeExtensions: false } }
      : { port: result.port }),
    ...(result.warning === undefined ? {} : { warning: result.warning }),
  });
}

/**
 * Map the store into redacted UiProfiles joined with running state. Status comes
 * from the launches table, which is authoritative for every browser THIS manager
 * started — campaign-launched or dashboard-launched alike (one manager per box).
 */
export function listUiProfiles(store: ProfileStore): UiProfile[] {
  const launches = new Map(store.listLaunches().map((l) => [l.profileId, l]));
  const meta = store.listProfileMeta();
  const pendingCookies = store.pendingCookieCounts();
  return store.listProfiles().map((p) => {
    const l = launches.get(p.id);
    return {
      id: p.id,
      name: p.name,
      engine: profileEngine(p),
      ...(p.chromiumRuntime ? { chromiumRuntime: p.chromiumRuntime } : {}),
      group: p.group,
      platform: p.platform ?? "",
      tags: p.tags ?? [],
      proxy: p.proxy ? (isMihomoProxy(p.proxy) ? proxyDisplaySummary(p.proxy) : proxyHostPort(p.proxy)) : null,
      ...(p.proxyError ? { proxyError: p.proxyError } : {}),
      timezone: p.timezone,
      cookieCount: p.cookies.length,
      seeded: p.seeded,
      screen: `${p.screenWidth}x${p.screenHeight}`,
      has2fa: !!(p.twofa && p.twofa.trim()),
      serial: meta.get(p.id)?.serial ?? null,
      createdAt: meta.get(p.id)?.createdAt ?? 0,
      lastOpenAt: meta.get(p.id)?.lastOpenAt ?? 0,
      customNo: p.customNo ?? "",
      mobilePersona: isMobileUserAgent(p.ua),
      running: !!l,
      ...(l && launchIdentityChanged(p, l) ? { restartPending: true } : {}),
      ...(pendingCookies.get(p.id) ? { pendingCookieCount: pendingCookies.get(p.id) } : {}),
      ...(profileEngine(p) === "chromium" ? { debugPort: l?.debugPort } : {}),
      startedAt: l?.startedAt,
      // null when nothing was imported to check this profile against.
      fpVerdict: p.fpVerdict ?? null,
      fpCapturedAt: p.fpObserved?.capturedAt ?? "",
    };
  });
}

async function readLatestDiagnose(reportsRoot = "reports"): Promise<unknown | null> {
  try {
    const f = Bun.file(join(reportsRoot, "diagnose-latest.json"));
    if (!(await f.exists())) return null;
    return await f.json();
  } catch {
    return null;
  }
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * Below 2 GB free Chromium gives sites no new storage and below 1 GB it evicts their data;
 * Firefox evicts the least recently used sites when the disk runs low. 5 GB warns before that.
 */
export const LOW_DISK_SPACE_BYTES = 5 * 1024 ** 3;

function rejectUntrustedCrossOrigin(req: Request): Response | null {
  const origin = req.headers.get("origin");
  const fetchSite = req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (origin !== null && origin !== new URL(req.url).origin) {
    return Response.json({ ok: false, error: "cross-origin requests are forbidden" }, { status: 403 });
  }
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return Response.json({ ok: false, error: "cross-site requests are forbidden" }, { status: 403 });
  }
  return null;
}

function rejectUntrustedJsonMutation(req: Request): Response | null {
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return Response.json({ ok: false, error: "application/json is required" }, { status: 415 });
  }
  return rejectUntrustedCrossOrigin(req);
}

/**
 * CSRF guard for legacy profile mutation routes: blocks every cross-origin,
 * sandboxed (`Origin: null`), cross-site (`Sec-Fetch-Site: cross-site`), or
 * non-JSON browser POST while staying compatible with local non-browser callers
 * that omit Content-Type.
 */
function rejectUntrustedProfileMutation(req: Request): Response | null {
  const cross = rejectUntrustedCrossOrigin(req);
  if (cross) return cross;
  const origin = req.headers.get("origin");
  const fetchSite = req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if ((origin !== null || fetchSite) && !req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return Response.json({ ok: false, error: "application/json is required" }, { status: 415 });
  }
  return null;
}

function normalizeCookieDomain(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const input = value.trim().toLowerCase();
  if (!input || /[\x00-\x20\x7f]/.test(input)) return null;
  const includeSubdomains = input.startsWith(".");
  const candidate = includeSubdomains ? input.slice(1) : input;
  try {
    const parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate) ? candidate : `https://${candidate}`);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    const hostname = parsed.hostname.toLowerCase();
    if (!hostname) return null;
    return includeSubdomains ? `.${hostname}` : hostname;
  } catch {
    return null;
  }
}

/** One cookie from the Add cookie form, or the reason it is invalid. */
function singleCookie(body: Record<string, unknown>): CookieRecord | string {
  const name = body.name;
  const value = body.value;
  const domain = normalizeCookieDomain(body.domain);
  const path = body.path === undefined ? "/" : body.path;
  if (typeof name !== "string" || !name || /[\s\x00-\x1f\x7f;=]/.test(name)) return "cookie name is invalid";
  if (typeof value !== "string" || /[\x00-\x1f\x7f;]/.test(value)) return "cookie value is invalid";
  if (!domain) return "cookie domain is invalid";
  if (typeof path !== "string" || !path.startsWith("/")) return "cookie path must start with /";
  return {
    name,
    value,
    domain,
    path,
    expires: Math.floor(Date.now() / 1_000) + 31_536_000,
    secure: true,
    sameSite: "Lax",
  };
}

function noStoreJson(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

// Shell UI language & theme preferences. localStorage cannot persist them: the
// desktop shell serves the UI from a random loopback port each launch, and
// localStorage is origin-scoped (http://127.0.0.1:PORT), so it is wiped on
// every restart. Persist to <state-root>/shell.json instead.
const SHELL_LANGUAGE_PATTERN = /^[a-z]{2,3}(-[A-Za-z]{2,8})?$/;
export type ShellTheme = "system" | "light" | "dark";

function isShellTheme(value: unknown): value is ShellTheme {
  return value === "system" || value === "light" || value === "dark";
}

function shellPrefsPath(paths?: StatePaths): string | null {
  if (!paths?.root) return null;
  return join(paths.root, "shell.json");
}

function readShellPrefs(paths?: StatePaths): { language?: string; theme?: ShellTheme } {
  try {
    const file = shellPrefsPath(paths);
    if (!file) return {};
    const raw = JSON.parse(readFileSync(file, "utf8")) as { language?: unknown; theme?: unknown };
    return {
      ...(typeof raw.language === "string" && SHELL_LANGUAGE_PATTERN.test(raw.language) ? { language: raw.language } : {}),
      ...(isShellTheme(raw.theme) ? { theme: raw.theme } : {}),
    };
  } catch {
    return {};
  }
}

function writeShellPrefs(paths: StatePaths | undefined, patch: { language?: string; theme?: ShellTheme }): void {
  const file = shellPrefsPath(paths);
  if (!file) throw new Error("Shell preference storage is unavailable");
  const next = { ...readShellPrefs(paths), ...patch };
  mkdirSync(dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
  writeFileSync(temp, `${JSON.stringify(next)}\n`, "utf8");
  renameSync(temp, file);
}

/** The saved shell language, or null when the user never chose one (the UI then follows the system language). */
export function readShellLanguage(paths?: StatePaths): string | null {
  return readShellPrefs(paths).language ?? null;
}

export function writeShellLanguage(paths: StatePaths | undefined, language: string): void {
  if (!SHELL_LANGUAGE_PATTERN.test(language)) throw new Error(`Invalid language tag: ${language}`);
  writeShellPrefs(paths, { language });
}

/** The saved shell theme ("system" | "light" | "dark"), or null when unset. */
export function readShellTheme(paths?: StatePaths): ShellTheme | null {
  return readShellPrefs(paths).theme ?? null;
}

export function writeShellTheme(paths: StatePaths | undefined, theme: ShellTheme): void {
  if (!isShellTheme(theme)) throw new Error(`Invalid theme: ${String(theme)}`);
  writeShellPrefs(paths, { theme });
}

function proxyCheckView(result: ProxyCheckResult): ProxyCheckResult {
  return {
    status: result.status,
    attempts: result.attempts,
    successes: result.successes,
    ...(result.reason ? { reason: result.reason } : {}),
    ...(result.ip ? { ip: result.ip } : {}),
    ...(result.country ? { country: result.country } : {}),
    ...(result.region ? { region: result.region } : {}),
    ...(result.city ? { city: result.city } : {}),
    ...(result.isp ? { isp: result.isp } : {}),
    ...(result.asn ? { asn: result.asn } : {}),
    ...(result.ipType ? { ipType: result.ipType } : {}),
    ...(typeof result.riskScore === "number" ? { riskScore: result.riskScore } : {}),
    ...(result.riskLevel ? { riskLevel: result.riskLevel } : {}),
    ...(Array.isArray(result.riskFlags) && result.riskFlags.length ? { riskFlags: result.riskFlags } : {}),
    ...(typeof result.latencyMs === "number" ? { latencyMs: result.latencyMs } : {}),
    ...(result.rotating !== undefined ? { rotating: result.rotating } : {}),
  };
}
const APPLICATION_ROOT = resolve(import.meta.dir);

let appVersionPromise: Promise<string> | null = null;
function appVersion(): Promise<string> {
  if (!appVersionPromise) {
    appVersionPromise = (async () => {
      try {
        const file = Bun.file(join(APPLICATION_ROOT, "VERSION.txt"));
        if (!(await file.exists())) return "dev";
        return (await file.text()).trim() || "dev";
      } catch {
        return "dev";
      }
    })();
  }
  return appVersionPromise;
}

/**
 * Full editable detail for the Edit modal — UNLIKE the redacted list view, this
 * DOES include the account secrets and full proxy creds, because you can't edit
 * what you can't see. Safe only because the dashboard is loopback-only (same
 * trust boundary as the `inspect` command).
 */
/** The hardware a profile is set to report, for display. Engines choose what is absent. */
function storedHardware(p: Profile): { gpu?: string; cores?: number } | undefined {
  // The card the browser shows, which is Apple's for a macOS profile saved with another.
  const gpu = p.firefox ? firefoxGraphicsRenderer(p) : undefined;
  const cores = p.hardware?.cores ?? p.firefox?.config["navigator.hardwareConcurrency"];
  const hardware = {
    ...(typeof gpu === "string" && gpu ? { gpu } : {}),
    ...(typeof cores === "number" ? { cores } : {}),
  };
  return Object.keys(hardware).length ? hardware : undefined;
}

function profileEditView(p: Profile) {
  const px = p.proxy;
  const proxyMode: "direct" | "local-clash" | "node" = !px
    ? "direct"
    : px.mode === "local-clash"
      ? "local-clash"
      : "node";
  const proxy = px && px.mode !== "local-clash" ? proxyLegacyString(px) : "";
  const preProxyMode: "none" | "local-clash" | "node" = !px?.preProxy
    ? "none"
    : px.preProxy.mode === "local-clash"
      ? "local-clash"
      : "node";
  const preProxy = px?.preProxy && px.preProxy.mode !== "local-clash" ? proxyLegacyString(px.preProxy) : "";
  const conversion = isMobileUserAgent(p.ua) ? convertMobilePersonaToDesktop(p) : null;
  return {
    id: p.id, name: p.name, engine: profileEngine(p), ...(p.chromiumRuntime ? { chromiumRuntime: p.chromiumRuntime } : {}),
    ...(storedHardware(p) ? { hardware: storedHardware(p) } : {}),
    group: p.group, platform: p.platform ?? "",
    proxyMode,
    proxyType: px?.type ?? "http", proxy,
    preProxyMode,
    preProxyType: px?.preProxy?.type ?? "http", preProxy,
    ...(p.proxyError ? { proxyError: p.proxyError } : {}),
    username: p.username, password: p.password,
    email: p.email ?? "", emailPassword: p.emailPassword ?? "", twofa: p.twofa,
    resolution: `${p.screenWidth}*${p.screenHeight}`,
    extensions: p.extensions ?? [],
    tags: (p.tags ?? []).join(", "),
    customNo: p.customNo ?? "",
    platformOs: p.platformOs ?? "",
    timezone: p.timezone,
    ...(p.timezoneManual ? { timezoneManual: true } : {}),
    ...(p.blockMedia ? { blockMedia: true } : {}),
    locale: p.locale ?? "",
    ...(p.localeManual ? { localeManual: true } : {}),
    cores: p.hardware ? String(p.hardware.cores) : "",
    fingerprintSeed: String(p.fingerprintSeed),
    cookieCount: p.cookies.length, seeded: p.seeded,
    mobilePersona: !!conversion,
    ...(conversion ? {
      desktopConversion: {
        platform: conversion.platform,
        resolution: `${conversion.profile.screenWidth}*${conversion.profile.screenHeight}`,
        screenChanged: conversion.screenChanged,
      },
    } : {}),
  };
}

/** `{ restartRequired: true }` when the open browser runs with an older proxy or fingerprint than the saved one. */
function restartRequired(store: ProfileStore, id: string): { restartRequired?: true } {
  const launch = store.getLaunch(id);
  const profile = launch ? store.getProfile(id) : null;
  return profile && launchIdentityChanged(profile, launch) ? { restartRequired: true } : {};
}

/**
 * Apply a partial field set onto a profile in place. Only keys present in `set`
 * change — everything else (cookies, fingerprint seed, seeded) is preserved.
 * This is what makes single-edit and file bulk-update safe. Shared by both.
 */
function applyEdits(p: Profile, set: Record<string, unknown>): boolean {
  let proxyChanged = false;
  if ("name" in set) p.name = String(set.name ?? "");
  if ("group" in set) p.group = String(set.group ?? "");
  if ("platform" in set) p.platform = String(set.platform ?? "");
  if ("username" in set) p.username = String(set.username ?? "");
  if ("password" in set) p.password = String(set.password ?? "");
  if ("email" in set) p.email = String(set.email ?? "");
  if ("emailPassword" in set) p.emailPassword = String(set.emailPassword ?? "");
  if ("twofa" in set) p.twofa = String(set.twofa ?? "");
  if ("resolution" in set) {
    const r = parseStrictResolution(set.resolution);
    if (profileEngine(p) === "firefox" && (p.screenWidth !== r.width || p.screenHeight !== r.height)) {
      setFirefoxScreen(p, r.width, r.height);
    }
    p.screenWidth = r.width;
    p.screenHeight = r.height;
  }
  if ("platformOs" in set) {
    const platformOs = parseStrictPlatformOs(set.platformOs);
    if (profileEngine(p) === "firefox" && platformOs !== (p.platformOs ?? "")) {
      throw new Error("Firefox operating system cannot be changed");
    }
    p.platformOs = platformOs;
  }
  if ("locale" in set) {
    const locale = normalizeProfileLocale(set.locale);
    // A typed language stays when the proxy changes. A blank one goes back to the default rule.
    if (locale) { p.locale = locale; p.localeManual = true; }
    else delete p.localeManual;
  }
  if ("timezone" in set) {
    p.timezone = parseStrictTimezone(set.timezone);
    // A typed timezone stays when the proxy changes and on every launch. A blank one follows the proxy.
    if (p.timezone) p.timezoneManual = true;
    else delete p.timezoneManual;
    syncFirefoxTimezone(p);
  }
  if ("blockMedia" in set) {
    if (typeof set.blockMedia !== "boolean") throw new Error("blockMedia must be true or false");
    if (set.blockMedia) p.blockMedia = true;
    else delete p.blockMedia;
  }
  if ("fingerprintSeed" in set) p.fingerprintSeed = parseStrictSeed(set.fingerprintSeed);
  if ("cores" in set) {
    const hardware = editedProfileHardware(p, parseStrictCores(set.cores));
    if (hardware) p.hardware = hardware;
    else delete p.hardware;
  }
  if ("proxyMode" in set || "proxy" in set || "preProxy" in set || "preProxyMode" in set) {
    const previousKey = p.proxyError ? "__quarantined__" : proxyIdentityKey(p.proxy);
    const requestedMode = typeof set.proxyMode === "string" ? set.proxyMode.trim().toLowerCase() : "";
    let nextProxy: ProxySpec | null;
    if (requestedMode === "direct") {
      nextProxy = null;
    } else if (requestedMode === "local-clash") {
      nextProxy = buildLocalClashProxySpec();
    } else {
      const keepExistingPrimaryMihomo = "proxy" in set
        && typeof set.proxy === "string"
        && !!p.proxy?.mihomo
        && set.proxy.trim() === proxyLegacyString(p.proxy)
        && String(set.proxyType ?? p.proxy.type).trim().toLowerCase() === p.proxy.type;
      nextProxy = keepExistingPrimaryMihomo
        ? structuredClone(p.proxy)
        : "proxy" in set
          ? (typeof set.proxy === "object" && set.proxy !== null
              ? normalizeProxySpec(set.proxy as ProxyInput)
              : parseStrictProxy(set.proxyType ?? p.proxy?.type ?? "http", set.proxy))
          : p.proxy ? structuredClone(p.proxy) : null;
      const requestedPreMode = typeof set.preProxyMode === "string" ? set.preProxyMode.trim().toLowerCase() : "";
      if (requestedPreMode === "none") {
        if (nextProxy) {
          const { preProxy: _removed, ...rest } = nextProxy;
          nextProxy = normalizeProxySpec(rest);
        }
      } else if (requestedPreMode === "local-clash") {
        if (!nextProxy) throw new Error("pre-proxy requires a primary proxy");
        nextProxy = normalizeProxySpec({ ...nextProxy, preProxy: buildLocalClashProxySpec() });
      } else if ("preProxy" in set) {
        const keepExistingPreMihomo = typeof set.preProxy === "string"
          && !!p.proxy?.preProxy?.mihomo
          && set.preProxy.trim() === proxyLegacyString(p.proxy.preProxy)
          && String(set.preProxyType ?? p.proxy.preProxy.type).trim().toLowerCase() === p.proxy.preProxy.type;
        const nextPre = keepExistingPreMihomo
          ? structuredClone(p.proxy!.preProxy!)
          : typeof set.preProxy === "object" && set.preProxy !== null
            ? normalizeProxySpec(set.preProxy as ProxyInput)
            : parseProxySpec(
                resolveManualPreProxyType(set.preProxyType ?? p.proxy?.preProxy?.type ?? "http", set.preProxy),
                set.preProxy,
              );
        if (nextPre && !nextProxy) throw new Error("pre-proxy requires a primary proxy");
        if (nextProxy) {
          if (nextPre) nextProxy = normalizeProxySpec({ ...nextProxy, preProxy: nextPre });
          else {
            const { preProxy: _removed, ...rest } = nextProxy;
            nextProxy = normalizeProxySpec(rest);
          }
        }
      } else if (nextProxy && nextProxy.mode !== "local-clash" && !nextProxy.preProxy && p.proxy?.preProxy && typeof set.proxy !== "object") {
        // Preserve existing preProxy when only updating the primary proxy text without passing preProxy (never attach preProxy to local-clash; R15 P2-2 fix).
        nextProxy = normalizeProxySpec({ ...nextProxy, preProxy: p.proxy.preProxy });
      }
    }
    proxyChanged = previousKey !== proxyIdentityKey(nextProxy);
    p.proxy = nextProxy;
    delete p.proxyError;
  }
  if ("extensions" in set) {
    p.extensions = Array.isArray(set.extensions) ? set.extensions.map(String) : [];
  }
  if ("tags" in set) {
    p.tags = Array.isArray(set.tags)
      ? set.tags.map(String)
      : String(set.tags ?? "").split(",").map((t) => t.trim()).filter(Boolean);
  }
  if ("customNo" in set) p.customNo = parseStrictCustomNo(set.customNo);
  return proxyChanged;
}

export interface UiRuntimeOptions {
  scripts?: { library: ScriptLibrary; runner: ScriptSupervisor; scheduler?: Scheduler; nonce: string; python?: PythonRuntime };
  /** The in-app AI agent; desktop only, authorized like scripts. */
  agent?: AgentRunner;
  appConfig?: AppConfigStore;
  paths?: StatePaths;
  health?: UiHealthMetadata | null;
  timezoneFetch?: FetchLike;
  proxyCheck?: (proxy: ProxySpec) => Promise<ProxyCheckResult>;
  extensionFetch?: ExtensionFetch;
  /** Sets cookies in an open browser. Defaults to Playwright's addCookies. */
  setCookies?: (ws: string, cookies: CookieRecord[]) => Promise<void>;
  /** Optional shared built-in plugin host from `serveDashboard`. */
  plugins?: BuiltInPluginHost;
}

const fallbackPluginHosts = new WeakMap<AppConfigStore, BuiltInPluginHost>();

function resolvePluginHost(
  launcher: Launcher,
  store: ProfileStore,
  options: UiRuntimeOptions,
): BuiltInPluginHost {
  if (options.plugins) return options.plugins;
  if (!options.appConfig) {
    return new BuiltInPluginHost(BUILTIN_PLUGIN_DEFINITIONS, {
      stateRoot: options.paths?.root ?? APPLICATION_ROOT,
      paths: options.paths,
      store,
      launcher,
      log: () => {},
    });
  }
  let host = fallbackPluginHosts.get(options.appConfig);
  if (!host) {
    host = new BuiltInPluginHost(BUILTIN_PLUGIN_DEFINITIONS, {
      stateRoot: options.paths?.root ?? APPLICATION_ROOT,
      paths: options.paths,
      store,
      launcher,
      appConfig: options.appConfig,
      log: () => {},
    }, options.appConfig);
    fallbackPluginHosts.set(options.appConfig, host);
  }
  return host;
}

function readNormalizedLocalAppConfig(appConfig?: AppConfigStore): {
  version: 1;
  mode: "local";
  localAnalytics: boolean;
  installedPlugins?: string[];
} {
  if (!appConfig) return { version: 1, mode: "local", localAnalytics: false };
  try {
    const config = appConfig.read();
    return {
      version: 1,
      mode: "local",
      localAnalytics: config.localAnalytics === true,
      ...(config.installedPlugins?.length ? { installedPlugins: config.installedPlugins } : {}),
    };
  } catch {
    // Gracefully fall back if a legacy config.json had cloud mode without cloudUrl.
    try {
      const raw = JSON.parse(readFileSync(appConfig.path, "utf8")) as Record<string, unknown>;
      const installedPlugins = Array.isArray(raw.installedPlugins)
        ? [...new Set(raw.installedPlugins.filter((item): item is string => typeof item === "string" && /^[a-z0-9][a-z0-9-]{0,62}$/.test(item.trim().toLowerCase())).map((item) => item.trim().toLowerCase()))]
        : [];
      return {
        version: 1,
        mode: "local",
        localAnalytics: raw.localAnalytics === true,
        ...(installedPlugins.length ? { installedPlugins } : {}),
      };
    } catch {
      return { version: 1, mode: "local", localAnalytics: false };
    }
  }
}

/**
 * Handle a `/ui/api/*` request. Returns null for any other path so the caller
 * can fall through to the AdsPower API handler.
 */
export async function handleUiRequest(
  req: Request,
  launcher: Launcher,
  store: ProfileStore,
  optionsOrLegacy?: UiRuntimeOptions | null,
  legacyOptions?: UiRuntimeOptions,
): Promise<Response | null> {
  const options: UiRuntimeOptions = (optionsOrLegacy ?? legacyOptions) ?? {};
  const { pathname } = new URL(req.url);
  if (!pathname.startsWith("/ui/api/")) return null;

  if (pathname === "/ui/api/plugins" || pathname.startsWith("/ui/api/plugins/")) {
    // The desktop window holds the script capability; a source checkout has none and relies on loopback and same-origin.
    if (options.scripts && !validAgentAuthorization(req.headers.get("authorization"), options.scripts.nonce)) {
      return noStoreJson({ ok: false, error: "Plugin authorization failed" }, 401);
    }
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) {
      return noStoreJson({ ok: false, error: "Cross-origin requests are forbidden" }, 403);
    }
    if (req.method !== "GET") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    return resolvePluginHost(launcher, store, options).handleRequest(req);
  }

  if (pathname === "/ui/api/scripts" || pathname.startsWith("/ui/api/scripts/")) {
    const scripts = options.scripts;
    if (!scripts) return noStoreJson({ ok: false, error: "Scripts require the desktop app" }, 503);
    if (!validAgentAuthorization(req.headers.get("authorization"), scripts.nonce)) {
      return noStoreJson({ ok: false, error: "Script authorization failed" }, 401);
    }
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) return noStoreJson({ ok: false, error: "Cross-origin requests are forbidden" }, 403);
    if (req.method !== "GET") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    try {
      if (pathname === "/ui/api/scripts/run") {
        if (req.method === "GET") return noStoreJson({ ok: true, run: scripts.runner.status() });
        if (req.method === "POST") return noStoreJson({ ok: true, run: scripts.runner.start(await req.json()) });
      }
      if (pathname === "/ui/api/scripts/stop" && req.method === "POST") {
        return noStoreJson({ ok: true, run: await scripts.runner.stop() });
      }
      if (pathname === "/ui/api/scripts/schedules" || pathname.startsWith("/ui/api/scripts/schedules/") || pathname.startsWith("/ui/api/scripts/on-open/")) {
        const scheduler = scripts.scheduler;
        if (!scheduler) throw new ScriptError("Schedules are unavailable", 503);
        if (pathname === "/ui/api/scripts/schedules") {
          if (req.method === "GET") return noStoreJson({ ok: true, ...scheduler.list() });
          if (req.method === "POST") return noStoreJson({ ok: true, job: scheduler.save(await req.json()) });
        }
        const jobMatch = pathname.match(/^\/ui\/api\/scripts\/schedules\/([^/]+)$/);
        if (jobMatch) {
          const id = decodeURIComponent(jobMatch[1]!);
          if (req.method === "PUT") return noStoreJson({ ok: true, job: scheduler.save(await req.json(), id) });
          if (req.method === "DELETE") {
            scheduler.remove(id);
            return noStoreJson({ ok: true });
          }
        }
        const openMatch = pathname.match(/^\/ui\/api\/scripts\/on-open\/([^/]+)$/);
        if (openMatch) {
          const profileId = decodeURIComponent(openMatch[1]!);
          if (req.method === "PUT") {
            const body = await req.json();
            if (typeof body?.scriptId !== "string") throw new ScriptError("Choose a script");
            scheduler.setOnOpen(profileId, body.scriptId);
            return noStoreJson({ ok: true });
          }
          if (req.method === "DELETE") {
            scheduler.setOnOpen(profileId, null);
            return noStoreJson({ ok: true });
          }
        }
        return noStoreJson({ ok: false, error: "Unknown script operation" }, 404);
      }
      if (pathname === "/ui/api/scripts/python-runtime") {
        // null: a source checkout runs Python scripts on python3 and downloads nothing.
        if (req.method === "POST") scripts.python?.ensure().catch(() => {});
        if (req.method === "GET" || req.method === "POST") return noStoreJson({ ok: true, python: scripts.python?.status() ?? null });
      }
      if (pathname === "/ui/api/scripts/log" && req.method === "GET") {
        const params = new URL(req.url).searchParams;
        return noStoreJson({ ok: true, ...scripts.runner.log(params.get("runId") ?? "", Number(params.get("offset") ?? 0)) });
      }
      // Having or adding a Python script starts the Python runtime download in the background.
      if (pathname === "/ui/api/scripts") {
        if (req.method === "GET") {
          const info = await scripts.library.info();
          prefetchPythonFor(scripts.python, info.scripts);
          return noStoreJson({ ok: true, ...info });
        }
        if (req.method === "POST") {
          const script = await scripts.library.save(await req.json());
          prefetchPythonFor(scripts.python, [script]);
          return noStoreJson({ ok: true, script });
        }
      }
      const match = pathname.match(/^\/ui\/api\/scripts\/([^/]+)$/);
      if (match) {
        const id = decodeURIComponent(match[1]!);
        if (req.method === "GET") return noStoreJson({ ok: true, script: await scripts.library.get(id) });
        if (req.method === "PATCH") {
          const body = await req.json();
          const script = await scripts.library.save(body, id, body?.expectedRevision);
          prefetchPythonFor(scripts.python, [script]);
          return noStoreJson({ ok: true, script });
        }
        if (req.method === "DELETE") {
          const body = await req.json();
          await scripts.library.delete(id, body?.expectedRevision);
          return noStoreJson({ ok: true });
        }
      }
      return noStoreJson({ ok: false, error: "Unknown script operation" }, 404);
    } catch (error) {
      const status = error instanceof ScriptError ? error.status
        : error instanceof SyntaxError || error instanceof URIError ? 400 : 500;
      return noStoreJson({ ok: false, error: error instanceof SyntaxError ? "Invalid JSON request" : msg(error) }, status);
    }
  }

  if (pathname === "/ui/api/agent" || pathname.startsWith("/ui/api/agent/")) {
    const agent = options.agent;
    if (!agent) return noStoreJson({ ok: false, error: "The agent is unavailable" }, 503);
    // The desktop window holds the script capability; a source checkout has none and relies on loopback and same-origin.
    if (options.scripts && !validAgentAuthorization(req.headers.get("authorization"), options.scripts.nonce)) {
      return noStoreJson({ ok: false, error: "Agent authorization failed" }, 401);
    }
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) return noStoreJson({ ok: false, error: "Cross-origin requests are forbidden" }, 403);
    if (req.method !== "GET") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    try {
      if (pathname === "/ui/api/agent" && req.method === "GET") {
        return noStoreJson({ ok: true, settings: agent.settingsView(), conversations: agent.list() });
      }
      if (pathname === "/ui/api/agent/settings" && req.method === "POST") {
        return noStoreJson({ ok: true, settings: agent.saveSettings(await req.json()) });
      }
      if (pathname === "/ui/api/agent/conversations" && req.method === "POST") {
        return noStoreJson({ ok: true, conversation: agent.start((await req.json())?.prompt) });
      }
      const match = pathname.match(/^\/ui\/api\/agent\/conversations\/([^/]+)(?:\/(messages|resume|stop))?$/);
      if (match) {
        const id = decodeURIComponent(match[1]!);
        const action = match[2];
        if (!action && req.method === "GET") return noStoreJson({ ok: true, conversation: agent.get(id) });
        if (!action && req.method === "DELETE") {
          await agent.remove(id);
          return noStoreJson({ ok: true });
        }
        if (action === "messages" && req.method === "POST") {
          return noStoreJson({ ok: true, conversation: agent.send(id, (await req.json())?.prompt) });
        }
        if (action === "resume" && req.method === "POST") return noStoreJson({ ok: true, conversation: agent.resume(id) });
        if (action === "stop" && req.method === "POST") return noStoreJson({ ok: true, conversation: await agent.stop(id) });
      }
      return noStoreJson({ ok: false, error: "Unknown agent operation" }, 404);
    } catch (error) {
      const status = error instanceof AgentError ? error.status
        : error instanceof SyntaxError || error instanceof URIError ? 400 : 500;
      return noStoreJson({ ok: false, error: error instanceof SyntaxError ? "Invalid JSON request" : msg(error) }, status);
    }
  }

  // Dependency-free readiness probe for the Windows updater. Unlike the
  // profile roster it does not touch CDP, the process scanner, SQLite rows, or
  // the remote hub, so an upstream outage cannot masquerade as a failed update.
  if (pathname === "/ui/api/health" && req.method === "GET") {
    const logDir = options.paths ? join(options.paths.root, "logs") : undefined;
    return Response.json(options.health
      ? { ok: true, ...options.health, ...(logDir ? { logDir } : {}) }
      : { ok: true, version: await appVersion(), root: APPLICATION_ROOT, ...(logDir ? { logDir } : {}) });
  }

  // Warning only: under storage pressure both engines evict saved site data.
  if (pathname === "/ui/api/disk-space" && req.method === "GET") {
    const freeBytes = launcher.dataDriveFreeBytes();
    return noStoreJson({ ok: true, freeBytes, low: freeBytes !== null && freeBytes < LOW_DISK_SPACE_BYTES });
  }

  if (pathname === "/ui/api/logs" && req.method === "GET") {
    if (!options.paths) return Response.json({ ok: false, error: "logs are unavailable" }, { status: 503 });
    try {
      const dir = join(options.paths.root, "logs");
      const name = readdirSync(dir).filter((f) => /^aliasmode-\d{4}-\d{2}-\d{2}\.log$/.test(f)).sort().pop();
      if (!name) return Response.json({ ok: false, error: "no log file yet" });
      const content = readFileSync(join(dir, name), "utf8");
      return Response.json({ ok: true, file: name, content: content.slice(-64 * 1024) });
    } catch {
      return Response.json({ ok: false, error: "log file could not be read" });
    }
  }

  if (pathname === "/ui/api/app-mode" && req.method === "GET") {
    const config = readNormalizedLocalAppConfig(options.appConfig);
    return Response.json({
      ...config,
      ...(hostChromiumRuntime() ? { chromiumRuntime: hostChromiumRuntime() } : {}),
      ...(supportsChromium155Host(process.platform, process.arch) ? { defaultChromiumRuntime: "aliasmode" } : {}),
      defaultEngine: defaultProfileEngine(),
      hostOs: hostPlatformOs(),
    });
  }

  if (pathname === "/ui/api/shell-language" && req.method === "GET") {
    return noStoreJson({ language: readShellLanguage(options.paths) });
  }

  if (pathname === "/ui/api/shell-language" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    const body = (await req.json().catch(() => ({}))) as { language?: unknown };
    const language = typeof body.language === "string" && SHELL_LANGUAGE_PATTERN.test(body.language)
      ? body.language
      : "en-US";
    try {
      writeShellLanguage(options.paths, language);
    } catch {
      return noStoreJson({ ok: false, error: "Could not save language preference" }, 500);
    }
    return noStoreJson({ ok: true, language });
  }

  if (pathname === "/ui/api/shell-theme" && req.method === "GET") {
    return noStoreJson({ theme: readShellTheme(options.paths) });
  }

  if (pathname === "/ui/api/shell-theme" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    const body = (await req.json().catch(() => ({}))) as { theme?: unknown };
    if (!isShellTheme(body.theme)) {
      return noStoreJson({ ok: false, error: "theme must be system, light, or dark" }, 400);
    }
    try {
      writeShellTheme(options.paths, body.theme);
    } catch {
      return noStoreJson({ ok: false, error: "Could not save theme preference" }, 500);
    }
    return noStoreJson({ ok: true, theme: body.theme });
  }

  // Local 3-mode network routing settings (Local Clash proxy URL + TUN rules helper).
  if (pathname === "/ui/api/network" && req.method === "GET") {
    const root = options.paths?.root ?? APPLICATION_ROOT;
    const ruleOpts = options.paths?.browser ? { browserRoot: options.paths.browser } : {};
    return noStoreJson({
      ok: true,
      settings: redactLocalNetworkSettings(readLocalNetworkSettings()),
      clashTunRules: buildClashTunRules(root, ruleOpts),
      clashVergeScript: buildClashVergeScript(root, ruleOpts),
    });
  }

  if (pathname === "/ui/api/network" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json().catch(() => ({}))) as {
        localClashUrl?: unknown;
        routeNodesViaMihomo?: unknown;
        routeNodesViaSingBox?: unknown;
      };
      const settings = writeLocalNetworkSettings({
        ...(body.localClashUrl !== undefined ? { localClashUrl: String(body.localClashUrl) } : {}),
        ...(typeof body.routeNodesViaMihomo === "boolean"
          ? { routeNodesViaMihomo: body.routeNodesViaMihomo }
          : typeof body.routeNodesViaSingBox === "boolean"
            ? { routeNodesViaMihomo: body.routeNodesViaSingBox }
            : {}),
      });
      const root = options.paths?.root ?? APPLICATION_ROOT;
      const ruleOpts = options.paths?.browser ? { browserRoot: options.paths.browser } : {};
      return noStoreJson({
        ok: true,
        settings: redactLocalNetworkSettings(settings),
        clashTunRules: buildClashTunRules(root, ruleOpts),
        clashVergeScript: buildClashVergeScript(root, ruleOpts),
      });
    } catch (error) {
      return noStoreJson({ ok: false, error: msg(error) }, 400);
    }
  }

  if (pathname === "/ui/api/network/detect-clash" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    const detected = await detectLocalClashProxies();
    return noStoreJson({ ok: true, detected });
  }

  // Self-hosted E2EE WebDAV sync (replaces official AliasMode Cloud login).
  if (pathname.startsWith("/ui/api/webdav")) {
    const stateRoot = options.paths?.root ?? APPLICATION_ROOT;
    const captureLiveSession = (profileId: string) => launcher.captureLocalSession(profileId);
    try {
      if (pathname === "/ui/api/webdav" && req.method === "GET") {
        const config = readWebDavConfig(stateRoot);
        return noStoreJson({
          ok: true,
          config: toPublicWebDavConfig(config),
          deployGuide: buildVpsWebDavDeployGuide(),
        });
      }
      if (pathname === "/ui/api/webdav" && req.method === "POST") {
        const rejected = rejectUntrustedJsonMutation(req);
        if (rejected) return rejected;
        const patch = (await req.json().catch(() => ({}))) as WebDavSyncConfigPatch;
        const saved = saveWebDavConfig(stateRoot, patch);
        return noStoreJson({
          ok: true,
          config: toPublicWebDavConfig(saved),
          deployGuide: buildVpsWebDavDeployGuide(),
        });
      }
      if (pathname === "/ui/api/webdav/test" && req.method === "POST") {
        const rejected = rejectUntrustedJsonMutation(req);
        if (rejected) return rejected;
        const body = (await req.json().catch(() => ({}))) as WebDavSyncConfigPatch;
        const saved = readWebDavConfig(stateRoot);
        const merged = {
          ...saved,
          ...(body.url !== undefined ? { url: String(body.url).trim() } : {}),
          ...(body.username !== undefined ? { username: String(body.username).trim() } : {}),
          ...(body.password !== undefined && body.password !== "" ? { password: String(body.password) } : {}),
          ...(body.passphrase !== undefined && body.passphrase !== "" ? { passphrase: String(body.passphrase) } : {}),
          ...(body.deviceName !== undefined && body.deviceName.trim() ? { deviceName: body.deviceName.trim() } : {}),
        };
        const result = await testWebDavConnection(merged);
        return noStoreJson(result);
      }
      if (pathname === "/ui/api/webdav/preview" && req.method === "POST") {
        const rejected = rejectUntrustedJsonMutation(req);
        if (rejected) return rejected;
        const body = (await req.json().catch(() => ({}))) as { captureLive?: boolean };
        const preview = await previewWebDavSync(stateRoot, store, { captureLiveSession }, {
          captureLive: body?.captureLive !== false,
        });
        return noStoreJson(preview);
      }
      if (pathname === "/ui/api/webdav/sync" && req.method === "POST") {
        const rejected = rejectUntrustedJsonMutation(req);
        if (rejected) return rejected;
        const body = (await req.json().catch(() => ({}))) as {
          mode?: unknown;
          resolutions?: Record<string, SyncConflictChoice>;
          proxyPoolResolution?: SyncConflictChoice;
        };
        const mode: WebDavSyncMode = body.mode === "push" || body.mode === "pull" ? body.mode : "merge";
        const result = await executeWebDavSync(stateRoot, store, {
          mode,
          resolutions: body.resolutions,
          proxyPoolResolution: body.proxyPoolResolution,
        }, { captureLiveSession });
        return noStoreJson({
          ...result,
          config: toPublicWebDavConfig(readWebDavConfig(stateRoot)),
        });
      }
      return noStoreJson({ ok: false, error: "Unknown WebDAV endpoint" }, 404);
    } catch (error) {
      return noStoreJson({ ok: false, error: msg(error) }, 400);
    }
  }

  // Browser runtimes downloading now, so the dashboard can show their progress.
  if (pathname === "/ui/api/runtime-downloads" && req.method === "GET") {
    return noStoreJson({ downloads: runtimeDownloads() });
  }

  if (pathname === "/ui/api/proxy/check" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) {
      rejected.headers.set("Cache-Control", "no-store");
      return rejected;
    }
    let proxy: ProxySpec;
    try {
      const body = await req.json() as { proxy?: unknown };
      if (!body || typeof body !== "object" || !body.proxy || typeof body.proxy !== "object" || Array.isArray(body.proxy)) {
        throw new Error("invalid proxy input");
      }
      const normalized = normalizeProxySpec(body.proxy as ProxyInput);
      if (!normalized || (!isMihomoProxy(normalized) && normalized.type !== "http" && normalized.type !== "https" && normalized.type !== "socks5")) {
        throw new Error("unsupported proxy input");
      }
      proxy = normalized;
    } catch {
      return noStoreJson({ ok: false, error: "Invalid proxy settings" }, 400);
    }
    try {
      const result = await (options.proxyCheck ?? ((p: ProxySpec) => runProxyCheck(p, { includeRisk: true })))(proxy);
      return noStoreJson({ ok: true, ...proxyCheckView(result) });
    } catch {
      return noStoreJson({ ok: false, error: "Proxy check failed" }, 500);
    }
  }

  if (pathname === "/ui/api/proxy-pool" || pathname.startsWith("/ui/api/proxy-pool/")) {
    if (req.method !== "GET") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    return handleProxyPoolRequest(req, store, launcher, options);
  }

  // Which profiles have a proxy that failed its last check: saved results only, so this is cheap to ask often.
  if (pathname === "/ui/api/proxy-health" && req.method === "GET") {
    return noStoreJson(proxyHealth(store, false));
  }

  if (pathname.startsWith("/ui/api/proxies/")) {
    if (req.method !== "POST") return noStoreJson({ ok: false, error: "POST is required" }, 405);
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    return handleProxyToolsRequest(req, store, launcher, options);
  }

  // Fingerprint presets are settings of this computer.
  if (pathname === "/ui/api/fingerprint-presets" && req.method === "GET") {
    return noStoreJson({ ok: true, presets: store.listFingerprintPresets() });
  }
  if ((pathname === "/ui/api/fingerprint-presets" || pathname === "/ui/api/fingerprint-presets/delete") && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { name?: unknown; settings?: unknown; isDefault?: unknown };
      const name = normalizePresetName(body.name);
      if (pathname.endsWith("/delete")) {
        if (!store.deleteFingerprintPreset(name)) return noStoreJson({ ok: false, error: "no such preset" }, 404);
      } else {
        store.saveFingerprintPreset({ name, settings: normalizePresetSettings(body.settings), isDefault: body.isDefault === true });
      }
      return noStoreJson({ ok: true, presets: store.listFingerprintPresets() });
    } catch (error) {
      return noStoreJson({ ok: false, error: msg(error) }, 400);
    }
  }

  if (pathname === "/ui/api/trash" || pathname.startsWith("/ui/api/trash/")) {
    if (req.method !== "GET") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    return handleTrashRequest(req, store, launcher, options);
  }

  if (pathname === "/ui/api/profiles" && req.method === "GET") {
    try {
      // Probe live CDP ports and clear stale launch rows first: a crash or an
      // external debug-port teardown leaves the row in SQLite, which would
      // otherwise show "running" forever and hide the Open action. reconcileOrphans
      // probes active() per launch and drops dead rows (it never kills processes).
      await launcher.reconcileOrphans();
      return Response.json({ profiles: listUiProfiles(store), groups: store.listGroups(), folders: store.listFolders() });
    } catch (error) {
      return Response.json(
        { ok: false, error: `profile roster failed: ${msg(error)}` },
        { status: 500 },
      );
    }
  }

  if (pathname === "/ui/api/profiles" && req.method === "POST") {
    const rejected = rejectUntrustedProfileMutation(req);
    if (rejected) return rejected;
    // Create a new profile: unique id → unique seed → unique fingerprint/UA.
    try {
      const input = (await req.json()) as NewProfileInput;
      await waitForHostGpu();
      const profile = buildNewProfile(input, (id) => !!store.getProfile(id));
      store.applyGroupExtensionDefaults(profile, null, false);
      // Timezone, language, CPU and save-traffic typed in the form or taken from a fingerprint preset.
      // Validate them before the lookup; they are applied after it, so a typed value wins over the proxy's.
      const fingerprintEdits = creationFingerprintEdits(input);
      applyEdits(structuredClone(profile), fingerprintEdits);
      // Best-effort: match the browser clock to the proxy's exit location. A
      // failed lookup keeps the host timezone.
      if (profile.proxy && !("timezone" in fingerprintEdits && "locale" in fingerprintEdits)) {
        await attachTimezones([profile], options.timezoneFetch, true).catch(() => {});
        syncFirefoxTimezone(profile);
      }
      applyEdits(profile, fingerprintEdits);
      store.upsertProfile(profile);
      launcher.prefetchFirefoxFontPacks?.([profile]);
      return Response.json({ ok: true, id: profile.id });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 400 });
    }
  }

  if (pathname === "/ui/api/profiles/move" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { ids?: unknown; group?: unknown };
      const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
      const group = typeof body.group === "string" ? body.group.trim() : "";
      if (ids.length === 0) return Response.json({ ok: false, error: "no profiles selected" }, { status: 400 });
      const moved = store.setGroup(ids, group);
      return Response.json({ ok: true, moved, group });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/profiles/delete" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { ids?: unknown };
      const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
      if (ids.length === 0) return Response.json({ ok: false, error: "no profiles selected" }, { status: 400 });
      // Deletion never closes a browser implicitly. Preflight the full selection
      // before mutation so a mixed open/closed batch is atomic.
      const existing = ids.filter((id) => store.getProfile(id));
      await Promise.all(existing.map((id) => launcher.cacheCleanupSettled(id)));
      const locked = existing.filter((id) => launcher.profileDeletionBlocked(id));
      if (locked.length > 0) {
        return Response.json({
          ok: false,
          error: "close open profiles before deleting them",
          deleted: 0,
          locked,
        }, { status: 409 });
      }
      let deleted = 0;
      for (const id of existing) {
        if (store.trashProfile(id)) deleted++;
      }
      return Response.json({ ok: true, deleted, locked: [] });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  const newIdentity = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/new-identity$/);
  if (newIdentity && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const result = await startNewIdentity({
        launcher, store,
        scriptBusy: (id) => options.scripts?.runner.usesProfile(id) ?? false,
      }, decodeURIComponent(newIdentity[1]!));
      return Response.json({ ok: true, ...result });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: newIdentityErrorStatus(error) });
    }
  }

  if (pathname === "/ui/api/import" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const r = await importInbox(store, options.paths?.inbox);
      launcher.prefetchFirefoxFontPacks?.(store.listProfiles());
      return Response.json({ ok: true, ...r });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/import/upload" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const form = await req.formData();
      const uploads: { name: string; bytes: Uint8Array }[] = [];
      const override = importOverridesFromForm(form);
      for (const [, value] of form) {
        if (value instanceof File) uploads.push({ name: value.name, bytes: new Uint8Array(await value.arrayBuffer()) });
      }
      if (uploads.length === 0) return Response.json({ ok: false, error: "no files uploaded" }, { status: 400 });
      const imported = await importBuffers(store, uploads, console.log, override, undefined, options.timezoneFetch);
      launcher.prefetchFirefoxFontPacks?.(store.listProfiles());
      return Response.json({ ok: true, ...imported });
    } catch (error) {
      const status = error instanceof ProfileImportError ? error.status : 500;
      return Response.json({ ok: false, error: msg(error) }, { status });
    }
  }

  if (pathname === "/ui/api/export" && req.method === "POST") {
    return Response.json({ ok: false, error: "export is not available" }, { status: 404 });
  }

  if (pathname === "/ui/api/diagnose/latest" && req.method === "GET") {
    return Response.json({ report: await readLatestDiagnose(options.paths?.reports) });
  }

  if (pathname === "/ui/api/profiles/export" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    let body: { ids?: unknown; format?: unknown; stream?: unknown };
    try {
      body = (await req.json()) as { ids?: unknown; format?: unknown; stream?: unknown };
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 400 });
    }
    const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
    if (ids.length === 0) {
      return Response.json({ ok: false, error: "select at least one profile to export" }, { status: 400 });
    }
    if (ids.some((id) => !isSafeProfileId(id))) {
      return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
    }
    if (body.format !== "txt" && body.format !== "xlsx" && body.format !== "csv") {
      return Response.json({ ok: false, error: "format must be csv, txt, or xlsx" }, { status: 400 });
    }
    const format = body.format;
    const full = format !== "csv";
    try {
      const collectProfiles = async (
        onProgress: (completed: number) => void,
        aborted: () => boolean,
      ): Promise<ProfileExport[]> => {
        const profiles: ProfileExport[] = [];
        let processed = 0;
        for (const id of ids) {
          if (aborted()) return profiles;
          const fresh = full && await launcher.captureLocalSession(id);
          const profile = store.getProfile(id);
          if (profile) {
            const sessionBundle = full ? store.getSessionBundle(id) ?? undefined : undefined;
            profiles.push({ ...profile, sessionBundle, sessionSource: fresh ? "live" : sessionBundle ? "saved" : "stored-cookies" });
          }
          onProgress(++processed);
        }
        return profiles;
      };

      const buildExportFile = async (profiles: ProfileExport[]): Promise<{ mime: string; bytes: Uint8Array }> => {
        if (format === "xlsx") {
          const { headers, rows } = serializeXlsxRows(profiles);
          return {
            mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            bytes: await writeXlsx(headers, rows),
          };
        }
        const text = format === "txt" ? serializeAdsTxt(profiles) : serializeCsv(profiles);
        return { mime: `${format === "txt" ? "text/plain" : "text/csv"}; charset=utf-8`, bytes: new TextEncoder().encode(text) };
      };

      if (body.stream !== true) {
        const { mime, bytes } = await buildExportFile(await collectProfiles(() => {}, () => false));
        return new Response(bytes as unknown as BodyInit, {
          headers: {
            "content-type": mime,
            "content-disposition": `attachment; filename=aliasmode-export.${format}`,
            "cache-control": "no-store",
          },
        });
      }

      let clientGone = false;
      req.signal.addEventListener("abort", () => { clientGone = true; });
      const encoder = new TextEncoder();
      const records = new ReadableStream<Uint8Array>({
        async start(controller) {
          const send = (record: unknown) => {
            if (clientGone) return;
            try {
              controller.enqueue(encoder.encode(JSON.stringify(record) + "\n"));
            } catch {
              clientGone = true;
            }
          };
          try {
            send({ type: "progress", completed: 0, total: ids.length });
            const profiles = await collectProfiles(
              (completed) => send({ type: "progress", completed, total: ids.length }),
              () => clientGone,
            );
            if (clientGone) return;
            const { mime, bytes } = await buildExportFile(profiles);
            send({ type: "file", mime, data: Buffer.from(bytes).toString("base64") });
          } catch (error) {
            send({ type: "error", error: msg(error) });
          } finally {
            try { controller.close(); } catch {}
          }
        },
        cancel() { clientGone = true; },
      });
      return new Response(records, {
        headers: {
          "content-type": "application/x-ndjson; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/profiles/update-file" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const form = await req.formData();
      let updated = 0, skipped = 0;
      const notFound: string[] = [];
      const errors: Array<{ id: string; error: string }> = [];
      const pending = new Map<string, Profile>();
      const proxyChanged = new Set<string>();
      const applied: Array<{ id: string; set: Record<string, string> }> = [];
      for (const [, value] of form) {
        if (!(value instanceof File)) continue;
        const bytes = new Uint8Array(await value.arrayBuffer());
        const isWorkbook = bytes[0] === 0x50 && bytes[1] === 0x4b;
        const summary = isWorkbook
          ? rowsToUpdates(await readXlsx(bytes))
          : parseUpdateFile(decodeText(bytes));
        skipped += summary.skipped;
        for (const u of summary.updates) {
          if (!isSafeProfileId(u.id)) {
            errors.push({ id: u.id, error: PROFILE_ID_ERROR });
            continue;
          }
          const p = pending.get(u.id) ?? store.getProfile(u.id);
          if (!p) { notFound.push(u.id); continue; }
          try {
            const previousGroup = p.group;
            if (applyEdits(p, u.set)) proxyChanged.add(u.id);
            store.applyGroupExtensionDefaults(p, previousGroup, "extensions" in u.set);
            pending.set(u.id, p);
            applied.push(u);
          } catch (error) {
            errors.push({ id: u.id, error: msg(error) });
          }
        }
      }
      if (errors.length) {
        return Response.json({ ok: false, updated: 0, skipped, notFound, errors }, { status: 400 });
      }
      const located = [...proxyChanged]
        .map((id) => pending.get(id))
        .filter((profile): profile is Profile => !!profile?.proxy && !profile.timezoneManual)
        .map((profile) => ({ id: profile.id, proxy: profile.proxy!, exit: null as ExitLocation | null }));
      if (located.length > 0) {
        let next = 0;
        await Promise.all(Array.from({ length: Math.min(16, located.length) }, async () => {
          while (next < located.length) {
            const item = located[next++]!;
            item.exit = await lookupExitLocation(item.proxy, options.timezoneFetch);
          }
        }));
        pending.clear();
        for (const { id, set } of applied) {
          const p = pending.get(id) ?? store.getProfile(id);
          if (!p) continue;
          const previousGroup = p.group;
          applyEdits(p, set);
          store.applyGroupExtensionDefaults(p, previousGroup, "extensions" in set);
          pending.set(id, p);
        }
        for (const { id, exit } of located) {
          const p = pending.get(id);
          if (p && exit) {
            p.locale = localeAfterProxyExit(p, exit);
            p.timezone = exit.timezone;
            syncFirefoxTimezone(p);
          }
        }
      }
      store.upsertProfiles([...pending.values()]);
      updated = pending.size;
      return Response.json({ ok: true, updated, skipped, notFound, errors: [] });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/groups/create" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { name?: unknown; parentName?: unknown };
      const name = String(body.name ?? "").trim();
      if (!name) return Response.json({ ok: false, error: "group name required" }, { status: 400 });
      if (name === "all") return Response.json({ ok: false, error: "group name is reserved" }, { status: 400 });
      const folder = store.createGroup(name, typeof body.parentName === "string" ? body.parentName : null);
      return Response.json({ ok: true, name: folder.name, folder });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/groups/rename" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { from?: unknown; to?: unknown };
      const from = String(body.from ?? "").trim(), to = String(body.to ?? "").trim();
      if (!from || !to) return Response.json({ ok: false, error: "from and to group names required" }, { status: 400 });
      const source = store.listFolders().find((folder) => folder.name === from);
      const moved = store.renameGroup(from, to);
      const name = source?.parentName ? `${source.parentName}/${to}` : to;
      return Response.json({ ok: true, moved, folder: store.listFolders().find((folder) => folder.name === name) });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/groups/move" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const body = await req.json() as { name?: unknown; parentName?: unknown };
      if (typeof body.name !== "string" || (body.parentName !== null && typeof body.parentName !== "string")) {
        return Response.json({ ok: false, error: "name and parentName are required" }, { status: 400 });
      }
      return Response.json({ ok: true, folder: store.moveGroup(body.name, body.parentName) });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 400 });
    }
  }

  if (pathname === "/ui/api/groups/delete" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { name?: unknown };
      const name = String(body.name ?? "").trim();
      if (!name) return Response.json({ ok: false, error: "group name required" }, { status: 400 });
      return Response.json({ ok: true, ungrouped: store.deleteGroup(name) });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/groups/extensions" && (req.method === "GET" || req.method === "POST")) {
    try {
      if (req.method === "GET") {
        return Response.json({
          ok: true,
          groups: store.listGroupExtensionDefaults().map((group) => ({ ...group, permission: "edit" as const })),
        });
      }

      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
      const body = (await req.json()) as { group?: unknown; extensions?: unknown };
      const group = String(body.group ?? "").trim();
      const extensions = Array.isArray(body.extensions) ? body.extensions.map(String) : null;
      if (!group || !extensions) {
        return Response.json({ ok: false, error: "group and extensions are required" }, { status: 400 });
      }
      return Response.json({ ok: true, updatedCount: store.setGroupExtensionDefaults(group, extensions) });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 500 });
    }
  }

  // --- Extensions registry (upload / list / delete) ---
  if (pathname === "/ui/api/extensions" && req.method === "GET") {
    return Response.json({
      ok: true,
      extensions: store.listExtensions().map((e) => ({ id: e.id, name: e.name, engine: isFirefoxAddonId(e.id) ? "firefox" : "chromium" })),
    });
  }

  if (pathname === "/ui/api/extensions/web-store" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    let source: string;
    let id: string;
    try {
      const body = (await req.json()) as { source?: unknown };
      source = String(body.source ?? "").trim();
      id = isAmoSource(source) ? "" : parseWebStoreExtensionId(source);
      if (!id) parseAmoSlug(source);
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 400 });
    }
    const existing = id ? store.getExtension(id) : null;
    if (existing) {
      return Response.json({
        ok: true,
        installed: { id: existing.id, name: existing.name },
        alreadyInstalled: true,
      });
    }
    try {
      // An addons.mozilla.org link names a slug; its add-on ID is known only after the lookup.
      const installed = id
        ? await installWebStoreExtension(source, options.paths?.extensions, options.extensionFetch)
        : await installAmoAddon(source, options.paths?.extensions, options.extensionFetch);
      const alreadyInstalled = !id && !!store.getExtension(installed.id);
      id = installed.id;
      try {
        store.addExtension({ id, name: installed.name, loadDir: installed.loadDir });
      } catch (error) {
        removeExtensionFiles(id, options.paths?.extensions);
        throw error;
      }
      return Response.json({
        ok: true,
        installed: { id, name: installed.name },
        alreadyInstalled,
      });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/extensions/upload" && req.method === "POST") {
    // A page on another site can post a form here without a preflight; an add-on names its own ID.
    const origin = req.headers.get("origin");
    if (origin && origin !== new URL(req.url).origin) {
      return Response.json({ ok: false, error: "cross-origin requests are forbidden" }, { status: 403 });
    }
    try {
      const form = await req.formData();
      const installed: Array<{ id: string; name: string }> = [];
      for (const [, value] of form) {
        if (!(value instanceof File)) continue;
        const bytes = new Uint8Array(await value.arrayBuffer());
        const fallback = value.name.replace(/\.(zip|crx|xpi)$/i, "");
        const chromeId = "ext" + crypto.randomUUID().replace(/-/g, "").slice(0, 12);
        const { id, loadDir, name } = /\.xpi$/i.test(value.name)
          ? await installFirefoxAddon(bytes, fallback, options.paths?.extensions)
          : { id: chromeId, ...await installExtension(bytes, chromeId, fallback, options.paths?.extensions) };
        store.addExtension({ id, name, loadDir });
        installed.push({ id, name });
      }
      if (!installed.length) return Response.json({ ok: false, error: "no files uploaded" }, { status: 400 });
      return Response.json({ ok: true, installed });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/extensions/delete" && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { id?: unknown };
      const id = String(body.id ?? "").trim();
      if (!id) return Response.json({ ok: false, error: "extension id required" }, { status: 400 });
      const liveIds = store.listProfiles()
        .filter((profile) => profile.extensions?.includes(id) && store.getLaunch(profile.id))
        .map((profile) => profile.id);
      if (liveIds.length > 0) {
        return Response.json(
          { ok: false, error: `extension is assigned to open profile(s) ${liveIds.join(", ")}; close them before deleting it` },
          { status: 409 },
        );
      }
      store.unassignExtension(id); // drop it from any profile that had it
      store.deleteExtension(id);
      removeExtensionFiles(id, options.paths?.extensions);
      return Response.json({ ok: true });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  // Bulk assign / unassign one extension across many selected profiles.
  if (pathname === "/ui/api/profiles/extensions" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const body = (await req.json()) as { ids?: unknown; extensionId?: unknown; op?: unknown };
      const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
      const extId = String(body.extensionId ?? "").trim();
      const add = body.op !== "remove";
      if (!ids.length || !extId) return Response.json({ ok: false, error: "ids and extensionId required" }, { status: 400 });
      if (add && !store.getExtension(extId)) return Response.json({ ok: false, error: "unknown extension" }, { status: 404 });
      // A Chrome extension goes only to Chromium profiles and a Firefox add-on only to Firefox profiles.
      const engine = isFirefoxAddonId(extId) ? "firefox" : "chromium";
      const targets = add ? ids.filter((id) => profileEngine(store.getProfile(id)) === engine) : ids;
      // An open browser loads the change at its next start.
      return Response.json({ ok: true, updated: store.assignExtension(targets, extId, add) });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  const timezoneRoute = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/timezone$/);
  if (timezoneRoute && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    try {
      const id = decodeURIComponent(timezoneRoute[1]!);
      if (!isSafeProfileId(id)) return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
      const profile = store.getProfile(id);
      if (!profile) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
      if (profile.proxyError) return Response.json({ ok: false, error: "Fix or remove the invalid proxy before setting the timezone." }, { status: 400 });
      const location = await lookupExitLocation(profile.proxy, options.timezoneFetch);
      if (!location) return Response.json({ ok: false, error: "Could not determine the connection timezone. The saved timezone is unchanged." }, { status: 502 });
      const current = store.getProfile(id);
      if (!current || current.proxyError || JSON.stringify(current.proxy) !== JSON.stringify(profile.proxy)) {
        return Response.json({ ok: false, error: "Profile connection changed. Reopen Edit and try again." }, { status: 409 });
      }
      current.timezone = location.timezone;
      delete current.timezoneManual;
      delete current.localeManual;
      current.locale = localeForCountry(location.country) ?? localeForTimezone(location.timezone);
      syncFirefoxTimezone(current);
      store.upsertProfile(current);
      return Response.json({ ok: true, timezone: current.timezone, locale: current.locale, ...restartRequired(store, id) });
    } catch (error) {
      return Response.json({ ok: false, error: msg(error) }, { status: 500 });
    }
  }

  // Add cookies to one profile (/profiles/<id>/cookies) or to the selected ones (/profiles/cookies).
  // An open browser gets them now. A closed profile keeps them and its next start sets them before
  // the first page opens.
  const cookieRoute = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/cookies$/);
  if ((cookieRoute || pathname === "/ui/api/profiles/cookies") && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;

    let body: Record<string, unknown>;
    try {
      const parsed = await req.json();
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
      body = parsed as Record<string, unknown>;
    } catch {
      return Response.json({ ok: false, error: "invalid cookie request" }, { status: 400 });
    }
    let ids: string[];
    try {
      ids = cookieRoute ? [decodeURIComponent(cookieRoute[1]!)] : Array.isArray(body.ids) ? [...new Set(body.ids.map(String))] : [];
    } catch {
      return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
    }
    if (!ids.length) return Response.json({ ok: false, error: "no profiles selected" }, { status: 400 });
    if (!ids.every(isSafeProfileId)) return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });

    let cookies: CookieRecord[];
    if (typeof body.text === "string") {
      try {
        cookies = parseCookieText(body.text);
      } catch (error) {
        return Response.json({ ok: false, error: msg(error) }, { status: 400 });
      }
    } else {
      const cookie = singleCookie(body);
      if (typeof cookie === "string") return Response.json({ ok: false, error: cookie }, { status: 400 });
      cookies = [cookie];
    }

    const setCookies = options.setCookies ?? defaultSetCookies;
    let live = 0;
    let nextStart = 0;
    const errors: Array<{ id: string; error: string; status: number }> = [];
    for (const id of ids) {
      try {
        const launch = store.getLaunch(id);
        if (launch) {
          if (!await launcher.certifiedActive(id).catch(() => false) || !store.getLaunch(id)?.ws) {
            errors.push({ id, error: "profile browser is not open", status: 409 });
            continue;
          }
          const engine = launch.engine === "firefox" || profileEngine(store.getProfile(id)) === "firefox" ? "firefox" : "chromium";
          try {
            await setCookies(store.getLaunch(id)!.ws, cookiesForEngine(cookies, engine));
          } catch {
            // The worker error can quote the cookie value.
            errors.push({ id, error: "cookie could not be added", status: 500 });
            continue;
          }
          live++;
        } else {
          if (!store.getProfile(id)) {
            errors.push({ id, error: "no such profile", status: 404 });
            continue;
          }
          store.addPendingCookies(id, cookies);
          nextStart++;
        }
      } catch (error) {
        errors.push({ id, error: msg(error), status: 500 });
      }
    }
    if (cookieRoute) {
      const error = errors[0];
      if (error) return Response.json({ ok: false, error: error.error }, { status: error.status });
      return Response.json(live ? { ok: true, applied: "now", count: cookies.length } : { ok: true, applied: "next-start", count: cookies.length });
    }
    return Response.json({
      ok: errors.length === 0, count: cookies.length, live, nextStart,
      errors: errors.map(({ id, error }) => ({ id, error })),
    });
  }

  // Cookies a closed Local profile sets at its next start: list them (domain and name only) or remove them.
  const pendingCookieRoute = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/pending-cookies(\/clear)?$/);
  if (pendingCookieRoute && (pendingCookieRoute[2] ? req.method === "POST" : req.method === "GET")) {
    if (req.method === "POST") {
      const rejected = rejectUntrustedJsonMutation(req);
      if (rejected) return rejected;
    }
    let id: string;
    try {
      id = decodeURIComponent(pendingCookieRoute[1]!);
    } catch {
      return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
    }
    if (!isSafeProfileId(id)) return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
    if (!store.getProfile(id)) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
    const pending = store.getPendingCookies(id);
    if (pendingCookieRoute[2]) {
      store.clearPendingCookies(id, pending);
      return Response.json({ ok: true, removed: pending.length });
    }
    return noStoreJson({ ok: true, cookies: pending.map(({ domain, name }) => ({ domain, name })) });
  }

  // Open the AliasMode fingerprint test in a new tab of a running profile. Only these pages can be opened.
  const fingerprintCheck = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/check-fingerprint$/);
  if (fingerprintCheck && req.method === "POST") {
    const id = decodeURIComponent(fingerprintCheck[1]!);
    const body = await req.json().catch(() => ({})) as { page?: unknown };
    const pages: Record<string, string> = {
      en: "https://aliasmode.com/check/",
      ru: "https://aliasmode.com/ru/fingerprint-test/",
      "zh-cn": "https://aliasmode.com/zh-cn/fingerprint-test/",
    };
    const url = pages[typeof body.page === "string" ? body.page : "en"] ?? pages.en!;
    if (!await launcher.certifiedActive(id).catch(() => false)) {
      return Response.json({ ok: false, error: "profile browser is not open" }, { status: 409 });
    }
    const launch = store.getLaunch(id);
    if (!launch?.ws) {
      return Response.json({ ok: false, error: "profile browser is not open" }, { status: 409 });
    }
    try {
      await launcher.navigate(launch.ws, [url], false);
      return Response.json({ ok: true });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  if (pathname === "/ui/api/tray/tabs" && req.method === "GET") {
    return noStoreJson({ groups: await launcher.listTrayTabs() });
  }
  if (pathname === "/ui/api/tray/activate" && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) return rejected;
    const body = await req.json().catch(() => null);
    if (!body || !isSafeProfileId(body.profileId) || typeof body.id !== "string" || !body.id || !Number.isSafeInteger(body.startedAt)) {
      return noStoreJson({ error: "Invalid tab" }, 400);
    }
    try {
      const result = await launcher.bringToFront(body.profileId, { id: body.id, startedAt: body.startedAt });
      return noStoreJson({ ok: true, ...result });
    } catch {
      return noStoreJson({ error: "Tab unavailable" }, 409);
    }
  }

  // Bring a running profile's browser window to the foreground.
  const raise = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/raise$/);
  if (raise && req.method === "POST") {
    // Raising the window is a purely LOCAL operation (the browser runs on this operator in both
    // modes; bringToFront uses the local launch record + CDP), so it works in remote mode too.
    try {
      return Response.json({ ok: true, ...await launcher.bringToFront(decodeURIComponent(raise[1]!)) });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  // Live 2FA code (TOTP) for a profile — the authenticator. Returns only the
  // current code (never the secret), so the redacted list can offer quick-copy.
  const totp = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/totp$/);
  if (totp && req.method === "GET") {
    const p = store.getProfile(decodeURIComponent(totp[1]!));
    if (!p) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
    const r = generateTotp(p.twofa ?? "");
    if (!r) return Response.json({ ok: true, code: null });
    return Response.json({ ok: true, code: r.code, secondsRemaining: r.secondsRemaining, period: r.period });
  }

  // Single-profile edit detail (WITH secrets) for the Edit modal (no-store + same-origin guarded; P1-7 fix).
  const single = pathname.match(/^\/ui\/api\/profiles\/([^/]+)$/);
  if (single && req.method === "GET") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) {
      rejected.headers.set("Cache-Control", "no-store");
      return rejected;
    }
    const id = decodeURIComponent(single[1]!);
    const p = store.getProfile(id);
    if (!p) return noStoreJson({ ok: false, error: "no such profile" }, 404);
    return noStoreJson({ ok: true, profile: profileEditView(p) });
  }

  // Server-side proxy check for an already-saved profile (preserves full Mihomo/chain config without echoing secrets on GET; P1-7 / P2-8 fix).
  const checkSaved = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/check-proxy$/);
  if (checkSaved && req.method === "POST") {
    const rejected = rejectUntrustedJsonMutation(req);
    if (rejected) {
      rejected.headers.set("Cache-Control", "no-store");
      return rejected;
    }
    const id = decodeURIComponent(checkSaved[1]!);
    if (!isSafeProfileId(id)) return noStoreJson({ ok: false, error: PROFILE_ID_ERROR }, 400);
    const p = store.getProfile(id);
    if (!p) return noStoreJson({ ok: false, error: "no such profile" }, 404);
    let proxyToCheck: ProxySpec | null = p.proxy ? structuredClone(p.proxy) : null;
    // Optional partial hop overrides allow Edit modal to test a changed pre-proxy or primary
    // while preserving the unmodified saved native Mihomo hop server-side (P2-5 fix).
    let body: Record<string, unknown> = {};
    try {
      const rawBody = await req.json();
      if (rawBody && typeof rawBody === "object" && !Array.isArray(rawBody)) {
        body = rawBody as Record<string, unknown>;
      }
    } catch {}
    try {
      const hasPrimaryOverride = body.proxyMode !== undefined || body.proxy !== undefined;
      const hasPreOverride = body.preProxyMode !== undefined || body.preProxy !== undefined;
      if (hasPrimaryOverride || hasPreOverride) {
        const savedPre = proxyToCheck?.preProxy ? structuredClone(proxyToCheck.preProxy) : undefined;
        let nextPrimary: ProxySpec | null = proxyToCheck;
        if (hasPrimaryOverride) {
          const reqMode = typeof body.proxyMode === "string" ? body.proxyMode.trim().toLowerCase() : "";
          if (reqMode === "direct") nextPrimary = null;
          else if (reqMode === "local-clash") nextPrimary = buildLocalClashProxySpec();
          else if (body.proxy && typeof body.proxy === "object") nextPrimary = normalizeProxySpec(body.proxy as ProxyInput);
          else if (typeof body.proxy === "string") nextPrimary = parseStrictProxy(body.proxyType ?? "http", body.proxy);
          if (nextPrimary && !hasPreOverride && savedPre && nextPrimary.mode !== "local-clash") {
            nextPrimary = normalizeProxySpec({ ...nextPrimary, preProxy: savedPre });
          }
        }
        if (hasPreOverride) {
          const preMode = typeof body.preProxyMode === "string" ? body.preProxyMode.trim().toLowerCase() : "";
          if (preMode === "none") {
            if (nextPrimary?.preProxy) {
              const { preProxy: _rm, ...rest } = nextPrimary;
              nextPrimary = normalizeProxySpec(rest);
            }
          } else if (preMode === "local-clash") {
            if (!nextPrimary || nextPrimary.mode === "local-clash") throw new Error("pre-proxy requires a primary proxy");
            nextPrimary = normalizeProxySpec({ ...nextPrimary, preProxy: buildLocalClashProxySpec() });
          } else if (body.preProxy !== undefined) {
            if (!nextPrimary || nextPrimary.mode === "local-clash") throw new Error("pre-proxy requires a primary proxy");
            const nextPre = typeof body.preProxy === "object" && body.preProxy !== null
              ? normalizeProxySpec(body.preProxy as ProxyInput)
              : parseStrictProxy(resolveManualPreProxyType(body.preProxyType ?? "http", body.preProxy), body.preProxy);
            if (nextPre) {
              nextPrimary = normalizeProxySpec({ ...nextPrimary, preProxy: nextPre });
            } else if (nextPrimary.preProxy) {
              const { preProxy: _rm, ...rest } = nextPrimary;
              nextPrimary = normalizeProxySpec(rest);
            }
          }
        }
        proxyToCheck = nextPrimary;
      }
    } catch {
      return noStoreJson({ ok: false, error: "Invalid proxy settings" }, 400);
    }
    if (!proxyToCheck) return noStoreJson({ ok: false, error: "Profile has no proxy configured" }, 400);
    try {
      const result = await (options.proxyCheck ?? ((px: ProxySpec) => runProxyCheck(px, { includeRisk: true })))(proxyToCheck);
      return noStoreJson({ ok: true, ...proxyCheckView(result) });
    } catch {
      return noStoreJson({ ok: false, error: "Proxy check failed" }, 500);
    }
  }

  // Apply edits to one profile (Edit modal save).
  const upd = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/update$/);
  if (upd && req.method === "POST") {
    const rejected = rejectUntrustedProfileMutation(req);
    if (rejected) return rejected;
    try {
      const id = decodeURIComponent(upd[1]!);
      if (!isSafeProfileId(id)) return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
      const body = (await req.json()) as { set?: unknown };
      const set = body.set && typeof body.set === "object" ? (body.set as Record<string, unknown>) : {};
      // Every field saves now, also while the browser is open. That browser keeps the identity it
      // launched with; a changed proxy or fingerprint applies at its next start.
      let p = store.getProfile(id);
      if (!p) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
      let previousGroup = p.group;
      const proxyChanged = applyEdits(p, set);
      // A new proxy gets its exit timezone and language. A failed lookup keeps the saved ones.
      if (proxyChanged && p.proxy && !("timezone" in set) && !p.timezoneManual) {
        const location = await lookupExitLocation(p.proxy, options.timezoneFetch);
        // Apply the edit to the current copy, so changes saved during the lookup are kept.
        p = store.getProfile(id);
        if (!p) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
        previousGroup = p.group;
        applyEdits(p, set);
        if (location) {
          p.locale = localeAfterProxyExit(p, location);
          p.timezone = location.timezone;
          syncFirefoxTimezone(p);
        }
      }
      store.applyGroupExtensionDefaults(p, previousGroup, "extensions" in set);
      store.upsertProfile(p);
      if ("timezone" in set) store.setTimezone(id, p.timezone);
      if ("cores" in set) store.setHardware(id, p.hardware);
      return Response.json({ ok: true, ...restartRequired(store, id) });
    } catch (e) {
      return Response.json({ ok: false, error: msg(e) }, { status: 500 });
    }
  }

  // Explicit one-time migration for imported mobile personas. AliasMode cannot
  // reproduce a phone/tablet coherently with its desktop kernel, but the
  // account/session data remains useful. Preserve it while replacing only the
  // impossible device claim with the closest stable desktop persona.
  const convertMobile = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/convert-mobile$/);
  if (convertMobile && req.method === "POST") {
    try {
      const id = decodeURIComponent(convertMobile[1]!);
      if (!isSafeProfileId(id)) return Response.json({ ok: false, error: PROFILE_ID_ERROR }, { status: 400 });
      const p = store.getProfile(id);
      if (!p) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
      if (!isMobileUserAgent(p.ua)) {
        return Response.json({ ok: true, changed: false });
      }
      if (store.getLaunch(id)) {
        return Response.json(
          { ok: false, error: "profile is currently open; close it before converting its device persona" },
          { status: 409 },
        );
      }
      const conversion = convertMobilePersonaToDesktop(p);
      store.upsertProfile(conversion.profile);
      return Response.json({
        ok: true,
        changed: true,
        platform: conversion.platform,
        resolution: `${conversion.profile.screenWidth}x${conversion.profile.screenHeight}`,
        screenChanged: conversion.screenChanged,
      });
    } catch (e) {
      const error = msg(e);
      const status = /currently open|in use/i.test(error) ? 409 : 500;
      return Response.json({ ok: false, error }, { status });
    }
  }

  const action = pathname.match(/^\/ui\/api\/profiles\/([^/]+)\/(open|close|clear-cache)$/);
  if (action && req.method === "POST") {
    const rejected = rejectUntrustedCrossOrigin(req);
    if (rejected) return rejected;
    const id = decodeURIComponent(action[1]!);
    const profile = store.getProfile(id);
    if (!profile) return Response.json({ ok: false, error: "no such profile" }, { status: 404 });
    try {
      if (action[2] === "open") {
        const r = await launcher.start(id);
        options.scripts?.scheduler?.enqueueOpen(id);
        return openResponse(profile, r);
      }
      if (action[2] === "close") {
        const launch = store.getLaunch(id);
        await launcher.captureLocalSession(id);
        return (await launcher.stop(id, launch ?? undefined))
          ? Response.json({ ok: true })
          : Response.json({ ok: false, error: "browser teardown unconfirmed" }, { status: 500 });
      }
      const r = await launcher.clearCache(id);
      return Response.json({ ok: true, cleared: r.cleared });
    } catch (e) {
      // A preflight refusal says what happened and what to do instead of its bare code.
      return Response.json({ ok: false, error: e instanceof BrowserLaunchError && e.guidance ? e.guidance : msg(e) }, { status: 500 });
    }
  }

  return Response.json({ error: `unknown ui route: ${pathname}` }, { status: 404 });
}

function importOverridesFromForm(form: FormData): ImportOverrides {
  const override: ImportOverrides = {};
  const group = form.get("group");
  if (typeof group === "string" && group.trim()) override.group = group.trim();
  const platform = form.get("platform");
  if (typeof platform === "string" && platform.trim()) override.platform = platform.trim();
  return override;
}
