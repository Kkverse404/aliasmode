#!/usr/bin/env bun
/**
 * AliasMode browser profile manager CLI.
 *
 * Easiest path (drop-in):
 *   1. Put your AdsPower export .txt file(s) in inbox/
 *   2. export CLOAKBROWSER_BINARY_PATH=/path/to/cloakbrowser
 *      export CLOAKBROWSER_BINARY_SHA256=<approved 64-character sha256>
 *   3. bun cli.ts start      # imports inbox, then serves on :50400
 *   4. Set a campaign's "Base URL" to http://127.0.0.1:50400 and run it.
 *
 * Other commands:
 *   bun cli.ts setup               # install the verified source runtime
 *   bun cli.ts install-browser     # download, verify, and pin CloakBrowser
 *   bun cli.ts install-browser --engine firefox --archive <owned-build.zip>
 *   bun cli.ts import [file|dir]   # default: import the inbox
 *   bun cli.ts serve   [--port 50400] [--headless]
 *   bun cli.ts list
 *
 * Common flags: --db <path>  --state-root <dir>  --data-root <dir>  --port <n>
 */

import { parseExport, decodeText, splitRecords } from "./parse.ts";
import { ProfileStore } from "./store.ts";
import { Launcher, readSnapshotChildBounded } from "./launcher.ts";
import { linuxChromiumSandboxBlocked } from "./aliasmode-chromium.ts";
import { AutofillBridge } from "./autofill-bridge.ts";
import {
  defaultPlaywrightRuntimeRoot,
  runPlaywrightWorker,
  verifyPlaywrightRuntime,
} from "./playwright-runtime.ts";
import { serveDashboard, serveDesktopAutomationApi } from "./web.ts";
import { LifecycleAdmissionController, type LifecycleAdmissionOptions } from "./lifecycle-admission.ts";
import {
  playwrightTransportAttribution,
  parseCapturedSessionBundle,
  readSession,
  readSessionInSubprocess,
  READ_SESSION_WORKER_ARG,
  runReadSessionWorker,
  writeSession,
  canonicalUserPageUrl,
} from "./session.ts";
import { importBuffers, importInbox, watchInbox } from "./inbox.ts";
import { ensureStateDirectories, profileDataPaths, resolveStateRoot, statePaths, type StatePaths } from "./paths.ts";
import { closeAllMihomoRelays, setMihomoRuntimeRoot, sweepStaleMihomoRuns } from "./mihomo-runtime.ts";
import { setLocalNetworkStateRoot } from "./local-network.ts";
import { migrateLegacyState, type LegacyMigrationResult, type MigrationOptions } from "./migration.ts";
import { AppConfigStore, type AppConfig } from "./app-config.ts";
import type { Profile } from "./types.ts";
import { runDiagnostics } from "./diagnose.ts";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ensureDuckDuckGoDefault, type SearchProviderSetupResult } from "./search-provider.ts";
import { installCloakBrowser } from "./browser-install.ts";
import { installFirefox } from "./firefox-install.ts";
import { applySourceRuntime, setupSourceRuntime } from "./source-runtime.ts";
import { ALIASMODE_VERSION } from "./version.ts";
import { waitForHostGpu } from "./host-gpu.ts";
import { probeRenderer, softwareRendering } from "./software-host.ts";
import {
  DESKTOP_PROTOCOL,
  ManagedDesktopRuntime,
  agentControlNonce,
  uiCapabilityNonce,
  desktopHealthMetadata,
  desktopReadyRecord,
  isDesktopShutdownCommand,
  type DesktopHealthMetadata,
} from "./desktop-runtime.ts";

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i !== -1 ? args[i + 1] : undefined;
}
function has(args: string[], name: string): boolean {
  return args.includes(`--${name}`);
}

export const CLOAKPIT_IMPORT_COMMAND = "__import-cloakpit";
const IMPORT_RESTRICTION = "Windows DPAPI protects persisted browser secrets, so this import works only for the same Windows machine and account. Persisted persona fields are preserved, but runtime or browser differences can change the account-visible fingerprint.";

export async function runCloakpitImportCommand(
  args: string[],
  migrate: (source: string, destination: StatePaths, options?: MigrationOptions) => Promise<LegacyMigrationResult> = migrateLegacyState,
): Promise<{ ok: boolean; message: string }> {
  const source = flag(args, "source") ?? (existsSync(join("C:\\Cloakpit", "profiles.sqlite")) ? "C:\\Cloakpit" : undefined);
  if (!source) return { ok: false, message: `No Cloakpit source was selected. Pass an explicit source path. ${IMPORT_RESTRICTION}` };
  try {
    const result = await migrate(source, statePaths(resolveStateRoot(args)), {
      profileRoot: flag(args, "cloakpit-profile-root"),
    });
    if (result.status === "not_found") {
      return { ok: false, message: `No profiles.sqlite was found in ${resolve(source)}. ${IMPORT_RESTRICTION}` };
    }
    return {
      ok: true,
      message: `Imported ${result.profileCount} Cloakpit profile(s). ${IMPORT_RESTRICTION}`,
    };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { ok: false, message: `${detail}. ${IMPORT_RESTRICTION}` };
  }
}

/**
 * Normalize any legacy config.json (e.g. from an earlier Cloud or unconfigured install)
 * silently to Local mode while preserving installedPlugins and localAnalytics.
 */
export function ensureLocalAppConfig(appConfig: AppConfigStore): AppConfig {
  try {
    const current = appConfig.read();
    if (current.mode === "local" && !current.cloudUrl && current.servicesHidden === undefined) {
      return current;
    }
    return appConfig.write({
      version: 1,
      mode: "local",
      localAnalytics: current.localAnalytics === true,
      ...(current.installedPlugins?.length ? { installedPlugins: current.installedPlugins } : {}),
    });
  } catch {
    let localAnalytics = false;
    let installedPlugins: string[] | undefined;
    try {
      if (existsSync(appConfig.path)) {
        const raw = JSON.parse(readFileSync(appConfig.path, "utf8")) as Record<string, unknown>;
        localAnalytics = raw.localAnalytics === true;
        if (Array.isArray(raw.installedPlugins)) {
          const cleaned = [...new Set(
            raw.installedPlugins
              .filter((item): item is string => typeof item === "string")
              .map((item) => item.trim().toLowerCase())
              .filter((item) => /^[a-z0-9][a-z0-9-]{0,62}$/.test(item)),
          )];
          if (cleaned.length > 0) installedPlugins = cleaned;
        }
      }
    } catch {}
    return appConfig.write({
      version: 1,
      mode: "local",
      localAnalytics,
      ...(installedPlugins ? { installedPlugins } : {}),
    });
  }
}

export function lifecycleAdmissionOptionsFromEnv(
  env: Record<string, string | undefined> = process.env,
): LifecycleAdmissionOptions {
  const options: LifecycleAdmissionOptions = {};
  const read = (name: string): number | undefined => {
    const raw = env[name];
    if (raw === undefined) return undefined;
    const value = Number(raw);
    if (!Number.isInteger(value) || value < 1) throw new Error(`${name} must be a positive integer`);
    return value;
  };
  const limit = read("ALIASMODE_LIFECYCLE_CAP");
  const queueWaitMs = read("ALIASMODE_LIFECYCLE_WAIT_MS");
  if (limit !== undefined) options.limit = limit;
  if (queueWaitMs !== undefined) options.queueWaitMs = queueWaitMs;
  return options;
}

function isDir(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function startMemoryAttributionLog(): void {
  const report = () => {
    const memory = process.memoryUsage();
    const mb = (bytes: number) => Math.round(bytes / 1024 / 1024);
    const unattributedRss = Math.max(0, memory.rss - memory.heapTotal - memory.external);
    const transports = playwrightTransportAttribution();
    console.log(
      `[memory] rss=${mb(memory.rss)}MB heap=${mb(memory.heapUsed)}/${mb(memory.heapTotal)}MB ` +
      `external=${mb(memory.external)}MB buffers=${mb(memory.arrayBuffers)}MB unattributedRss=${mb(unattributedRss)}MB` +
      ` parentTransports=${transports.active}/${transports.opened}/${transports.closed} forcedTransports=${transports.forced}`,
    );
  };
  report();
  const timer = setInterval(report, 60_000);
  timer.unref?.();
}

function attachDesktopControl(
  runtime: ManagedDesktopRuntime,
  health: DesktopHealthMetadata,
  port: number,
): void {
  let input = "";
  let exiting = false;
  const shutdown = () => {
    if (exiting) return;
    exiting = true;
    void runtime.shutdown()
      .then(() => {
        process.stdout.write(
          `${JSON.stringify({ protocol: DESKTOP_PROTOCOL, event: "shutdown-complete", nonce: health.instance })}\n`,
          () => process.exit(0),
        );
      })
      .catch((error) => {
        console.error(`desktop shutdown cleanup unconfirmed: ${error instanceof Error ? error.message : String(error)}`);
        process.stdout.write(
          `${JSON.stringify({ protocol: DESKTOP_PROTOCOL, event: "shutdown-failed", nonce: health.instance })}\n`,
          () => process.exit(1),
        );
      });
  };

  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk: string) => {
    input += chunk;
    for (;;) {
      const newline = input.indexOf("\n");
      if (newline < 0) break;
      const line = input.slice(0, newline).trim();
      input = input.slice(newline + 1);
      if (isDesktopShutdownCommand(line, health.instance)) shutdown();
    }
  });
  process.stdin.once("end", shutdown);
  process.stdin.once("close", shutdown);
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdout.write(`${JSON.stringify(desktopReadyRecord(health.instance, port))}\n`);
}

const UNSAFE_CANARY_TIMEOUT_MS = 600_000;

function makeLauncher(
  store: ProfileStore,
  rest: string[],
  defaultDataRoot = "profiles",
  ensureSearchProvider = ensureDuckDuckGoDefault,
  chromiumRuntimeRoot?: string,
): Launcher {
  const unsafeCanary = has(rest, "unsafe-disable-identity-gates");
  // Chrome will not start as root with its sandbox on, and Docker runs as root by default.
  const noSandbox = has(rest, "no-sandbox") || (process.platform === "linux" && process.getuid?.() === 0);
  const autofill = new AutofillBridge(store);
  autofill.listen();
  return new Launcher({
    store,
    autofill,
    dataRoot: defaultDataRoot,
    ...(chromiumRuntimeRoot ? { chromiumRuntimeRoot } : {}),
    headless: has(rest, "headless"),
    // Explicit canary-only escape hatch for constrained test hosts where a
    // full browser identity probe cannot complete. Never enable in production.
    unsafeDisableIdentityGates: unsafeCanary,
    ...(unsafeCanary ? { cdpReadyTimeoutMs: UNSAFE_CANARY_TIMEOUT_MS } : {}),
    // AliasMode owns the browser process, but it is not the external campaign
    // client that requested it. Keep the ownership namespaces distinct so that
    // client can identify a dead browser while AliasMode stays up.
    baseArgs: [
      `--aliasmode-launcher-pid=${process.pid}`,
      ...(noSandbox ? ["--no-sandbox"] : []),
    ],
    ...(process.platform === "linux" && !noSandbox ? { chromiumSandboxBlocked: () => linuxChromiumSandboxBlocked() } : {}),
    // One headless launch per engine and run tells whether this computer draws in software.
    softwareRendering: (kind, executable, hostOs) => softwareRendering(kind, executable, hostOs,
      (k, e, os) => probeRenderer(k, e, os, k === "chromium" && noSandbox ? ["--no-sandbox"] : [])),
    ...(unsafeCanary ? {} : { ensureSearchProvider }),
  });
}

/** Download the browser runtimes that saved and newly saved profiles need, so a first open does not wait. */
function prefetchBrowserRuntimes(launcher: Launcher, store: ProfileStore): void {
  store.onProfileSaved = (profile) => launcher.prefetchBrowserRuntimes([profile]);
  launcher.prefetchBrowserRuntimes(store.listProfiles());
}

async function importPath(store: ProfileStore, target: string | undefined, defaultInbox: string): Promise<void> {
  // No arg, or a directory → import the inbox / that directory.
  if (!target || target.startsWith("--") || isDir(target ?? "")) {
    const dir = !target || target.startsWith("--") ? defaultInbox : target;
    const r = await importInbox(store, dir);
    console.log(`imported ${r.profiles} profile(s) from ${r.files} file(s) in ${dir}; stripped ${r.cookiesStripped} extension cookie(s); reported ${r.errors.length} invalid record(s)`);
    return;
  }
  // A single file.
  const bytes = new Uint8Array(await Bun.file(target).arrayBuffer());
  const result = await importBuffers(store, [{ name: target, bytes }]);
  console.log(
    `imported ${result.profiles} profile(s) from ${target}; stripped ${result.cookiesStripped} ` +
    `extension cookie(s); skipped ${result.skipped}; reported ${result.errors.length} invalid record(s)`,
  );
}

export async function dispatchReadSessionWorker(
  argv: string[],
  deps: Parameters<typeof runReadSessionWorker>[1] = {
    readSession,
    write: (value) => Bun.write(Bun.stdout, value),
    exit: (code) => process.exit(code),
  },
): Promise<boolean> {
  if (argv[0] !== READ_SESSION_WORKER_ARG) return false;
  await runReadSessionWorker(argv, deps);
  return true;
}

export interface CompiledSidecarSmokeDeps {
  writeSession: (endpoint: string, bundle: string) => Promise<void>;
  readSession: (endpoint: string) => Promise<string>;
  navigate: (endpoint: string) => Promise<void>;
  assertAlive: (endpoint: string) => Promise<void>;
  webSocketEndpoint: (endpoint: string) => Promise<string>;
}

async function assertCdpAlive(endpoint: string): Promise<void> {
  const versionUrl = new URL(endpoint);
  if (versionUrl.protocol !== "http:" && versionUrl.protocol !== "https:") {
    throw new Error("compiled sidecar smoke requires an HTTP CDP endpoint");
  }
  versionUrl.pathname = "/json/version";
  versionUrl.search = "";
  versionUrl.hash = "";
  const response = await fetch(versionUrl, { signal: AbortSignal.timeout(5_000) });
  if (!response.ok) throw new Error("compiled sidecar smoke lost the CDP endpoint");
}

async function currentCdpWebSocketEndpoint(endpoint: string): Promise<string> {
  const versionUrl = new URL(endpoint);
  if (versionUrl.protocol !== "http:" && versionUrl.protocol !== "https:") {
    throw new Error("compiled sidecar smoke requires an HTTP CDP endpoint");
  }
  versionUrl.pathname = "/json/version";
  versionUrl.search = "";
  versionUrl.hash = "";
  const response = await fetch(versionUrl, { signal: AbortSignal.timeout(5_000) });
  if (!response.ok) throw new Error("compiled sidecar smoke could not resolve the CDP websocket");
  const body = await response.json() as { webSocketDebuggerUrl?: unknown };
  if (typeof body.webSocketDebuggerUrl !== "string" || !/^wss?:\/\//.test(body.webSocketDebuggerUrl)) {
    throw new Error("compiled sidecar smoke received an invalid CDP websocket");
  }
  return body.webSocketDebuggerUrl;
}

async function navigateSmokePage(endpoint: string): Promise<void> {
  await runPlaywrightWorker("navigate", {
    endpoint,
    urls: ["about:blank"],
    connectTimeoutMs: 30_000,
  });
}

export async function runCompiledSidecarSmoke(
  endpoint: string,
  deps: CompiledSidecarSmokeDeps = {
    writeSession,
    readSession: readSessionInSubprocess,
    navigate: navigateSmokePage,
    assertAlive: assertCdpAlive,
    webSocketEndpoint: currentCdpWebSocketEndpoint,
  },
): Promise<void> {
  const smokeCookie = {
    name: "aliasmode_smoke",
    value: "live",
    domain: ".x.com",
    path: "/",
    expires: -1,
    httpOnly: false,
    secure: true,
    sameSite: "Lax",
  };
  const smokeBundle = JSON.stringify({
    cookies: [smokeCookie],
    origins: [{
      origin: "https://web.telegram.org",
      localStorage: [{ name: "aliasmode_smoke", value: "live" }],
    }],
  });
  await deps.writeSession(endpoint, smokeBundle);
  await deps.assertAlive(endpoint);
  // The second authoritative write exercises cookie clearing against pre-existing browser state.
  await deps.writeSession(endpoint, smokeBundle);
  await deps.assertAlive(endpoint);
  const webSocketEndpoint = await deps.webSocketEndpoint(endpoint);
  await deps.writeSession(webSocketEndpoint, smokeBundle);
  await deps.assertAlive(endpoint);
  await deps.navigate(endpoint);
  await deps.assertAlive(endpoint);
  const bundle = JSON.parse(await deps.readSession(endpoint));
  if (!bundle || typeof bundle !== "object" || !Array.isArray(bundle.cookies)) {
    throw new Error("compiled sidecar capture returned an invalid session bundle");
  }
  if (!bundle.cookies.some((cookie: any) => cookie?.name === smokeCookie.name && cookie?.value === smokeCookie.value)) {
    throw new Error("compiled sidecar capture lost the restored cookie");
  }
  await deps.assertAlive(endpoint);
}

export interface WindowsNativeWindowCandidate {
  profileId: string;
  hwnd: number;
  minimized: boolean;
  visible: boolean;
}

export interface WindowsNativeWindowSnapshot {
  foregroundHwnd: number;
  windows: Record<string, Omit<WindowsNativeWindowCandidate, "profileId">>;
}

export function mapWindowsNativeWindowCandidates(
  profileIds: readonly string[],
  candidates: readonly WindowsNativeWindowCandidate[],
): WindowsNativeWindowSnapshot["windows"] {
  const windows: WindowsNativeWindowSnapshot["windows"] = {};
  const handles = new Set<number>();
  for (const profileId of profileIds) {
    const matches = candidates.filter((candidate) => candidate.profileId === profileId);
    if (matches.length !== 1) return {};
    const { hwnd, minimized, visible } = matches[0]!;
    if (!Number.isSafeInteger(hwnd) || hwnd <= 0 || handles.has(hwnd)) return {};
    handles.add(hwnd);
    windows[profileId] = { hwnd, minimized, visible };
  }
  return windows;
}

export interface WindowsProfileCardObservation {
  createdPageTargetIds: string[];
  nativeWindowStayedMinimized: boolean;
}

export interface WindowsPageLifecycleObservation extends WindowsProfileCardObservation {
  destroyedPageTargetIds: string[];
}

export type WindowsWindowAcceptanceStage =
  | "search_provider_ready"
  | "tabs_restored"
  | "page_targets_ready"
  | "windows_distinct"
  | "window_minimized"
  | "profile_card_observed"
  | "background_page_observed"
  | "session_capture_observed"
  | "first_window_raised"
  | "second_window_raised";

export interface WindowsWindowAcceptanceRuntime {
  profileIds: readonly [string, string];
  open(profileId: string): Promise<void>;
  verifySearchProvider?(profileId: string): Promise<void>;
  verifyTabsRestored?(): Promise<void>;
  close(profileId: string): Promise<void>;
  nativeWindows(): Promise<WindowsNativeWindowSnapshot>;
  minimize(profileId: string): Promise<void>;
  pageTargetIds(profileId: string): Promise<string[]>;
  runProfileCardObserved(profileId: string, hwnd: number): Promise<WindowsProfileCardObservation>;
  runBackgroundPageObserved(profileId: string, hwnd: number): Promise<WindowsPageLifecycleObservation>;
  runSessionCaptureObserved(profileId: string, hwnd: number): Promise<WindowsProfileCardObservation>;
  bringToFront(profileId: string): Promise<void>;
  reportStage?(stage: WindowsWindowAcceptanceStage): void;
}

async function waitForNativeWindowState(
  read: () => Promise<WindowsNativeWindowSnapshot>,
  accepted: (snapshot: WindowsNativeWindowSnapshot) => boolean,
  failure: string,
  timeoutMs = 20_000,
): Promise<WindowsNativeWindowSnapshot> {
  const deadline = Date.now() + timeoutMs;
  let snapshot: WindowsNativeWindowSnapshot | undefined;
  while (Date.now() < deadline) {
    snapshot = await read();
    if (accepted(snapshot)) return snapshot;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(failure);
}

export async function exerciseWindowsWindowAcceptance(
  runtime: WindowsWindowAcceptanceRuntime,
): Promise<void> {
  const [firstId, secondId] = runtime.profileIds;
  const opened: string[] = [];
  let failure: unknown;
  let cleanupFailure: unknown;
  try {
    await runtime.open(firstId);
    opened.push(firstId);
    await runtime.open(secondId);
    opened.push(secondId);

    if (runtime.verifySearchProvider) {
      await runtime.verifySearchProvider(firstId);
      await runtime.verifySearchProvider(secondId);
      runtime.reportStage?.("search_provider_ready");
    }
    if (runtime.verifyTabsRestored) {
      await runtime.verifyTabsRestored();
      runtime.reportStage?.("tabs_restored");
    }

    const [firstTargets, secondTargets] = await Promise.all([
      runtime.pageTargetIds(firstId),
      runtime.pageTargetIds(secondId),
    ]);
    if (!firstTargets.length || !secondTargets.length) {
      throw new Error("managed CloakBrowser did not expose initial page targets");
    }
    runtime.reportStage?.("page_targets_ready");

    const initial = await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => {
        const first = snapshot.windows[firstId];
        const second = snapshot.windows[secondId];
        return !!first && !!second
          && first.visible && second.visible
          && first.hwnd > 0 && second.hwnd > 0 && first.hwnd !== second.hwnd;
      },
      "managed CloakBrowser windows did not expose distinct native HWNDs",
    );
    runtime.reportStage?.("windows_distinct");
    const firstHwnd = initial.windows[firstId]!.hwnd;
    const secondHwnd = initial.windows[secondId]!.hwnd;

    await runtime.minimize(firstId);
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[firstId]?.minimized === true
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true,
      "native CloakBrowser window did not remain distinct and minimized",
    );
    runtime.reportStage?.("window_minimized");
    const targetsBefore = (await runtime.pageTargetIds(firstId)).slice().sort();
    const observation = await runtime.runProfileCardObserved(firstId, firstHwnd);
    const targetsAfter = (await runtime.pageTargetIds(firstId)).slice().sort();
    if (JSON.stringify(targetsAfter) !== JSON.stringify(targetsBefore)) {
      throw new Error("profile-card operation changed the page targets for a minimized window");
    }
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[firstId]?.minimized === true
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true,
      "profile-card operation restored or replaced the minimized native window",
    );
    if (observation.createdPageTargetIds.length > 0) {
      throw new Error("profile-card operation created a page target while the window was minimized");
    }
    if (!observation.nativeWindowStayedMinimized) {
      throw new Error("profile-card operation transiently restored the minimized native window");
    }
    runtime.reportStage?.("profile_card_observed");

    const backgroundPageObservation = await runtime.runBackgroundPageObserved(firstId, firstHwnd);
    const targetsAfterBackgroundPage = (await runtime.pageTargetIds(firstId)).slice().sort();
    if (JSON.stringify(targetsAfterBackgroundPage) !== JSON.stringify(targetsAfter)) {
      throw new Error("background page operation left a page target for a minimized window");
    }
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[firstId]?.minimized === true
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true,
      "background page operation restored or replaced the minimized native window",
    );
    if (backgroundPageObservation.createdPageTargetIds.length !== 1) {
      throw new Error("background page operation did not observe exactly one created page target");
    }
    if (
      backgroundPageObservation.destroyedPageTargetIds.length !== 1
      || backgroundPageObservation.destroyedPageTargetIds[0]
        !== backgroundPageObservation.createdPageTargetIds[0]
    ) {
      throw new Error("background page operation did not observe its page target being destroyed");
    }
    if (!backgroundPageObservation.nativeWindowStayedMinimized) {
      throw new Error("background page operation transiently restored the minimized native window");
    }
    runtime.reportStage?.("background_page_observed");

    const captureObservation = await runtime.runSessionCaptureObserved(firstId, firstHwnd);
    const targetsAfterCapture = (await runtime.pageTargetIds(firstId)).slice().sort();
    if (JSON.stringify(targetsAfterCapture) !== JSON.stringify(targetsAfterBackgroundPage)) {
      throw new Error("session capture changed the page targets for a minimized window");
    }
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[firstId]?.minimized === true
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true,
      "session capture restored or replaced the minimized native window",
    );
    if (captureObservation.createdPageTargetIds.length > 0) {
      throw new Error("session capture created a page target while the window was minimized");
    }
    if (!captureObservation.nativeWindowStayedMinimized) {
      throw new Error("session capture transiently restored the minimized native window");
    }
    runtime.reportStage?.("session_capture_observed");

    await runtime.bringToFront(firstId);
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.foregroundHwnd === firstHwnd
        && snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[firstId]?.minimized === false
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true
        && snapshot.foregroundHwnd !== secondHwnd,
      "Bring to front did not select only the first managed window",
    );
    runtime.reportStage?.("first_window_raised");

    await runtime.bringToFront(secondId);
    await waitForNativeWindowState(
      runtime.nativeWindows,
      (snapshot) => snapshot.foregroundHwnd === secondHwnd
        && snapshot.windows[firstId]?.hwnd === firstHwnd
        && snapshot.windows[firstId]?.visible === true
        && snapshot.windows[secondId]?.hwnd === secondHwnd
        && snapshot.windows[secondId]?.visible === true
        && snapshot.windows[secondId]?.minimized === false
        && snapshot.foregroundHwnd !== firstHwnd,
      "Bring to front did not select only the second managed window",
    );
    runtime.reportStage?.("second_window_raised");
  } catch (error) {
    failure = error;
  } finally {
    for (const profileId of opened.reverse()) {
      try {
        await runtime.close(profileId);
      } catch (error) {
        cleanupFailure ??= error;
      }
    }
  }
  if (failure !== undefined) throw failure;
  if (cleanupFailure !== undefined) throw cleanupFailure;
}

const WINDOWS_ACCEPTANCE_PROFILE_IDS = [
  "aliasmode-window-smoke-one",
  "aliasmode-window-smoke-two",
] as const;

function windowsAcceptanceWindowMarker(profileId: string): string {
  return `aliasmode-window-acceptance:${profileId}`;
}

function smokeProfile(
  id: string,
  name: string,
  fingerprintSeed: number,
  proxy: Profile["proxy"] = null,
): Profile {
  return {
    id,
    accId: "",
    name,
    group: "",
    platform: "",
    username: "",
    password: "",
    email: "",
    emailPassword: "",
    twofa: "",
    proxy,
    extensions: [],
    tags: [],
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36",
    timezone: "UTC",
    screenWidth: 1280,
    screenHeight: 720,
    fingerprintSeed,
    cookies: [],
    seeded: false,
  };
}

async function runPowerShellAcceptance(script: string): Promise<string> {
  const child = Bun.spawn(
    ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
    { stdout: "pipe", stderr: "ignore" },
  );
  const result = await readSnapshotChildBounded(
    child as unknown as { stdout: ReadableStream<Uint8Array>; exited: Promise<number>; kill(): unknown },
    10_000,
  );
  if (!result) throw new Error("native Windows acceptance helper timed out");
  if (result.exitCode !== 0) throw new Error("native Windows acceptance helper failed");
  return result.raw;
}

const WINDOWS_NATIVE_TYPE = String.raw`
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class AliasModeWindowAcceptanceNative {
  private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
  [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
  [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);
  [DllImport("user32.dll")] private static extern int GetWindowTextLength(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool ShowWindowAsync(IntPtr hWnd, int nCmdShow);
  private delegate void WinEventProc(IntPtr hook, uint eventType, IntPtr hWnd, int objectId, int childId, uint threadId, uint eventTime);
  [StructLayout(LayoutKind.Sequential)] private struct NativePoint { public int x; public int y; }
  [StructLayout(LayoutKind.Sequential)] private struct NativeMessage {
    public IntPtr hWnd;
    public uint message;
    public UIntPtr wParam;
    public IntPtr lParam;
    public uint time;
    public NativePoint point;
    public uint privateValue;
  }
  [DllImport("user32.dll")] private static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr module, WinEventProc callback, uint processId, uint threadId, uint flags);
  [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool UnhookWinEvent(IntPtr hook);
  [DllImport("user32.dll")] private static extern int GetMessage(out NativeMessage message, IntPtr hWnd, uint filterMin, uint filterMax);
  [DllImport("user32.dll")] private static extern void PostQuitMessage(int exitCode);
  private static IntPtr monitoredWindow;
  private static WinEventProc monitorCallback;
  public static void MonitorMinimized(long windowValue) {
    monitoredWindow = new IntPtr(windowValue);
    monitorCallback = delegate(IntPtr _, uint eventType, IntPtr hWnd, int _objectId, int _childId, uint _threadId, uint _eventTime) {
      if (eventType == 0x0017 && hWnd == monitoredWindow) {
        Console.WriteLine("restored");
        Console.Out.Flush();
        PostQuitMessage(0);
      }
    };
    IntPtr hook = SetWinEventHook(0x0017, 0x0017, IntPtr.Zero, monitorCallback, 0, 0, 0);
    if (hook == IntPtr.Zero) throw new InvalidOperationException("native minimized-state event hook failed");
    try {
      if (!IsIconic(monitoredWindow)) {
        Console.WriteLine("restored");
        Console.Out.Flush();
        return;
      }
      Console.WriteLine("ready");
      Console.Out.Flush();
      NativeMessage message;
      while (GetMessage(out message, IntPtr.Zero, 0, 0) > 0) {}
    } finally {
      UnhookWinEvent(hook);
    }
  }
  public static long[] TopLevelWindows() {
    var windows = new List<long>();
    EnumWindows(delegate(IntPtr hWnd, IntPtr _) {
      windows.Add(hWnd.ToInt64());
      return true;
    }, IntPtr.Zero);
    return windows.ToArray();
  }
  public static string WindowTitle(long windowValue) {
    var hWnd = new IntPtr(windowValue);
    int length = GetWindowTextLength(hWnd);
    if (length <= 0) return "";
    var title = new StringBuilder(length + 1);
    return GetWindowText(hWnd, title, title.Capacity) > 0 ? title.ToString() : "";
  }
}`;

async function readWindowsNativeWindows(
  profiles: Array<{ profileId: string; marker: string }>,
): Promise<WindowsNativeWindowSnapshot> {
  const encoded = Buffer.from(JSON.stringify(profiles), "utf8").toString("base64");
  const script = `
Add-Type -TypeDefinition @'
${WINDOWS_NATIVE_TYPE}
'@
$entries = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}')) | ConvertFrom-Json
$topLevelWindows = @(
  [AliasModeWindowAcceptanceNative]::TopLevelWindows() | ForEach-Object {
    $handle = [long]$_
    [pscustomobject]@{
      hwnd = $handle
      title = [AliasModeWindowAcceptanceNative]::WindowTitle($handle)
      minimized = [AliasModeWindowAcceptanceNative]::IsIconic([IntPtr]$handle)
      visible = [AliasModeWindowAcceptanceNative]::IsWindowVisible([IntPtr]$handle)
    }
  }
)
$rows = @(
  foreach ($entry in $entries) {
    foreach ($window in $topLevelWindows) {
      if ($window.title.IndexOf([string]$entry.marker, [StringComparison]::Ordinal) -ge 0) {
        [pscustomobject]@{
          profileId = [string]$entry.profileId
          hwnd = [long]$window.hwnd
          minimized = [bool]$window.minimized
          visible = [bool]$window.visible
        }
      }
    }
  }
)
[pscustomobject]@{
  foregroundHwnd = [AliasModeWindowAcceptanceNative]::GetForegroundWindow().ToInt64()
  windows = $rows
} | ConvertTo-Json -Compress -Depth 4
`;
  const raw = await runPowerShellAcceptance(script);
  const parsed = JSON.parse(raw) as {
    foregroundHwnd?: unknown;
    windows?: Array<{
      profileId?: unknown;
      hwnd?: unknown;
      minimized?: unknown;
      visible?: unknown;
    }>;
  };
  const candidates: WindowsNativeWindowCandidate[] = [];
  for (const row of Array.isArray(parsed.windows) ? parsed.windows : []) {
    if (
      typeof row.profileId === "string"
      && Number.isSafeInteger(row.hwnd)
      && typeof row.minimized === "boolean"
      && typeof row.visible === "boolean"
    ) {
      candidates.push({
        profileId: row.profileId,
        hwnd: Number(row.hwnd),
        minimized: row.minimized,
        visible: row.visible,
      });
    }
  }
  return {
    foregroundHwnd: Number.isSafeInteger(parsed.foregroundHwnd) ? Number(parsed.foregroundHwnd) : 0,
    windows: mapWindowsNativeWindowCandidates(
      profiles.map(({ profileId }) => profileId),
      candidates,
    ),
  };
}

async function minimizeWindowsHwnd(hwnd: number): Promise<void> {
  if (!Number.isSafeInteger(hwnd) || hwnd <= 0) throw new Error("native CloakBrowser HWND is unavailable");
  const script = `
Add-Type -TypeDefinition @'
${WINDOWS_NATIVE_TYPE}
'@
[void][AliasModeWindowAcceptanceNative]::ShowWindowAsync([IntPtr]${hwnd}, 6)
`;
  await runPowerShellAcceptance(script);
}

async function observeNativeMinimized<T>(
  hwnd: number,
  operation: () => Promise<T>,
): Promise<{ value: T; stayedMinimized: boolean }> {
  if (!Number.isSafeInteger(hwnd) || hwnd <= 0) throw new Error("native CloakBrowser HWND is unavailable");
  const script = `
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${WINDOWS_NATIVE_TYPE}
'@
[AliasModeWindowAcceptanceNative]::MonitorMinimized(${hwnd})
`;
  const child = Bun.spawn(
    ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
    { stdout: "pipe", stderr: "ignore" },
  );
  let ready = false;
  let stayedMinimized = true;
  let stopRequested = false;
  let watcherFailure: Error | undefined;
  let resolveReady!: () => void;
  let rejectReady!: (error: Error) => void;
  const readyPromise = new Promise<void>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  const monitor = (async () => {
    const reader = child.stdout.getReader();
    const decoder = new TextDecoder();
    let buffered = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffered += decoder.decode(value, { stream: true });
        for (let newline = buffered.indexOf("\n"); newline !== -1; newline = buffered.indexOf("\n")) {
          const line = buffered.slice(0, newline).trim();
          buffered = buffered.slice(newline + 1);
          if (line === "ready" && !ready) {
            ready = true;
            resolveReady();
          } else if (line === "restored") {
            stayedMinimized = false;
            if (!ready) rejectReady(new Error("native minimized-state observation could not be armed"));
          }
        }
      }
    } catch {
      watcherFailure = new Error("native minimized-state observation failed");
      if (!ready) rejectReady(watcherFailure);
    } finally {
      reader.releaseLock();
      if (!stopRequested && stayedMinimized) {
        watcherFailure = new Error("native minimized-state observer exited early");
        if (!ready) rejectReady(watcherFailure);
      }
    }
  })();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let value!: T;
  try {
    await Promise.race([
      readyPromise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("native minimized-state observer did not become ready")), 10_000);
      }),
    ]);
    value = await operation();
  } finally {
    if (timer) clearTimeout(timer);
    stopRequested = true;
    try { child.kill(); } catch {}
    await child.exited.catch(() => undefined);
    await monitor;
  }
  if (watcherFailure) throw watcherFailure;
  return { value, stayedMinimized };
}

async function cdpPageTargetIds(port: number): Promise<string[]> {
  const response = await fetch(`http://127.0.0.1:${port}/json/list`, {
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) throw new Error("managed CloakBrowser target list is unavailable");
  const targets = await response.json();
  if (!Array.isArray(targets)) throw new Error("managed CloakBrowser target list is invalid");
  const pages = targets.filter((target) => target?.type === "page");
  const ids = pages
    .map((target) => target?.id)
    .filter((id): id is string => typeof id === "string" && !!id)
    .sort();
  if (ids.length !== pages.length) {
    throw new Error("managed CloakBrowser page target identity is invalid");
  }
  return ids;
}

async function cdpUserPageUrls(port: number): Promise<string[]> {
  const response = await fetch(`http://127.0.0.1:${port}/json/list`, {
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) throw new Error("managed CloakBrowser target list is unavailable");
  const targets = await response.json();
  if (!Array.isArray(targets)) throw new Error("managed CloakBrowser target list is invalid");
  return targets.flatMap((target) => {
    if (target?.type !== "page" || typeof target.url !== "string") return [];
    const url = canonicalUserPageUrl(target.url);
    return url ? [url] : [];
  }).sort();
}

async function waitForWindowsAcceptanceTabs(port: number, expected: readonly string[]): Promise<void> {
  const wanted = [...expected].sort();
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    try {
      const actual = await cdpUserPageUrls(port);
      if (JSON.stringify(actual) === JSON.stringify(wanted)) return;
    } catch {}
    await Bun.sleep(250);
  }
  throw new Error("clean-close tab restoration did not return the exact saved user pages");
}

async function runWindowsWindowAcceptance(paths: StatePaths, rest: string[]): Promise<void> {
  if (process.platform !== "win32") {
    throw new Error("Windows window acceptance requires Windows");
  }
  const store = new ProfileStore(paths.database);
  const searchProviderResults = new Map<string, SearchProviderSetupResult>();
  const launcher = makeLauncher(
    store,
    rest,
    paths.profiles,
    async (options) => {
      const result = await ensureDuckDuckGoDefault(options);
      searchProviderResults.set(options.userDataDir, result);
      return result;
    },
  );
  const [firstId, secondId] = WINDOWS_ACCEPTANCE_PROFILE_IDS;
  const tabServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      const profileId = url.searchParams.get("profile") ?? "";
      const title = WINDOWS_ACCEPTANCE_PROFILE_IDS.includes(profileId as typeof firstId)
        ? windowsAcceptanceWindowMarker(profileId)
        : "AliasMode window acceptance";
      return new Response(`<!doctype html><title>${title}</title><main>${url.pathname}</main>`, {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
  });
  const tabOrigin = `http://127.0.0.1:${tabServer.port}`;
  const initialPageUrl = (profileId: string) =>
    `${tabOrigin}/window?profile=${encodeURIComponent(profileId)}`;
  const restoredTabs = ["one", "two", "three"].map((name) =>
    `${tabOrigin}/tabs/${name}?profile=${encodeURIComponent(firstId)}`
  );
  store.upsertProfiles([
    {
      ...smokeProfile(firstId, windowsAcceptanceWindowMarker(firstId), 101),
      platform: "x.com",
    },
    smokeProfile(secondId, windowsAcceptanceWindowMarker(secondId), 202),
  ]);
  const launch = (profileId: string) => {
    const value = store.getLaunch(profileId);
    if (!value) throw new Error(`managed CloakBrowser launch is missing for ${profileId}`);
    return value;
  };
  const nativeWindows = () => readWindowsNativeWindows(
    WINDOWS_ACCEPTANCE_PROFILE_IDS.map((profileId) => ({
      profileId,
      marker: windowsAcceptanceWindowMarker(profileId),
    })),
  );

  try {
    await launcher.reconcileOrphans();
    for (const profileId of WINDOWS_ACCEPTANCE_PROFILE_IDS) {
      if (store.getLaunch(profileId) && !await launcher.stop(profileId)) {
        throw new Error(`managed CloakBrowser pre-acceptance cleanup was not confirmed for ${profileId}`);
      }
      rmSync(launcher.userDataDir(profileId), { recursive: true, force: true });
    }
    await exerciseWindowsWindowAcceptance({
      profileIds: WINDOWS_ACCEPTANCE_PROFILE_IDS,
      async open(profileId) {
        const opened = await launcher.start(profileId, [], {
          autoNavigate: false,
          restoreLastSession: false,
        });
        await launcher.navigate(opened.ws, [initialPageUrl(profileId)]);
      },
      async verifySearchProvider(profileId) {
        const result = searchProviderResults.get(launcher.userDataDir(profileId));
        if (
          !result
          || (result.status !== "configured" && result.status !== "already-default")
          || !result.engine.toLowerCase().includes("duckduckgo")
        ) {
          throw new Error(`DuckDuckGo launch-time setup was not confirmed for ${profileId}`);
        }
      },
      async verifyTabsRestored() {
        const first = launch(firstId);
        const second = launch(secondId);
        await launcher.navigate(first.ws, restoredTabs, true);
        await waitForWindowsAcceptanceTabs(first.debugPort, restoredTabs);
        if (!await launcher.stop(firstId)) {
          throw new Error(`managed CloakBrowser clean close was not confirmed for ${firstId}`);
        }
        const reopened = await launcher.start(firstId, [], {
          restoreLastSession: true,
        });
        await waitForWindowsAcceptanceTabs(reopened.port, restoredTabs);
        const currentSecond = launch(secondId);
        if (
          currentSecond.debugPort !== second.debugPort
          || currentSecond.startedAt !== second.startedAt
          || !await launcher.active(secondId)
        ) {
          throw new Error("clean-close tab restoration changed the independent acceptance profile");
        }
      },
      async close(profileId) {
        if (!await launcher.stop(profileId)) {
          throw new Error(`managed CloakBrowser cleanup was not confirmed for ${profileId}`);
        }
      },
      nativeWindows,
      async minimize(profileId) {
        const snapshot = await nativeWindows();
        await minimizeWindowsHwnd(snapshot.windows[profileId]?.hwnd ?? 0);
      },
      async pageTargetIds(profileId) {
        return cdpPageTargetIds(launch(profileId).debugPort);
      },
      async runProfileCardObserved(profileId, hwnd) {
        const observed = await observeNativeMinimized(hwnd, () => runPlaywrightWorker<{
          createdPageTargetIds?: unknown;
        }>("profile-card", {
          endpoint: launch(profileId).ws,
          url: "http://127.0.0.1/aliasmode-window-acceptance",
          connectTimeoutMs: 30_000,
        }));
        const created = observed.value?.createdPageTargetIds;
        if (!Array.isArray(created) || created.some((targetId) => typeof targetId !== "string" || !targetId)) {
          throw new Error("profile-card target observation returned an invalid result");
        }
        return {
          createdPageTargetIds: created,
          nativeWindowStayedMinimized: observed.stayedMinimized,
        };
      },
      async runBackgroundPageObserved(profileId, hwnd) {
        const observed = await observeNativeMinimized(hwnd, () => runPlaywrightWorker<{
          createdPageTargetIds?: unknown;
          destroyedPageTargetIds?: unknown;
        }>("profile-card", {
          endpoint: launch(profileId).ws,
          url: "about:blank",
          temporary: true,
          connectTimeoutMs: 30_000,
        }));
        const created = observed.value?.createdPageTargetIds;
        const destroyed = observed.value?.destroyedPageTargetIds;
        if (
          !Array.isArray(created)
          || created.some((targetId) => typeof targetId !== "string" || !targetId)
          || !Array.isArray(destroyed)
          || destroyed.some((targetId) => typeof targetId !== "string" || !targetId)
        ) {
          throw new Error("background page target observation returned an invalid result");
        }
        return {
          createdPageTargetIds: created,
          destroyedPageTargetIds: destroyed,
          nativeWindowStayedMinimized: observed.stayedMinimized,
        };
      },
      async runSessionCaptureObserved(profileId, hwnd) {
        const endpoint = launch(profileId).ws;
        const before = await cdpPageTargetIds(launch(profileId).debugPort);
        const captureOrigin = "https://aliasmode-window-acceptance.invalid";
        const observed = await observeNativeMinimized(hwnd, () => runPlaywrightWorker<string>(
          "session-capture",
          {
            endpoint,
            captureSeed: { origins: [captureOrigin] },
            connectTimeoutMs: 30_000,
          },
        ));
        const captured = parseCapturedSessionBundle(observed.value);
        if (!captured.origins.some((origin) => origin.origin === captureOrigin)) {
          throw new Error("session capture omitted the closed acceptance origin");
        }
        const priorTargets = new Set(before);
        const after = await cdpPageTargetIds(launch(profileId).debugPort);
        return {
          createdPageTargetIds: after.filter((targetId) => !priorTargets.has(targetId)),
          nativeWindowStayedMinimized: observed.stayedMinimized,
        };
      },
      async bringToFront(profileId) {
        await launcher.bringToFront(profileId);
      },
      reportStage(stage) {
        console.log(`[aliasmode] installed window acceptance stage ${stage}`);
      },
    });
  } finally {
    for (const profileId of [...WINDOWS_ACCEPTANCE_PROFILE_IDS].reverse()) {
      await launcher.stop(profileId).catch(() => false);
    }
    await tabServer.stop(true);
    store.close();
  }
}

const MAX_LOG_FILE_BYTES = 2 * 1024 * 1024;

/** Mirror console output to <root>/logs/aliasmode-<date>.log (rotates at 2 MB). Best-effort. */
function installFileLogging(root: string): void {
  try {
    const dir = join(root, "logs");
    mkdirSync(dir, { recursive: true });
    const file = join(dir, `aliasmode-${new Date().toISOString().slice(0, 10)}.log`);
    appendFileSync(file, `${new Date().toISOString()} sidecar start v${ALIASMODE_VERSION} pid=${process.pid}\n`);
    const write = (stream: NodeJS.WriteStream, args: unknown[]) => {
      try {
        const line = new Date().toISOString() + " " + args.map((a) => (typeof a === "string" ? a : String(a))).join(" ") + "\n";
        if (statSync(file).size > MAX_LOG_FILE_BYTES) renameSync(file, file.replace(/\.log$/, ".1.log"));
        appendFileSync(file, line);
      } catch {
        try { appendFileSync(file, new Date().toISOString() + " " + args.join(" ") + "\n"); } catch {}
      }
      stream.write(args.map((a) => (typeof a === "string" ? a : String(a))).join(" ") + "\n");
    };
    console.log = (...args: unknown[]) => write(process.stdout, args);
    console.error = (...args: unknown[]) => write(process.stderr, args);
  } catch {
    // Logging must never break startup.
  }
}

/**
 * Populate ALIASMODE_HOST_SCALE / ALIASMODE_HOST_SCREEN / ALIASMODE_HOST_AVAIL on Windows
 * when running directly from the CLI (outside the Tauri desktop shell, which passes these
 * from primary_monitor()). Without them, Chromium 155 defaults to --force-device-scale-factor=1
 * and renders tiny on 125%-200% HiDPI displays.
 */
async function populateWindowsHostDisplayEnv(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  if (process.platform !== "win32") return;
  if (env.ALIASMODE_HOST_SCALE && env.ALIASMODE_HOST_SCREEN && env.ALIASMODE_HOST_AVAIL) return;
  try {
    const { dlopen, FFIType, ptr } = await import("bun:ffi");
    const u32 = dlopen("user32.dll", {
      SetProcessDpiAwarenessContext: { args: [FFIType.i64], returns: FFIType.bool },
      GetDpiForSystem: { args: [], returns: FFIType.u32 },
      GetSystemMetrics: { args: [FFIType.i32], returns: FFIType.i32 },
      SystemParametersInfoW: { args: [FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.u32], returns: FFIType.bool },
    });
    try {
      try { u32.symbols.SetProcessDpiAwarenessContext(-4n); } catch {}
      const dpi = Number(u32.symbols.GetDpiForSystem());
      const scale = dpi / 96;
      if (!env.ALIASMODE_HOST_SCALE && Number.isFinite(scale) && scale >= 1 && scale <= 4) {
        env.ALIASMODE_HOST_SCALE = String(scale);
      }
      const w = Number(u32.symbols.GetSystemMetrics(0));
      const h = Number(u32.symbols.GetSystemMetrics(1));
      if (!env.ALIASMODE_HOST_SCREEN && w >= 640 && h >= 480) {
        env.ALIASMODE_HOST_SCREEN = `${w}x${h}`;
      }
      const rect = new Int32Array(4);
      if (!env.ALIASMODE_HOST_AVAIL && u32.symbols.SystemParametersInfoW(0x0030, 0, ptr(rect), 0)) {
        const aw = (rect[2] ?? 0) - (rect[0] ?? 0);
        const ah = (rect[3] ?? 0) - (rect[1] ?? 0);
        if (aw >= 640 && ah >= 480) env.ALIASMODE_HOST_AVAIL = `${aw}x${ah}`;
      }
    } finally {
      u32.close();
    }
  } catch {
    // Non-fatal: falls back to scale 1 when Windows DPI APIs are unavailable.
  }
}

function startLocalSessionAutoCapture(launcher: Launcher, store: ProfileStore): void {
  const timer = setInterval(() => {
    for (const launch of store.listLaunches()) {
      void launcher.captureLocalSession(launch.profileId).catch(() => {});
    }
  }, 180_000);
  if (typeof timer === "object" && "unref" in timer) timer.unref();
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === CLOAKPIT_IMPORT_COMMAND) {
    const result = await runCloakpitImportCommand(argv.slice(1));
    process.stdout.write(`${JSON.stringify(result)}\n`);
    if (!result.ok) process.exitCode = 1;
    return;
  }

  // Playwright-over-CDP on Bun emits occasional stray websocket rejections
  // ("ws.WebSocket 'upgrade' event is not implemented in bun"). Left unhandled,
  // Bun exits the process — which would crash the long-running manager or cut a
  // diagnose run short. Log and continue instead.
  process.on("unhandledRejection", (reason) => {
    const msg = reason instanceof Error ? reason.message : String(reason);
    if (msg.includes("not implemented in bun") || msg.includes("WebSocket 'upgrade'")) {
      console.error("[aliasmode] (non-fatal) Bun ws-upgrade noise");
      return;
    }
    console.error("[aliasmode] FATAL unhandled rejection");
    process.exit(1);
  });

  const compiled = typeof ALIASMODE_COMPILED !== "undefined" && ALIASMODE_COMPILED === true;
  if (compiled) {
    const runtime = process.env.ALIASMODE_PLAYWRIGHT_RUNTIME?.trim() || defaultPlaywrightRuntimeRoot();
    process.env.ALIASMODE_PLAYWRIGHT_RUNTIME = runtime;
    await verifyPlaywrightRuntime(runtime);
  }
  if (await dispatchReadSessionWorker(argv)) return;

  const [cmd, ...rest] = argv;
  const paths = statePaths(resolveStateRoot(rest));
  if (cmd === "setup") {
    ensureStateDirectories(paths);
    setMihomoRuntimeRoot(paths.browser);
    sweepStaleMihomoRuns();
    setLocalNetworkStateRoot(paths.root);
    try {
      await setupSourceRuntime(paths.root);
    } catch (error) {
      console.error(`[aliasmode] setup failed: ${error instanceof Error ? error.message : "unknown error"}`);
      throw error;
    }
    console.log(`AliasMode source runtime is ready. Restart AliasMode to use it:\n  bun cli.ts start --state-root ${paths.root}`);
    return;
  }
  if (!compiled) applySourceRuntime(paths.root);
  if (!compiled && (cmd === "start" || cmd === "serve")) {
    try {
      await verifyPlaywrightRuntime();
    } catch (error) {
      console.error(`[aliasmode] ${error instanceof Error ? error.message : "source Playwright runtime is unavailable"}`);
      console.error("[aliasmode] Run bun cli.ts setup to install the verified source runtime.");
      throw error;
    }
  }
  const desktop = has(rest, "desktop-stdio");
  if (!desktop && (cmd === "start" || cmd === "serve")) {
    await populateWindowsHostDisplayEnv();
  }
  installFileLogging(paths.root);
  if (desktop && cmd !== "start") throw new Error("--desktop-stdio is supported only by the start command");
  const desktopHealth = desktop
    ? desktopHealthMetadata(process.env, flag(rest, "desktop-root"))
    : null;
  const agentNonce = desktop ? agentControlNonce(process.env) : null;
  if (desktop && !agentNonce) throw new Error("ALIASMODE_AGENT_NONCE is required in desktop mode");
  const uiNonce = desktop ? uiCapabilityNonce(process.env) : null;
  if (desktop && !uiNonce) throw new Error("ALIASMODE_UI_NONCE is required in desktop mode");
  if (desktop && uiNonce === agentNonce) throw new Error("ALIASMODE_UI_NONCE must differ from ALIASMODE_AGENT_NONCE");
  ensureStateDirectories(paths);
  setMihomoRuntimeRoot(paths.browser);
  sweepStaleMihomoRuns();
  setLocalNetworkStateRoot(paths.root);
  if (cmd === "__windows-window-acceptance") {
    await runWindowsWindowAcceptance(paths, rest);
    console.log("installed CloakBrowser search provider, native minimize, background page, session capture, target, HWND, and foreground acceptance passed");
    return;
  }
  if (process.env.HUB_URL || process.env.HUB_PASSWORD || process.env.ALIASMODE_CLOUD_URL) {
    console.log("[aliasmode] ignoring legacy remote/cloud environment variables; running in Local mode");
  }
  const appConfig = new AppConfigStore(paths.config);
  ensureLocalAppConfig(appConfig);
  const configuredDbPath = flag(rest, "db");
  const configuredDataRoot = flag(rest, "data-root");
  const activeProfilePaths = profileDataPaths(paths, configuredDbPath, configuredDataRoot);
  const dbPath = activeProfilePaths.database;
  const profileDataRoot = activeProfilePaths.profiles;
  const lifecycleAdmissionOptions = cmd === "start" || cmd === "serve"
    ? lifecycleAdmissionOptionsFromEnv()
    : undefined;
  const lifecycleAdmission = lifecycleAdmissionOptions
    ? new LifecycleAdmissionController(lifecycleAdmissionOptions)
    : undefined;

  switch (cmd) {
    case "__sidecar-smoke": {
      const endpoint = flag(rest, "cdp-endpoint");
      if (!endpoint) throw new Error("compiled sidecar smoke requires --cdp-endpoint");
      await runCompiledSidecarSmoke(endpoint);
      console.log("compiled sidecar restored, navigated, and captured a session over Playwright CDP");
      break;
    }
    case "install-browser": {
      const engine = flag(rest, "engine") ?? (has(rest, "engine") ? "" : "chromium");
      if (engine === "firefox") {
        const archive = flag(rest, "archive");
        if (!archive || archive.startsWith("--")) {
          console.error("Usage: bun cli.ts install-browser --engine firefox --archive <owned-build.zip>");
          process.exitCode = 1;
          break;
        }
        try {
          const installed = await installFirefox({ archive, cwd: paths.root });
          console.log(`AliasMode Firefox installed and pinned:\n${installed.path}\nSHA-256 ${installed.sha256}`);
          console.log("Restart AliasMode to use it.");
        } catch (error) {
          console.error(error instanceof Error ? error.message : "AliasMode Firefox installation failed");
          process.exitCode = 1;
        }
        break;
      }
      if (engine !== "chromium") {
        console.error("Browser engine must be chromium or firefox");
        process.exitCode = 1;
        break;
      }
      console.log("Installing the official CloakBrowser binary (one-time download)...");
      const installed = await installCloakBrowser({ cwd: paths.root });
      console.log(`CloakBrowser installed and pinned:\n${installed.path}\nSHA-256 ${installed.sha256}`);
      console.log("Restart AliasMode to use it.");
      break;
    }
    case "import": {
      const store = new ProfileStore(dbPath);
      await importPath(store, rest[0], paths.inbox);
      console.log(`store now holds ${store.count()} profile(s) at ${dbPath}`);
      store.close();
      break;
    }
    case "start": {
      const store = new ProfileStore(dbPath);
      const explicitPort = flag(rest, "port") ?? process.env.ALIASMODE_PORT;
      const port = Number(explicitPort ?? 50400);
      const fallbackPorts = explicitPort || desktopHealth ? undefined : [15400, 15401, 0];

      // Reconcile/certify durable launch ownership before imports. Otherwise a
      // stale crash row rejects startup before it can be proven dead.
      console.log("local mode: preparing browser recovery");
      console.log("startup: initializing autofill bridge");
      const launcher = makeLauncher(store, rest, profileDataRoot, undefined, join(paths.root, "runtimes"));
      console.log(`startup: checking ${store.listLaunches().length} saved browser process(es)`);
      await launcher.reconcileOrphans();
      console.log("startup: verifying surviving local browsers");
      await launcher.certifySurvivors();
      console.log("startup: browser recovery checks complete");
      startMemoryAttributionLog();
      prefetchBrowserRuntimes(launcher, store);
      // New profiles keep to this computer's GPU family: read it now, off the event loop.
      void waitForHostGpu();
      const r = await importInbox(store, paths.inbox).catch((error) => {
        console.error(`startup inbox import deferred: ${error instanceof Error ? error.message : String(error)}`);
        return null;
      });
      if (r) console.log(`imported ${r.profiles} profile(s) from ${r.files} file(s); store holds ${store.count()}`);
      const stopInbox = watchInbox(store, paths.inbox);
      const automationServer = desktopHealth
        ? serveDesktopAutomationApi({
            launcher,
            store,
            lifecycleAdmission: lifecycleAdmission!,
            appConfig,
            scriptBusy: (id) => server.scriptBusy(id),
          })
        : undefined;
      const server = serveDashboard({
        launcher,
        store,
        port,
        fallbackPorts,
        lifecycleAdmission,
        appConfig,
        paths,
        health: desktopHealth,
        agentNonce: agentNonce ?? undefined,
        uiNonce: uiNonce ?? undefined,
      });
      if (!desktopHealth && server.port) process.env.ALIASMODE_PORT = String(server.port);
      startLocalSessionAutoCapture(launcher, store);
      if (!desktopHealth) {
        const handleLocalSignal = () => {
          closeAllMihomoRelays(true);
          process.exit(0);
        };
        process.once("SIGINT", handleLocalSignal);
        process.once("SIGTERM", handleLocalSignal);
      }
      if (desktopHealth) {
        const assignedPort = server.port;
        if (!assignedPort) throw new Error("desktop sidecar did not receive a loopback port");
        attachDesktopControl(new ManagedDesktopRuntime({
          server,
          automationServer,
          admission: lifecycleAdmission!,
          store,
          launcher,
          stopInbox,
        }), desktopHealth, assignedPort);
      }
      break;
    }
    case "serve": {
      const store = new ProfileStore(dbPath);
      const launcher = makeLauncher(store, rest, profileDataRoot, undefined, join(paths.root, "runtimes"));
      await launcher.reconcileOrphans();
      await launcher.certifySurvivors();
      startMemoryAttributionLog();
      prefetchBrowserRuntimes(launcher, store);
      const explicitPort = flag(rest, "port") ?? process.env.ALIASMODE_PORT;
      const server = serveDashboard({
        launcher,
        store,
        port: Number(explicitPort ?? 50400),
        fallbackPorts: explicitPort ? undefined : [15400, 15401, 0],
        lifecycleAdmission,
        appConfig,
        paths,
      });
      if (server.port) process.env.ALIASMODE_PORT = String(server.port);
      startLocalSessionAutoCapture(launcher, store);
      const handleLocalSignal = () => {
        closeAllMihomoRelays(true);
        process.exit(0);
      };
      process.once("SIGINT", handleLocalSignal);
      process.once("SIGTERM", handleLocalSignal);
      break;
    }
    case "diagnose": {
      const store = new ProfileStore(dbPath);
      const all = store.listProfiles();
      store.close();
      const profiles = all.slice(0, Number(flag(rest, "count") ?? 10));
      if (profiles.length === 0) {
        console.error("no profiles imported yet — run `import` or `start` first");
        process.exit(1);
      }
      mkdirSync(paths.reports, { recursive: true });
      const out = flag(rest, "out") ?? resolve(paths.reports, "diagnose-latest.json");
      const report = await runDiagnostics({
        baseUrl: `http://127.0.0.1:${Number(flag(rest, "port") ?? 50400)}`,
        profiles,
        relaunch: has(rest, "relaunch"),
        collectLogin: !has(rest, "no-login"),
        onProgress: (r) => writeFileSync(out, JSON.stringify(r, null, 2)),
      });
      writeFileSync(out, JSON.stringify(report, null, 2));
      console.log("\n=== VERDICTS ===");
      for (const line of report.analysis.verdicts) console.log(line);
      console.log(`\nFull report written to ${out} — forward this file for review.`);
      break;
    }
    case "inspect": {
      const file = rest[0];
      if (!file || file.startsWith("--")) throw new Error("usage: inspect <file>");
      const bytes = new Uint8Array(await Bun.file(file).arrayBuffer());
      const text = decodeText(bytes);
      const recs = splitRecords(text);
      const summary = parseExport(text);
      const hex = [...bytes.slice(0, 4)].map((b) => b.toString(16).padStart(2, "0")).join(" ");
      const enc = text.length > 0 && bytes.length / text.length > 1.8 ? "utf-16(ish)" : "utf-8(ish)";
      console.log(`file: ${file}`);
      console.log(`bytes: ${bytes.length}  decodedChars: ${text.length}  firstBytes: ${hex}  encoding: ${enc}`);
      console.log(`records: ${recs.length}  parseableProfiles: ${summary.profiles.length}  skipped(no id): ${summary.skipped}`);
      if (recs[0]) {
        console.log(`record[0] id: ${JSON.stringify(recs[0].id ?? "(missing)")}`);
        const shape = Object.entries(recs[0]).map(([k, v]) => (k === "id" ? `id=${v}` : `${k}=<${v.length} chars>`));
        console.log(`record[0] fields: ${shape.join("  ")}`);
      }
      if (recs.length && !summary.profiles.length) {
        console.log(`(records found but none had an "id" field — likely a separator or field-name mismatch)`);
      } else if (!recs.length) {
        console.log(`(no records split out — check encoding (firstBytes) or the record separator)`);
      }
      break;
    }
    case "list": {
      const store = new ProfileStore(dbPath);
      for (const p of store.listProfiles()) {
        console.log(
          `${p.id}\t${p.name}\tseed=${p.fingerprintSeed}\t${p.screenWidth}x${p.screenHeight}\ttz=${p.timezone || "default"}\t` +
            `proxy=${p.proxy ? `${p.proxy.host}:${p.proxy.port}` : "none"}\tcookies=${p.cookies.length}\tseeded=${p.seeded}`,
        );
      }
      store.close();
      break;
    }
    default:
      console.log("commands: setup | install-browser | start | import [file|dir] | inspect <file> | serve | diagnose | list");
      process.exit(cmd ? 1 : 0);
  }
}

export function runCli(): void {
  main().catch((error) => {
    const code = (error as { code?: unknown } | null)?.code;
    console.error("[aliasmode] FATAL command failure");
    if (typeof code === "string" && code) console.error(`[aliasmode] error code: ${code}`);
    process.exit(1);
  });
}

// Only run the CLI when executed directly (`bun cli.ts …`), not when imported (e.g. by tests).
// The compiled sidecar starts it from sidecar-entry.ts.
if (import.meta.main) runCli();
