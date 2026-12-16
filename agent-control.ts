import { createHash, randomBytes } from "node:crypto";
import { buildNewProfile, type NewProfileInput } from "./create.ts";
import { waitForHostGpu } from "./host-gpu.ts";
import { syncFirefoxTimezone } from "./firefox-config.ts";
import { callFirefoxOwner, type FirefoxOwner } from "./firefox-runtime.ts";
import { fetchDirectEgress } from "./egress.ts";
import { attachTimezones, lookupExitLocation, type FetchLike } from "./geoip.ts";
import { localeAfterProxyExit } from "./profile-locale.ts";
import { buildLocalClashProxySpec, readLocalNetworkSettings } from "./local-network.ts";
import {
  defaultMihomoRuntimeRoot,
  detectHostTunBypass,
  mihomoKernelStatus,
} from "./mihomo-runtime.ts";
import { isLoopbackServerHost, isMihomoProxyType, normalizeMihomoScheme, normalizeMihomoUriScheme } from "./mihomo-uri.ts";
import type { AppConfigStore } from "./app-config.ts";
import { decodePortableProfile } from "./portable-profile.ts";
import { flattenProxyChain } from "./mihomo-config.ts";
import {
  isMihomoProxy,
  labelContainsProxySecret,
  normalizeProxySpec,
  parseProxySpec,
  proxyHostPort,
  proxyIdentityKey,
  proxyLegacyString,
  proxyRedactedLabel,
  type ProxyInput,
} from "./proxy.ts";
import { selectProxyProfiles, type ProxyInventoryProfile } from "./proxy-bulk.ts";
import { checkProxy, type ProxyCheckOptions, type ProxyCheckResult } from "./proxy-check.ts";
import { startProxyRelay, type ProxyRelay } from "./proxy-relay.ts";
import {
  fetchProxySubscription,
  parseSubscriptionContent,
  sanitizeSubscriptionError,
} from "./proxy-subscription.ts";
import type { ProxyPoolNode, ProxySpec, ProxySubscription } from "./types.ts";
import type { ProxyScope } from "./proxy-tools-types.ts";
import type { StatePaths } from "./paths.ts";
import type { CloudConnectionRuntime } from "./cloud-connection.ts";
import { CloudApiError } from "./cloud-client.ts";
import {
  CloudProfileEditor,
  CloudProfileEditorError,
  applyProfileEdits,
} from "./cloud-profile-editor.ts";
import type { CloudBrowserLifecycle } from "./cloud-browser.ts";
import {
  BrowserLaunchError,
  type BrowserOpenOptions,
  type Launcher,
} from "./launcher.ts";
import type { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import type { RemoteCoordinator } from "./remote.ts";
import { ProxyReplacementInputError, runProxyReplacements } from "./proxy-replacements.ts";
import { NewIdentityError, startNewIdentity } from "./new-identity.ts";
import type { ProfileStore } from "./store.ts";
import { CREDENTIAL_FIELDS, LOG_READ_BYTES, maskProfiles, maskSecrets, maskableSecrets } from "./script-secrets.ts";
import type { ScriptLibrary, ScriptRun, ScriptSupervisor } from "./scripts.ts";
import type { Scheduler } from "./scheduler.ts";
import type { ScriptInput } from "./contracts/cloud-v1.ts";

export const AGENT_CONTROL_PROTOCOL = "aliasmode-agent-v1";
export const AGENT_CONTROL_PATH = "/api/agent/v1/connect";
export const AGENT_CONTROL_MAX_MESSAGE_BYTES = 1024 * 1024;

export interface AgentControlRequest {
  protocol: typeof AGENT_CONTROL_PROTOCOL;
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

export interface AgentControlResponse {
  protocol: typeof AGENT_CONTROL_PROTOCOL;
  id: number;
  ok: boolean;
  result?: unknown;
  error?: { code: string; message: string };
}

export interface ProtectedProfileState {
  protected: boolean;
  accountIds: string[];
  accountNames: string[];
  busy: boolean;
  busyLabel?: string;
  nightGuardActive: boolean;
}

export interface ProtectedProfileGuard {
  inspect(profileId: string): ProtectedProfileState;
  recordAudit(profileId: string, action: string, detail: string): void;
}

export interface MaitianAgentBridge {
  call(method: string, params: Record<string, unknown>): Promise<unknown>;
}

export interface AgentControlDeps {
  launcher: Launcher;
  store: ProfileStore;
  admission: LifecycleAdmissionController;
  paths?: StatePaths;
  appConfig?: AppConfigStore;
  firefoxCall?: (owner: FirefoxOwner, operation: string, payload: Record<string, unknown>) => Promise<unknown>;
  remote?: RemoteCoordinator | null;
  cloudBrowser?: CloudBrowserLifecycle;
  cloudConnection?: CloudConnectionRuntime;
  protectedProfiles?: ProtectedProfileGuard;
  maitian?: MaitianAgentBridge;
  subscriptionFetch?: typeof fetch;
  proxyCheck?: (proxy: ProxySpec, options?: ProxyCheckOptions) => Promise<ProxyCheckResult>;
  timezoneFetch?: FetchLike;
  scripts?: { library: ScriptLibrary; runner: ScriptSupervisor; scheduler?: Pick<Scheduler, "list" | "save" | "remove" | "setOnOpen"> };
  log?: (message: string) => void;
}

const FIREFOX_CAPABILITIES = ["firefox-native", "cookies", "navigation", "sessions", "mcp", "scripts", "playwright"] as const;

type FirefoxLaunch = { engine?: "chromium" | "firefox"; firefoxOwner?: FirefoxOwner };

function isFirefoxEngine(launch: unknown): launch is FirefoxLaunch & { engine: "firefox" } {
  return (launch as FirefoxLaunch | null)?.engine === "firefox";
}

function isFirefoxLaunch(launch: unknown): launch is FirefoxLaunch & { engine: "firefox"; firefoxOwner: FirefoxOwner } {
  return isFirefoxEngine(launch) && !!launch.firefoxOwner;
}

function firefoxPublicFields(): { engine: "firefox"; capabilities: readonly string[] } {
  return { engine: "firefox", capabilities: FIREFOX_CAPABILITIES };
}

type SafeProfile = {
  id: string;
  name: string;
  group: string;
  platform: string;
  tags: string[];
  /** Redacted host:port or Mihomo node label, never credentials or unnamed server addresses. */
  proxy?: string | null;
  proxyMode?: "direct" | "local-clash" | "node";
  running: boolean;
  engine?: "firefox";
  capabilities?: readonly string[];
  debugPort?: number;
  headless?: boolean;
  expectedVersion?: number;
  permission?: "view" | "edit";
  protectedByMaitian?: boolean;
  maitianAccounts?: string[];
};

function sanitizeAgentErrorMessage(raw: string): string {
  return raw
    .replace(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, "[redacted-url]")
    .replace(/(?:\/(?:Users|home|var|tmp|private|opt|etc|Applications|Library|Volumes|mnt|media|run|root)\/[^\r\n"'<>]*)/g, "[path]")
    .replace(/(?:\/[A-Za-z0-9._-]+){2,}/g, "[path]")
    .replace(/[A-Za-z]:\\[^\r\n"'<>]*/g, "[path]")
    .slice(0, 400);
}

function parseAgentProxyScope(raw: unknown): ProxyScope {
  if (raw === undefined) return { all: true };
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw agentError("invalid_request", "scope must be an object with all, groups, or ids");
  }
  const obj = raw as Record<string, unknown>;
  const allowedKeys = new Set(["all", "groups", "ids"]);
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw agentError("invalid_request", `unknown scope property: ${key}`);
    }
  }
  if (obj.all !== undefined && typeof obj.all !== "boolean") {
    throw agentError("invalid_request", "scope.all must be a boolean");
  }
  if (obj.groups !== undefined && (!Array.isArray(obj.groups) || !obj.groups.every((g) => typeof g === "string"))) {
    throw agentError("invalid_request", "scope.groups must be an array of strings");
  }
  if (obj.ids !== undefined && (!Array.isArray(obj.ids) || !obj.ids.every((id) => typeof id === "string"))) {
    throw agentError("invalid_request", "scope.ids must be an array of strings");
  }
  if (obj.all === undefined && obj.groups === undefined && obj.ids === undefined) {
    throw agentError("invalid_request", "scope must specify all, groups, or ids");
  }
  // P1-8 fix: `selectProxyProfiles` treats `ids` as an intersection with `all`/`groups`,
  // so a standalone `{ ids: [...] }` scope must default `all: true` to select those IDs.
  if (obj.ids !== undefined && obj.all === undefined && obj.groups === undefined) {
    return { all: true, ids: obj.ids as string[] };
  }
  return obj as ProxyScope;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw agentError("invalid_request", "request parameters must be an object");
  }
  return value as Record<string, unknown>;
}

function stringParam(params: Record<string, unknown>, name: string): string {
  const value = params[name];
  if (typeof value !== "string" || !value.trim()) {
    throw agentError("invalid_request", `${name} must be a non-empty string`);
  }
  return value.trim();
}

function optionalStringParam(params: Record<string, unknown>, name: string): string | undefined {
  const value = params[name];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw agentError("invalid_request", `${name} must be a string`);
  }
  return value;
}

function optionalBooleanParam(params: Record<string, unknown>, name: string, fallback: boolean): boolean {
  const value = params[name];
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") {
    throw agentError("invalid_request", `${name} must be a boolean`);
  }
  return value;
}

function stringIdArrayParam(params: Record<string, unknown>, name: string, required: true): string[];
function stringIdArrayParam(params: Record<string, unknown>, name: string, required: false): string[] | null;
function stringIdArrayParam(params: Record<string, unknown>, name: string, required: boolean): string[] | null {
  const value = params[name];
  if (value === undefined) {
    if (required) throw agentError("invalid_request", `${name} must be a non-empty array of strings`);
    return null;
  }
  if (!Array.isArray(value) || value.length === 0 || !value.every((id) => typeof id === "string" && id.trim().length > 0)) {
    throw agentError("invalid_request", `${name} must be a non-empty array of non-empty strings`);
  }
  return value.map((id) => id.trim());
}

const VALID_POOL_NODE_STATUSES = new Set(["", "unchecked", "working", "unstable", "failed", "unavailable"]);

class AgentControlError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = "AgentControlError";
  }
}

function agentError(code: string, message: string): AgentControlError {
  return new AgentControlError(code, message);
}

function errorResponse(id: number, error: unknown): AgentControlResponse {
  if (error instanceof AgentControlError || error instanceof ProxyReplacementInputError) {
    return {
      protocol: AGENT_CONTROL_PROTOCOL,
      id,
      ok: false,
      error: {
        code: error instanceof AgentControlError ? error.code : "invalid_request",
        message: sanitizeAgentErrorMessage(error.message),
      },
    };
  }
  if (error instanceof BrowserLaunchError) {
    return {
      protocol: AGENT_CONTROL_PROTOCOL,
      id,
      ok: false,
      error: {
        code: error.failure === "mode_conflict" ? "mode_conflict" : "browser_launch_failed",
        // The guidance says what to fix, so an AI client can tell the user instead of guessing.
        message: sanitizeAgentErrorMessage(error.guidance ? `${error.message}: ${error.guidance}` : error.message),
      },
    };
  }
  return {
    protocol: AGENT_CONTROL_PROTOCOL,
    id,
    ok: false,
    error: {
      code: "operation_failed",
      message: sanitizeAgentErrorMessage(error instanceof Error ? error.message : "AliasMode operation failed"),
    },
  };
}

export function parseAgentControlRequest(raw: string | Uint8Array): AgentControlRequest {
  const bytes = typeof raw === "string" ? Buffer.byteLength(raw) : raw.byteLength;
  if (bytes === 0 || bytes > AGENT_CONTROL_MAX_MESSAGE_BYTES) {
    throw agentError("invalid_request", "agent request size is invalid");
  }
  let value: unknown;
  try {
    value = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw));
  } catch {
    throw agentError("invalid_request", "agent request must be valid JSON");
  }
  const request = object(value);
  if (
    request.protocol !== AGENT_CONTROL_PROTOCOL ||
    !Number.isSafeInteger(request.id) ||
    Number(request.id) < 1 ||
    typeof request.method !== "string" ||
    !request.method
  ) {
    throw agentError("invalid_request", "agent request has an invalid protocol shape");
  }
  if (request.params !== undefined) object(request.params);
  return request as unknown as AgentControlRequest;
}

export function validAgentAuthorization(header: string | null, nonce: string): boolean {
  return /^[a-f0-9]{64}$/.test(nonce) && header === `Bearer ${nonce}`;
}

/**
 * Guarded loopback CDP WebSocket proxy for Agent sessions when Maitian profile
 * protection is active. Never exposes the raw Chromium debug port/URL to the
 * client, inspects `ProtectedProfileGuard` on every frame & 1s heartbeat, and
 * forcibly severs both ends the instant Maitian enters busy or night-guard mode.
 */
class ProtectedCdpProxy {
  private readonly server: ReturnType<typeof Bun.serve>;
  private readonly clients = new Set<{ client: any; upstream: WebSocket }>();
  private readonly watchdog: ReturnType<typeof setInterval>;
  private stopped = false;
  readonly url: string;

  constructor(
    private readonly profileId: string,
    private readonly targetWsUrl: string,
    private readonly guard: ProtectedProfileGuard,
    private readonly isHeadless: () => boolean,
  ) {
    const token = randomBytes(16).toString("hex");
    const path = `/cdp/${token}`;
    const checkAllowed = (reason: string): boolean => {
      const state = this.guard.inspect(this.profileId);
      if (!state.protected) return true;
      const headless = this.isHeadless();
      if (state.busy || state.nightGuardActive || headless) {
        this.closeAllClients();
        try {
          this.guard.recordAudit(
            this.profileId,
            "agent-cdp-cut",
            `${reason}：${headless ? "受保护运营号运行在无头模式" : state.nightGuardActive ? "进入凌晨 00:00–07:29 保护时段" : `麦田正在执行「${state.busyLabel || "后台任务"}」`}，已强制切断 CDP 代理连接`,
          );
        } catch {}
        return false;
      }
      return true;
    };

    const self = this;
    this.server = Bun.serve<{ upstream?: WebSocket; pending: Array<string | Buffer> }>({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        const u = new URL(req.url);
        if (self.stopped || u.pathname !== path) return new Response("forbidden", { status: 403 });
        if (!checkAllowed("拒绝新建代理连接")) return new Response("protected", { status: 403 });
        if (srv.upgrade(req, { data: { pending: [] } })) return;
        return new Response("upgrade required", { status: 426 });
      },
      websocket: {
        open(ws) {
          if (!checkAllowed("拒绝打开代理连接")) {
            ws.close(1008, "protected");
            return;
          }
          const upstream = new WebSocket(self.targetWsUrl);
          const entry = { client: ws, upstream };
          ws.data.upstream = upstream;
          self.clients.add(entry);
          upstream.addEventListener("open", () => {
            if (!checkAllowed("拒绝转发缓冲指令")) return;
            for (const msg of ws.data.pending.splice(0)) {
              if (upstream.readyState === WebSocket.OPEN) upstream.send(msg);
            }
          });
          upstream.addEventListener("message", (ev) => {
            if (!checkAllowed("保护生效切断下行帧")) return;
            try { ws.send(ev.data as string | Uint8Array); } catch {}
          });
          upstream.addEventListener("close", () => {
            self.clients.delete(entry);
            try { ws.close(); } catch {}
          });
          upstream.addEventListener("error", () => {
            self.clients.delete(entry);
            try { ws.close(1011, "upstream error"); } catch {}
          });
        },
        message(ws, message) {
          if (!checkAllowed("保护生效拦截上行 CDP 指令")) return;
          const upstream = ws.data.upstream;
          if (!upstream) return;
          if (upstream.readyState === WebSocket.OPEN) {
            upstream.send(typeof message === "string" ? message : Buffer.from(message));
          } else if (upstream.readyState === WebSocket.CONNECTING) {
            const payload = typeof message === "string" ? message : Buffer.from(message);
            const pendingBytes = ws.data.pending.reduce(
              (sum, item) => sum + (typeof item === "string" ? Buffer.byteLength(item) : item.byteLength),
              0,
            );
            const payloadBytes = typeof payload === "string" ? Buffer.byteLength(payload) : payload.byteLength;
            if (ws.data.pending.length >= 128 || pendingBytes + payloadBytes > 4 * 1024 * 1024) {
              try { ws.close(1009, "pending queue limit exceeded"); } catch {}
              try { upstream.close(); } catch {}
              return;
            }
            ws.data.pending.push(payload);
          }
        },
        close(ws) {
          const upstream = ws.data.upstream;
          for (const entry of self.clients) {
            if (entry.client === ws) self.clients.delete(entry);
          }
          try { upstream?.close(); } catch {}
        },
      },
    });
    this.url = `ws://127.0.0.1:${this.server.port}${path}`;
    this.watchdog = setInterval(() => {
      if (!this.stopped && this.clients.size > 0) checkAllowed("定时巡检");
    }, 1000);
    if (typeof (this.watchdog as any).unref === "function") (this.watchdog as any).unref();
  }

  private closeAllClients(): void {
    for (const entry of [...this.clients]) {
      this.clients.delete(entry);
      try { entry.client.close(1008, "protected"); } catch {}
      try { entry.upstream.close(); } catch {}
    }
  }

  matchesTarget(targetWsUrl: string): boolean {
    return !this.stopped && this.targetWsUrl === targetWsUrl;
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    clearInterval(this.watchdog);
    this.closeAllClients();
    try { this.server.stop(true); } catch {}
  }
}

export class AgentControlSession {
  private readonly openedByConnection = new Set<string>();
  private readonly openedEndpoints = new Map<string, string>();
  private readonly attachedExisting = new Set<string>();
  private readonly cdpProxies = new Map<string, ProtectedCdpProxy>();
  private closed = false;
  private queue: Promise<unknown> = Promise.resolve();
  private cleanup?: Promise<void>;

  constructor(private readonly deps: AgentControlDeps, private readonly openSignal?: AbortSignal) {}

  enqueue(raw: string | Uint8Array): Promise<AgentControlResponse> {
    let request: AgentControlRequest;
    try {
      request = parseAgentControlRequest(raw);
    } catch (error) {
      return Promise.resolve(errorResponse(1, error));
    }
    const run = this.queue.then(async () => {
      if (this.closed) throw agentError("connection_closed", "agent connection is closing");
      try {
        return {
          protocol: AGENT_CONTROL_PROTOCOL,
          id: request.id,
          ok: true,
          result: await this.dispatch(request.method, request.params ?? {}),
        } satisfies AgentControlResponse;
      } catch (error) {
        return errorResponse(request.id, error);
      }
    });
    this.queue = run.then(() => undefined, () => undefined);
    return run;
  }

  disconnect(): Promise<void> {
    if (this.cleanup) return this.cleanup;
    this.closed = true;
    for (const proxy of this.cdpProxies.values()) proxy.stop();
    this.cdpProxies.clear();
    this.cleanup = this.queue.then(async () => {
      for (const proxy of this.cdpProxies.values()) proxy.stop();
      this.cdpProxies.clear();
      for (const profileId of [...this.openedByConnection]) {
        await this.closeProfile(profileId).catch((error) => {
          this.deps.log?.(`agent cleanup for ${profileId} remains unconfirmed (${error instanceof Error ? error.message : "failed"})`);
        });
      }
    });
    return this.cleanup;
  }

  private guardedCdpEndpoint(profileId: string, rawWsUrl: string): string {
    const guard = this.deps.protectedProfiles;
    if (!guard || !/^wss?:\/\//i.test(rawWsUrl)) return rawWsUrl;
    if (this.closed) throw agentError("connection_closed", "agent connection is closing");
    const existing = this.cdpProxies.get(profileId);
    if (existing?.matchesTarget(rawWsUrl)) return existing.url;
    existing?.stop();
    const proxy = new ProtectedCdpProxy(profileId, rawWsUrl, guard, () => Boolean(this.deps.store.getLaunch(profileId)?.headless));
    this.cdpProxies.set(profileId, proxy);
    return proxy.url;
  }

  private stopCdpProxy(profileId: string): void {
    const existing = this.cdpProxies.get(profileId);
    if (existing) {
      this.cdpProxies.delete(profileId);
      existing.stop();
    }
  }

  private async dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case "profiles.list":
        return { profiles: await this.listProfiles() };
      case "profiles.replaceProxies":
        return await this.replaceProfileProxies(params);
      case "profiles.create":
        return await this.createProfile(params);
      case "profiles.update":
        return await this.updateProfile(params);
      case "profiles.delete":
        return await this.deleteProfile(stringParam(params, "profileId"));
      case "profiles.newIdentity":
        return await this.newIdentity(stringParam(params, "profileId"));
      case "browser.open":
        return await this.openProfile(params);
      case "browser.status":
        return await this.profileStatus(stringParam(params, "profileId"), params.forAttach === true);
      case "firefox.tools.list":
        return { tools: await this.firefoxCall(stringParam(params, "profileId"), "mcp-list", {}) };
      case "firefox.tools.call":
        return await this.firefoxCall(stringParam(params, "profileId"), "mcp-call", {
          name: stringParam(params, "name"),
          ...(params.arguments === undefined ? {} : { arguments: object(params.arguments) }),
        });
      case "firefox.playwrightEndpoint":
        return await this.firefoxCall(stringParam(params, "profileId"), "playwright-endpoint", {});
      case "browser.detach":
        return this.detachProfile(stringParam(params, "profileId"));
      case "browser.close":
        return await this.closeProfile(stringParam(params, "profileId"),
          params.expectedEndpoint === undefined ? undefined : stringParam(params, "expectedEndpoint"));
      case "scripts.list":
        return { scripts: (await this.scriptTools().library.list()).map(({ id, name, language, description }) => ({ id, name, language, description })) };
      case "scripts.get":
        return { script: await this.scriptTools().library.get(stringParam(params, "scriptId")) };
      case "scripts.save":
        return await this.saveScript(params);
      case "scripts.run":
        return { run: this.scriptTools().runner.start({
          scriptId: stringParam(params, "scriptId"),
          profileIds: Array.isArray(params.profileIds) ? params.profileIds as string[] : [],
          inputs: params.inputs === undefined ? {} : object(params.inputs),
          useCredentials: params.useCredentials === undefined ? false : params.useCredentials as boolean,
          ...(params.headless === undefined ? {} : { headless: params.headless as boolean }),
        }) };
      case "scripts.status":
        return { run: this.maskedRun(this.scriptTools().runner.status()) };
      case "scripts.log":
        return this.scriptLog(stringParam(params, "runId"), params.offset === undefined ? 0 : Number(params.offset));
      case "scripts.stop":
        return { run: this.maskedRun(await this.scriptTools().runner.stop()) };
      case "scripts.onOpen":
        return await this.setScriptOnOpen(params);
      case "schedules.list": {
        const state = this.schedules().list();
        return { ...state, history: state.history.map((entry) => {
          const secrets = this.secrets(entry.runId, entry.profiles.map((item) => item.id));
          return { ...entry, ...(entry.error === undefined ? {} : { error: maskSecrets(entry.error, secrets) }), profiles: maskProfiles(entry.profiles, secrets) };
        }) };
      }
      case "schedules.save":
        return await this.saveSchedule(params);
      case "schedules.delete": {
        const scheduleId = stringParam(params, "scheduleId");
        this.schedules().remove(scheduleId);
        return { scheduleId, deleted: true as const };
      }
      case "mcp.connectors.create":
        return await this.createMcpConnector(stringParam(params, "label"));
      case "mcp.connectors.list":
        return await this.listMcpConnectors();
      case "mcp.connectors.revoke":
        return await this.revokeMcpConnector(stringParam(params, "connectorId"));
      case "maitian.matrix":
      case "maitian.account":
      case "maitian.episode":
      case "maitian.scan":
      case "maitian.collect":
      case "maitian.sync":
      case "maitian.cleanup_browsers":
      case "maitian.fill_draft":
        return await this.callMaitian(method, params);
      case "proxy.mihomo.status":
        return await this.mihomoStatus();
      case "proxy.subscriptions.list":
        return { subscriptions: this.listProxySubscriptions() };
      case "proxy.subscriptions.add":
        return await this.addProxySubscriptionOrNodes(params);
      case "proxy.subscriptions.refresh":
        return await this.refreshProxySubscription(params);
      case "proxy.subscriptions.delete":
        return this.deleteProxySubscription(params);
      case "proxy.pool.list":
        return { nodes: this.listProxyPoolNodes(params) };
      case "proxy.pool.check":
        return await this.checkProxyPoolNodes(params);
      case "proxy.pool.assign":
        return await this.assignProxyPoolNodes(params);
      default:
        throw agentError("unknown_method", `unknown agent method: ${method}`);
    }
  }

  private async callMaitian(method: string, params: Record<string, unknown>): Promise<unknown> {
    if (!this.deps.maitian) {
      throw agentError("maitian_unavailable", "麦田多账号运营中心插件未启用或未就绪");
    }
    try {
      return await this.deps.maitian.call(method, params);
    } catch (error) {
      if (error instanceof AgentControlError) throw error;
      const code = typeof (error as { code?: unknown })?.code === "string"
        ? (error as { code: string }).code
        : "maitian_operation_failed";
      throw agentError(code, error instanceof Error ? error.message : String(error));
    }
  }

  private protectedPolicy(profileId: string): ProtectedProfileState | null {
    const state = this.deps.protectedProfiles?.inspect(profileId);
    return state?.protected ? state : null;
  }

  private assertProtectedInteractionAllowed(profileId: string, actionLabel: string): ProtectedProfileState | null {
    const guard = this.protectedPolicy(profileId);
    if (!guard) return null;
    const names = guard.accountNames.join("、");
    if (guard.nightGuardActive) {
      this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", `凌晨保护时段拦截${actionLabel}`);
      throw agentError(
        "protected_night_guard",
        `受保护运营号（${names}）在凌晨 00:00–07:29 保护时段禁止 Agent ${actionLabel}`,
      );
    }
    if (guard.busy) {
      this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", `麦田忙时拦截${actionLabel}：${guard.busyLabel || "运行中"}`);
      throw agentError(
        "protected_profile_busy",
        `麦田运营中心正在该环境执行「${guard.busyLabel || "后台任务"}」，已避让以防冲突，禁止 Agent ${actionLabel}`,
      );
    }
    return guard;
  }

  private isCloudMode(): boolean {
    return Boolean(this.deps.cloudBrowser || this.deps.appConfig?.read().mode === "cloud");
  }

  private assertLocalOnlyProxyFeature(feature: string): void {
    if (this.isCloudMode() || this.deps.remote) {
      throw agentError("invalid_request", `${feature} is available only in Local mode`);
    }
  }

  private safeSubscription(sub: ProxySubscription) {
    return {
      id: sub.id,
      name: sub.name,
      nodeCount: sub.nodeCount,
      lastUpdatedAt: sub.lastUpdatedAt,
      lastError: sub.lastError ? sanitizeSubscriptionError(sub.lastError) : "",
      ...(sub.userInfo ? { userInfo: sub.userInfo } : {}),
      createdAt: sub.createdAt,
      hasUrl: Boolean(sub.url),
    };
  }

  private safePoolNode(node: ProxyPoolNode) {
    // Check node.name against the FULL proxy chain (including preProxy) before stripping preProxy (P1-1 fix).
    const trimmedName = node.name.trim();
    const safeLabel = trimmedName && !labelContainsProxySecret(trimmedName, node.proxy) ? trimmedName : undefined;
    const safeName = proxyRedactedLabel({ ...node.proxy, preProxy: undefined, label: safeLabel });
    return {
      id: node.id,
      name: safeName,
      subscriptionId: node.subscriptionId,
      type: node.proxy.type,
      hasChain: !!node.proxy.preProxy,
      tags: node.tags,
      lastStatus: node.lastStatus,
      lastReason: node.lastReason ?? "",
      lastIp: node.lastIp,
      lastCountry: node.lastCountry,
      lastCity: node.lastCity ?? "",
      lastIsp: node.lastIsp ?? "",
      lastIpType: node.lastIpType ?? "",
      lastRiskScore: node.lastRiskScore ?? null,
      lastRiskLevel: node.lastRiskLevel ?? "",
      lastRiskFlags: node.lastRiskFlags ?? [],
      lastLatencyMs: node.lastLatencyMs,
      lastCheckedAt: node.lastCheckedAt,
      createdAt: node.createdAt,
    };
  }

  private async fetchSubscriptionForAgent(url: string, useLocalClash: boolean) {
    if (!useLocalClash) {
      return fetchProxySubscription(url, { fetchFn: this.deps.subscriptionFetch });
    }
    const clashUrl = readLocalNetworkSettings().localClashUrl;
    if (/^socks5:\/\//i.test(clashUrl)) {
      const clashSpec = buildLocalClashProxySpec(clashUrl);
      let relay: ProxyRelay | undefined;
      try {
        relay = await startProxyRelay({
          type: "socks5",
          host: clashSpec.host,
          port: Number(clashSpec.port),
          user: clashSpec.user,
          pass: clashSpec.pass,
        });
        return await fetchProxySubscription(url, {
          fetchFn: this.deps.subscriptionFetch,
          proxyUrl: `http://127.0.0.1:${relay.port}`,
        });
      } finally {
        relay?.close();
      }
    }
    return fetchProxySubscription(url, { fetchFn: this.deps.subscriptionFetch, proxyUrl: clashUrl });
  }

  private async mihomoStatus() {
    this.assertLocalOnlyProxyFeature("Mihomo status");
    const runtimeRoot = this.deps.paths?.browser ?? defaultMihomoRuntimeRoot();
    const status = mihomoKernelStatus(runtimeRoot, process.env, process.platform, process.arch, { redactPath: true });
    const hostTun = await detectHostTunBypass();
    return {
      installed: status.installed,
      version: status.version,
      source: status.source,
      supported: status.supported,
      installing: status.installing,
      verified: status.verified,
      routeNodesViaMihomo: readLocalNetworkSettings().routeNodesViaMihomo,
      hostTun,
    };
  }

  private listProxySubscriptions() {
    this.assertLocalOnlyProxyFeature("Proxy subscriptions");
    return this.deps.store.listProxySubscriptions().map((sub) => this.safeSubscription(sub));
  }

  private async addProxySubscriptionOrNodes(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy subscriptions");
    const hasUrl = params.url !== undefined;
    const hasContent = params.content !== undefined;
    if (hasUrl === hasContent) {
      throw agentError("invalid_request", "provide exactly one of url or content");
    }

    if (hasUrl) {
      const url = stringParam(params, "url");
      if (!/^https?:\/\//i.test(url)) {
        throw agentError("invalid_request", "subscription url must start with http:// or https://");
      }
      const rawName = optionalStringParam(params, "name");
      const name = rawName && rawName.trim()
        ? rawName.trim()
        : (() => {
            try { return new URL(url).hostname || "Subscription"; } catch { return "Subscription"; }
          })();
      const useLocalClash = optionalBooleanParam(params, "useLocalClash", false);
      const parsed = await this.fetchSubscriptionForAgent(url, useLocalClash);
      if (!parsed.nodes.length) {
        throw agentError("invalid_request", "no valid proxy nodes were found at subscription url");
      }
      const now = Date.now();
      const subId = `sub_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
      const sub: ProxySubscription = {
        id: subId,
        name,
        url,
        nodeCount: parsed.nodes.length,
        lastUpdatedAt: now,
        lastError: "",
        ...(parsed.userInfo ? { userInfo: parsed.userInfo } : {}),
        createdAt: now,
      };
      this.deps.store.upsertProxySubscription(sub);
      const poolNodes: ProxyPoolNode[] = parsed.nodes.map((entry, idx) => ({
        id: `node_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
        name: entry.name || `${name} #${idx + 1}`,
        subscriptionId: subId,
        proxy: entry.proxy,
        tags: [],
        lastStatus: "",
        lastReason: "",
        lastIp: "",
        lastCountry: "",
        lastLatencyMs: null,
        lastCheckedAt: 0,
        createdAt: now + idx,
      }));
      this.deps.store.replaceSubscriptionNodes(subId, poolNodes);
      return {
        subscription: this.safeSubscription(this.deps.store.getProxySubscription(subId)!),
        imported: poolNodes.length,
        skipped: parsed.skipped,
        format: parsed.format,
      };
    }

    const content = stringParam(params, "content");
    let tags: string[] = [];
    if (params.tags !== undefined) {
      if (!Array.isArray(params.tags) || !params.tags.every((item) => typeof item === "string" && item.trim().length > 0)) {
        throw agentError("invalid_request", "tags must be an array of non-empty strings");
      }
      tags = params.tags.map((t) => t.trim());
    }
    const parsed = parseSubscriptionContent(content);
    if (!parsed.nodes.length) {
      throw agentError("invalid_request", "no valid proxy nodes were found in content");
    }
    const existingManualKeys = new Set(this.deps.store.listProxyNodes("").map((n) => proxyIdentityKey(n.proxy)));
    const now = Date.now();
    let imported = 0;
    let duplicates = 0;
    const createdIds: string[] = [];
    for (let i = 0; i < parsed.nodes.length; i++) {
      const entry = parsed.nodes[i]!;
      const key = proxyIdentityKey(entry.proxy);
      if (existingManualKeys.has(key)) {
        duplicates++;
        continue;
      }
      existingManualKeys.add(key);
      const node: ProxyPoolNode = {
        id: `node_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
        name: entry.name,
        subscriptionId: "",
        proxy: entry.proxy,
        tags,
        lastStatus: "",
        lastReason: "",
        lastIp: "",
        lastCountry: "",
        lastLatencyMs: null,
        lastCheckedAt: 0,
        createdAt: now + i,
      };
      this.deps.store.upsertProxyNode(node);
      createdIds.push(node.id);
      imported++;
    }
    return { imported, duplicates, skipped: parsed.skipped, format: parsed.format, nodeIds: createdIds };
  }

  private async refreshProxySubscription(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy subscriptions");
    const id = stringParam(params, "subscriptionId");
    const existing = this.deps.store.getProxySubscription(id);
    if (!existing) throw agentError("not_found", `subscription ${id} was not found`);
    const useLocalClash = optionalBooleanParam(params, "useLocalClash", false);
    try {
      const parsed = await this.fetchSubscriptionForAgent(existing.url, useLocalClash);
      if (!parsed.nodes.length) {
        throw new Error("no valid proxy nodes were found at subscription url");
      }
      const now = Date.now();
      const oldByKey = new Map<string, ProxyPoolNode[]>();
      for (const oldNode of this.deps.store.listProxyNodes(id)) {
        const key = proxyIdentityKey(oldNode.proxy);
        const bucket = oldByKey.get(key);
        if (bucket) bucket.push(oldNode);
        else oldByKey.set(key, [oldNode]);
      }
      this.deps.store.upsertProxySubscription({
        ...existing,
        nodeCount: parsed.nodes.length,
        lastUpdatedAt: now,
        lastError: "",
        ...(parsed.userInfo ? { userInfo: parsed.userInfo } : {}),
      });
      let preserved = 0;
      const poolNodes: ProxyPoolNode[] = parsed.nodes.map((entry, idx) => {
        const prev = oldByKey.get(proxyIdentityKey(entry.proxy))?.shift();
        if (prev) {
          preserved++;
          return {
            ...prev,
            name: entry.name || prev.name || `${existing.name} #${idx + 1}`,
            subscriptionId: id,
            proxy: entry.proxy,
          };
        }
        return {
          id: `node_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
          name: entry.name || `${existing.name} #${idx + 1}`,
          subscriptionId: id,
          proxy: entry.proxy,
          tags: [],
          lastStatus: "",
          lastReason: "",
          lastIp: "",
          lastCountry: "",
          lastLatencyMs: null,
          lastCheckedAt: 0,
          createdAt: now + idx,
        };
      });
      this.deps.store.replaceSubscriptionNodes(id, poolNodes);
      return {
        subscription: this.safeSubscription(this.deps.store.getProxySubscription(id)!),
        imported: poolNodes.length,
        preserved,
        skipped: parsed.skipped,
        format: parsed.format,
      };
    } catch (error) {
      const safeMsg = sanitizeSubscriptionError(error);
      this.deps.store.upsertProxySubscription({ ...existing, lastError: safeMsg });
      throw agentError("operation_failed", safeMsg);
    }
  }

  private deleteProxySubscription(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy subscriptions");
    const id = stringParam(params, "subscriptionId");
    const removeNodes = optionalBooleanParam(params, "removeNodes", true);
    const subNodes = this.deps.store.listProxyNodes(id);
    const subKeys = new Set(subNodes.map((n) => proxyIdentityKey(n.proxy)));
    const affectedProfiles = this.deps.store.listProfiles().filter((p) => {
      if (!p.proxy) return false;
      const { preProxy: _pre, ...primaryOnly } = p.proxy;
      return subKeys.has(proxyIdentityKey(p.proxy))
        || (p.proxy.preProxy ? subKeys.has(proxyIdentityKey(primaryOnly)) : false)
        || (p.proxy.preProxy ? subKeys.has(proxyIdentityKey(p.proxy.preProxy)) : false);
    }).length;
    const deleted = this.deps.store.deleteProxySubscription(id, removeNodes);
    if (!deleted) throw agentError("not_found", `subscription ${id} was not found`);
    return { subscriptionId: id, deleted: true as const, affectedProfiles };
  }

  private listProxyPoolNodes(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy pool");
    const subFilter = optionalStringParam(params, "subscriptionId");
    const statusFilter = optionalStringParam(params, "status");
    if (statusFilter !== undefined && !VALID_POOL_NODE_STATUSES.has(statusFilter)) {
      throw agentError("invalid_request", "status must be one of 'working', 'unstable', 'failed', 'unavailable', or 'unchecked'");
    }
    const normalizedStatusFilter = statusFilter === "unchecked" ? "" : statusFilter;
    const typeFilter = optionalStringParam(params, "type")?.trim().toLowerCase();
    let maxRisk: number | undefined;
    if (params.maxRiskScore !== undefined) {
      if (
        typeof params.maxRiskScore !== "number"
        || !Number.isInteger(params.maxRiskScore)
        || params.maxRiskScore < 0
        || params.maxRiskScore > 100
      ) {
        throw agentError("invalid_request", "maxRiskScore must be an integer between 0 and 100");
      }
      maxRisk = params.maxRiskScore;
    }
    const countryFilter = optionalStringParam(params, "country")?.trim().toUpperCase();
    const search = optionalStringParam(params, "search")?.trim().toLowerCase();

    return this.deps.store
      .listProxyNodes(subFilter)
      .filter((node) => {
        if (normalizedStatusFilter !== undefined && node.lastStatus !== normalizedStatusFilter) return false;
        if (typeFilter && node.proxy.type.toLowerCase() !== typeFilter) return false;
        if (maxRisk !== undefined && (node.lastRiskScore === null || node.lastRiskScore === undefined || node.lastRiskScore > maxRisk)) return false;
        if (countryFilter && node.lastCountry.toUpperCase() !== countryFilter) return false;
        if (search) {
          const safe = this.safePoolNode(node);
          const hay = `${safe.name} ${safe.type} ${safe.lastCountry} ${safe.lastCity} ${safe.tags.join(" ")}`.toLowerCase();
          if (!hay.includes(search)) return false;
        }
        return true;
      })
      .map((node) => this.safePoolNode(node));
  }

  private resolveAgentPreProxy(params: Record<string, unknown>): ProxySpec | null {
    const hasPreId = params.preProxyNodeId !== undefined;
    const useLocalClash = optionalBooleanParam(params, "useLocalClashPreProxy", false);
    if (hasPreId && useLocalClash) {
      throw agentError("invalid_request", "cannot set both preProxyNodeId and useLocalClashPreProxy");
    }
    if (useLocalClash) return buildLocalClashProxySpec();
    if (hasPreId) {
      const preId = stringParam(params, "preProxyNodeId");
      const node = this.deps.store.getProxyNode(preId);
      if (!node) throw agentError("not_found", `pre-proxy node ${preId} was not found`);
      return node.proxy;
    }
    return null;
  }

  private async checkProxyPoolNodes(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy pool check");
    const preProxy = this.resolveAgentPreProxy(params);
    const preProxyNodeId = typeof params.preProxyNodeId === "string" ? params.preProxyNodeId.trim() : "";
    const includeRisk = optionalBooleanParam(params, "includeRisk", true);
    const requestedIds = stringIdArrayParam(params, "nodeIds", false);
    if (preProxyNodeId && requestedIds && requestedIds.includes(preProxyNodeId)) {
      throw agentError("invalid_request", "a proxy node cannot use itself as its own pre-proxy");
    }
    const allNodes = this.deps.store.listProxyNodes();
    const idFilter = requestedIds ? new Set(requestedIds) : null;
    const preProxyKey = preProxy ? proxyIdentityKey(preProxy) : null;
    const isSelfLoopNode = (node: ProxyPoolNode): boolean => {
      if (!preProxy || !preProxyKey) return false;
      if (preProxyNodeId && node.id === preProxyNodeId) return true;
      const { preProxy: _existingPre, ...primary } = node.proxy;
      return proxyIdentityKey(primary) === preProxyKey;
    };
    let targets = idFilter ? allNodes.filter((n) => idFilter.has(n.id)) : allNodes;
    if (!targets.length) throw agentError("invalid_request", "no matching proxy pool nodes to check");
    if (preProxy) {
      if (idFilter) {
        for (const node of targets) {
          this.assertNoProxySelfLoop(node.proxy, preProxy);
        }
      } else {
        targets = targets.filter((node) => !isSelfLoopNode(node));
        if (!targets.length) {
          throw agentError("invalid_request", "a proxy node cannot use itself as its own pre-proxy");
        }
      }
    }

    const needsDirect = targets.some((node) => {
      const effective: ProxySpec = preProxy && !node.proxy.preProxy
        ? { ...node.proxy, preProxy }
        : node.proxy;
      return !(isMihomoProxy(effective) || effective.type === "https" || !!effective.preProxy || effective.mode === "local-clash");
    });
    const sharedDirect = needsDirect && !this.deps.proxyCheck
      ? await fetchDirectEgress({ timeoutMs: 8_000 }).catch(() => null)
      : null;

    const results: Array<Record<string, unknown>> = [];
    for (const node of targets) {
      const effective: ProxySpec = preProxy && !node.proxy.preProxy
        ? { ...node.proxy, preProxy }
        : node.proxy;
      const checkedAt = Date.now();
      const skipDirect = isMihomoProxy(effective) || effective.type === "https" || !!effective.preProxy || effective.mode === "local-clash";
      try {
        const res = await (this.deps.proxyCheck ?? checkProxy)(effective, {
          attempts: 1,
          reuseRelay: true,
          measureLatency: true,
          includeRisk,
          direct: skipDirect ? null : sharedDirect,
          skipDirect,
        });
        const status = res.status;
        const ok = status === "working" || status === "unstable";
        const ip = res.ip ?? "";
        const country = res.country ?? "";
        const latencyMs = res.latencyMs ?? null;
        // P2-1 fix: preserve existing risk profile when includeRisk=false and exit IP is unchanged.
        const preserveRisk = !includeRisk && ok && !!ip && ip === node.lastIp && node.lastRiskScore != null;
        const city = res.city ?? (preserveRisk ? (node.lastCity ?? "") : "");
        const isp = res.isp ?? (preserveRisk ? (node.lastIsp ?? "") : "");
        const ipType = ((res.ipType ?? (preserveRisk ? (node.lastIpType ?? "") : "")) || "") as NonNullable<ProxyPoolNode["lastIpType"]>;
        const riskScore = typeof res.riskScore === "number" && Number.isFinite(res.riskScore)
          ? res.riskScore
          : (preserveRisk ? (node.lastRiskScore ?? null) : null);
        const riskLevel = ((res.riskLevel ?? (preserveRisk ? (node.lastRiskLevel ?? "") : "")) || "") as NonNullable<ProxyPoolNode["lastRiskLevel"]>;
        const riskFlags = Array.isArray(res.riskFlags)
          ? res.riskFlags
          : (preserveRisk ? (node.lastRiskFlags ?? []) : []);
        this.deps.store.updateProxyNodeCheck(node.id, status, ip, country, latencyMs, checkedAt, {
          reason: res.reason ?? "",
          city,
          isp,
          ipType,
          riskScore,
          riskLevel,
          riskFlags,
        });
        results.push({
          id: node.id,
          status,
          reason: res.reason ?? "",
          ip,
          country,
          city,
          isp,
          ipType,
          riskScore,
          riskLevel,
          riskFlags,
          latencyMs,
          checkedAt,
        });
      } catch {
        const reason = "connection_failed";
        this.deps.store.updateProxyNodeCheck(node.id, "failed", "", "", null, checkedAt, { reason });
        results.push({ id: node.id, status: "failed", reason, checkedAt });
      }
    }
    return { checked: results.length, results };
  }

  private async assignProxyPoolNodes(params: Record<string, unknown>) {
    this.assertLocalOnlyProxyFeature("Proxy pool assign");
    const rawIds = stringIdArrayParam(params, "nodeIds", true);
    const preProxy = this.resolveAgentPreProxy(params);
    const preProxyNodeId = typeof params.preProxyNodeId === "string" ? params.preProxyNodeId.trim() : "";
    let profilesPerNode = 1;
    if (params.profilesPerNode !== undefined) {
      if (
        typeof params.profilesPerNode !== "number"
        || !Number.isInteger(params.profilesPerNode)
        || params.profilesPerNode < 1
        || params.profilesPerNode > 1000
      ) {
        throw agentError("invalid_request", "profilesPerNode must be an integer between 1 and 1000");
      }
      profilesPerNode = params.profilesPerNode;
    }
    const skipFailed = optionalBooleanParam(params, "skipFailed", true);
    const loadedNodes = rawIds
      .map((id) => this.deps.store.getProxyNode(id))
      .filter((n): n is ProxyPoolNode => n !== null);
    if (!loadedNodes.length) throw agentError("not_found", "no matching proxy pool nodes found");
    const eligible = skipFailed
      ? loadedNodes.filter((n) => n.lastStatus !== "failed" && n.lastStatus !== "unavailable")
      : loadedNodes;
    const skippedFailedNodes = loadedNodes.length - eligible.length;
    if (!eligible.length) throw agentError("invalid_request", "all selected nodes failed health check");

    if (preProxy) {
      for (const node of eligible) {
        if (preProxyNodeId && node.id === preProxyNodeId) {
          throw agentError("invalid_request", "nodeIds cannot contain the same node as preProxyNodeId");
        }
        this.assertNoProxySelfLoop(node.proxy, preProxy);
      }
    }

    const scope: ProxyScope = parseAgentProxyScope(params.scope);
    const inventory: ProxyInventoryProfile[] = this.deps.store.listProfiles().map((p) => ({
      id: p.id,
      name: p.name,
      group: p.group,
      proxy: p.proxy,
      proxyError: p.proxyError,
      permission: "edit",
      running: !!this.deps.store.getLaunch(p.id),
    }));
    const targets = selectProxyProfiles(inventory, scope).sort((a, b) => a.id.localeCompare(b.id));
    if (scope.ids && targets.length > 0) {
      const protectedTargets = targets
        .map((target) => ({ target, guard: this.protectedPolicy(target.id) }))
        .filter((entry): entry is { target: ProxyInventoryProfile; guard: ProtectedProfileState } => entry.guard !== null);
      if (protectedTargets.length === targets.length) {
        const names = [...new Set(protectedTargets.flatMap((entry) => entry.guard.accountNames))].join("、");
        for (const entry of protectedTargets) {
          this.deps.protectedProfiles?.recordAudit(entry.target.id, "agent-guard-blocked", "拦截 Agent 批量分配代理修改受保护运营号");
        }
        throw agentError(
          "protected_profile_mutation_forbidden",
          `受保护的麦田运营号（${names}）禁止通过 Agent 批量分配代理修改环境配置`,
        );
      }
    }
    let assigned = 0;
    let skipped = 0;
    let failed = 0;
    let assignSlot = 0;
    const results: Array<{ profileId: string; status: string; proxy?: string; reason?: string }> = [];

    for (let i = 0; i < targets.length; i++) {
      const target = targets[i]!;
      const protectedBefore = this.protectedPolicy(target.id);
      if (protectedBefore) {
        this.deps.protectedProfiles?.recordAudit(target.id, "agent-guard-blocked", "拦截 Agent 批量分配代理修改受保护运营号");
        skipped++;
        results.push({ profileId: target.id, status: "skipped", reason: "protected_profile_mutation_forbidden" });
        continue;
      }
      if (target.running) {
        skipped++;
        results.push({ profileId: target.id, status: "skipped", reason: "profile_open" });
        continue;
      }
      const node = eligible[Math.floor(assignSlot++ / profilesPerNode) % eligible.length]!;
      const nextProxy: ProxySpec = preProxy
        ? normalizeProxySpec({ ...node.proxy, preProxy })!
        : node.proxy;
      try {
        let blockedByProtected = false;
        await this.deps.admission.run({ kind: "cleanup", profileIds: [target.id] }, async () => {
          const protectedNow = this.protectedPolicy(target.id);
          if (protectedNow) {
            this.deps.protectedProfiles?.recordAudit(target.id, "agent-guard-blocked", "拦截 Agent 批量分配代理修改受保护运营号");
            blockedByProtected = true;
            return;
          }
          const profile = this.deps.store.getProfile(target.id);
          if (!profile) throw new Error("profile_not_found");
          if (this.deps.store.getLaunch(target.id)) throw new Error("profile_open");
          profile.proxy = nextProxy;
          delete profile.proxyError;
          if (!profile.timezoneManual) {
            await attachTimezones([profile], this.deps.timezoneFetch, true).catch(() => {});
            syncFirefoxTimezone(profile);
          }
          this.deps.store.upsertProfile(profile);
        });
        if (blockedByProtected) {
          skipped++;
          results.push({ profileId: target.id, status: "skipped", reason: "protected_profile_mutation_forbidden" });
          continue;
        }
        assigned++;
        results.push({ profileId: target.id, status: "assigned", proxy: proxyRedactedLabel(nextProxy) });
      } catch (error) {
        failed++;
        results.push({ profileId: target.id, status: "failed", reason: sanitizeAgentErrorMessage(error instanceof Error ? error.message : "assign_failed") });
      }
    }
    return { assigned, skipped, failed, skippedFailedNodes, results };
  }

  private assertCloudAllowedProxy(proxy: ProxySpec | null | undefined): void {
    if (!proxy) return;
    for (const hop of flattenProxyChain(proxy)) {
      if (hop.mode === "local-clash") {
        throw agentError("invalid_request", "Local Clash proxy is only available in Local mode");
      }
    }
  }

  private assertNoProxySelfLoop(base: ProxySpec, preProxy: ProxySpec): void {
    const { preProxy: _existingPre, ...basePrimary } = base;
    const baseKey = proxyIdentityKey(basePrimary);
    for (const hop of flattenProxyChain(preProxy)) {
      const { preProxy: _hopPre, ...hopPrimary } = hop;
      if (baseKey === proxyIdentityKey(hopPrimary)) {
        throw agentError("invalid_request", "proxy and pre-proxy cannot reference the same node");
      }
    }
  }

  private resolveAgentProfileProxyOverride(
    params: Record<string, unknown>,
    hasInlineProxy: boolean,
  ): {
    applied: boolean;
    proxy: ProxySpec | null;
    preProxyAction: "keep" | "clear" | "set";
    preProxy: ProxySpec | null;
  } {
    const proxyMode = optionalStringParam(params, "proxyMode");
    const hasProxyFrom = params.proxyFrom !== undefined;
    const hasNodeId = params.proxyNodeId !== undefined;
    const hasUri = params.proxyUri !== undefined;
    const preProxyMode = optionalStringParam(params, "preProxyMode");
    const hasPreNodeId = params.preProxyNodeId !== undefined;

    if (proxyMode !== undefined && proxyMode !== "direct" && proxyMode !== "local-clash" && proxyMode !== "node") {
      throw agentError("invalid_request", "proxyMode must be one of direct, local-clash, or node");
    }
    if (preProxyMode !== undefined && preProxyMode !== "none" && preProxyMode !== "local-clash" && preProxyMode !== "node") {
      throw agentError("invalid_request", "preProxyMode must be one of none, local-clash, or node");
    }

    const usesLocalOnlyBinding = proxyMode !== undefined || hasNodeId || hasUri || preProxyMode !== undefined || hasPreNodeId;
    if (usesLocalOnlyBinding) {
      this.assertLocalOnlyProxyFeature("Proxy pool / Mihomo profile binding");
    }

    const primaryCount = Number(hasInlineProxy) + Number(hasProxyFrom) + Number(hasNodeId) + Number(hasUri);
    if (primaryCount > 1) {
      throw agentError("invalid_request", "conflicting proxy selectors: specify at most one of proxy, proxyFrom, proxyNodeId, or proxyUri");
    }
    if (proxyMode === "direct" && (primaryCount > 0 || preProxyMode === "local-clash" || preProxyMode === "node" || hasPreNodeId)) {
      throw agentError("invalid_request", "proxyMode=direct cannot be combined with proxy or pre-proxy selectors");
    }
    if (proxyMode === "local-clash" && (primaryCount > 0 || preProxyMode === "local-clash" || preProxyMode === "node" || hasPreNodeId)) {
      throw agentError("invalid_request", "proxyMode=local-clash cannot be combined with proxy, proxyFrom, proxyNodeId, proxyUri, or pre-proxy selectors");
    }
    if (preProxyMode === "none" && hasPreNodeId) {
      throw agentError("invalid_request", "preProxyMode=none cannot be combined with preProxyNodeId");
    }
    if (preProxyMode === "local-clash" && hasPreNodeId) {
      throw agentError("invalid_request", "preProxyMode=local-clash cannot be combined with preProxyNodeId");
    }

    if (!usesLocalOnlyBinding) {
      return { applied: false, proxy: null, preProxyAction: "keep", preProxy: null };
    }

    let preProxyAction: "keep" | "clear" | "set" = "keep";
    let preProxy: ProxySpec | null = null;
    if (preProxyMode === "none") {
      preProxyAction = "clear";
    } else if (preProxyMode === "local-clash") {
      preProxyAction = "set";
      preProxy = buildLocalClashProxySpec();
    } else if (hasPreNodeId) {
      const preId = stringParam(params, "preProxyNodeId");
      const preNode = this.deps.store.getProxyNode(preId);
      if (!preNode) throw agentError("not_found", `pre-proxy node ${preId} was not found`);
      preProxyAction = "set";
      preProxy = preNode.proxy;
    } else if (preProxyMode === "node") {
      throw agentError("invalid_request", "preProxyMode=node requires preProxyNodeId");
    }

    const applyPre = (base: ProxySpec): ProxySpec => {
      if (preProxyAction === "set" && preProxy) {
        this.assertNoProxySelfLoop(base, preProxy);
        return normalizeProxySpec({ ...base, preProxy })!;
      }
      if (preProxyAction === "clear") {
        const { preProxy: _removed, ...rest } = base;
        return normalizeProxySpec(rest)!;
      }
      return base;
    };

    if (proxyMode === "direct") {
      return { applied: true, proxy: null, preProxyAction: "keep", preProxy: null };
    }
    if (proxyMode === "local-clash") {
      return { applied: true, proxy: buildLocalClashProxySpec(), preProxyAction: "keep", preProxy: null };
    }
    if (hasNodeId) {
      const nodeId = stringParam(params, "proxyNodeId");
      if (hasPreNodeId && nodeId === stringParam(params, "preProxyNodeId")) {
        throw agentError("invalid_request", "proxyNodeId and preProxyNodeId cannot reference the same node");
      }
      const node = this.deps.store.getProxyNode(nodeId);
      if (!node) throw agentError("not_found", `proxy pool node ${nodeId} was not found`);
      return { applied: true, proxy: applyPre(node.proxy), preProxyAction, preProxy };
    }
    if (hasUri) {
      const uri = stringParam(params, "proxyUri");
      const schemeMatch = uri.match(/^([a-z][a-z0-9+.-]*):\/\//i);
      if (!schemeMatch || !normalizeMihomoUriScheme(schemeMatch[1]!)) {
        throw agentError("invalid_request", "proxyUri must be a remote Mihomo share URI (local-clash:// and loopback addresses are forbidden)");
      }
      let parsed: ProxySpec | null;
      try {
        parsed = parseProxySpec("http", uri);
      } catch (error) {
        throw agentError("invalid_request", error instanceof Error ? error.message : "invalid proxyUri");
      }
      if (!parsed || parsed.mode === "local-clash" || isLoopbackServerHost(parsed.host)) {
        throw agentError("invalid_request", "proxyUri must be a remote Mihomo share URI (local-clash:// and loopback addresses are forbidden)");
      }
      return { applied: true, proxy: applyPre(parsed), preProxyAction, preProxy };
    }
    if (hasInlineProxy || hasProxyFrom) {
      return { applied: false, proxy: null, preProxyAction, preProxy };
    }
    if (proxyMode === "node") {
      throw agentError("invalid_request", "proxyMode=node requires proxyNodeId, proxyUri, proxy, or proxyFrom");
    }
    return { applied: false, proxy: null, preProxyAction, preProxy };
  }

  private scriptTools(): NonNullable<AgentControlDeps["scripts"]> {
    if (!this.deps.scripts) throw agentError("scripts_unavailable", "Scripts are not available here; use the AliasMode desktop app");
    return this.deps.scripts;
  }

  /** Creates a script, or updates the one named by scriptId; omitted fields keep their current value. */
  private async saveScript(params: Record<string, unknown>) {
    const { library } = this.scriptTools();
    const current = params.scriptId === undefined ? undefined : await library.get(stringParam(params, "scriptId"));
    const field = (name: "name" | "description" | "language" | "source") => params[name] ?? current?.[name] ?? (name === "description" ? "" : undefined);
    const { source: _source, ...saved } = await library.save(
      { name: field("name"), description: field("description"), language: field("language"), source: field("source") } as ScriptInput,
      current?.id,
      current && (params.expectedRevision === undefined ? current.revision : Number(params.expectedRevision)),
    );
    return { script: saved };
  }

  /** The saved login values of a run's profiles, and of `profileIds` as stored now, which AI clients never see. */
  private secrets(runId: string, profileIds: string[] = []): string[] {
    const values = new Set(this.scriptTools().runner.secrets(runId));
    for (const id of profileIds) {
      const profile = this.deps.store?.getProfile(id) as unknown as Record<string, unknown> | null | undefined;
      for (const key of CREDENTIAL_FIELDS) if (typeof profile?.[key] === "string") values.add(profile[key] as string);
    }
    return maskableSecrets(values);
  }

  private maskedRun(run: ScriptRun | null): ScriptRun | null {
    return run && { ...run, profiles: maskProfiles(run.profiles, this.secrets(run.id)) };
  }

  private scriptLog(runId: string, offset: number) {
    const { runner } = this.scriptTools();
    // Read before the log, so output written after this check is never taken for the end.
    const finished = runner.status()?.status === "finished";
    const secrets = this.secrets(runId);
    const longest = Math.max(0, ...secrets.map((secret) => Buffer.byteLength(secret)));
    // An offset inside a saved value moves back to the value's start, so no part of it is returned.
    let start = offset;
    for (let moved = longest > 1; moved;) {
      moved = false;
      const from = Math.max(0, start - longest + 1);
      const around = runner.logBytes(runId, from, start - from + longest - 1);
      for (const secret of secrets.map((value) => Buffer.from(value))) {
        for (let at = around.indexOf(secret); at >= 0; at = around.indexOf(secret, at + 1)) {
          if (from + at < start && from + at + secret.length > start) { start = from + at; moved = true; }
        }
      }
    }
    const log = runner.log(runId, start);
    const text = maskSecrets(log.text, secrets);
    // UTF-8 trimming can end a full read up to 3 bytes early.
    if (finished && log.nextOffset - start <= LOG_READ_BYTES - 4) return { text, nextOffset: log.nextOffset };
    // A value cut off at the end of this read is held back, so the next read masks it whole.
    const held = Math.max(0, ...secrets.map((secret) => {
      for (let length = secret.length - 1; length > 0; length--) if (text.endsWith(secret.slice(0, length))) return length;
      return 0;
    }));
    return { text: text.slice(0, text.length - held), nextOffset: log.nextOffset - Buffer.byteLength(text.slice(text.length - held)) };
  }

  private schedules(): NonNullable<NonNullable<AgentControlDeps["scripts"]>["scheduler"]> {
    const scheduler = this.deps.scripts?.scheduler;
    if (!scheduler) throw agentError("schedules_unavailable", "Schedules are not available here; use the AliasMode desktop app");
    return scheduler;
  }

  /** Creates a schedule, or updates the one named by scheduleId; omitted fields keep their current value. */
  private async saveSchedule(params: Record<string, unknown>) {
    const scheduler = this.schedules();
    const { scheduleId, ...fields } = params;
    const current = scheduleId === undefined ? undefined : scheduler.list().jobs.find((job) => job.id === scheduleId);
    if (scheduleId !== undefined && !current) throw agentError("schedule_not_found", "Schedule not found");
    const { id: _id, nextRun: _nextRun, lastRun: _lastRun, everyHours, dailyAt, ...kept } = current ?? {};
    // A new cadence replaces the old one; only one of everyHours and dailyAt may be set.
    const cadence = fields.everyHours !== undefined || fields.dailyAt !== undefined ? {} : { ...(everyHours === undefined ? {} : { everyHours }), ...(dailyAt === undefined ? {} : { dailyAt }) };
    const job = { inputs: {}, ...kept, ...cadence, ...fields };
    if (typeof job.scriptId === "string") await this.scriptTools().library.get(job.scriptId);
    return { job: scheduler.save(job, current?.id) };
  }

  private async setScriptOnOpen(params: Record<string, unknown>) {
    const profileId = stringParam(params, "profileId");
    const scriptId = params.scriptId === undefined || params.scriptId === null ? null : stringParam(params, "scriptId");
    const scheduler = this.schedules();
    if (scriptId) await this.scriptTools().library.get(scriptId);
    scheduler.setOnOpen(profileId, scriptId);
    return { profileId, scriptId };
  }

  private cloudMcpConnection(): { connection: CloudConnectionRuntime; deviceId: string } {
    const connection = this.deps.cloudConnection;
    const deviceId = connection?.deviceId();
    if (!connection || !deviceId) {
      throw agentError("cloud_unavailable", "Sign in to AliasMode Cloud on this device first");
    }
    return { connection, deviceId };
  }

  private async createMcpConnector(label: string) {
    const { connection, deviceId } = this.cloudMcpConnection();
    const created = await connection.client.createMcpConnector(label);
    return {
      connectorId: created.connector.id,
      deviceId,
      url: connection.client.remoteMcpUrl(deviceId),
      token: created.token,
    };
  }

  private async listMcpConnectors() {
    const { connection, deviceId } = this.cloudMcpConnection();
    const listed = await connection.client.listMcpConnectors();
    return {
      deviceId,
      url: connection.client.remoteMcpUrl(deviceId),
      connectors: listed.connectors,
    };
  }

  private async revokeMcpConnector(connectorId: string) {
    const { connection } = this.cloudMcpConnection();
    await connection.client.revokeMcpConnector(connectorId);
    return { connectorId, revoked: true as const };
  }

  private async replaceProfileProxies(params: Record<string, unknown>) {
    if (!this.deps.cloudBrowser) {
      throw agentError("cloud_unavailable", "Switch to AliasMode Cloud and sign in on this device first");
    }
    const { connection } = this.cloudMcpConnection();
    return runProxyReplacements(connection.client, params);
  }

  private async updateProfile(params: Record<string, unknown>) {
    if (!this.deps.cloudBrowser && this.deps.remote) {
      throw agentError("cloud_unavailable", "Switch to AliasMode Cloud and sign in on this device first");
    }
    const profileId = stringParam(params, "profileId");
    const protectedState = this.protectedPolicy(profileId);
    if (protectedState) {
      this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截 Agent 修改受保护运营号配置");
      throw agentError(
        "protected_profile_mutation_forbidden",
        `受保护的麦田运营号（${protectedState.accountNames.join("、")}）禁止通过 Agent 修改环境配置`,
      );
    }
    const set = { ...object(params.set ?? {}) };
    const hasSetProxy = set.proxy !== undefined;
    const hasNonEmptySetProxy = typeof set.proxy === "string"
      ? set.proxy.trim().length > 0
      : set.proxy !== undefined && set.proxy !== null;
    if (params.proxyMode === "node" && hasSetProxy && !hasNonEmptySetProxy) {
      throw agentError("invalid_request", "proxyMode=node requires a non-empty proxy");
    }
    let override = this.resolveAgentProfileProxyOverride(params, hasNonEmptySetProxy);
    let cloudProxyFromSpec: ProxySpec | null | undefined;
    if (params.proxyFrom !== undefined) {
      const proxy = await this.proxyOf(stringParam(params, "proxyFrom"));
      if (params.proxyMode === "node" && !proxy) {
        throw agentError("invalid_request", "proxyMode=node cannot copy an empty proxy from proxyFrom");
      }
      if (!this.isCloudMode()) {
        // Preserve full ProxySpec (including preProxy & mihomo) in Local mode (P1-3 fix).
        let cloned = proxy ? structuredClone(proxy) : null;
        if (override.preProxyAction === "set" && override.preProxy) {
          if (!cloned || cloned.mode === "local-clash") {
            throw agentError("invalid_request", "pre-proxy requires a primary proxy node");
          }
          this.assertNoProxySelfLoop(cloned, override.preProxy);
          cloned = normalizeProxySpec({ ...cloned, preProxy: override.preProxy })!;
        } else if (override.preProxyAction === "clear" && cloned?.preProxy) {
          const { preProxy: _removed, ...rest } = cloned;
          cloned = normalizeProxySpec(rest)!;
        }
        override = { applied: true, proxy: cloned, preProxyAction: "keep", preProxy: null };
      } else {
        this.assertCloudAllowedProxy(proxy);
        if (proxy && (proxy.preProxy || (proxy.mihomo && !proxy.uri && isMihomoProxyType(proxy.type)))) {
          throw agentError("invalid_request", "Cloud profiles do not support copying chained or URI-less native Mihomo proxies");
        }
        // Preserve full ProxySpec (including sanitized mihomo fields) on Cloud proxyFrom, aligned with createProfile (R10 P2-8 fix).
        cloudProxyFromSpec = proxy ? structuredClone(proxy) : null;
        set.proxy = proxy ? proxyLegacyString(proxy) : "";
        if (proxy) set.proxyType = proxy.type;
      }
    }
    const stringFields = ["name", "group", "platform", "username", "password", "email", "emailPassword", "twofa", "proxy", "proxyType", "resolution"];
    if (!Object.keys(set).length && !override.applied && override.preProxyAction === "keep") {
      throw agentError("invalid_request", "set or a proxy binding field must be supplied");
    }
    for (const [field, value] of Object.entries(set)) {
      const valid = stringFields.includes(field) ? typeof value === "string"
        : field === "extensions" || field === "tags"
          ? (field === "tags" && typeof value === "string") || Array.isArray(value) && value.every((item) => typeof item === "string")
          : field === "blockMedia" ? typeof value === "boolean"
          : false;
      if (!valid) throw agentError("invalid_request", `invalid editable field: ${field}`);
    }
    if (this.isCloudMode()) {
      if (override.applied) this.assertCloudAllowedProxy(override.proxy);
      if (typeof set.proxyType === "string" && set.proxyType.trim().toLowerCase() === "local-clash") {
        throw agentError("invalid_request", "Local Clash proxy is only available in Local mode");
      }
      if (typeof set.proxy === "string" && set.proxy.trim()) {
        let parsedSetProxy: ProxySpec | null = null;
        try {
          parsedSetProxy = parseProxySpec(set.proxyType ?? "http", set.proxy);
        } catch {}
        this.assertCloudAllowedProxy(parsedSetProxy);
      }
      if (!this.deps.cloudBrowser) {
        throw agentError("cloud_unavailable", "Sign in to AliasMode Cloud on this device first");
      }
    }
    if (!this.deps.cloudBrowser) {
      return this.updateLocalProfile(profileId, set, override);
    }
    const { connection } = this.cloudMcpConnection();
    try {
      const cloudSet = cloudProxyFromSpec !== undefined
        ? { ...set, proxy: cloudProxyFromSpec }
        : set;
      const editor = new CloudProfileEditor(connection.client, this.deps.store, this.deps.timezoneFetch);
      await editor.save(profileId, params.expectedVersion as number, cloudSet);
      return { profileId, updated: true as const };
    } catch (error) {
      if (error instanceof CloudApiError) throw agentError(error.code, error.message);
      if (error instanceof CloudProfileEditorError) {
        throw agentError(error.status === 409 ? "conflict" : "invalid_request", error.message);
      }
      throw error;
    }
  }

  private async updateLocalProfile(
    profileId: string,
    set: Record<string, unknown>,
    proxyOverride: {
      applied: boolean;
      proxy: ProxySpec | null;
      preProxyAction: "keep" | "clear" | "set";
      preProxy: ProxySpec | null;
    } = { applied: false, proxy: null, preProxyAction: "keep", preProxy: null },
  ) {
    return await this.deps.admission.run({ kind: "cleanup", profileIds: [profileId] }, async () => {
      const profile = this.deps.store.getProfile(profileId);
      if (!profile) throw agentError("profile_not_found", `profile ${profileId} was not found`);
      if (this.deps.store.getLaunch(profileId)) throw agentError("profile_open", "close the profile before editing it");
      let proxyChanged = false;
      try {
        const prevKey = proxyIdentityKey(profile.proxy);
        if (Object.keys(set).length) {
          proxyChanged = applyProfileEdits(profile, set, { allowLocalClash: true, preservePreProxy: true });
        }
        if (proxyOverride.applied) {
          let nextProxy = proxyOverride.proxy;
          // Preserve existing preProxy when updating only proxyUri/proxyNodeId without specifying preProxy* (aligns with set.proxy; R14 P2-5 fix).
          if (
            proxyOverride.preProxyAction === "keep"
            && nextProxy
            && nextProxy.mode !== "local-clash"
            && !nextProxy.preProxy
            && profile.proxy?.preProxy
          ) {
            this.assertNoProxySelfLoop(nextProxy, profile.proxy.preProxy);
            nextProxy = normalizeProxySpec({ ...nextProxy, preProxy: profile.proxy.preProxy })!;
          }
          profile.proxy = nextProxy;
          delete profile.proxyError;
          proxyChanged = proxyIdentityKey(profile.proxy) !== prevKey;
        } else if (proxyOverride.preProxyAction === "set" && proxyOverride.preProxy) {
          if (!profile.proxy || profile.proxy.mode === "local-clash") {
            throw agentError("invalid_request", "pre-proxy requires a primary proxy node");
          }
          this.assertNoProxySelfLoop(profile.proxy, proxyOverride.preProxy);
          profile.proxy = normalizeProxySpec({ ...profile.proxy, preProxy: proxyOverride.preProxy })!;
          delete profile.proxyError;
          proxyChanged = proxyIdentityKey(profile.proxy) !== prevKey;
        } else if (proxyOverride.preProxyAction === "clear" && profile.proxy?.preProxy) {
          const { preProxy: _removed, ...rest } = profile.proxy;
          profile.proxy = normalizeProxySpec(rest)!;
          delete profile.proxyError;
          proxyChanged = proxyIdentityKey(profile.proxy) !== prevKey;
        }
      } catch (error) {
        if (error instanceof AgentControlError) throw error;
        throw agentError("invalid_request", error instanceof Error ? error.message : String(error));
      }
      if (proxyChanged && profile.proxy && !("timezone" in set) && !profile.timezoneManual) {
        if (this.deps.timezoneFetch) {
          await attachTimezones([profile], this.deps.timezoneFetch, !("locale" in set)).catch(() => {});
        } else {
          const exit = await lookupExitLocation(profile.proxy).catch(() => null);
          if (exit) {
            if (!("locale" in set)) profile.locale = localeAfterProxyExit(profile, exit);
            profile.timezone = exit.timezone;
          }
        }
        syncFirefoxTimezone(profile);
      } else if (proxyChanged && !profile.proxy && profile.engine !== "firefox" && !("timezone" in set) && !profile.timezoneManual) {
        profile.timezone = "";
      }
      this.deps.store.upsertProfile(profile);
      return { profileId, updated: true as const };
    });
  }

  private async firefoxCall(profileId: string, operation: string, payload: Record<string, unknown>): Promise<unknown> {
    this.assertProtectedInteractionAllowed(profileId, `操作 Firefox (${operation})`);
    const launch = this.deps.store.getLaunch(profileId) as (ReturnType<ProfileStore["getLaunch"]> & FirefoxLaunch) | null;
    if (!isFirefoxLaunch(launch)) throw agentError("browser_not_firefox", "This profile is not running in Firefox");
    if (!(await this.deps.launcher.certifiedActive(profileId).catch(() => false))) {
      throw agentError("browser_not_running", "This Firefox profile is not safely running");
    }
    return await (this.deps.firefoxCall ?? callFirefoxOwner)(launch.firefoxOwner, operation, payload);
  }

  private async listProfiles(): Promise<SafeProfile[]> {
    await this.deps.launcher.reconcileOrphans();
    if (this.deps.cloudBrowser) {
      const roster = await this.deps.cloudBrowser.listRoster();
      return roster.profiles.map((profile) => {
        const launch = this.deps.store.getLaunch(profile.id);
        const localCached = this.deps.store.getProfile(profile.id);
        let safeCloudProxy: string | null | undefined = profile.proxy;
        if (profile.proxy && localCached?.proxy && isMihomoProxy(localCached.proxy)) {
          safeCloudProxy = proxyRedactedLabel(localCached.proxy);
        } else if (typeof profile.proxy === "string") {
          const mihomoMatch = profile.proxy.match(/^(vless|vmess|trojan|ss|shadowsocks|hysteria2|hy2|tuic|wireguard|wg|anytls|snell|ssr|hysteria|ssh|mieru):\/\//i);
          if (mihomoMatch) {
            const canonicalScheme = normalizeMihomoScheme(mihomoMatch[1]!) ?? mihomoMatch[1]!.toLowerCase();
            safeCloudProxy = `${canonicalScheme}-${createHash("sha256").update(profile.proxy).digest("hex").slice(0, 8)}`;
          }
        }
        return {
          id: profile.id,
          name: profile.name,
          group: profile.group,
          platform: profile.platform ?? "",
          tags: profile.tags,
          proxy: safeCloudProxy,
          expectedVersion: profile.version,
          permission: profile.permission,
          running: !!launch,
          ...(launch ? { ...(isFirefoxEngine(launch) ? firefoxPublicFields() : { debugPort: launch.debugPort }), headless: launch.headless } : {}),
        };
      });
    }
    if (this.deps.remote) {
      const roster = await this.deps.remote.listRoster();
      return roster.profiles.map((profile) => {
        const launch = this.deps.store.getLaunch(profile.id);
        return {
          id: profile.id,
          name: profile.name,
          group: profile.group,
          platform: profile.platform ?? "",
          tags: profile.tags ?? [],
          running: !!launch,
          ...(launch ? { ...(isFirefoxEngine(launch) ? firefoxPublicFields() : { debugPort: launch.debugPort }), headless: launch.headless } : {}),
        };
      });
    }
    const hideRawPort = Boolean(this.deps.protectedProfiles);
    return this.deps.store.listProfiles().map((profile) => {
      const launch = this.deps.store.getLaunch(profile.id);
      const protectedState = this.protectedPolicy(profile.id);
      const proxyMode: "direct" | "local-clash" | "node" = !profile.proxy
        ? "direct"
        : profile.proxy.mode === "local-clash"
          ? "local-clash"
          : "node";
      const safeProxy = !profile.proxy
        ? null
        : profile.proxy.mode === "local-clash"
          ? "Local Clash"
          : isMihomoProxy(profile.proxy)
            ? proxyRedactedLabel(profile.proxy)
            : proxyHostPort(profile.proxy);
      return {
        id: profile.id,
        name: profile.name,
        group: profile.group,
        platform: profile.platform ?? "",
        tags: profile.tags ?? [],
        proxy: safeProxy,
        proxyMode,
        running: !!launch,
        ...(launch ? { ...(isFirefoxEngine(launch) ? firefoxPublicFields() : hideRawPort ? {} : { debugPort: launch.debugPort }), headless: launch.headless } : {}),
        ...(protectedState ? { protectedByMaitian: true, maitianAccounts: protectedState.accountNames, busy: protectedState.busy, nightGuardActive: protectedState.nightGuardActive } : {}),
      };
    });
  }

  /** The full proxy of another profile, so the agent can reuse it without ever seeing the credentials. */
  private async proxyOf(profileId: string): Promise<ProxySpec | null> {
    if (this.deps.cloudBrowser) {
      const { connection } = this.cloudMcpConnection();
      const authoritative = await connection.client.getProfile(profileId);
      return decodePortableProfile(authoritative.payload).profile.proxy;
    }
    if (this.deps.remote) throw agentError("invalid_request", "proxyFrom is unavailable in legacy Remote mode");
    const profile = this.deps.store.getProfile(profileId);
    if (!profile) throw agentError("profile_not_found", `profile ${profileId} was not found`);
    return profile.proxy;
  }

  private async createProfile(params: Record<string, unknown>): Promise<{ id: string; temporary: boolean }> {
    const input = { ...object(params.input ?? {}) };
    const temporary = params.temporary === true;
    if (input.proxy !== undefined && input.proxy !== null && (typeof input.proxy !== "object" || Array.isArray(input.proxy))) {
      throw agentError("invalid_request", "proxy must be a proxy object (use proxyUri for Mihomo share URIs)");
    }
    if (this.isCloudMode() && input.proxy && typeof input.proxy === "object") {
      let normalizedCloudInput: ProxySpec | null = null;
      try {
        normalizedCloudInput = normalizeProxySpec(input.proxy as ProxyInput);
      } catch (error) {
        throw agentError("invalid_request", error instanceof Error ? error.message : "invalid proxy");
      }
      this.assertCloudAllowedProxy(normalizedCloudInput);
    }
    const hasInlineProxy = input.proxy !== undefined && input.proxy !== null
      && Object.keys(input.proxy as Record<string, unknown>).length > 0;
    if (params.proxyMode === "node" && input.proxy !== undefined && !hasInlineProxy) {
      throw agentError("invalid_request", "proxyMode=node requires a non-empty proxy");
    }
    const override = this.resolveAgentProfileProxyOverride(params, hasInlineProxy);
    if (override.applied) {
      input.proxy = override.proxy;
    } else if (params.proxyFrom !== undefined) {
      const proxy = await this.proxyOf(stringParam(params, "proxyFrom"));
      if (params.proxyMode === "node" && !proxy) {
        throw agentError("invalid_request", "proxyMode=node cannot copy an empty proxy from proxyFrom");
      }
      if (this.isCloudMode()) {
        this.assertCloudAllowedProxy(proxy);
        if (proxy && (proxy.preProxy || (proxy.mihomo && !proxy.uri && isMihomoProxyType(proxy.type)))) {
          throw agentError("invalid_request", "Cloud profiles do not support copying chained or URI-less native Mihomo proxies");
        }
      }
      input.proxy = proxy ? structuredClone(proxy) : null;
    } else if (params.proxyMode === "node" && input.proxy && typeof input.proxy === "object") {
      if (!normalizeProxySpec(input.proxy as ProxyInput)) {
        throw agentError("invalid_request", "proxyMode=node requires a non-empty proxy");
      }
    }
    if (!override.applied && override.preProxyAction === "set" && override.preProxy) {
      const primary = input.proxy ? normalizeProxySpec(input.proxy as ProxyInput) : null;
      if (!primary || primary.mode === "local-clash") {
        throw agentError("invalid_request", "pre-proxy requires a primary proxy node");
      }
      this.assertNoProxySelfLoop(primary, override.preProxy);
      input.proxy = normalizeProxySpec({ ...primary, preProxy: override.preProxy })!;
    } else if (!override.applied && override.preProxyAction === "clear" && input.proxy) {
      const primary = normalizeProxySpec(input.proxy as ProxyInput);
      if (primary?.preProxy) {
        const { preProxy: _removed, ...rest } = primary;
        input.proxy = normalizeProxySpec(rest)!;
      }
    }
    let id: string;
    if (this.deps.remote && input.chromiumRuntime) throw new Error("AliasMode Chromium is unavailable in legacy Remote mode");
    if (this.deps.remote) {
      id = (await this.deps.remote.createProfile(input as NewProfileInput)).id;
    } else {
      await waitForHostGpu();
      const profile = buildNewProfile(input as NewProfileInput, (candidate) => !!this.deps.store.getProfile(candidate));
      if (this.isCloudMode()) {
        this.assertCloudAllowedProxy(profile.proxy);
        if (!this.deps.cloudBrowser) {
          throw agentError("cloud_unavailable", "Sign in to AliasMode Cloud on this device first");
        }
      }
      if (profile.proxy) {
        await attachTimezones([profile], this.deps.timezoneFetch, true).catch(() => {});
        syncFirefoxTimezone(profile);
      }
      if (this.deps.cloudBrowser) {
        id = (await this.deps.cloudBrowser.create(profile)).id;
      } else {
        this.deps.store.upsertProfile(profile);
        id = profile.id;
      }
    }
    if (temporary) this.deps.store.markAgentTemporary(id);
    return { id, temporary };
  }

  private async openProfile(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const profileId = stringParam(params, "profileId");
    const options: BrowserOpenOptions = {};
    if (params.headless !== undefined) {
      if (typeof params.headless !== "boolean") throw agentError("invalid_request", "headless must be boolean");
      options.headless = params.headless;
    }
    const startupUrls = params.startupUrls === undefined
      ? []
      : Array.isArray(params.startupUrls) && params.startupUrls.every((value) => typeof value === "string" && /^https?:\/\//.test(value))
        ? params.startupUrls as string[]
        : (() => { throw agentError("invalid_request", "startupUrls must contain only HTTP(S) URLs"); })();

    const assertProtectedOpenAllowed = () => {
      const guard = this.protectedPolicy(profileId);
      if (!guard) return null;
      const names = guard.accountNames.join("、");
      if (options.headless === true) {
        this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截无头模式启动受保护运营号");
        throw agentError(
          "protected_profile_headless_forbidden",
          `受保护的麦田运营号（${names}）严禁无头模式启动，请使用可见窗口（headless=false）或直接调用麦田 MCP 工具`,
        );
      }
      if (guard.nightGuardActive) {
        this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截凌晨保护时段拉起运营号窗口");
        throw agentError(
          "protected_profile_night_guard",
          `当前处于凌晨 00:00–07:29 保护时段，禁止 Agent 拉起受保护运营号（${names}）浏览器；查数据请使用只读麦田工具`,
        );
      }
      if (guard.busy) {
        this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", `麦田忙时避让：${guard.busyLabel || "运行中"}`);
        throw agentError(
          "protected_profile_busy",
          `麦田运营中心正在该环境执行「${guard.busyLabel || "后台任务"}」，已避让以防冲突，请稍后重试`,
        );
      }
      return guard;
    };

    const initialGuard = assertProtectedOpenAllowed();

    const opened = await this.deps.admission.run(
      { kind: "start", profileIds: [profileId], signal: this.openSignal },
      async () => {
        const activeGuard = assertProtectedOpenAllowed();
        if (activeGuard && options.headless === undefined) options.headless = false;
        const alreadyOpen = await this.deps.launcher.certifiedActive(profileId).catch(() => false);
        const existing = alreadyOpen ? this.deps.store.getLaunch(profileId) : null;
        if (existing) {
          if (activeGuard && existing.headless) {
            this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截附着受保护运营号的无头实例");
            throw agentError(
              "protected_profile_headless_forbidden",
              `受保护的麦田运营号（${activeGuard.accountNames.join("、")}）当前正运行在无头模式，禁止 Agent 附着复用，请先关闭后以可见窗口启动`,
            );
          }
          if (options.headless !== undefined && existing.headless !== options.headless) {
            throw new BrowserLaunchError("mode_conflict");
          }
          return { ws: existing.ws, port: existing.debugPort, alreadyOpen, headless: existing.headless ?? false };
        }

        if (this.deps.cloudBrowser) {
          const result = await this.deps.cloudBrowser.open(profileId, startupUrls, options);
          if (!result.ok || !result.ws || !result.port) {
            throw agentError("open_failed", result.error ?? "Cloud browser open failed");
          }
          return { ws: result.ws, port: result.port, alreadyOpen: false, headless: options.headless ?? false, warning: result.warning };
        }
        if (this.deps.remote) {
          const result = await this.deps.remote.open(profileId, startupUrls, false, options);
          if (!result.ok || !result.ws || !result.port) {
            throw agentError("open_failed", result.error ?? "remote browser open failed");
          }
          return { ws: result.ws, port: result.port, alreadyOpen: false, headless: options.headless ?? false, warning: result.warning };
        }
        const result = await this.deps.launcher.start(profileId, startupUrls, options);
        const launch = this.deps.store.getLaunch(profileId);
        if (activeGuard && launch?.headless) {
          this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截附着受保护运营号的无头实例");
          throw agentError(
            "protected_profile_headless_forbidden",
            `受保护的麦田运营号（${activeGuard.accountNames.join("、")}）当前正运行在无头模式，禁止 Agent 附着复用，请先关闭后以可见窗口启动`,
          );
        }
        return {
          ws: result.ws,
          port: result.port,
          // A browser that was running before this call (a busy one can fail the check above) is the
          // user's, unless this connection opened it; this connection must not close the user's.
          alreadyOpen: !!result.reattached && !this.openedByConnection.has(profileId),
          headless: launch?.headless ?? options.headless ?? false,
          warning: result.warning,
        };
      },
    );

    if (opened.alreadyOpen) this.attachedExisting.add(profileId);
    else {
      this.openedByConnection.add(profileId);
      this.openedEndpoints.set(profileId, opened.ws);
    }
    const currentGuard = this.protectedPolicy(profileId);
    if (initialGuard || currentGuard) {
      this.deps.protectedProfiles?.recordAudit(
        profileId,
        "agent-browser-open",
        opened.alreadyOpen ? "Agent 附着已打开的可见窗口进行排查" : "Agent 拉起可见窗口进行排查",
      );
    }
    if (this.closed && !opened.alreadyOpen) await this.closeProfile(profileId);
    const launch = this.deps.store.getLaunch(profileId) as (ReturnType<ProfileStore["getLaunch"]> & FirefoxLaunch) | null;
    const firefox = isFirefoxEngine(launch) || opened.ws.startsWith("firefox://");
    const hideRawPort = Boolean(this.deps.protectedProfiles);
    const clientWs = firefox ? opened.ws : this.guardedCdpEndpoint(profileId, opened.ws);
    return {
      profileId,
      ...(firefox
        ? firefoxPublicFields()
        : hideRawPort
          ? { ws: clientWs }
          : { ws: clientWs, port: opened.port }),
      headless: opened.headless,
      alreadyOpen: opened.alreadyOpen,
      ownedByConnection: !opened.alreadyOpen,
      ...(currentGuard ? { protectedByMaitian: true } : {}),
      ...(opened.warning ? { warning: opened.warning } : {}),
    };
  }

  private detachProfile(profileId: string): { profileId: string; detached: true } {
    if (!this.openedByConnection.delete(profileId)) {
      throw agentError("not_owned", "this agent connection does not own the browser");
    }
    this.openedEndpoints.delete(profileId);
    this.attachedExisting.add(profileId);
    return { profileId, detached: true };
  }

  private async profileStatus(profileId: string, forAttach = false): Promise<unknown> {
    const guard = forAttach
      ? this.assertProtectedInteractionAllowed(profileId, "附着或操作受保护浏览器")
      : this.protectedPolicy(profileId);
    const running = await this.deps.launcher.certifiedActive(profileId).catch(() => false);
    const launch = this.deps.store.getLaunch(profileId);
    if (forAttach && guard && running && launch?.headless) {
      this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截附着受保护运营号的无头实例");
      throw agentError(
        "protected_profile_headless_forbidden",
        `受保护的麦田运营号（${guard.accountNames.join("、")}）当前正运行在无头模式，禁止 Agent 附着复用，请先关闭后以可见窗口启动`,
      );
    }
    const hideRawPort = Boolean(this.deps.protectedProfiles);
    // Never expose raw CDP ws/port on plain status queries when Maitian protection is wired;
    // return ONLY a revocable per-frame CDP proxy URL on authorized attach checks.
    const hideEndpoint = Boolean(guard && (!forAttach || guard.busy || guard.nightGuardActive));
    const clientWs = running && launch && !isFirefoxEngine(launch) && !hideEndpoint
      ? this.guardedCdpEndpoint(profileId, launch.ws)
      : undefined;
    return {
      profileId,
      running,
      state: running ? "running" : launch ? "uncertain" : "closed",
      ...(running && launch ? (
        isFirefoxEngine(launch)
          ? { ...firefoxPublicFields(), headless: launch.headless ?? false }
          : hideEndpoint
            ? { headless: launch.headless ?? false }
            : hideRawPort
              ? { ws: clientWs, headless: launch.headless ?? false }
              : { ws: clientWs, port: launch.debugPort, headless: launch.headless ?? false }
      ) : {}),
      ownedByConnection: this.openedByConnection.has(profileId),
      attachedExisting: this.attachedExisting.has(profileId),
      ...(guard ? {
        protectedByMaitian: true,
        busy: guard.busy,
        nightGuardActive: guard.nightGuardActive,
        ...(guard.busyLabel ? { busyLabel: guard.busyLabel } : {}),
      } : {}),
    };
  }

  private async closeProfile(profileId: string, expectedEndpoint?: string): Promise<{
    profileId: string;
    closed: true;
    sync?: "complete" | "pending" | "conflict";
    deleted: boolean;
  }> {
    const assertProtectedCloseAllowed = () => {
      const guard = this.protectedPolicy(profileId);
      if (!guard) return null;
      const names = guard.accountNames.join("、");
      if (guard.busy) {
        this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", `麦田忙时拦截关窗：${guard.busyLabel || "运行中"}`);
        throw agentError(
          "protected_profile_busy",
          `麦田运营中心正在该环境执行「${guard.busyLabel || "后台任务"}」，禁止 Agent 关闭受保护运营号（${names}）窗口`,
        );
      }
      if (!this.openedByConnection.has(profileId)) {
        this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截关闭非本 Agent 会话打开的运营号窗口");
        throw agentError(
          "protected_profile_not_owned",
          `受保护运营号（${names}）窗口并非由当前 Agent 会话打开，禁止误关；如需清理空闲窗口请调用 maitian_cleanup_browsers`,
        );
      }
      return guard;
    };
    const initialGuard = assertProtectedCloseAllowed();
    return await this.deps.admission.run(
      { kind: "stop", profileIds: [profileId] },
      async () => {
        assertProtectedCloseAllowed();
        const expected = expectedEndpoint ?? this.openedEndpoints.get(profileId);
        if (expected && this.deps.store.getLaunch(profileId)?.ws !== expected) {
          this.openedByConnection.delete(profileId);
          this.openedEndpoints.delete(profileId);
          throw agentError("browser_changed", "The browser instance changed; the current browser was left open");
        }
        let closed: boolean;
        let sync: "complete" | "pending" | "conflict" | undefined;
        if (this.deps.cloudBrowser) {
          const result = await this.deps.cloudBrowser.close(profileId);
          closed = result.closed;
          if (result.closed) sync = result.sync;
        } else if (this.deps.remote) {
          closed = await this.deps.remote.close(profileId);
        } else {
          closed = await this.deps.launcher.stop(profileId);
        }
        if (!closed) throw agentError("close_unconfirmed", `browser teardown is unconfirmed: ${profileId}`);
        this.stopCdpProxy(profileId);

        this.openedByConnection.delete(profileId);
        this.openedEndpoints.delete(profileId);
        this.attachedExisting.delete(profileId);
        if (initialGuard) {
          this.deps.protectedProfiles?.recordAudit(profileId, "agent-browser-close", "Agent 已安全关闭由其打开的可见窗口");
        }
        const temporary = this.deps.store.listAgentTemporary().includes(profileId);
        let deleted = false;
        if (temporary && (sync === undefined || sync === "complete")) {
          deleted = await this.deleteClosedProfile(profileId);
        }
        return {
          profileId,
          closed: true as const,
          ...(sync ? { sync } : {}),
          deleted,
        };
      },
    );
  }

  private async deleteProfile(profileId: string): Promise<{ profileId: string; deleted: boolean }> {
    const protectedState = this.protectedPolicy(profileId);
    if (protectedState) {
      this.deps.protectedProfiles?.recordAudit(profileId, "agent-guard-blocked", "拦截 Agent 删除受保护运营号环境");
      throw agentError(
        "protected_profile_mutation_forbidden",
        `受保护的麦田运营号（${protectedState.accountNames.join("、")}）禁止通过 Agent 删除环境`,
      );
    }
    return await this.deps.admission.run(
      { kind: "cleanup", profileIds: [profileId] },
      async () => {
        if (this.deps.store.getLaunch(profileId)) {
          throw agentError("profile_open", "close the profile before deleting it");
        }
        // A Local profile goes to Trash like the dashboard's Delete; only the user empties Trash.
        if (!this.deps.cloudBrowser && !this.deps.remote && !this.deps.store.listAgentTemporary().includes(profileId)) {
          return { profileId, deleted: this.deps.store.trashProfile(profileId) };
        }
        return { profileId, deleted: await this.deleteClosedProfile(profileId) };
      },
    );
  }

  private async newIdentity(profileId: string) {
    return await this.deps.admission.run({ kind: "cleanup", profileIds: [profileId] }, async () => {
      let result;
      try {
        result = await startNewIdentity({
          launcher: this.deps.launcher,
          store: this.deps.store,
          remote: this.deps.remote,
          cloudBrowser: this.deps.cloudBrowser,
          cloudClient: this.deps.cloudConnection?.client,
          scriptBusy: (id) => this.deps.scripts?.runner.usesProfile(id) ?? false,
        }, profileId);
      } catch (error) {
        if (error instanceof CloudApiError) throw agentError(error.code, error.message);
        if (error instanceof NewIdentityError || error instanceof CloudProfileEditorError) {
          const codes: Record<number, string> = { 400: "invalid_request", 404: "profile_not_found", 409: "conflict", 503: "cloud_unavailable" };
          throw agentError(codes[error.status] ?? "operation_failed", error.message);
        }
        throw error;
      }
      // The browser opened again has a new endpoint; a connection that owned the old one owns it.
      const launch = result.reopened ? this.deps.store.getLaunch(profileId) : null;
      if (launch && this.openedEndpoints.has(profileId)) this.openedEndpoints.set(profileId, launch.ws);
      if (!launch) {
        this.openedByConnection.delete(profileId);
        this.openedEndpoints.delete(profileId);
        this.attachedExisting.delete(profileId);
      }
      return result;
    });
  }

  private async deleteClosedProfile(profileId: string): Promise<boolean> {
    if (this.deps.cloudBrowser) {
      if (!this.deps.cloudConnection) throw agentError("cloud_unavailable", "Cloud connection is unavailable");
      try {
        const editor = new CloudProfileEditor(this.deps.cloudConnection.client, this.deps.store);
        const expectedVersion = await editor.closedProfileVersion(profileId);
        await this.deps.cloudConnection.client.trashProfile(profileId, { expectedVersion });
        this.deps.store.clearAgentTemporary(profileId);
        return true;
      } catch (error) {
        if (
          error instanceof CloudProfileEditorError && error.status === 409 ||
          error instanceof CloudApiError && error.status === 409 && error.code === "profile_open"
        ) {
          throw agentError("profile_open", "close the profile before deleting it");
        }
        throw error;
      }
    }
    if (this.deps.remote) {
      const result = await this.deps.remote.deleteProfiles([profileId]);
      if (result.locked.includes(profileId)) throw agentError("profile_open", "close the profile before deleting it");
      const deleted = result.deleted > 0;
      if (deleted) this.deps.store.clearAgentTemporary(profileId);
      return deleted;
    }
    if (!this.deps.store.getProfile(profileId)) {
      this.deps.store.clearAgentTemporary(profileId);
      return false;
    }
    // The cache delete after a close runs on after stop() returns; the profile is closed, so wait for it.
    await this.deps.launcher.cacheCleanupSettled(profileId);
    if (this.deps.launcher.profileDeletionBlocked(profileId)) {
      throw agentError("profile_open", "close the profile before deleting it");
    }
    this.deps.launcher.removeUserDataDir(profileId);
    return this.deps.store.deleteProfile(profileId);
  }
}

export class AgentControlHub {
  private cleanupInFlight?: Promise<void>;

  constructor(private readonly deps: AgentControlDeps) {}

  connect(): AgentControlSession {
    return new AgentControlSession(this.deps);
  }

  cleanupTemporaryProfiles(): Promise<void> {
    if (this.cleanupInFlight) return this.cleanupInFlight;
    this.cleanupInFlight = this.doCleanupTemporaryProfiles().finally(() => {
      this.cleanupInFlight = undefined;
    });
    return this.cleanupInFlight;
  }

  private async doCleanupTemporaryProfiles(): Promise<void> {
    for (const profileId of this.deps.store.listAgentTemporary()) {
      if (this.deps.store.getLaunch(profileId)) continue;
      const session = new AgentControlSession(this.deps);
      await session.enqueue(JSON.stringify({
        protocol: AGENT_CONTROL_PROTOCOL,
        id: 1,
        method: "profiles.delete",
        params: { profileId },
      })).catch(() => undefined);
    }
  }
}
