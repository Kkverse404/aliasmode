import { randomBytes } from "node:crypto";
import { buildNewProfile, type NewProfileInput } from "./create.ts";
import { syncFirefoxTimezone } from "./firefox-config.ts";
import { callFirefoxOwner, type FirefoxOwner } from "./firefox-runtime.ts";
import { attachTimezones } from "./geoip.ts";
import { decodePortableProfile } from "./portable-profile.ts";
import { proxyHostPort, proxyLegacyString } from "./proxy.ts";
import type { ProxySpec } from "./types.ts";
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
import type { ProfileStore } from "./store.ts";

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
  firefoxCall?: (owner: FirefoxOwner, operation: string, payload: Record<string, unknown>) => Promise<unknown>;
  remote?: RemoteCoordinator | null;
  cloudBrowser?: CloudBrowserLifecycle;
  cloudConnection?: CloudConnectionRuntime;
  protectedProfiles?: ProtectedProfileGuard;
  maitian?: MaitianAgentBridge;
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
  /** "host:port" only, never the user or password. */
  proxy?: string | null;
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
        message: error.message,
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
        message: error.guidance ? `${error.message}: ${error.guidance}` : error.message,
      },
    };
  }
  return {
    protocol: AGENT_CONTROL_PROTOCOL,
    id,
    ok: false,
    error: {
      code: "operation_failed",
      message: error instanceof Error ? error.message : "AliasMode operation failed",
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
            ws.data.pending.push(typeof message === "string" ? message : Buffer.from(message));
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
    if (params.proxyFrom !== undefined) {
      const proxy = await this.proxyOf(stringParam(params, "proxyFrom"));
      set.proxy = proxy ? proxyLegacyString(proxy) : "";
      if (proxy) set.proxyType = proxy.type;
    }
    const stringFields = ["name", "group", "platform", "username", "password", "email", "emailPassword", "twofa", "proxy", "proxyType", "resolution"];
    if (!Object.keys(set).length) throw agentError("invalid_request", "set must contain an editable field");
    for (const [field, value] of Object.entries(set)) {
      const valid = stringFields.includes(field) ? typeof value === "string"
        : field === "extensions" || field === "tags"
          ? (field === "tags" && typeof value === "string") || Array.isArray(value) && value.every((item) => typeof item === "string")
          : false;
      if (!valid) throw agentError("invalid_request", `invalid editable field: ${field}`);
    }
    if (!this.deps.cloudBrowser) return this.updateLocalProfile(profileId, set);
    const { connection } = this.cloudMcpConnection();
    try {
      const editor = new CloudProfileEditor(connection.client, this.deps.store);
      await editor.save(profileId, params.expectedVersion as number, set);
      return { profileId, updated: true as const };
    } catch (error) {
      if (error instanceof CloudApiError) throw agentError(error.code, error.message);
      if (error instanceof CloudProfileEditorError) {
        throw agentError(error.status === 409 ? "conflict" : "invalid_request", error.message);
      }
      throw error;
    }
  }

  private async updateLocalProfile(profileId: string, set: Record<string, unknown>) {
    return await this.deps.admission.run({ kind: "cleanup", profileIds: [profileId] }, async () => {
      const profile = this.deps.store.getProfile(profileId);
      if (!profile) throw agentError("profile_not_found", `profile ${profileId} was not found`);
      if (this.deps.store.getLaunch(profileId)) throw agentError("profile_open", "close the profile before editing it");
      let proxyChanged: boolean;
      try {
        proxyChanged = applyProfileEdits(profile, set);
      } catch (error) {
        throw agentError("invalid_request", error instanceof Error ? error.message : String(error));
      }
      if (proxyChanged && profile.proxy && !("timezone" in set) && !profile.timezoneManual) {
        await attachTimezones([profile], undefined, !("locale" in set)).catch(() => {});
        syncFirefoxTimezone(profile);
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
        return {
          id: profile.id,
          name: profile.name,
          group: profile.group,
          platform: profile.platform ?? "",
          tags: profile.tags,
          proxy: profile.proxy,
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
      return {
        id: profile.id,
        name: profile.name,
        group: profile.group,
        platform: profile.platform ?? "",
        tags: profile.tags ?? [],
        proxy: profile.proxy ? proxyHostPort(profile.proxy) : null,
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
    if (params.proxyFrom !== undefined) {
      const proxy = await this.proxyOf(stringParam(params, "proxyFrom"));
      input.proxy = proxy ? { type: proxy.type, host: proxy.host, port: String(proxy.port), user: proxy.user ?? "", pass: proxy.pass ?? "" } : null;
    }
    let id: string;
    if (this.deps.remote && input.chromiumRuntime) throw new Error("AliasMode Chromium is unavailable in legacy Remote mode");
    if (this.deps.remote) {
      id = (await this.deps.remote.createProfile(input as NewProfileInput)).id;
    } else {
      const profile = buildNewProfile(input as NewProfileInput, (candidate) => !!this.deps.store.getProfile(candidate));
      if (profile.proxy) {
        await attachTimezones([profile], undefined, true).catch(() => {});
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
          return { ws: result.ws, port: result.port, alreadyOpen: false, headless: options.headless ?? false };
        }
        if (this.deps.remote) {
          const result = await this.deps.remote.open(profileId, startupUrls, false, options);
          if (!result.ok || !result.ws || !result.port) {
            throw agentError("open_failed", result.error ?? "remote browser open failed");
          }
          return { ws: result.ws, port: result.port, alreadyOpen: false, headless: options.headless ?? false };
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
