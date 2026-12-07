import { buildNewProfile, type NewProfileInput } from "./create.ts";
import { syncFirefoxTimezone } from "./firefox-config.ts";
import { callFirefoxOwner, type FirefoxOwner } from "./firefox-runtime.ts";
import { attachTimezones, type FetchLike } from "./geoip.ts";
import { buildLocalClashProxySpec, readLocalNetworkSettings } from "./local-network.ts";
import {
  defaultMihomoRuntimeRoot,
  detectHostTunBypass,
  mihomoKernelStatus,
} from "./mihomo-runtime.ts";
import { isLoopbackServerHost, normalizeMihomoUriScheme } from "./mihomo-uri.ts";
import {
  isMihomoProxy,
  normalizeProxySpec,
  parseProxySpec,
  proxyHostPort,
  proxyIdentityKey,
  proxyRedactedLabel,
  type ProxyInput,
} from "./proxy.ts";
import { applyProfileEdits } from "./profile-edits.ts";
import type { ProxySpec } from "./types.ts";
import type { StatePaths } from "./paths.ts";
import {
  BrowserLaunchError,
  type BrowserOpenOptions,
  type Launcher,
} from "./launcher.ts";
import type { LifecycleAdmissionController } from "./lifecycle-admission.ts";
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

export interface AgentControlDeps {
  launcher: Launcher;
  store: ProfileStore;
  admission: LifecycleAdmissionController;
  paths?: StatePaths;
  firefoxCall?: (owner: FirefoxOwner, operation: string, payload: Record<string, unknown>) => Promise<unknown>;
  timezoneFetch?: FetchLike;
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
};

function sanitizeAgentErrorMessage(raw: string): string {
  return raw
    .replace(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, "[redacted-url]")
    .replace(/(?:\/(?:Users|home|var|tmp|private|opt|etc|Applications|Library|Volumes|mnt|media|run|root)\/[^\r\n"'<>]*)/g, "[path]")
    .replace(/(?:\/[A-Za-z0-9._-]+){2,}/g, "[path]")
    .replace(/[A-Za-z]:\\[^\r\n"'<>]*/g, "[path]")
    .slice(0, 400);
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
  if (error instanceof AgentControlError) {
    return {
      protocol: AGENT_CONTROL_PROTOCOL,
      id,
      ok: false,
      error: {
        code: error.code,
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

function parseRemoteProxyUri(uri: string, fieldName: "proxyUri" | "preProxyUri"): ProxySpec {
  const schemeMatch = uri.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  const scheme = schemeMatch?.[1]?.toLowerCase() ?? "";
  const isHttpOrSocks = fieldName === "preProxyUri" && (scheme === "http" || scheme === "https" || scheme === "socks5" || scheme === "socks5h");
  if (!schemeMatch || (!normalizeMihomoUriScheme(schemeMatch[1]!) && !isHttpOrSocks)) {
    throw agentError(
      "invalid_request",
      fieldName === "proxyUri"
        ? "proxyUri must be a remote Mihomo share URI (local-clash:// and loopback addresses are forbidden)"
        : "preProxyUri must be a remote Mihomo or HTTP/SOCKS5 proxy URI (local-clash:// and loopback addresses are forbidden)",
    );
  }
  let parsed: ProxySpec | null;
  try {
    parsed = parseProxySpec("http", uri);
  } catch (error) {
    throw agentError("invalid_request", error instanceof Error ? error.message : `invalid ${fieldName}`);
  }
  if (!parsed || parsed.mode === "local-clash" || isLoopbackServerHost(parsed.host)) {
    throw agentError("invalid_request", `${fieldName} must be a remote proxy URI (local-clash:// and loopback addresses are forbidden)`);
  }
  return parsed;
}

export class AgentControlSession {
  private readonly openedByConnection = new Set<string>();
  private readonly openedEndpoints = new Map<string, string>();
  private readonly attachedExisting = new Set<string>();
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
    this.cleanup = this.queue.then(async () => {
      for (const profileId of [...this.openedByConnection]) {
        await this.closeProfile(profileId).catch((error) => {
          this.deps.log?.(`agent cleanup for ${profileId} remains unconfirmed (${error instanceof Error ? error.message : "failed"})`);
        });
      }
    });
    return this.cleanup;
  }

  private async dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case "profiles.list":
        return { profiles: await this.listProfiles() };
      case "profiles.create":
        return await this.createProfile(params);
      case "profiles.update":
        return await this.updateProfile(params);
      case "profiles.delete":
        return await this.deleteProfile(stringParam(params, "profileId"));
      case "browser.open":
        return await this.openProfile(params);
      case "browser.status":
        return await this.profileStatus(stringParam(params, "profileId"));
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
        return await this.closeProfile(
          stringParam(params, "profileId"),
          params.expectedEndpoint === undefined ? undefined : stringParam(params, "expectedEndpoint"),
        );
      case "proxy.mihomo.status":
        return await this.mihomoStatus();
      default:
        throw agentError("unknown_method", `unknown agent method: ${method}`);
    }
  }

  private async mihomoStatus() {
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

  private assertNoProxySelfLoop(base: ProxySpec, preProxy: ProxySpec): void {
    const { preProxy: _existingPre, ...basePrimary } = base;
    if (proxyIdentityKey(basePrimary) === proxyIdentityKey(preProxy)) {
      throw agentError("invalid_request", "proxy and pre-proxy cannot reference the same node");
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
    const hasUri = params.proxyUri !== undefined;
    const preProxyMode = optionalStringParam(params, "preProxyMode");
    const hasPreUri = params.preProxyUri !== undefined;

    if (proxyMode !== undefined && proxyMode !== "direct" && proxyMode !== "local-clash" && proxyMode !== "node") {
      throw agentError("invalid_request", "proxyMode must be one of direct, local-clash, or node");
    }
    if (preProxyMode !== undefined && preProxyMode !== "none" && preProxyMode !== "local-clash" && preProxyMode !== "node") {
      throw agentError("invalid_request", "preProxyMode must be one of none, local-clash, or node");
    }

    const usesBinding = proxyMode !== undefined || hasUri || preProxyMode !== undefined || hasPreUri;

    const primaryCount = Number(hasInlineProxy) + Number(hasProxyFrom) + Number(hasUri);
    if (primaryCount > 1) {
      throw agentError("invalid_request", "conflicting proxy selectors: specify at most one of proxy, proxyFrom, or proxyUri");
    }
    if (proxyMode === "direct" && (primaryCount > 0 || preProxyMode === "local-clash" || preProxyMode === "node" || hasPreUri)) {
      throw agentError("invalid_request", "proxyMode=direct cannot be combined with proxy or pre-proxy selectors");
    }
    if (proxyMode === "local-clash" && (primaryCount > 0 || preProxyMode === "local-clash" || preProxyMode === "node" || hasPreUri)) {
      throw agentError("invalid_request", "proxyMode=local-clash cannot be combined with proxy, proxyFrom, proxyUri, or pre-proxy selectors");
    }
    if (preProxyMode === "none" && hasPreUri) {
      throw agentError("invalid_request", "preProxyMode=none cannot be combined with preProxyUri");
    }
    if (preProxyMode === "local-clash" && hasPreUri) {
      throw agentError("invalid_request", "preProxyMode=local-clash cannot be combined with preProxyUri");
    }

    if (!usesBinding) {
      return { applied: false, proxy: null, preProxyAction: "keep", preProxy: null };
    }

    let preProxyAction: "keep" | "clear" | "set" = "keep";
    let preProxy: ProxySpec | null = null;
    if (preProxyMode === "none") {
      preProxyAction = "clear";
    } else if (preProxyMode === "local-clash") {
      preProxyAction = "set";
      preProxy = buildLocalClashProxySpec();
    } else if (hasPreUri) {
      preProxyAction = "set";
      preProxy = parseRemoteProxyUri(stringParam(params, "preProxyUri"), "preProxyUri");
    } else if (preProxyMode === "node") {
      throw agentError("invalid_request", "preProxyMode=node requires preProxyUri");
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
    if (hasUri) {
      const parsed = parseRemoteProxyUri(stringParam(params, "proxyUri"), "proxyUri");
      return { applied: true, proxy: applyPre(parsed), preProxyAction, preProxy };
    }
    if (hasInlineProxy || hasProxyFrom) {
      return { applied: false, proxy: null, preProxyAction, preProxy };
    }
    if (proxyMode === "node") {
      throw agentError("invalid_request", "proxyMode=node requires proxyUri, proxy, or proxyFrom");
    }
    return { applied: false, proxy: null, preProxyAction, preProxy };
  }

  private async updateProfile(params: Record<string, unknown>) {
    const profileId = stringParam(params, "profileId");
    const set = { ...object(params.set ?? {}) };
    const hasSetProxy = set.proxy !== undefined;
    const hasNonEmptySetProxy = typeof set.proxy === "string"
      ? set.proxy.trim().length > 0
      : set.proxy !== undefined && set.proxy !== null;
    if (params.proxyMode === "node" && hasSetProxy && !hasNonEmptySetProxy) {
      throw agentError("invalid_request", "proxyMode=node requires a non-empty proxy");
    }
    let override = this.resolveAgentProfileProxyOverride(params, hasNonEmptySetProxy);
    if (params.proxyFrom !== undefined) {
      const proxy = this.proxyOf(stringParam(params, "proxyFrom"));
      if (params.proxyMode === "node" && !proxy) {
        throw agentError("invalid_request", "proxyMode=node cannot copy an empty proxy from proxyFrom");
      }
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
    }
    const stringFields = ["name", "group", "platform", "username", "password", "email", "emailPassword", "twofa", "proxy", "proxyType", "resolution"];
    if (!Object.keys(set).length && !override.applied && override.preProxyAction === "keep") {
      throw agentError("invalid_request", "set or a proxy binding field must be supplied");
    }
    for (const [field, value] of Object.entries(set)) {
      const valid = stringFields.includes(field) ? typeof value === "string"
        : field === "extensions" || field === "tags"
          ? (field === "tags" && typeof value === "string") || Array.isArray(value) && value.every((item) => typeof item === "string")
          : false;
      if (!valid) throw agentError("invalid_request", `invalid editable field: ${field}`);
    }
    return this.updateLocalProfile(profileId, set, override);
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
          proxyChanged = applyProfileEdits(profile, set, { preservePreProxy: true });
        }
        if (proxyOverride.applied) {
          let nextProxy = proxyOverride.proxy;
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
        await attachTimezones([profile], this.deps.timezoneFetch, !("locale" in set)).catch(() => {});
        syncFirefoxTimezone(profile);
      } else if (proxyChanged && !profile.proxy && profile.engine !== "firefox" && !("timezone" in set) && !profile.timezoneManual) {
        profile.timezone = "";
      }
      this.deps.store.upsertProfile(profile);
      return { profileId, updated: true as const };
    });
  }

  private async firefoxCall(profileId: string, operation: string, payload: Record<string, unknown>): Promise<unknown> {
    const launch = this.deps.store.getLaunch(profileId) as (ReturnType<ProfileStore["getLaunch"]> & FirefoxLaunch) | null;
    if (!isFirefoxLaunch(launch)) throw agentError("browser_not_firefox", "This profile is not running in Firefox");
    if (!(await this.deps.launcher.certifiedActive(profileId).catch(() => false))) {
      throw agentError("browser_not_running", "This Firefox profile is not safely running");
    }
    return await (this.deps.firefoxCall ?? callFirefoxOwner)(launch.firefoxOwner, operation, payload);
  }

  private async listProfiles(): Promise<SafeProfile[]> {
    await this.deps.launcher.reconcileOrphans();
    return this.deps.store.listProfiles().map((profile) => {
      const launch = this.deps.store.getLaunch(profile.id);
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
        ...(launch ? { ...(isFirefoxEngine(launch) ? firefoxPublicFields() : { debugPort: launch.debugPort }), headless: launch.headless } : {}),
      };
    });
  }

  /** The full proxy of another profile, so the agent can reuse it without ever seeing the credentials. */
  private proxyOf(profileId: string): ProxySpec | null {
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
    const hasInlineProxy = input.proxy !== undefined && input.proxy !== null
      && Object.keys(input.proxy as Record<string, unknown>).length > 0;
    if (params.proxyMode === "node" && input.proxy !== undefined && !hasInlineProxy) {
      throw agentError("invalid_request", "proxyMode=node requires a non-empty proxy");
    }
    const override = this.resolveAgentProfileProxyOverride(params, hasInlineProxy);
    if (override.applied) {
      input.proxy = override.proxy;
    } else if (params.proxyFrom !== undefined) {
      const proxy = this.proxyOf(stringParam(params, "proxyFrom"));
      if (params.proxyMode === "node" && !proxy) {
        throw agentError("invalid_request", "proxyMode=node cannot copy an empty proxy from proxyFrom");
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
    const profile = buildNewProfile(input as NewProfileInput, (candidate) => !!this.deps.store.getProfile(candidate));
    if (profile.proxy) {
      await attachTimezones([profile], this.deps.timezoneFetch, true).catch(() => {});
      syncFirefoxTimezone(profile);
    }
    this.deps.store.upsertProfile(profile);
    const id = profile.id;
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

    const opened = await this.deps.admission.run(
      { kind: "start", profileIds: [profileId], signal: this.openSignal },
      async () => {
        const alreadyOpen = await this.deps.launcher.certifiedActive(profileId).catch(() => false);
        const existing = alreadyOpen ? this.deps.store.getLaunch(profileId) : null;
        if (existing) {
          if (options.headless !== undefined && existing.headless !== options.headless) {
            throw new BrowserLaunchError("mode_conflict");
          }
          return { ws: existing.ws, port: existing.debugPort, alreadyOpen, headless: existing.headless ?? false };
        }

        const result = await this.deps.launcher.start(profileId, startupUrls, options);
        const launch = this.deps.store.getLaunch(profileId);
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
    if (this.closed && !opened.alreadyOpen) await this.closeProfile(profileId);
    const launch = this.deps.store.getLaunch(profileId) as (ReturnType<ProfileStore["getLaunch"]> & FirefoxLaunch) | null;
    const firefox = isFirefoxEngine(launch) || opened.ws.startsWith("firefox://");
    return {
      profileId,
      ...(firefox
        ? firefoxPublicFields()
        : { ws: opened.ws, port: opened.port }),
      headless: opened.headless,
      alreadyOpen: opened.alreadyOpen,
      ownedByConnection: !opened.alreadyOpen,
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

  private async profileStatus(profileId: string): Promise<unknown> {
    const running = await this.deps.launcher.certifiedActive(profileId).catch(() => false);
    const launch = this.deps.store.getLaunch(profileId);
    return {
      profileId,
      running,
      state: running ? "running" : launch ? "uncertain" : "closed",
      ...(running && launch ? (
        isFirefoxEngine(launch)
          ? { ...firefoxPublicFields(), headless: launch.headless ?? false }
          : { ws: launch.ws, port: launch.debugPort, headless: launch.headless ?? false }
      ) : {}),
      ownedByConnection: this.openedByConnection.has(profileId),
      attachedExisting: this.attachedExisting.has(profileId),
    };
  }

  private async closeProfile(profileId: string, expectedEndpoint?: string): Promise<{
    profileId: string;
    closed: true;
    deleted: boolean;
  }> {
    return await this.deps.admission.run(
      { kind: "stop", profileIds: [profileId] },
      async () => {
        const expected = expectedEndpoint ?? this.openedEndpoints.get(profileId);
        if (expected && this.deps.store.getLaunch(profileId)?.ws !== expected) {
          this.openedByConnection.delete(profileId);
          this.openedEndpoints.delete(profileId);
          throw agentError("browser_changed", "The browser instance changed; the current browser was left open");
        }
        const closed = await this.deps.launcher.stop(profileId);
        if (!closed) throw agentError("close_unconfirmed", `browser teardown is unconfirmed: ${profileId}`);

        this.openedByConnection.delete(profileId);
        this.openedEndpoints.delete(profileId);
        this.attachedExisting.delete(profileId);
        const temporary = this.deps.store.listAgentTemporary().includes(profileId);
        const deleted = temporary ? await this.deleteClosedProfile(profileId) : false;
        return {
          profileId,
          closed: true as const,
          deleted,
        };
      },
    );
  }

  private async deleteProfile(profileId: string): Promise<{ profileId: string; deleted: boolean }> {
    return await this.deps.admission.run(
      { kind: "cleanup", profileIds: [profileId] },
      async () => {
        if (this.deps.store.getLaunch(profileId)) {
          throw agentError("profile_open", "close the profile before deleting it");
        }
        if (!this.deps.store.listAgentTemporary().includes(profileId)) {
          return { profileId, deleted: this.deps.store.trashProfile(profileId) };
        }
        return { profileId, deleted: await this.deleteClosedProfile(profileId) };
      },
    );
  }

  private async deleteClosedProfile(profileId: string): Promise<boolean> {
    if (!this.deps.store.getProfile(profileId)) {
      this.deps.store.clearAgentTemporary(profileId);
      return false;
    }
    // The cache delete after a close runs after stop() returns; the profile is closed, so wait for it.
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
