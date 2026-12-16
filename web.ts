/**
 * Dashboard + API server. Serves the web UI at "/" and routes
 * `/ui/api/*` to the dashboard API, with the AdsPower-compatible API
 * (handleRequest) as the fallback — so automation `/api/v1|v2/*` calls are
 * unaffected. The HTML import lives only here so unit tests (which import
 * server.ts / ui.ts) never trigger React bundling.
 */

import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import trayPanel from "./web/tray-panel.html";
import index from "./web/index.html";
import { profileDisplayNo, type Launcher } from "./launcher.ts";
import type { ProfileStore } from "./store.ts";
import type { AppConfigStore } from "./app-config.ts";
import type { StatePaths } from "./paths.ts";
import {
  handleRequest,
  handleNewIdentityRequest,
  isLoopbackAddress,
  type BrowserLifecycleContext,
} from "./server.ts";
import { handleUiRequest, type UiHealthMetadata } from "./ui.ts";
import { ScriptLibrary, ScriptSupervisor, prefetchPythonFor } from "./scripts.ts";
import { Scheduler } from "./scheduler.ts";
import { AgentRunner, helperEnvironment, InProcessToolSession, McpHelperSession, ownModelChat, spawnMcpHelper } from "./agent-runner.ts";
import { handleTrashRequest } from "./trash.ts";
import { PythonRuntime } from "./python-runtime.ts";
import { resolvePlaywrightRuntime } from "./playwright-runtime.ts";
import { BuiltInPluginHost } from "./app-plugins/registry.ts";
import { BUILTIN_PLUGIN_DEFINITIONS, type MaitianOpsRuntime } from "./app-plugins/maitian/engine.ts";
import { MAITIAN_PLUGIN_ID } from "./app-plugins/maitian/types.ts";

import { handleUserApi } from "./adspower-users.ts";
import { proxyDisplaySummary } from "./proxy.ts";
import {
  AGENT_CONTROL_MAX_MESSAGE_BYTES,
  AGENT_CONTROL_PATH,
  AGENT_CONTROL_PROTOCOL,
  AgentControlHub,
  type AgentControlDeps,
  type AgentControlSession,
  validAgentAuthorization,
} from "./agent-control.ts";
import {
  LifecycleAdmissionController,
  dispatchWithLifecycleAdmission,
  type LifecycleAdmissionOptions,
} from "./lifecycle-admission.ts";

export interface DashboardServerOptions {
  launcher: Launcher;
  store: ProfileStore;
  appConfig?: AppConfigStore;
  paths?: StatePaths;
  port?: number;
  /** Optional fallback ports to try if the default loopback port is unavailable (e.g. Windows excluded ranges). */
  fallbackPorts?: readonly number[];
  /**
   * Bind address. Loopback only by default — the dashboard and API are
   * unauthenticated and can start/stop browsers, so they must not be reachable
   * from other hosts.
   */
  hostname?: string;
  log?: (msg: string) => void;
  lifecycleAdmissionOptions?: LifecycleAdmissionOptions;
  lifecycleAdmission?: LifecycleAdmissionController;
  health?: UiHealthMetadata | null;
  /** Desktop-generated nonce used by the installed agent adapter. */
  agentNonce?: string;
  /** Desktop-only UI capability nonce (never written to agent-runtime.json); guards /ui/api/{plugins,scripts,agent}. */
  uiNonce?: string;
  /** True while a script run uses the profile; the desktop automation API asks the dashboard's runner. */
  scriptBusy?: (profileId: string) => boolean;
}

type AgentSocketData = {
  session: AgentControlSession;
};

function isAllowedLoopbackHostHeader(hostHeader: string | null): boolean {
  if (!hostHeader) return true;
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed) return false;
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end < 0) return false;
    const ip = trimmed.slice(1, end);
    const rest = trimmed.slice(end + 1);
    if (rest && !/^:\d+$/.test(rest)) return false;
    return ip === "::1" || ip === "0:0:0:0:0:0:0:1";
  }
  const colonIdx = trimmed.indexOf(":");
  const host = colonIdx >= 0 ? trimmed.slice(0, colonIdx) : trimmed;
  const rest = colonIdx >= 0 ? trimmed.slice(colonIdx) : "";
  if (rest && !/^:\d+$/.test(rest)) return false;
  return host === "localhost" || host === "127.0.0.1";
}

/** Reject cross-site / cross-origin browser requests targeting local loopback automation APIs (P1-6 fix). */
function rejectCrossSiteBrowserRequest(req: Request): Response | null {
  const origin = req.headers.get("origin");
  if (origin !== null && origin !== new URL(req.url).origin) {
    return Response.json({ ok: false, error: "cross-origin requests are forbidden" }, { status: 403 });
  }
  const fetchSite = req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return Response.json({ ok: false, error: "cross-site requests are forbidden" }, { status: 403 });
  }
  return null;
}

function escapeHtml(s: unknown): string {
  return String(s ?? "").replace(/[&<>"]/g, (c) => (({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }) as Record<string, string>)[c]!);
}

/**
 * AdsPower-style identity card for one profile: Name / Profile-No / Group / Platform /
 * Proxy and stored identity data only. This page never makes an egress lookup:
 * the operator can use the dashboard's explicit proxy check when needed.
 */
function renderProfileCard(store: ProfileStore, id: string): Response {
  const p = store.getProfile(id);
  if (!p) return new Response("unknown profile", { status: 404, headers: { "content-type": "text/plain" } });
  const engine = typeof p === "object" && "engine" in p && p.engine === "firefox" ? "firefox" : "chromium";
  // Named as in the dashboard.
  const browser = engine === "firefox" ? "AliasMode Firefox" : p.chromiumRuntime ? "AliasMode Chromium" : "CloakBrowser";
  const capabilities = engine === "firefox"
    ? "Native Firefox profile · Playwright, MCP, and Firefox add-ons"
    : "CDP, PDF, and Chrome extensions";
  // Same number the browser window title and identity bookmark show: the
  // operator's custom NO. first, the store serial as fallback.
  const no = profileDisplayNo(p.customNo, store.getSerial(id)) ?? "?";
  const proxy = p.proxy ? proxyDisplaySummary(p.proxy) : "none";
  const title = `${p.name || "profile"} · #${no}`;
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>
  body{font-family:'Segoe UI',system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
  .hero{background:linear-gradient(135deg,#1d4ed8,#2563eb);padding:26px;text-align:center}
  .browser{font-size:22px;font-weight:700;letter-spacing:.5px} .capabilities{opacity:.9;margin-top:4px}
  .card{max-width:640px;margin:22px auto;background:#1e293b;border-radius:12px;overflow:hidden;box-shadow:0 10px 30px rgba(0,0,0,.3)}
  h2{padding:16px 20px 6px;margin:0;font-size:15px;letter-spacing:.5px;opacity:.6;text-transform:uppercase}
  .row{display:flex;justify-content:space-between;gap:16px;padding:13px 20px;border-top:1px solid #334155}
  .k{opacity:.65} .v{font-weight:600;text-align:right;word-break:break-all}
</style></head>
<body>
  <div class="hero"><div class="browser">${escapeHtml(browser)}</div><div class="capabilities">${escapeHtml(capabilities)}</div></div>
  <div class="card">
    <h2>Account</h2>
    <div class="row"><span class="k">Name</span><span class="v">${escapeHtml(p.name)}</span></div>
    <div class="row"><span class="k">Profile No / ID</span><span class="v">${escapeHtml(no)} / ${escapeHtml(id)}</span></div>
    <div class="row"><span class="k">Group</span><span class="v">${escapeHtml(p.group) || "—"}</span></div>
    <div class="row"><span class="k">Platform</span><span class="v">${escapeHtml(p.platform) || "—"}</span></div>
    <div class="row"><span class="k">Browser</span><span class="v">${escapeHtml(browser)}</span></div>
    <div class="row"><span class="k">Timezone</span><span class="v">${escapeHtml(p.timezone) || "—"}</span></div>
    <div class="row"><span class="k">Proxy</span><span class="v">${escapeHtml(proxy)}</span></div>
  </div>
</body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

async function handleAutomationRequest(
  req: Request,
  opts: DashboardServerOptions,
  lifecycle: BrowserLifecycleContext,
): Promise<Response> {
  const { launcher, store } = opts;
  const users = await handleUserApi(req, launcher, store);
  if (users) return users;
  const pathname = new URL(req.url).pathname;
  if (pathname === "/api/v2/browser-profile/new-identity") {
    return handleNewIdentityRequest(req, {
      launcher,
      store,
      scriptBusy: opts.scriptBusy,
    });
  }
  return handleRequest(req, launcher, store, lifecycle);
}

export function serveAutomationApi(opts: Omit<DashboardServerOptions, "hostname">) {
  const { port = 50400 } = opts;
  const hostname = "127.0.0.1";
  const log = opts.log ?? ((m) => console.log(`[aliasmode] ${m}`));
  const admission = opts.lifecycleAdmission ?? new LifecycleAdmissionController(opts.lifecycleAdmissionOptions);
  const lifecycle = { admission };
  try {
    const server = Bun.serve({
      port,
      hostname,
      idleTimeout: 240,
      fetch: async (req) => {
        if (!isAllowedLoopbackHostHeader(req.headers.get("host"))) {
          return Response.json({ ok: false, error: "invalid Host header for loopback server" }, { status: 403 });
        }
        const crossSite = rejectCrossSiteBrowserRequest(req);
        if (crossSite) return crossSite;
        return dispatchWithLifecycleAdmission(req, admission, async () =>
          handleAutomationRequest(req, opts, lifecycle),
        );
      },
    });
    log(`automation API on http://${hostname}:${server.port}`);
    return server;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    const message = `automation API could not bind to http://${hostname}:${port}: ${detail}`;
    log(message);
    throw new Error(message);
  }
}

export function serveDesktopAutomationApi(opts: Omit<DashboardServerOptions, "hostname" | "port">) {
  try {
    return serveAutomationApi({ ...opts, port: 50400 });
  } catch {
    return undefined;
  }
}

function isPortBindError(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === "EADDRINUSE" || code === "EACCES") return true;
  const message = error instanceof Error ? error.message : String(error);
  return /Failed to start server|EADDRINUSE|EACCES|Is port \d+ in use/i.test(message);
}

export function serveDashboard(opts: DashboardServerOptions) {
  const { launcher, store, port = 50400, hostname = "127.0.0.1" } = opts;
  const log = opts.log ?? ((m) => console.log(`[aliasmode] ${m}`));
  const admission = opts.lifecycleAdmission ?? new LifecycleAdmissionController(opts.lifecycleAdmissionOptions);
  const lifecycle = { admission };
  const agentNonce = opts.agentNonce;
  const uiCapabilityNonce = opts.uiNonce ?? agentNonce;
  const plugins = opts.paths
    ? new BuiltInPluginHost(
        BUILTIN_PLUGIN_DEFINITIONS,
        {
          stateRoot: opts.paths.root,
          paths: opts.paths,
          store,
          launcher,
          appConfig: opts.appConfig,
          log,
        },
        opts.appConfig,
      )
    : undefined;
  void plugins?.startInstalled().catch((err) => {
    log(`plugin startup error: ${err instanceof Error ? err.message : String(err)}`);
  });
  const activeMaitian = () => plugins?.getActive<MaitianOpsRuntime>(MAITIAN_PLUGIN_ID);
  const agentControlDeps: AgentControlDeps = {
    launcher,
    store,
    admission,
    paths: opts.paths,
    appConfig: opts.appConfig,
    protectedProfiles: {
      inspect: (profileId: string) => {
        const active = activeMaitian();
        if (active) return active.getProtectedProfileGuard(profileId);
        // Fail closed while an installed Maitian plugin is still starting, transitioning, or failed to initialize.
        if (plugins?.isInstalled(MAITIAN_PLUGIN_ID)) {
          return {
            protected: true,
            accountIds: [],
            accountNames: ["麦田运营中心初始化中"],
            busy: true,
            busyLabel: "麦田插件启动中",
            nightGuardActive: false,
          };
        }
        return { protected: false, accountIds: [], accountNames: [], busy: false, nightGuardActive: false };
      },
      recordAudit: (profileId: string, action: string, detail: string) => {
        activeMaitian()?.recordAgentAudit(profileId, action, detail);
      },
    },
    maitian: {
      call: async (method: string, params: Record<string, unknown>) => {
        const rt = activeMaitian();
        if (!rt) throw new Error("麦田多账号运营中心插件未启用或未就绪，请先在插件中心启用");
        return await rt.agentMaitianCall(method, params);
      },
    },
    log,
  };
  const agentHub = agentNonce ? new AgentControlHub(agentControlDeps) : undefined;
  const library = uiCapabilityNonce && opts.paths ? new ScriptLibrary(opts.paths.root) : undefined;
  // The desktop app downloads Python for Python scripts; a source checkout uses python3.
  const python = library && resolvePlaywrightRuntime().kind === "packaged"
    ? new PythonRuntime(join(opts.paths!.root, "runtimes"), { log })
    : undefined;
  const runner = library && uiCapabilityNonce ? new ScriptSupervisor({
    root: opts.paths!.root, library, launcher, store, admission, python, log,
  }) : undefined;
  const scriptBusy = (profileId: string) => runner?.usesProfile(profileId) ?? false;
  const automationOpts = { ...opts, scriptBusy };
  const scheduler = library && runner ? new Scheduler({ root: opts.paths!.root, runner, scope: () => library.scope(), isOpen: (id) => launcher.certifiedActive(id), log }) : undefined;
  scheduler?.start();
  const scripts = library && uiCapabilityNonce && runner ? { library, nonce: uiCapabilityNonce, python, runner, scheduler } : undefined;
  // The hub and the in-process host share this object, so they see the runner set here.
  if (scripts) agentControlDeps.scripts = scripts;
  // The desktop app drives browsers through its packaged `aliasmode-mcp` helper; a source checkout
  // runs the same MCP host inside this server.
  const packaged = resolvePlaywrightRuntime().kind === "packaged";
  const agentControl = agentHub ?? new AgentControlHub(agentControlDeps);
  const agent = opts.paths && (!packaged || scripts) ? new AgentRunner({
    root: opts.paths.root,
    scope: () => "local",
    openTools: packaged
      ? (filesDir) => new McpHelperSession(() => spawnMcpHelper(
        join(dirname(process.execPath), process.platform === "win32" ? "aliasmode-mcp.exe" : "aliasmode-mcp"),
        helperEnvironment(),
        filesDir,
      ))
      // A computed path keeps the compiled sidecar from bundling the MCP host and Playwright.
      : () => new InProcessToolSession(async () => (await import(pathToFileURL(join(import.meta.dir, "agent", "in-process-host.mjs")).href))
        .connectInProcess(agentControl.connect())),
    ownChat: (settings) => ownModelChat(settings),
    trash: async (operation, profileIds) => {
      const response = await handleTrashRequest(new Request(`http://127.0.0.1/ui/api/trash${operation === "restore" ? "/restore" : ""}`, {
        method: operation === "restore" ? "POST" : "GET",
        ...(operation === "restore" ? { body: JSON.stringify({ ids: profileIds ?? [] }) } : {}),
      }), store, launcher, {});
      const body = await response.json() as Record<string, unknown>;
      if (body.ok !== true) throw new Error(String(body.error ?? "Trash request failed"));
      const { ok: _ok, ...result } = body;
      return result;
    },
    log,
  }) : undefined;
  if (library && python) {
    python.prune();
    // A user who already has a Python script gets the runtime before the first run.
    void library.list().then((items) => prefetchPythonFor(python, items), () => {});
  }
  const candidatePorts: number[] = [];
  for (const candidate of [port, ...(opts.fallbackPorts ?? [])]) {
    if (!Number.isInteger(candidate) || candidate < 0 || candidate > 65_535) continue;
    if (!candidatePorts.includes(candidate)) candidatePorts.push(candidate);
  }
  if (candidatePorts.length === 0) candidatePorts.push(port);

  const startOnPort = (candidatePort: number) => Bun.serve<AgentSocketData>({
    port: candidatePort,
    hostname,
    idleTimeout: 240,
    // Development mode watches the app folder for hot reload. On Windows that
    // watcher leaks kernel memory on every database write until the host stalls.
    development: false,
    routes: { "/": index, "/tray-panel": trayPanel },
    websocket: {
      maxPayloadLength: AGENT_CONTROL_MAX_MESSAGE_BYTES,
      message(socket, message) {
        const raw = typeof message === "string" ? message : new Uint8Array(message);
        void socket.data.session.enqueue(raw).then((response) => {
          socket.send(JSON.stringify(response));
        });
      },
      close(socket) {
        void socket.data.session.disconnect();
      },
    },
    fetch: async (req, server) => {
      // DNS-rebinding defense: when bound to loopback, reject Host headers for external domains.
      const loopbackBound = isLoopbackAddress(hostname) || hostname.toLowerCase() === "localhost";
      if (loopbackBound && !isAllowedLoopbackHostHeader(req.headers.get("host"))) {
        return Response.json({ ok: false, error: "invalid Host header for loopback server" }, { status: 403 });
      }
      const reqUrl = new URL(req.url);
      if ((reqUrl.pathname.startsWith("/ui/api/tray/") || reqUrl.pathname === "/ui/api/scripts" || reqUrl.pathname.startsWith("/ui/api/scripts/")
        || reqUrl.pathname === "/ui/api/agent" || reqUrl.pathname.startsWith("/ui/api/agent/")
        || reqUrl.pathname === "/ui/api/plugins" || reqUrl.pathname.startsWith("/ui/api/plugins/"))
        && !isLoopbackAddress(server.requestIP(req)?.address)) {
        return Response.json({ ok: false, error: "loopback access only" }, { status: 403 });
      }
      if (reqUrl.pathname === AGENT_CONTROL_PATH) {
        if (!isLoopbackAddress(server.requestIP(req)?.address)) {
          return Response.json({ ok: false, error: "loopback access only" }, { status: 403 });
        }
        if (!agentHub || !agentNonce) {
          return Response.json({ ok: false, error: "agent control is unavailable" }, { status: 503 });
        }
        if (req.headers.get("sec-websocket-protocol") !== AGENT_CONTROL_PROTOCOL) {
          return Response.json({ ok: false, error: "agent protocol mismatch" }, { status: 426 });
        }
        if (!validAgentAuthorization(req.headers.get("authorization"), agentNonce)) {
          return Response.json({ ok: false, error: "agent authorization failed" }, { status: 401 });
        }
        const session = agentHub.connect();
        const upgraded = server.upgrade(req, {
          data: { session },
        });
        if (!upgraded) {
          void session.disconnect();
          return Response.json({ ok: false, error: "WebSocket upgrade failed" }, { status: 400 });
        }
        return undefined;
      }

      return dispatchWithLifecycleAdmission(req, admission, async () => {
        const ui = await handleUiRequest(req, launcher, store, {
          appConfig: opts.appConfig,
          paths: opts.paths,
          health: opts.health,
          scripts,
          agent,
          plugins,
        });
        if (ui) return ui;
        // Per-profile identity "card" (AdsPower-style landing page). Opened as a tab and
        // pointed to by the bookmark, so an operator can always see which account a window is.
        if (reqUrl.pathname === "/card") return renderProfileCard(store, reqUrl.searchParams.get("id") ?? "");
        const crossSite = rejectCrossSiteBrowserRequest(req);
        if (crossSite) return crossSite;
        return handleAutomationRequest(req, automationOpts, lifecycle);
      });
    },
  });

  let server!: ReturnType<typeof startOnPort>;
  let bound = false;
  for (let i = 0; i < candidatePorts.length; i++) {
    const candidatePort = candidatePorts[i]!;
    try {
      server = startOnPort(candidatePort);
      bound = true;
      break;
    } catch (error) {
      const hasFallback = i + 1 < candidatePorts.length;
      if (hasFallback && isPortBindError(error)) continue;
      const detail = error instanceof Error ? error.message : String(error);
      log(`dashboard could not bind to http://${hostname}:${candidatePort}: ${detail} (try --port 15400 or set ALIASMODE_PORT)`);
      throw error;
    }
  }
  if (!bound) throw new Error(`dashboard could not bind to ${hostname}`);
  if (port !== 0 && server.port !== port) {
    log(`port ${port} is unavailable on ${hostname} (in use or reserved by OS); using fallback port ${server.port} instead (pass --port <n> to choose a fixed port)`);
  }
  void agentHub?.cleanupTemporaryProfiles();
  log(`dashboard + API on http://${hostname}:${server.port}  (UI at /, AliasMode Local API under /api; AdsPower-compatible)`);
  return Object.assign(server, {
    scriptBusy,
    stopScripts: () => Promise.all([scheduler ? scheduler.shutdown() : scripts?.runner.shutdown(), agent?.shutdown(), plugins?.stopAll()]).then(() => {}),
  });
}
