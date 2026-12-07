/**
 * Dashboard + API server. Serves the local web UI at "/" and routes
 * `/ui/api/*` to the dashboard API, with the AdsPower-compatible API
 * (handleRequest) as the fallback — so automation `/api/v1|v2/*` calls are
 * unaffected. The HTML import lives only here so unit tests (which import
 * server.ts / ui.ts) never trigger React bundling.
 */

import { join } from "node:path";
import index from "./web/index.html";
import { profileDisplayNo, type Launcher } from "./launcher.ts";
import type { ProfileStore } from "./store.ts";
import type { AppConfigStore } from "./app-config.ts";
import type { StatePaths } from "./paths.ts";
import {
  handleRequest,
  isLoopbackAddress,
  type BrowserLifecycleContext,
} from "./server.ts";
import { handleUiRequest, type UiHealthMetadata } from "./ui.ts";
import { ScriptLibrary, ScriptSupervisor, prefetchPythonFor } from "./scripts.ts";
import { PythonRuntime } from "./python-runtime.ts";
import { resolvePlaywrightRuntime } from "./playwright-runtime.ts";

import { handleUserApi } from "./adspower-users.ts";
import { proxyDisplaySummary } from "./proxy.ts";
import {
  AGENT_CONTROL_MAX_MESSAGE_BYTES,
  AGENT_CONTROL_PATH,
  AGENT_CONTROL_PROTOCOL,
  AgentControlHub,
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

/** Reject cross-site / cross-origin browser requests targeting local loopback automation APIs. */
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
  const browser = engine === "firefox" ? "AliasMode Firefox" : p.chromiumRuntime ? "AliasMode Chromium" : "CloakBrowser";
  const capabilities = engine === "firefox"
    ? "Native Firefox profile · Playwright, MCP, and Firefox add-ons"
    : "CDP, PDF, and Chrome extensions";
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
    <h2>Profile</h2>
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
        return dispatchWithLifecycleAdmission(req, admission, async () => handleAutomationRequest(req, opts, lifecycle));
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
  const agentControlDeps = {
    launcher,
    store,
    admission,
    paths: opts.paths,
    log,
  };
  const agentHub = agentNonce ? new AgentControlHub(agentControlDeps) : undefined;
  const library = agentNonce && opts.paths ? new ScriptLibrary(opts.paths.root) : undefined;
  // The desktop app downloads Python for Python scripts; a source checkout uses python3.
  const python = library && resolvePlaywrightRuntime().kind === "packaged"
    ? new PythonRuntime(join(opts.paths!.root, "runtimes"), { log })
    : undefined;
  const scripts = library && agentNonce ? {
    library,
    nonce: agentNonce,
    python,
    runner: new ScriptSupervisor({
      root: opts.paths!.root,
      library,
      launcher,
      store,
      admission,
      python,
      log,
    }),
  } : undefined;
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
    routes: { "/": index },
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
      if ((reqUrl.pathname === "/ui/api/scripts" || reqUrl.pathname.startsWith("/ui/api/scripts/"))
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
        });
        if (ui) return ui;
        // Per-profile identity "card" (AdsPower-style landing page). Opened as a tab and
        // pointed to by the bookmark, so an operator can always see which profile a window is.
        if (reqUrl.pathname === "/card") return renderProfileCard(store, reqUrl.searchParams.get("id") ?? "");
        const crossSite = rejectCrossSiteBrowserRequest(req);
        if (crossSite) return crossSite;
        return handleAutomationRequest(req, opts, lifecycle);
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
    stopScripts: () => Promise.resolve(scripts?.runner.shutdown()).then(() => {}),
  });
}
