/**
 * Built-in Pluggable Module Registry for AliasMode.
 *
 * Design guarantees:
 *   1. Zero overhead when uninstalled: if a plugin ID is not in `AppConfig.installedPlugins`,
 *      its SQLite store is never opened, its background scheduler never starts, and its
 *      `/ui/api/plugins/<id>/*` endpoints return 404.
 *   2. Clean hot-install & hot-uninstall: installing immediately initializes and starts
 *      the plugin; uninstalling immediately stops schedulers/workers and optionally purges
 *      the plugin's isolated `<stateRoot>/plugins/<dir>` data directory.
 */

import type { AppConfigStore } from "../app-config.ts";
import type { Launcher } from "../launcher.ts";
import type { StatePaths } from "../paths.ts";
import type { ProfileStore } from "../store.ts";

export interface BuiltInPluginManifest {
  id: string;
  /** URL segment under `/ui/api/plugins/<routeSlug>/*` (also accepts `<id>`). */
  routeSlug: string;
  name: string;
  version: string;
  navLabel: string;
  description: string;
  highlights: string[];
}

export interface BuiltInPluginContext {
  stateRoot: string;
  paths?: StatePaths;
  store: ProfileStore;
  launcher: Launcher;
  appConfig?: AppConfigStore;
  isSharedMode?: () => boolean;
  log: (msg: string) => void;
}

export interface BuiltInPluginRuntime {
  readonly manifest: BuiltInPluginManifest;
  start(installOptions?: Record<string, unknown>): Promise<void> | void;
  stop(): Promise<void> | void;
  uninstall(options?: { purgeData?: boolean }): Promise<void> | void;
  handleRequest(req: Request, subPath: string): Promise<Response>;
  statusSummary(): Record<string, unknown>;
}

export interface BuiltInPluginDefinition {
  manifest: BuiltInPluginManifest;
  create(ctx: BuiltInPluginContext): BuiltInPluginRuntime;
  /** Optional static data purge when uninstalling a plugin that isn't currently active in memory. */
  purgeInactiveData?: (stateRoot: string) => void;
}

export interface BuiltInPluginStatusView extends BuiltInPluginManifest {
  installed: boolean;
  running: boolean;
  hasDataOnDisk?: boolean;
  summary?: Record<string, unknown>;
}

function noStoreJson(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

class PluginLifecycleBusyError extends Error {}

export class BuiltInPluginHost {
  private readonly definitions = new Map<string, BuiltInPluginDefinition>();
  private readonly bySlug = new Map<string, BuiltInPluginDefinition>();
  private readonly active = new Map<string, BuiltInPluginRuntime>();
  private readonly starting = new Map<string, Promise<BuiltInPluginRuntime>>();
  private readonly transitions = new Map<string, Promise<BuiltInPluginStatusView>>();
  private stopPromise: Promise<void> | null = null;
  private readonly ctx: BuiltInPluginContext;
  private readonly appConfig?: AppConfigStore;

  constructor(
    definitions: readonly BuiltInPluginDefinition[],
    ctx: BuiltInPluginContext,
    appConfig?: AppConfigStore,
  ) {
    const resolvedConfig = ctx.appConfig ?? appConfig;
    this.ctx = {
      ...ctx,
      appConfig: resolvedConfig,
      isSharedMode: ctx.isSharedMode ?? (() => resolvedConfig?.read().mode === "cloud"),
    };
    this.appConfig = resolvedConfig;
    for (const def of definitions) {
      this.definitions.set(def.manifest.id, def);
      this.bySlug.set(def.manifest.id, def);
      this.bySlug.set(def.manifest.routeSlug, def);
    }
  }

  installedIds(): Set<string> {
    const list = this.appConfig?.read().installedPlugins ?? [];
    return new Set(list);
  }

  isInstalled(id: string): boolean {
    return this.installedIds().has(id);
  }

  getActive<T extends BuiltInPluginRuntime = BuiltInPluginRuntime>(idOrSlug: string): T | undefined {
    const def = this.bySlug.get(idOrSlug);
    if (!def || this.stopPromise || this.transitions.has(def.manifest.id)) return undefined;
    return this.active.get(def.manifest.id) as T | undefined;
  }

  /** Start only the plugins explicitly listed in `AppConfig.installedPlugins`. */
  async startInstalled(): Promise<void> {
    const installed = this.installedIds();
    for (const id of installed) {
      try {
        await this.ensureStarted(id);
      } catch (error) {
        this.ctx.log(`plugin ${id} failed to start: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  private async ensureStarted(
    id: string,
    installOptions?: Record<string, unknown>,
  ): Promise<BuiltInPluginRuntime> {
    const current = this.active.get(id);
    if (current) {
      if (installOptions) await current.start(installOptions);
      return current;
    }
    const starting = this.starting.get(id);
    if (starting) return starting;
    const def = this.definitions.get(id);
    if (!def) throw new Error(`Unknown built-in plugin: ${id}`);
    const runtime = def.create(this.ctx);
    const start = Promise.resolve().then(async () => {
      try {
        await runtime.start(installOptions);
      } catch (error) {
        await runtime.stop();
        throw error;
      }
      this.active.set(id, runtime);
      return runtime;
    }).finally(() => this.starting.delete(id));
    this.starting.set(id, start);
    return start;
  }

  stopAll(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    this.stopPromise = Promise.allSettled([...this.transitions.values(), ...this.starting.values()]).then(async () => {
      const results = await Promise.allSettled([...this.active.values()].map(async (rt) => rt.stop()));
      this.active.clear();
      const errors = results.flatMap((result) => result.status === "rejected" ? [result.reason] : []);
      if (errors.length) throw new AggregateError(errors, "Stopping built-in plugins failed");
    });
    return this.stopPromise;
  }

  private async transition(id: string, operation: () => Promise<BuiltInPluginStatusView>): Promise<BuiltInPluginStatusView> {
    if (this.stopPromise || this.transitions.has(id)) throw new PluginLifecycleBusyError("插件正在切换状态");
    const pending = Promise.resolve().then(operation);
    this.transitions.set(id, pending);
    try {
      return await pending;
    } finally {
      this.transitions.delete(id);
    }
  }

  listPlugins(): BuiltInPluginStatusView[] {
    const installed = this.installedIds();
    return [...this.definitions.values()].map((def) => {
      const isInst = installed.has(def.manifest.id);
      const rt = isInst && !this.stopPromise && !this.transitions.has(def.manifest.id)
        ? this.active.get(def.manifest.id) : undefined;
      return {
        ...def.manifest,
        installed: isInst,
        running: !!rt,
        ...(rt ? { summary: rt.statusSummary() } : {}),
      };
    });
  }

  async installPlugin(idOrSlug: string, options?: Record<string, unknown>): Promise<BuiltInPluginStatusView> {
    const def = this.bySlug.get(idOrSlug);
    if (!def) throw new Error(`Unknown built-in plugin: ${idOrSlug}`);
    if (!this.appConfig) throw new Error("Application configuration store is unavailable");
    const id = def.manifest.id;

    const appConfig = this.appConfig;
    return this.transition(id, async () => {
      const current = appConfig.read();
      const installed = current.installedPlugins ?? [];
      const rt = await this.ensureStarted(id, options);
      if (!installed.includes(id)) {
        try {
          const latest = appConfig.read();
          appConfig.write({ ...latest, installedPlugins: [...new Set([...(latest.installedPlugins ?? []), id])] });
        } catch (error) {
          this.active.delete(id);
          await rt.stop();
          throw error;
        }
      }
      return { ...def.manifest, installed: true, running: true, summary: rt.statusSummary() };
    });
  }

  async uninstallPlugin(idOrSlug: string, options: { purgeData?: boolean } = {}): Promise<BuiltInPluginStatusView> {
    const def = this.bySlug.get(idOrSlug);
    if (!def) throw new Error(`Unknown built-in plugin: ${idOrSlug}`);
    if (!this.appConfig) throw new Error("Application configuration store is unavailable");
    const id = def.manifest.id;

    const appConfig = this.appConfig;
    return this.transition(id, async () => {
      const pending = this.starting.get(id);
      if (pending) await pending.catch(() => {});
      const current = appConfig.read();
      const remaining = (current.installedPlugins ?? []).filter((item) => item !== id);
      appConfig.write({ ...current, installedPlugins: remaining.length > 0 ? remaining : undefined });
      const rt = this.active.get(id);
      if (rt) {
        this.active.delete(id);
        await rt.uninstall(options);
      } else if (options.purgeData && def.purgeInactiveData) {
        def.purgeInactiveData(this.ctx.stateRoot);
      }
      return { ...def.manifest, installed: false, running: false };
    });
  }

  async handleRequest(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const { pathname } = url;

    if (pathname === "/ui/api/plugins" && req.method === "GET") {
      return noStoreJson({
        ok: true,
        installedPlugins: [...this.installedIds()],
        plugins: this.listPlugins(),
      });
    }

    const lifecycleMatch = pathname.match(/^\/ui\/api\/plugins\/([^/]+)\/(install|uninstall)$/);
    if (lifecycleMatch && req.method === "POST") {
      let slug: string;
      try {
        slug = decodeURIComponent(lifecycleMatch[1]!);
      } catch {
        return noStoreJson({ ok: false, error: "Invalid plugin slug encoding" }, 400);
      }
      const action = lifecycleMatch[2]!;
      try {
        const body = (await req.json()) as Record<string, unknown>;
        if (action === "install") {
          const plugin = await this.installPlugin(slug, body);
          return noStoreJson({ ok: true, plugin, installedPlugins: [...this.installedIds()] });
        }
        const plugin = await this.uninstallPlugin(slug, { purgeData: body.purgeData === true });
        return noStoreJson({ ok: true, plugin, installedPlugins: [...this.installedIds()] });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const status = error instanceof PluginLifecycleBusyError ? 409 : /Unknown built-in plugin/i.test(message) ? 404 : 400;
        return noStoreJson({ ok: false, error: message }, status);
      }
    }

    const routeMatch = pathname.match(/^\/ui\/api\/plugins\/([^/]+)(\/.*)?$/);
    if (!routeMatch) {
      return noStoreJson({ ok: false, error: "Unknown plugin endpoint" }, 404);
    }
    let slug: string;
    try {
      slug = decodeURIComponent(routeMatch[1]!);
    } catch {
      return noStoreJson({ ok: false, error: "Invalid plugin slug encoding" }, 400);
    }
    const subPath = routeMatch[2] || "/";
    const def = this.bySlug.get(slug);
    if (!def) {
      return noStoreJson({ ok: false, error: `Unknown plugin: ${slug}` }, 404);
    }
    const id = def.manifest.id;
    if (this.stopPromise || this.transitions.has(id)) {
      return noStoreJson({ ok: false, error: "插件正在切换状态" }, 409);
    }
    if (!this.isInstalled(id)) {
      return noStoreJson({ ok: false, error: `Plugin ${def.manifest.id} is not installed` }, 404);
    }
    const rt = await this.ensureStarted(id);
    if (this.stopPromise || this.transitions.has(id)) {
      return noStoreJson({ ok: false, error: "插件正在切换状态" }, 409);
    }
    return rt.handleRequest(req, subPath);
  }
}
