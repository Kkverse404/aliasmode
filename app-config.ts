import { mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type AppMode = "unconfigured" | "local" | "cloud";

export interface AppConfig {
  version: 1;
  mode: AppMode;
  cloudUrl?: string;
  localAnalytics: boolean;
  /** Set when the user hid the Services page from the sidebar. */
  servicesHidden?: boolean;
  /** Optional built-in plugins explicitly installed/enabled by the user (empty = pure browser). */
  installedPlugins?: string[];
}

const DEFAULT_CONFIG: AppConfig = {
  version: 1,
  mode: "unconfigured",
  localAnalytics: false,
};

export function normalizeSecureServiceUrl(value: string, label: string): string {
  const parsed = new URL(value.trim());
  const loopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !loopback) throw new Error(`${label} URL must use HTTPS`);
  return parsed.toString().replace(/\/$/, "");
}

function normalizeCloudUrl(value: unknown): string | undefined {
  if (typeof value !== "string" || !value.trim()) return undefined;
  return normalizeSecureServiceUrl(value, "Cloud");
}

const PLUGIN_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

function normalizeInstalledPlugins(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const cleaned = [...new Set(
    value
      .filter((item): item is string => typeof item === "string")
      .map((item) => item.trim().toLowerCase())
      .filter((item) => PLUGIN_ID_PATTERN.test(item)),
  )];
  return cleaned.length > 0 ? cleaned : undefined;
}

export function parseAppConfig(value: unknown): AppConfig {
  if (!value || typeof value !== "object") throw new Error("AliasMode config must be an object");
  const raw = value as Record<string, unknown>;
  if (raw.version !== 1) throw new Error("unsupported AliasMode config version");
  if (raw.mode !== "unconfigured" && raw.mode !== "local" && raw.mode !== "cloud") {
    throw new Error("invalid AliasMode mode");
  }
  const cloudUrl = normalizeCloudUrl(raw.cloudUrl);
  if (raw.mode === "cloud" && !cloudUrl) throw new Error("Cloud mode requires a Cloud URL");
  const installedPlugins = normalizeInstalledPlugins(raw.installedPlugins);
  return {
    version: 1,
    mode: raw.mode,
    ...(cloudUrl ? { cloudUrl } : {}),
    localAnalytics: raw.localAnalytics === true,
    ...(raw.servicesHidden === true ? { servicesHidden: true } : {}),
    ...(installedPlugins ? { installedPlugins } : {}),
  };
}

export function legacyHubUrl(
  config: AppConfig,
  env: Record<string, string | undefined> = process.env,
): string | undefined {
  return config.mode === "unconfigured" ? env.HUB_URL : undefined;
}

interface CachedAppConfig {
  config: AppConfig;
  exists: boolean;
  mtimeMs: number;
  size: number;
  checkedAt: number;
}

const APP_CONFIG_STAT_DEBOUNCE_MS = 250;
const appConfigCache = new Map<string, CachedAppConfig>();

function cloneAppConfig(config: AppConfig): AppConfig {
  return {
    ...config,
    ...(config.installedPlugins ? { installedPlugins: [...config.installedPlugins] } : {}),
  };
}

export class AppConfigStore {
  readonly path: string;

  constructor(path: string) {
    this.path = resolve(path);
  }

  read(): AppConfig {
    const now = Date.now();
    const cached = appConfigCache.get(this.path);
    if (cached && now - cached.checkedAt < APP_CONFIG_STAT_DEBOUNCE_MS) {
      return cloneAppConfig(cached.config);
    }
    const st = statSync(this.path, { throwIfNoEntry: false });
    if (!st) {
      appConfigCache.set(this.path, {
        config: { ...DEFAULT_CONFIG },
        exists: false,
        mtimeMs: 0,
        size: 0,
        checkedAt: now,
      });
      return { ...DEFAULT_CONFIG };
    }
    if (cached && cached.exists && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      cached.checkedAt = now;
      return cloneAppConfig(cached.config);
    }
    const parsed = parseAppConfig(JSON.parse(readFileSync(this.path, "utf8")));
    appConfigCache.set(this.path, {
      config: parsed,
      exists: true,
      mtimeMs: st.mtimeMs,
      size: st.size,
      checkedAt: now,
    });
    return cloneAppConfig(parsed);
  }

  write(config: AppConfig): AppConfig {
    const normalized = parseAppConfig(config);
    mkdirSync(dirname(this.path), { recursive: true });
    const temporary = `${this.path}.tmp`;
    writeFileSync(temporary, `${JSON.stringify(normalized, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(temporary, this.path);
    const st = statSync(this.path, { throwIfNoEntry: false });
    appConfigCache.set(this.path, {
      config: normalized,
      exists: Boolean(st),
      mtimeMs: st?.mtimeMs ?? 0,
      size: st?.size ?? 0,
      checkedAt: Date.now(),
    });
    return cloneAppConfig(normalized);
  }

  setMode(mode: Exclude<AppMode, "unconfigured">, cloudUrl?: string): AppConfig {
    const current = this.read();
    return this.write({ ...current, mode, ...(mode === "cloud" ? { cloudUrl } : { cloudUrl: undefined }) });
  }
}
