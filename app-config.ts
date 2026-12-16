import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type AppMode = "local";

export interface AppConfig {
  version: 1;
  mode: AppMode;
  localAnalytics: boolean;
  /** Optional built-in plugins explicitly installed/enabled by the user (empty = pure browser). */
  installedPlugins?: string[];
}

const DEFAULT_CONFIG: AppConfig = {
  version: 1,
  mode: "local",
  localAnalytics: false,
};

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

/**
 * Normalize any current or legacy `config.json` payload (including `cloud`,
 * `remote`, `unconfigured`, or partial/corrupt objects) into pure local mode
 * while preserving `installedPlugins` and `localAnalytics`.
 */
export function parseAppConfig(value: unknown): AppConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { ...DEFAULT_CONFIG };
  }
  const raw = value as Record<string, unknown>;
  const installedPlugins = normalizeInstalledPlugins(raw.installedPlugins);
  return {
    version: 1,
    mode: "local",
    localAnalytics: raw.localAnalytics === true,
    ...(installedPlugins ? { installedPlugins } : {}),
  };
}

interface CachedAppConfig {
  config: AppConfig;
  exists: boolean;
  mtimeMs: number;
  ctimeMs: number;
  size: number;
}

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
    const cached = appConfigCache.get(this.path);
    const st = statSync(this.path, { throwIfNoEntry: false });
    if (!st) {
      appConfigCache.set(this.path, {
        config: { ...DEFAULT_CONFIG },
        exists: false,
        mtimeMs: 0,
        ctimeMs: 0,
        size: 0,
      });
      return { ...DEFAULT_CONFIG };
    }
    if (
      cached
      && cached.exists
      && cached.mtimeMs === st.mtimeMs
      && cached.ctimeMs === st.ctimeMs
      && cached.size === st.size
    ) {
      return cloneAppConfig(cached.config);
    }
    let rawText: string;
    try {
      rawText = readFileSync(this.path, "utf8");
    } catch {
      // Transient Windows I/O lock (EBUSY/EACCES): do not poison cache with empty defaults.
      return cached ? cloneAppConfig(cached.config) : { ...DEFAULT_CONFIG };
    }
    let parsed: AppConfig;
    try {
      parsed = parseAppConfig(JSON.parse(rawText));
    } catch {
      parsed = { ...DEFAULT_CONFIG };
    }
    appConfigCache.set(this.path, {
      config: parsed,
      exists: true,
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs,
      size: st.size,
    });
    return cloneAppConfig(parsed);
  }

  /**
   * Ensure the on-disk config file exists and is normalized to pure local mode
   * (preserving a clean existing local config file byte-for-byte).
   */
  ensureNormalizedLocal(): AppConfig {
    const st = statSync(this.path, { throwIfNoEntry: false });
    if (st) {
      let rawText: string;
      try {
        rawText = readFileSync(this.path, "utf8");
      } catch {
        // Avoid overwriting a readable config during a transient I/O lock.
        const cached = appConfigCache.get(this.path);
        return cached ? cloneAppConfig(cached.config) : { ...DEFAULT_CONFIG };
      }
      let parsedRaw: unknown;
      try {
        parsedRaw = JSON.parse(rawText);
      } catch {
        return this.write({ ...DEFAULT_CONFIG });
      }
      const normalized = parseAppConfig(parsedRaw);
      if (parsedRaw && typeof parsedRaw === "object" && !Array.isArray(parsedRaw)) {
        const raw = parsedRaw as Record<string, unknown>;
        const samePlugins =
          (raw.installedPlugins === undefined && normalized.installedPlugins === undefined)
          || (Array.isArray(raw.installedPlugins)
            && Array.isArray(normalized.installedPlugins)
            && raw.installedPlugins.length === normalized.installedPlugins.length
            && raw.installedPlugins.every((v, i) => v === normalized.installedPlugins![i]));
        if (
          raw.version === 1
          && raw.mode === "local"
          && raw.cloudUrl === undefined
          && raw.servicesHidden === undefined
          && raw.localAnalytics === normalized.localAnalytics
          && samePlugins
        ) {
          appConfigCache.set(this.path, {
            config: normalized,
            exists: true,
            mtimeMs: st.mtimeMs,
            ctimeMs: st.ctimeMs,
            size: st.size,
          });
          return cloneAppConfig(normalized);
        }
      }
      return this.write(normalized);
    }
    return this.write({ ...DEFAULT_CONFIG });
  }

  write(config: AppConfig): AppConfig {
    const normalized = parseAppConfig(config);
    mkdirSync(dirname(this.path), { recursive: true });
    const temporary = `${this.path}.${process.pid}.${crypto.randomUUID().slice(0, 8)}.tmp`;
    try {
      writeFileSync(temporary, `${JSON.stringify(normalized, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
      renameSync(temporary, this.path);
    } catch (error) {
      try { rmSync(temporary, { force: true }); } catch {}
      throw error;
    }
    const st = statSync(this.path, { throwIfNoEntry: false });
    appConfigCache.set(this.path, {
      config: normalized,
      exists: Boolean(st),
      mtimeMs: st?.mtimeMs ?? 0,
      ctimeMs: st?.ctimeMs ?? 0,
      size: st?.size ?? 0,
    });
    return cloneAppConfig(normalized);
  }
}
