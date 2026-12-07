import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export type AppMode = "local";

export interface AppConfig {
  version: 1;
  mode: AppMode;
  localAnalytics: boolean;
}

const DEFAULT_CONFIG: AppConfig = {
  version: 1,
  mode: "local",
  localAnalytics: false,
};

export function parseAppConfig(value: unknown): AppConfig {
  if (!value || typeof value !== "object") throw new Error("AliasMode config must be an object");
  const raw = value as Record<string, unknown>;
  if (raw.version !== 1) throw new Error("unsupported AliasMode config version");
  if (raw.mode !== undefined && raw.mode !== "local" && raw.mode !== "unconfigured" && raw.mode !== "cloud") {
    throw new Error("invalid AliasMode mode");
  }
  return {
    version: 1,
    mode: "local",
    localAnalytics: raw.localAnalytics === true,
  };
}

export class AppConfigStore {
  readonly path: string;

  constructor(path: string) {
    this.path = resolve(path);
  }

  read(): AppConfig {
    if (!existsSync(this.path)) return { ...DEFAULT_CONFIG };
    return parseAppConfig(JSON.parse(readFileSync(this.path, "utf8")));
  }

  write(config: AppConfig): AppConfig {
    const normalized = parseAppConfig(config);
    mkdirSync(dirname(this.path), { recursive: true });
    const temporary = `${this.path}.tmp`;
    writeFileSync(temporary, `${JSON.stringify(normalized, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(temporary, this.path);
    return normalized;
  }

  setMode(mode: AppMode): AppConfig {
    const current = this.read();
    return this.write({ ...current, mode });
  }
}
