/**
 * Isolated Multi-Account SQLite Store for Maitian Ops (`<stateRoot>/plugins/maitian/ops.sqlite`).
 *
 * Completely separated from `profiles.sqlite`. Supports multi-account storage keyed by
 * `account_id` and idempotent migration from standalone `maitian-tech` / `maitian-catcher`
 * `config.json` + `data/hub.db` directories (filtering out legacy `bilibili` rows).
 */

import { Database, type SQLQueryBindings, type Statement } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  DEFAULT_KEEP_ALIVE_PLATFORMS,
  DEFAULT_MAITIAN_PLATFORMS,
  DEFAULT_MANUAL_PLATFORMS,
  hasPlatformSubmissionEvidence,
  MAITIAN_EXTENSION_ID,
  SUPPORTED_MAITIAN_PLATFORMS,
  UNCONFIRMED_CLICK_RE,
  type LegacyImportResultItem,
  type LoginHealthStatus,
  type LoginCheckStatus,
  type MaitianAuditStatus,
  type MaitianPlatformId,
  type MaitianPluginAdapterStatus,
  type MaitianTaskState,
  type OpsAccount,
  type OpsAccountInput,
  type OpsEpisodeRow,
  type OpsFollowerRow,
  type OpsGlobalSettings,
  type OpsLogRow,
  type OpsMetricInput,
  type OpsMetricRow,
  type OpsPlatformHealth,
  type OpsSampleRow,
  type OpsTaskRow,
} from "./types.ts";

export function maitianDataDir(stateRoot: string): string {
  return join(resolve(stateRoot), "plugins", "maitian");
}

export function maitianDatabasePath(stateRoot: string): string {
  return join(maitianDataDir(stateRoot), "ops.sqlite");
}

export function purgeMaitianDataDir(stateRoot: string): void {
  const dir = maitianDataDir(stateRoot);
  rmSync(dir, { recursive: true, force: true });
}

const VALID_PLATFORMS = new Set<string>(SUPPORTED_MAITIAN_PLATFORMS);

export function normalizePlatforms(raw: unknown, fallback: readonly MaitianPlatformId[] = DEFAULT_MAITIAN_PLATFORMS, allowEmpty = false): MaitianPlatformId[] {
  if (!Array.isArray(raw)) return [...fallback];
  const filtered = [...new Set(
    raw
      .map((item) => String(item ?? "").trim().toLowerCase())
      // Strictly drop legacy bilibili and unknown IDs
      .filter((item): item is MaitianPlatformId => item !== "bilibili" && VALID_PLATFORMS.has(item)),
  )];
  return allowEmpty || filtered.length > 0 ? filtered : [...fallback];
}

export function normalizeBatches(raw: unknown, platforms: readonly MaitianPlatformId[]): MaitianPlatformId[][] {
  const allowed = new Set<string>(platforms);
  if (Array.isArray(raw)) {
    const seenAcrossBatches = new Set<MaitianPlatformId>();
    const cleaned = raw
      .filter(Array.isArray)
      .map((batch) => {
        const out: MaitianPlatformId[] = [];
        for (const item of batch) {
          const id = String(item ?? "").trim().toLowerCase() as MaitianPlatformId;
          if (!allowed.has(id) || seenAcrossBatches.has(id)) continue;
          seenAcrossBatches.add(id);
          out.push(id);
        }
        return out;
      })
      .filter((batch) => batch.length > 0);
    // Ensure every enabled platform appears in exactly one batch
    const missing = platforms.filter((p) => !seenAcrossBatches.has(p));
    if (missing.length > 0) cleaned.push(missing);
    if (cleaned.length > 0) return cleaned;
  }
  const firstBatch = platforms.includes("douyin") ? (["douyin"] as MaitianPlatformId[]) : [];
  const restBatch = platforms.filter((p) => p !== "douyin");
  return [firstBatch, restBatch].filter((b) => b.length > 0);
}

function compareSemverDir(a: string, b: string): number {
  const pa = a.split(/[._-]/).map((n) => Number(n) || 0);
  const pb = b.split(/[._-]/).map((n) => Number(n) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function isUsableMaitianPluginDir(dir: string): boolean {
  return !!dir && existsSync(join(dir, "lib", "publish.js")) && existsSync(join(dir, "lib", "cdp.js"));
}

function readPluginManifestInfo(dir: string): { version: string | null; adapters: string[] } {
  let version: string | null = null;
  try {
    const raw = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { version?: unknown };
    if (typeof raw.version === "string") version = raw.version;
  } catch {}
  const adapters: string[] = [];
  try {
    const pubText = readFileSync(join(dir, "lib", "publish.js"), "utf8");
    for (const id of SUPPORTED_MAITIAN_PLATFORMS) {
      if (new RegExp(`\\b${id}\\b`).test(pubText)) adapters.push(id);
    }
  } catch {}
  return { version, adapters };
}

function findVersionedPluginSubdir(parentDir: string): string | null {
  if (!existsSync(parentDir)) return null;
  if (isUsableMaitianPluginDir(parentDir)) return parentDir;
  try {
    const candidates = readdirSync(parentDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort(compareSemverDir)
      .reverse();
    for (const name of candidates) {
      const sub = join(parentDir, name);
      if (isUsableMaitianPluginDir(sub)) return sub;
    }
  } catch {}
  return null;
}

/** Auto-detect external `maitian-plugin` directory across configured path, local dev path, and AliasMode extensions. */
export function resolveMaitianPluginAdapter(
  configuredDir: string,
  stateRoot: string,
): MaitianPluginAdapterStatus {
  const trimmed = configuredDir.trim();
  if (trimmed) {
    const resolved = findVersionedPluginSubdir(resolve(trimmed));
    if (resolved) {
      const info = readPluginManifestInfo(resolved);
      return { found: true, dir: resolved, version: info.version, source: "configured", adapters: info.adapters };
    }
    return {
      found: false,
      dir: trimmed,
      version: null,
      source: "configured",
      adapters: [],
      error: `指定目录未找到有效的麦田插件（缺少 lib/publish.js）：${trimmed}`,
    };
  }

  const envPluginDir = process.env.MAITIAN_PLUGIN_DIR?.trim();
  const autoCandidates: Array<{ path: string; source: "auto" | "extension" }> = [
    ...(envPluginDir
      ? [
          { path: join(resolve(envPluginDir), MAITIAN_EXTENSION_ID), source: "auto" as const },
          { path: resolve(envPluginDir), source: "auto" as const },
        ]
      : []),
    { path: join(resolve(stateRoot), "extensions", MAITIAN_EXTENSION_ID), source: "extension" },
  ];
  const profilesRoot = join(resolve(stateRoot), "profiles");
  if (existsSync(profilesRoot)) {
    try {
      for (const entry of readdirSync(profilesRoot, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          autoCandidates.push({
            path: join(profilesRoot, entry.name, "Default", "Extensions", MAITIAN_EXTENSION_ID),
            source: "extension",
          });
        }
      }
    } catch {}
  }

  for (const cand of autoCandidates) {
    const found = findVersionedPluginSubdir(cand.path);
    if (found) {
      const info = readPluginManifestInfo(found);
      return { found: true, dir: found, version: info.version, source: cand.source, adapters: info.adapters };
    }
  }

  return {
    found: false,
    dir: null,
    version: null,
    source: null,
    adapters: [],
    error: "尚未检测到 maitian-plugin 目录，请在插件设置中填写本地插件路径或在浏览器扩展中安装麦田发布助手",
  };
}

export function auditIssueFingerprint(auditStatus: string, auditReason: string, auditVersion = 0): string {
  return createHash("sha256")
    .update(`${auditVersion}|${auditStatus}|${String(auditReason ?? "").trim()}`, "utf8")
    .digest("hex")
    .slice(0, 16);
}

export function auditBundleFingerprint(
  items: ReadonlyArray<{ episodeId: string; platform: string; auditStatus: string; auditReason: string; auditVersion?: number }>,
): string {
  const canonical = items
    .map((item) => `${item.episodeId}\t${item.platform}\t${auditIssueFingerprint(item.auditStatus, item.auditReason, item.auditVersion ?? 0)}`)
    .sort()
    .join("\n");
  return createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 16);
}

export function bjDayOf(ms = Date.now()): string {
  return new Date(ms + 8 * 3600_000).toISOString().slice(0, 10);
}

export class MaitianOpsStore {
  private readonly statements = new Map<string, Statement>();
  readonly dbPath: string;
  readonly db: Database;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = resolve(dbPath);
    mkdirSync(dirname(this.dbPath), { recursive: true });
    this.db = new Database(this.dbPath);
    this.db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;");
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS ops_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ops_accounts (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        root_path TEXT NOT NULL,
        platforms_json TEXT NOT NULL,
        batches_json TEXT NOT NULL,
        auto_platforms_json TEXT NOT NULL,
        manual_platforms_json TEXT NOT NULL,
        keep_alive_platforms_json TEXT NOT NULL,
        keep_alive_minutes INTEGER NOT NULL DEFAULT 60,
        sample_hours INTEGER NOT NULL DEFAULT 6,
        auto_collect INTEGER NOT NULL DEFAULT 1,
        auto_close_browser INTEGER NOT NULL DEFAULT 1,
        feishu_webhook TEXT NOT NULL DEFAULT '',
        x_handle TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ops_platform_health (
        account_id TEXT NOT NULL,
        platform TEXT NOT NULL,
        login_status TEXT NOT NULL DEFAULT 'unknown',
        login_checked_at INTEGER NOT NULL DEFAULT 0,
        login_since INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (account_id, platform)
      );

      CREATE TABLE IF NOT EXISTS ops_episodes (
        account_id TEXT NOT NULL,
        id TEXT NOT NULL,
        episode INTEGER,
        name TEXT NOT NULL,
        dir TEXT NOT NULL,
        schedule TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (account_id, id)
      );

      CREATE TABLE IF NOT EXISTS ops_tasks (
        account_id TEXT NOT NULL,
        episode_id TEXT NOT NULL,
        platform TEXT NOT NULL,
        state TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        url TEXT NOT NULL DEFAULT '',
        tab_id INTEGER,
        updated_at TEXT NOT NULL,
        published_at TEXT,
        audit_status TEXT NOT NULL DEFAULT '',
        audit_reason TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (account_id, episode_id, platform)
      );

      CREATE TABLE IF NOT EXISTS ops_metrics (
        account_id TEXT NOT NULL,
        day TEXT NOT NULL,
        episode_id TEXT NOT NULL,
        platform TEXT NOT NULL,
        views INTEGER,
        likes INTEGER,
        comments INTEGER,
        favorites INTEGER,
        shares INTEGER,
        extra TEXT NOT NULL DEFAULT '{}',
        collected_at TEXT NOT NULL,
        PRIMARY KEY (account_id, day, episode_id, platform)
      );

      CREATE TABLE IF NOT EXISTS ops_samples (
        account_id TEXT NOT NULL,
        ts TEXT NOT NULL,
        episode_id TEXT NOT NULL,
        platform TEXT NOT NULL,
        views INTEGER,
        likes INTEGER,
        comments INTEGER,
        favorites INTEGER,
        shares INTEGER,
        PRIMARY KEY (account_id, ts, episode_id, platform)
      );

      CREATE TABLE IF NOT EXISTS ops_followers (
        account_id TEXT NOT NULL,
        day TEXT NOT NULL,
        platform TEXT NOT NULL,
        total INTEGER,
        gain INTEGER,
        loss INTEGER,
        source TEXT NOT NULL DEFAULT 'live',
        collected_at TEXT NOT NULL,
        PRIMARY KEY (account_id, day, platform)
      );

      CREATE TABLE IF NOT EXISTS ops_snapshots (
        account_id TEXT NOT NULL,
        episode_id TEXT NOT NULL,
        taken_at TEXT NOT NULL,
        project TEXT NOT NULL,
        PRIMARY KEY (account_id, episode_id)
      );

      CREATE TABLE IF NOT EXISTS ops_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id TEXT NOT NULL,
        ts TEXT NOT NULL,
        episode_id TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        result TEXT NOT NULL DEFAULT ''
      );
      CREATE INDEX IF NOT EXISTS idx_ops_logs_account_id ON ops_logs(account_id, id DESC);
      CREATE INDEX IF NOT EXISTS idx_ops_logs_episode ON ops_logs(account_id, episode_id, id DESC);

      CREATE TABLE IF NOT EXISTS ops_meta (
        account_id TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (account_id, key)
      );
    `);
    const taskColumns = this.db.query("PRAGMA table_info(ops_tasks)").all() as Array<{ name: string }>;
    if (!taskColumns.some((column) => column.name === "published_at")) {
      this.db.exec("ALTER TABLE ops_tasks ADD COLUMN published_at TEXT");
    }
    if (!taskColumns.some((column) => column.name === "audit_status")) {
      this.db.exec("ALTER TABLE ops_tasks ADD COLUMN audit_status TEXT NOT NULL DEFAULT ''");
    }
    if (!taskColumns.some((column) => column.name === "audit_reason")) {
      this.db.exec("ALTER TABLE ops_tasks ADD COLUMN audit_reason TEXT NOT NULL DEFAULT ''");
    }
  }

  close(): void {
    if (this.closed) return;
    for (const statement of this.statements.values()) statement.finalize();
    this.statements.clear();
    this.db.close(true);
    this.closed = true;
  }

  query<T, Params extends SQLQueryBindings | SQLQueryBindings[]>(sql: string): Statement<T, Params extends any[] ? Params : [Params]> {
    let statement = this.statements.get(sql);
    if (!statement) {
      // Bun's query cache can evict a live statement and keep the file locked until GC.
      statement = this.db.prepare(sql);
      this.statements.set(sql, statement);
    }
    return statement as Statement<T, Params extends any[] ? Params : [Params]>;
  }

  transaction<T>(fn: () => T): T {
    // Bun's transaction helper retains statements that keep Windows database files open after close().
    const nested = this.db.inTransaction;
    this.db.exec(nested ? "SAVEPOINT maitian_tx" : "BEGIN");
    try {
      const result = fn();
      this.db.exec(nested ? "RELEASE maitian_tx" : "COMMIT");
      return result;
    } catch (error) {
      if (this.db.inTransaction) this.db.exec(nested ? "ROLLBACK TO maitian_tx; RELEASE maitian_tx" : "ROLLBACK");
      throw error;
    }
  }

  // ---- Global Plugin Settings ----

  getSetting(key: string): string | null {
    const row = this.query("SELECT value FROM ops_settings WHERE key = ?").get(key) as { value: string } | null;
    return row ? row.value : null;
  }

  setSetting(key: string, value: string): void {
    this.query(
      "INSERT INTO ops_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    ).run(key, value);
  }

  getGlobalSettings(): OpsGlobalSettings {
    const rawStagger = this.getSetting("stagger_minutes");
    const parsedStagger = rawStagger === null ? 30 : Number(rawStagger);
    const rawIdle = this.getSetting("idle_close_browser_minutes");
    const parsedIdle = rawIdle === null ? 15 : Number(rawIdle);
    return {
      pluginDir: this.getSetting("plugin_dir") ?? "",
      schedulerEnabled: (this.getSetting("scheduler_enabled") ?? "1") !== "0",
      autoCloseBrowser: (this.getSetting("auto_close_browser") ?? "1") !== "0",
      idleCloseBrowserMinutes: Number.isFinite(parsedIdle) ? Math.max(0, Math.min(480, Math.round(parsedIdle))) : 15,
      nightPublishGuard: (this.getSetting("night_publish_guard") ?? "1") !== "0",
      staggerMinutes: Number.isFinite(parsedStagger) ? Math.max(0, Math.min(180, Math.round(parsedStagger))) : 30,
    };
  }

  saveGlobalSettings(patch: Partial<OpsGlobalSettings>): OpsGlobalSettings {
    if (patch.pluginDir !== undefined) this.setSetting("plugin_dir", patch.pluginDir.trim());
    if (patch.schedulerEnabled !== undefined) this.setSetting("scheduler_enabled", patch.schedulerEnabled ? "1" : "0");
    if (patch.autoCloseBrowser !== undefined) this.setSetting("auto_close_browser", patch.autoCloseBrowser ? "1" : "0");
    if (patch.idleCloseBrowserMinutes !== undefined) {
      const clamped = Math.max(0, Math.min(480, Math.round(Number(patch.idleCloseBrowserMinutes) || 0)));
      this.setSetting("idle_close_browser_minutes", String(clamped));
    }
    if (patch.nightPublishGuard !== undefined) this.setSetting("night_publish_guard", patch.nightPublishGuard ? "1" : "0");
    if (patch.staggerMinutes !== undefined) {
      const clamped = Math.max(0, Math.min(180, Math.round(Number(patch.staggerMinutes) || 0)));
      this.setSetting("stagger_minutes", String(clamped));
    }
    return this.getGlobalSettings();
  }

  // ---- Accounts ----

  private mapAccountRow(row: Record<string, any>): OpsAccount {
    const platforms = normalizePlatforms(JSON.parse(row.platforms_json || "[]"));
    return {
      id: row.id,
      name: row.name,
      profileId: row.profile_id,
      rootPath: row.root_path,
      platforms,
      batches: normalizeBatches(JSON.parse(row.batches_json || "[]"), platforms),
      autoPlatforms: normalizePlatforms(JSON.parse(row.auto_platforms_json), platforms, true).filter((p) => platforms.includes(p)),
      manualPlatforms: (JSON.parse(row.manual_platforms_json || "[]") as string[])
        .map((x) => String(x).toLowerCase())
        .filter((x): x is MaitianPlatformId => platforms.includes(x as MaitianPlatformId)),
      keepAlivePlatforms: normalizePlatforms(JSON.parse(row.keep_alive_platforms_json), platforms, true).filter((p) => platforms.includes(p)),
      keepAliveMinutes: Math.max(5, Number(row.keep_alive_minutes) || 60),
      sampleHours: Math.max(1, Number(row.sample_hours) || 6),
      autoCollect: Number(row.auto_collect) !== 0,
      autoCloseBrowser: Number(row.auto_close_browser) !== 0,
      feishuWebhook: String(row.feishu_webhook ?? ""),
      xHandle: String(row.x_handle ?? ""),
      enabled: Number(row.enabled) !== 0,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  listAccounts(): OpsAccount[] {
    const rows = this.query("SELECT * FROM ops_accounts ORDER BY created_at ASC, id ASC").all() as Array<Record<string, any>>;
    return rows.map((r) => this.mapAccountRow(r));
  }

  getAccount(id: string): OpsAccount | null {
    const row = this.query("SELECT * FROM ops_accounts WHERE id = ?").get(id) as Record<string, any> | null;
    return row ? this.mapAccountRow(row) : null;
  }

  upsertAccount(input: OpsAccountInput): OpsAccount {
    const name = String(input.name ?? "").trim();
    const profileId = String(input.profileId ?? "").trim();
    const rootPath = String(input.rootPath ?? "").trim();
    if (!name) throw new Error("运营账号名称不能为空");
    if (!profileId) throw new Error("必须绑定一个 AliasMode 浏览器环境");
    if (!rootPath) throw new Error("发布工程根目录（rootPath）不能为空");

    const id = (input.id?.trim() || `acct_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`);
    const existing = this.getAccount(id);
    const prevUpdatedMs = existing ? Date.parse(existing.updatedAt) : 0;
    const now = new Date(Math.max(Date.now(), Number.isFinite(prevUpdatedMs) ? prevUpdatedMs + 1 : 0)).toISOString();

    const platforms = input.platforms !== undefined
      ? normalizePlatforms(input.platforms)
      : (existing?.platforms ?? [...DEFAULT_MAITIAN_PLATFORMS]);
    const batches = input.batches !== undefined
      ? normalizeBatches(input.batches, platforms)
      : normalizeBatches(existing?.batches, platforms);
    const defaultManual = platforms.filter((p) => (DEFAULT_MANUAL_PLATFORMS as readonly string[]).includes(p));
    const defaultKeepAlive = platforms.filter((p) => (DEFAULT_KEEP_ALIVE_PLATFORMS as readonly string[]).includes(p));
    const manualPlatforms = input.manualPlatforms !== undefined
      ? input.manualPlatforms.map((x) => x.trim().toLowerCase()).filter((x): x is MaitianPlatformId => platforms.includes(x as MaitianPlatformId))
      : (existing ? existing.manualPlatforms.filter((p) => platforms.includes(p)) : defaultManual);
    const autoPlatforms = input.autoPlatforms !== undefined
      ? input.autoPlatforms.map((x) => x.trim().toLowerCase()).filter((x): x is MaitianPlatformId => platforms.includes(x as MaitianPlatformId) && !manualPlatforms.includes(x as MaitianPlatformId))
      : (existing ? existing.autoPlatforms : platforms).filter((p) => platforms.includes(p) && !manualPlatforms.includes(p));
    const keepAlivePlatforms = input.keepAlivePlatforms !== undefined
      ? input.keepAlivePlatforms.map((x) => x.trim().toLowerCase()).filter((x): x is MaitianPlatformId => platforms.includes(x as MaitianPlatformId))
      : (existing ? existing.keepAlivePlatforms.filter((p) => platforms.includes(p)) : defaultKeepAlive);

    const keepAliveMinutes = Math.max(5, Math.min(1440, Number(input.keepAliveMinutes ?? existing?.keepAliveMinutes ?? 60) || 60));
    const sampleHours = Math.max(1, Math.min(48, Number(input.sampleHours ?? existing?.sampleHours ?? 6) || 6));
    const autoCollect = input.autoCollect !== undefined ? input.autoCollect !== false : (existing?.autoCollect ?? true);
    const autoCloseBrowser = input.autoCloseBrowser !== undefined ? input.autoCloseBrowser !== false : (existing?.autoCloseBrowser ?? true);
    const feishuWebhook = input.feishuWebhook !== undefined ? String(input.feishuWebhook).trim() : (existing?.feishuWebhook ?? "");
    const xHandle = input.xHandle !== undefined ? String(input.xHandle).trim().replace(/^@/, "") : (existing?.xHandle ?? "");
    const enabled = input.enabled !== undefined ? input.enabled !== false : (existing?.enabled ?? true);
    const createdAt = existing?.createdAt ?? now;

    this.transaction(() => {
      this.query(`
        INSERT INTO ops_accounts (
          id, name, profile_id, root_path, platforms_json, batches_json,
          auto_platforms_json, manual_platforms_json, keep_alive_platforms_json,
          keep_alive_minutes, sample_hours, auto_collect, auto_close_browser,
          feishu_webhook, x_handle, enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          profile_id = excluded.profile_id,
          root_path = excluded.root_path,
          platforms_json = excluded.platforms_json,
          batches_json = excluded.batches_json,
          auto_platforms_json = excluded.auto_platforms_json,
          manual_platforms_json = excluded.manual_platforms_json,
          keep_alive_platforms_json = excluded.keep_alive_platforms_json,
          keep_alive_minutes = excluded.keep_alive_minutes,
          sample_hours = excluded.sample_hours,
          auto_collect = excluded.auto_collect,
          auto_close_browser = excluded.auto_close_browser,
          feishu_webhook = excluded.feishu_webhook,
          x_handle = excluded.x_handle,
          enabled = excluded.enabled,
          updated_at = excluded.updated_at
      `).run(
        id,
        name,
        profileId,
        rootPath,
        JSON.stringify(platforms),
        JSON.stringify(batches),
        JSON.stringify(autoPlatforms),
        JSON.stringify(manualPlatforms),
        JSON.stringify(keepAlivePlatforms),
        keepAliveMinutes,
        sampleHours,
        autoCollect ? 1 : 0,
        autoCloseBrowser ? 1 : 0,
        feishuWebhook,
        xHandle,
        enabled ? 1 : 0,
        createdAt,
        now,
      );
      if (existing && existing.profileId !== profileId) {
        this.query("DELETE FROM ops_platform_health WHERE account_id = ?").run(id);
        this.query("DELETE FROM ops_meta WHERE account_id = ? AND (key = 'sched:keepAlive' OR key LIKE 'loginConfirmed:%')").run(id);
      }
    });
    return this.getAccount(id)!;
  }

  deleteAccount(accountId: string): boolean {
    const exists = this.getAccount(accountId);
    if (!exists) return false;
    this.transaction(() => {
      for (const table of [
        "ops_platform_health",
        "ops_tasks",
        "ops_metrics",
        "ops_samples",
        "ops_followers",
        "ops_snapshots",
        "ops_logs",
        "ops_meta",
        "ops_episodes",
      ]) {
        this.query(`DELETE FROM ${table} WHERE account_id = ?`).run(accountId);
      }
      this.query("DELETE FROM ops_accounts WHERE id = ?").run(accountId);
    });
    return true;
  }

  // ---- Platform Login Health ----

  listPlatformHealth(accountId?: string): OpsPlatformHealth[] {
    const rows = (accountId
      ? this.query("SELECT * FROM ops_platform_health WHERE account_id = ?").all(accountId)
      : this.query("SELECT * FROM ops_platform_health").all()) as Array<Record<string, any>>;
    return rows.map((r) => ({
      accountId: String(r.account_id),
      platform: String(r.platform),
      loginStatus: r.login_status as LoginHealthStatus,
      loginCheckedAt: Number(r.login_checked_at) || 0,
      loginSince: Number(r.login_since) || 0,
      lastError: String(r.last_error ?? ""),
    }));
  }

  updatePlatformHealth(
    accountId: string,
    platform: string,
    status: LoginCheckStatus,
    errorText = "",
    checkedAt = Date.now(),
  ): { changedToExpired: boolean; keptHours: number; record: OpsPlatformHealth } {
    const prev = this.query(
      "SELECT * FROM ops_platform_health WHERE account_id = ? AND platform = ?",
    ).get(accountId, platform) as Record<string, any> | null;

    const prevStatus = (prev?.login_status ?? "unknown") as LoginHealthStatus;
    const prevSince = Number(prev?.login_since) || 0;
    const confirmed = this.getMeta(accountId, `loginConfirmed:${platform}`);
    const previousConfirmed = confirmed === null ? prevStatus : confirmed;
    const nextSince = status === "expired" ? 0 : status === "ok" && prevSince === 0 ? checkedAt : prevSince;
    const keptHours = status === "expired" && prevSince > 0
      ? Number(((checkedAt - prevSince) / 3_600_000).toFixed(1))
      : 0;

    this.transaction(() => {
      this.query(`
        INSERT INTO ops_platform_health (account_id, platform, login_status, login_checked_at, login_since, last_error)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(account_id, platform) DO UPDATE SET
          login_status = excluded.login_status,
          login_checked_at = excluded.login_checked_at,
          login_since = excluded.login_since,
          last_error = excluded.last_error
      `).run(accountId, platform, status, checkedAt, nextSince, status === "ok" ? "" : errorText);
      if (status !== "error") this.setMeta(accountId, `loginConfirmed:${platform}`, status);
    });

    return {
      changedToExpired: status === "expired" && previousConfirmed !== "expired",
      keptHours,
      record: {
        accountId,
        platform,
        loginStatus: status,
        loginCheckedAt: checkedAt,
        loginSince: nextSince,
        lastError: status === "ok" ? "" : errorText,
      },
    };
  }

  // ---- Episodes, Tasks, Snapshots, Logs, Meta ----

  upsertEpisode(accountId: string, ep: { id: string; episode?: number | null; name: string; dir: string; schedule?: string | null; createdAt?: string }): void {
    const now = ep.createdAt || new Date().toISOString();
    this.query(`
      INSERT INTO ops_episodes (account_id, id, episode, name, dir, schedule, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(account_id, id) DO UPDATE SET
        episode = excluded.episode,
        name = excluded.name,
        dir = excluded.dir,
        schedule = excluded.schedule
    `).run(accountId, ep.id, ep.episode ?? null, ep.name, ep.dir, ep.schedule ?? null, now);
  }

  listEpisodes(accountId: string): OpsEpisodeRow[] {
    const rows = this.query(
      "SELECT * FROM ops_episodes WHERE account_id = ? ORDER BY COALESCE(schedule, created_at) DESC, created_at DESC",
    ).all(accountId) as Array<Record<string, any>>;
    return rows.map((r) => ({
      accountId: String(r.account_id),
      id: String(r.id),
      episode: r.episode != null ? Number(r.episode) : null,
      name: String(r.name),
      dir: String(r.dir),
      schedule: r.schedule ? String(r.schedule) : null,
      createdAt: String(r.created_at),
    }));
  }

  getEpisode(accountId: string, episodeId: string): OpsEpisodeRow | null {
    const r = this.query(
      "SELECT * FROM ops_episodes WHERE account_id = ? AND id = ?",
    ).get(accountId, episodeId) as Record<string, any> | null;
    if (!r) return null;
    return {
      accountId: String(r.account_id),
      id: String(r.id),
      episode: r.episode != null ? Number(r.episode) : null,
      name: String(r.name),
      dir: String(r.dir),
      schedule: r.schedule ? String(r.schedule) : null,
      createdAt: String(r.created_at),
    };
  }

  getTask(accountId: string, episodeId: string, platform: string): OpsTaskRow | null {
    const r = this.query(
      "SELECT * FROM ops_tasks WHERE account_id = ? AND episode_id = ? AND platform = ?",
    ).get(accountId, episodeId, platform) as Record<string, any> | null;
    return r ? this.mapTaskRow(r) : null;
  }

  listTasks(accountId: string, episodeId?: string): OpsTaskRow[] {
    const rows = (episodeId
      ? this.query("SELECT * FROM ops_tasks WHERE account_id = ? AND episode_id = ? ORDER BY rowid ASC").all(accountId, episodeId)
      : this.query("SELECT * FROM ops_tasks WHERE account_id = ? ORDER BY rowid ASC").all(accountId)) as Array<Record<string, any>>;
    return rows.map((r) => this.mapTaskRow(r));
  }

  private mapTaskRow(r: Record<string, any>): OpsTaskRow {
    return {
      accountId: String(r.account_id),
      episodeId: String(r.episode_id),
      platform: String(r.platform),
      state: String(r.state) as MaitianTaskState,
      detail: String(r.detail ?? ""),
      url: String(r.url ?? ""),
      tabId: r.tab_id != null ? Number(r.tab_id) : null,
      updatedAt: String(r.updated_at ?? ""),
      publishedAt: r.published_at,
      auditStatus: String(r.audit_status ?? "") as MaitianAuditStatus,
      auditReason: String(r.audit_reason ?? ""),
    };
  }

  setTask(
    accountId: string,
    episodeId: string,
    platform: string,
    state: MaitianTaskState,
    detail = "",
    extra: {
      url?: string;
      tabId?: number | null;
      updatedAt?: string;
      publishedAt?: string;
      auditStatus?: MaitianAuditStatus;
      auditReason?: string;
    } = {},
  ): boolean {
    if (platform === "bilibili") return false;
    const old = this.getTask(accountId, episodeId, platform);
    const updatedAt = extra.updatedAt || new Date().toISOString();
    const urlVal = extra.url !== undefined ? extra.url : null;
    const tabVal = extra.tabId !== undefined ? extra.tabId : null;
    const auditStatusVal = extra.auditStatus !== undefined ? extra.auditStatus : null;
    const auditReasonVal = extra.auditReason !== undefined ? extra.auditReason : null;
    let publishedAt: string | null = null;
    if (extra.publishedAt !== undefined) {
      const publishedMs = Date.parse(extra.publishedAt);
      if (state !== "published" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(extra.publishedAt)
        || !Number.isFinite(publishedMs) || publishedMs > Date.now()) {
        throw new Error("publishedAt 必须是已确认发布的实际 ISO 时间");
      }
      publishedAt = new Date(publishedMs).toISOString();
    }

    this.query(`
      INSERT INTO ops_tasks (account_id, episode_id, platform, state, detail, url, tab_id, updated_at, published_at, audit_status, audit_reason)
      VALUES (?, ?, ?, ?, ?, COALESCE(?, ''), ?, ?, ?, COALESCE(?, ''), COALESCE(?, ''))
      ON CONFLICT(account_id, episode_id, platform) DO UPDATE SET
        state = excluded.state,
        detail = excluded.detail,
        url = CASE WHEN ? IS NOT NULL THEN ? ELSE ops_tasks.url END,
        tab_id = COALESCE(excluded.tab_id, ops_tasks.tab_id),
        updated_at = excluded.updated_at,
        published_at = COALESCE(excluded.published_at, ops_tasks.published_at),
        audit_status = CASE WHEN ? IS NOT NULL THEN ? ELSE ops_tasks.audit_status END,
        audit_reason = CASE WHEN ? IS NOT NULL THEN ? ELSE ops_tasks.audit_reason END
    `).run(
      accountId, episodeId, platform, state, detail, urlVal, tabVal, updatedAt, publishedAt, auditStatusVal, auditReasonVal,
      urlVal, urlVal, auditStatusVal, auditStatusVal, auditReasonVal, auditReasonVal,
    );

    return !old || old.state !== state || old.detail !== detail
      || (publishedAt !== null && old.publishedAt !== publishedAt)
      || (auditStatusVal !== null && old.auditStatus !== auditStatusVal)
      || (auditReasonVal !== null && old.auditReason !== auditReasonVal);
  }

  setTaskAudit(
    accountId: string,
    episodeId: string,
    platform: string,
    auditStatus: MaitianAuditStatus,
    auditReason = "",
  ): { changed: boolean; prevStatus: MaitianAuditStatus } {
    const old = this.getTask(accountId, episodeId, platform);
    if (!old) return { changed: false, prevStatus: "" };
    const cleanReason = String(auditReason ?? "").trim().slice(0, 1000);
    if (old.auditStatus === auditStatus && old.auditReason === cleanReason) {
      return { changed: false, prevStatus: old.auditStatus };
    }
    this.transaction(() => {
      this.query(
        "UPDATE ops_tasks SET audit_status = ?, audit_reason = ?, updated_at = ? WHERE account_id = ? AND episode_id = ? AND platform = ?",
      ).run(auditStatus, cleanReason, new Date().toISOString(), accountId, episodeId, platform);
      const nextVer = this.getAuditVersion(accountId, episodeId, platform) + 1;
      this.setMeta(accountId, `auditVer:${episodeId}:${platform}`, nextVer);
      // Clear any previous acknowledgment atomically whenever audit status or normalized reason changes (handles A -> B -> A recurrence).
      this.clearTaskAuditAck(accountId, episodeId, platform);
    });
    return { changed: true, prevStatus: old.auditStatus };
  }

  getAuditVersion(accountId: string, episodeId: string, platform: string): number {
    const raw = this.getMeta(accountId, `auditVer:${episodeId}:${platform}`);
    const n = raw ? Number(raw) : 0;
    return Number.isSafeInteger(n) && n >= 0 ? n : 0;
  }

  getAuditAck(
    accountId: string,
    episodeId: string,
    platform: string,
    auditStatus: string,
    auditReason: string,
  ): { acked: boolean; ackedAt: string; auditVersion: number; fingerprint: string } {
    const auditVersion = this.getAuditVersion(accountId, episodeId, platform);
    if (auditStatus !== "rejected" && auditStatus !== "limited") {
      return { acked: false, ackedAt: "", auditVersion, fingerprint: "" };
    }
    const expectedFp = auditIssueFingerprint(auditStatus, auditReason, auditVersion);
    const raw = this.getMeta(accountId, `auditAck:${episodeId}:${platform}`);
    if (!raw) return { acked: false, ackedAt: "", auditVersion, fingerprint: expectedFp };
    try {
      const parsed = JSON.parse(raw) as { status?: unknown; fingerprint?: unknown; ackedAt?: unknown };
      if (parsed.status === auditStatus && parsed.fingerprint === expectedFp) {
        return { acked: true, ackedAt: typeof parsed.ackedAt === "string" ? parsed.ackedAt : "", auditVersion, fingerprint: expectedFp };
      }
    } catch {}
    return { acked: false, ackedAt: "", auditVersion, fingerprint: expectedFp };
  }

  ackTaskAudit(
    accountId: string,
    episodeId: string,
    platform: string,
    auditStatus: "rejected" | "limited",
    auditReason: string,
    nowIso = new Date().toISOString(),
  ): void {
    const auditVersion = this.getAuditVersion(accountId, episodeId, platform);
    this.setMeta(
      accountId,
      `auditAck:${episodeId}:${platform}`,
      JSON.stringify({
        status: auditStatus,
        version: auditVersion,
        fingerprint: auditIssueFingerprint(auditStatus, auditReason, auditVersion),
        ackedAt: nowIso,
      }),
    );
  }

  clearTaskAuditAck(accountId: string, episodeId: string, platform: string): void {
    this.deleteMeta(accountId, `auditAck:${episodeId}:${platform}`);
  }

  getEpisodePublishedAt(accountId: string, episodeId: string): string | null {
    const row = this.query(`
      SELECT published_at FROM ops_tasks
      WHERE account_id = ? AND episode_id = ? AND published_at IS NOT NULL
      ORDER BY julianday(published_at) ASC LIMIT 1
    `).get(accountId, episodeId) as { published_at: string } | null;
    return row === null ? null : row.published_at;
  }

  saveSnapshot(accountId: string, episodeId: string, project: unknown, overwrite = false): void {
    if (!overwrite) {
      const exists = this.query("SELECT 1 FROM ops_snapshots WHERE account_id = ? AND episode_id = ?").get(accountId, episodeId);
      if (exists) return;
    }
    this.query(`
      INSERT INTO ops_snapshots (account_id, episode_id, taken_at, project)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(account_id, episode_id) DO UPDATE SET
        taken_at = excluded.taken_at,
        project = excluded.project
    `).run(accountId, episodeId, new Date().toISOString(), typeof project === "string" ? project : JSON.stringify(project));
  }

  getSnapshot(accountId: string, episodeId: string): { takenAt: string; project: Record<string, any> } | null {
    const row = this.query(
      "SELECT taken_at, project FROM ops_snapshots WHERE account_id = ? AND episode_id = ?",
    ).get(accountId, episodeId) as { taken_at: string; project: string } | null;
    if (!row) return null;
    return { takenAt: row.taken_at, project: JSON.parse(row.project) };
  }

  log(accountId: string, episodeId: string, platform: string, action: string, result = "", ts?: string): void {
    if (platform === "bilibili") return;
    this.query(
      "INSERT INTO ops_logs (account_id, ts, episode_id, platform, action, result) VALUES (?, ?, ?, ?, ?, ?)",
    ).run(accountId, ts || new Date().toISOString(), episodeId || "", platform || "", action, String(result ?? "").slice(0, 2000));
  }

  recentLogs(accountId: string, episodeId?: string, limit = 60): OpsLogRow[] {
    const rows = (episodeId
      ? this.query("SELECT * FROM ops_logs WHERE account_id = ? AND episode_id = ? ORDER BY id DESC LIMIT ?").all(accountId, episodeId, limit)
      : this.query("SELECT * FROM ops_logs WHERE account_id = ? ORDER BY id DESC LIMIT ?").all(accountId, limit)) as Array<Record<string, any>>;
    return rows.reverse().map((r) => ({
      id: Number(r.id),
      accountId: String(r.account_id),
      ts: String(r.ts),
      episodeId: String(r.episode_id),
      platform: String(r.platform),
      action: String(r.action),
      result: String(r.result),
    }));
  }

  getMeta(accountId: string, key: string): string | null {
    const row = this.query("SELECT value FROM ops_meta WHERE account_id = ? AND key = ?").get(accountId, key) as { value: string } | null;
    return row ? row.value : null;
  }

  setMeta(accountId: string, key: string, value: string | number): void {
    this.query(
      "INSERT INTO ops_meta (account_id, key, value) VALUES (?, ?, ?) ON CONFLICT(account_id, key) DO UPDATE SET value = excluded.value",
    ).run(accountId, key, String(value));
  }

  deleteMeta(accountId: string, key: string): void {
    this.query("DELETE FROM ops_meta WHERE account_id = ? AND key = ?").run(accountId, key);
  }

  // ---- Metrics, Samples, Followers ----

  saveMetric(accountId: string, day: string, episodeId: string, platform: string, m: OpsMetricInput, tsIso?: string): void {
    if (platform === "bilibili") return;
    const views = m.views;
    if (views == null || !Number.isFinite(views) || views < 0) {
      throw new Error("流量记录必须包含有效的非负播放数");
    }
    const nowIso = tsIso === undefined ? new Date().toISOString() : tsIso;
    if (!Number.isFinite(Date.parse(nowIso))) throw new Error("流量采集时间无效");
    const sampleTs = nowIso;
    this.transaction(() => {
      this.query(`
        INSERT INTO ops_samples (account_id, ts, episode_id, platform, views, likes, comments, favorites, shares)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(account_id, ts, episode_id, platform) DO UPDATE SET
          views = excluded.views,
          likes = COALESCE(excluded.likes, ops_samples.likes),
          comments = COALESCE(excluded.comments, ops_samples.comments),
          favorites = COALESCE(excluded.favorites, ops_samples.favorites),
          shares = COALESCE(excluded.shares, ops_samples.shares)
      `).run(accountId, sampleTs, episodeId, platform, views, m.likes ?? null, m.comments ?? null, m.favorites ?? null, m.shares ?? null);

      this.query(`
        INSERT INTO ops_metrics (account_id, day, episode_id, platform, views, likes, comments, favorites, shares, extra, collected_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(account_id, day, episode_id, platform) DO UPDATE SET
          views = excluded.views,
          likes = COALESCE(excluded.likes, ops_metrics.likes),
          comments = COALESCE(excluded.comments, ops_metrics.comments),
          favorites = COALESCE(excluded.favorites, ops_metrics.favorites),
          shares = COALESCE(excluded.shares, ops_metrics.shares),
          extra = CASE WHEN ? THEN excluded.extra ELSE ops_metrics.extra END,
          collected_at = excluded.collected_at
        WHERE julianday(excluded.collected_at) >= julianday(ops_metrics.collected_at)
      `).run(
        accountId,
        day,
        episodeId,
        platform,
        views,
        m.likes ?? null,
        m.comments ?? null,
        m.favorites ?? null,
        m.shares ?? null,
        JSON.stringify(m.extra ?? {}),
        nowIso,
        m.extra !== undefined ? 1 : 0,
      );
    });
  }

  metricGrowthSince(cutoffMs: number, endMs: number, accountId?: string): { views: number; interactions: number } {
    // A newly published work starts at zero. An older work needs an observed baseline.
    // Legacy samples lost seconds; treating them as minute-end avoids looking ahead.
    const acctFilter = accountId ? " AND account_id = ? " : "";
    const endIso = new Date(endMs).toISOString();
    const cutoffIso = new Date(cutoffMs).toISOString();
    const sql = `
      WITH raw_observations AS (
        SELECT account_id, episode_id, platform, collected_at AS ts, views, likes, comments, favorites, shares, 1 AS priority
        FROM ops_metrics WHERE typeof(views) IN ('integer', 'real') AND views >= 0 ${acctFilter}
        UNION ALL
        SELECT account_id, episode_id, platform,
          CASE WHEN length(ts) = 16 THEN ts || ':59.999Z' ELSE ts END,
          views, likes, comments, favorites, shares, 0
        FROM ops_samples WHERE typeof(views) IN ('integer', 'real') AND views >= 0 ${acctFilter}
      ), observations AS (
        SELECT o.* FROM raw_observations o
        LEFT JOIN ops_tasks task ON task.account_id = o.account_id AND task.episode_id = o.episode_id AND task.platform = o.platform
        WHERE task.published_at IS NULL OR julianday(o.ts) >= julianday(task.published_at)
      ), endpoints AS (
        SELECT *, ROW_NUMBER() OVER (
          PARTITION BY account_id, episode_id, platform ORDER BY julianday(ts) DESC, priority DESC
        ) AS rank FROM observations WHERE julianday(ts) <= julianday(?)
      ), baselines AS (
        SELECT *, ROW_NUMBER() OVER (
          PARTITION BY account_id, episode_id, platform ORDER BY julianday(ts) DESC, priority DESC
        ) AS rank FROM observations WHERE julianday(ts) <= julianday(?)
      )
      SELECT COALESCE(SUM(CASE WHEN b.rank IS NULL THEN e.views ELSE e.views - b.views END), 0) AS views,
        COALESCE(SUM(CASE WHEN b.rank IS NULL THEN e.likes ELSE e.likes - b.likes END), 0)
        + COALESCE(SUM(CASE WHEN b.rank IS NULL THEN e.comments ELSE e.comments - b.comments END), 0)
        + COALESCE(SUM(CASE WHEN b.rank IS NULL THEN e.favorites ELSE e.favorites - b.favorites END), 0)
        + COALESCE(SUM(CASE WHEN b.rank IS NULL THEN e.shares ELSE e.shares - b.shares END), 0) AS interactions
      FROM endpoints e
      JOIN ops_episodes ep ON ep.account_id = e.account_id AND ep.id = e.episode_id
      LEFT JOIN ops_tasks t ON t.account_id = e.account_id AND t.episode_id = e.episode_id AND t.platform = e.platform
      LEFT JOIN baselines b ON e.account_id = b.account_id AND e.episode_id = b.episode_id AND e.platform = b.platform
        AND b.rank = 1
      WHERE e.rank = 1 AND (b.rank = 1 OR (
        julianday(t.published_at) > julianday(?)
        AND julianday(t.published_at) <= julianday(e.ts)))
    `;
    const args = accountId
      ? [accountId, accountId, endIso, cutoffIso, cutoffIso]
      : [endIso, cutoffIso, cutoffIso];
    return this.query(sql).get(...args) as { views: number; interactions: number };
  }

  latestEpisodeMetric(accountId: string, episodeId: string, platform: string): OpsMetricRow | null {
    const r = this.query(
      "SELECT * FROM ops_metrics WHERE account_id = ? AND episode_id = ? AND platform = ? AND typeof(views) IN ('integer', 'real') AND views >= 0 ORDER BY day DESC LIMIT 1",
    ).get(accountId, episodeId, platform) as Record<string, any> | null;
    return r ? this.mapMetricRow(r) : null;
  }

  prevMetricBefore(accountId: string, episodeId: string, platform: string, day: string): OpsMetricRow | null {
    const r = this.query(
      "SELECT * FROM ops_metrics WHERE account_id = ? AND episode_id = ? AND platform = ? AND day < ? AND typeof(views) IN ('integer', 'real') AND views >= 0 ORDER BY day DESC LIMIT 1",
    ).get(accountId, episodeId, platform, day) as Record<string, any> | null;
    return r ? this.mapMetricRow(r) : null;
  }

  listMetrics(accountId: string, episodeId?: string): OpsMetricRow[] {
    const rows = (episodeId
      ? this.query("SELECT * FROM ops_metrics WHERE account_id = ? AND episode_id = ? ORDER BY day ASC").all(accountId, episodeId)
      : this.query("SELECT * FROM ops_metrics WHERE account_id = ? ORDER BY day ASC").all(accountId)) as Array<Record<string, any>>;
    return rows.map((r) => this.mapMetricRow(r));
  }

  listSamples(accountId: string, episodeId?: string): OpsSampleRow[] {
    const rows = (episodeId
      ? this.query("SELECT * FROM ops_samples WHERE account_id = ? AND episode_id = ? ORDER BY ts ASC").all(accountId, episodeId)
      : this.query("SELECT * FROM ops_samples WHERE account_id = ? ORDER BY ts ASC").all(accountId)) as Array<Record<string, any>>;
    return rows.map((r) => ({
      accountId: String(r.account_id),
      ts: String(r.ts),
      episodeId: String(r.episode_id),
      platform: String(r.platform),
      views: r.views != null ? Number(r.views) : null,
      likes: r.likes != null ? Number(r.likes) : null,
      comments: r.comments != null ? Number(r.comments) : null,
      favorites: r.favorites != null ? Number(r.favorites) : null,
      shares: r.shares != null ? Number(r.shares) : null,
    }));
  }

  private mapMetricRow(r: Record<string, any>): OpsMetricRow {
    const extra = JSON.parse(r.extra);
    return {
      accountId: String(r.account_id),
      day: String(r.day),
      episodeId: String(r.episode_id),
      platform: String(r.platform),
      views: r.views != null ? Number(r.views) : null,
      likes: r.likes != null ? Number(r.likes) : null,
      comments: r.comments != null ? Number(r.comments) : null,
      favorites: r.favorites != null ? Number(r.favorites) : null,
      shares: r.shares != null ? Number(r.shares) : null,
      extra,
      collectedAt: String(r.collected_at ?? ""),
    };
  }

  /** Save today's live follower count + backfill historical trend days (matching `followers.mjs`). */
  saveFollowers(
    accountId: string,
    platform: string,
    data: {
      total: number;
      todayNet?: number;
      history?: Array<{ day: string; total?: number | null; net?: number | null; gain?: number | null; loss?: number | null }>;
    },
    day = bjDayOf(),
  ): number {
    if (platform === "bilibili") return 0;
    const nowIso = new Date().toISOString();
    const upsert = this.query(`
      INSERT INTO ops_followers (account_id, day, platform, total, gain, loss, source, collected_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(account_id, day, platform) DO UPDATE SET
        total = excluded.total,
        gain = COALESCE(excluded.gain, ops_followers.gain),
        loss = COALESCE(excluded.loss, ops_followers.loss),
        source = excluded.source,
        collected_at = excluded.collected_at
    `);
    const hasLive = this.query("SELECT source FROM ops_followers WHERE account_id = ? AND day = ? AND platform = ?");

    upsert.run(accountId, day, platform, data.total, null, null, "live", nowIso);

    const hist = [...(data.history ?? [])]
      .filter((h) => h.day && h.day < day)
      .sort((a, b) => (a.day < b.day ? 1 : -1));
    if (hist.length > 0 && hist[0]!.total == null) {
      let running = data.total - (data.todayNet ?? 0);
      for (const h of hist) {
        h.total = running;
        running -= h.net ?? 0;
      }
    }
    let backfilled = 0;
    for (const h of hist) {
      if (h.total == null) continue;
      const existing = hasLive.get(accountId, h.day, platform) as { source?: string } | null;
      if (existing?.source === "live") continue;
      const gain = h.gain ?? (typeof h.net === "number" && h.net > 0 ? h.net : null);
      upsert.run(accountId, h.day, platform, h.total, gain, h.loss ?? null, "backfill", nowIso);
      backfilled++;
    }
    return backfilled;
  }

  listFollowers(accountId: string, days = 45): OpsFollowerRow[] {
    const cutoff = bjDayOf(Date.now() - days * 86_400_000);
    const rows = this.query(
      "SELECT * FROM ops_followers WHERE account_id = ? AND day >= ? AND total IS NOT NULL ORDER BY day ASC",
    ).all(accountId, cutoff) as Array<Record<string, any>>;
    return rows.map((r) => ({
      accountId: String(r.account_id),
      day: String(r.day),
      platform: String(r.platform),
      total: r.total != null ? Number(r.total) : null,
      gain: r.gain != null ? Number(r.gain) : null,
      loss: r.loss != null ? Number(r.loss) : null,
      source: String(r.source ?? "live"),
      collectedAt: String(r.collected_at ?? ""),
    }));
  }

  // ---- Idempotent Legacy Instance Importer (`maitian-tech` / `maitian-catcher`) ----

  importLegacyInstance(instanceDir: string, overrideProfileId?: string): LegacyImportResultItem {
    const dir = resolve(instanceDir);
    const cfgPath = join(dir, "config.json");
    if (!existsSync(cfgPath)) {
      throw new Error(`未找到麦田配置文件：${cfgPath}`);
    }
    const rawCfg = JSON.parse(readFileSync(cfgPath, "utf8")) as Record<string, any>;
    const profileId = String(overrideProfileId || rawCfg.aliasmodeProfileId || "").trim();
    if (!profileId) {
      throw new Error(`${cfgPath} 未配置 aliasmodeProfileId，请指定绑定的环境 ID`);
    }
    const rootPath = String(rawCfg.rootPath || "").trim();
    if (!rootPath) throw new Error(`${cfgPath} 未配置 rootPath`);
    const accountName = String(rawCfg.name || dir.split(/[\\/]/).pop() || "麦田账号").trim();

    const identityPath = (p: string) => process.platform === "win32" ? resolve(p).toLowerCase() : resolve(p);
    const rootIdentity = identityPath(rootPath);
    const existing = this.listAccounts().find((a) => a.profileId === profileId && identityPath(a.rootPath) === rootIdentity);

    // Default imported accounts to clean domestic 3 platforms unless non-skipped data exists for others
    const hubPath = join(dir, "data", "hub.db");
    const activePlatforms = new Set<MaitianPlatformId>(DEFAULT_MAITIAN_PLATFORMS);
    let legacyDb: Database | null = null;
    try {
      if (existsSync(hubPath)) {
        legacyDb = new Database(hubPath, { readonly: true });
        const hasTasks = legacyDb.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tasks'").get();
        if (hasTasks) {
          const usedRows = legacyDb.query(
            "SELECT DISTINCT platform FROM tasks WHERE state NOT IN ('skipped', 'planned')",
          ).all() as Array<{ platform: string }>;
          for (const r of usedRows) {
            const p = String(r.platform || "").toLowerCase();
            if (p !== "bilibili" && VALID_PLATFORMS.has(p)) {
              activePlatforms.add(p as MaitianPlatformId);
            }
          }
        }
      }

      const platforms = [...activePlatforms];
      const manualFromCfg = Array.isArray(rawCfg.manual)
        ? rawCfg.manual.map(String).filter((p) => platforms.includes(p as MaitianPlatformId))
        : platforms.filter((p) => (DEFAULT_MANUAL_PLATFORMS as readonly string[]).includes(p));
      const keepAliveFromCfg = Array.isArray(rawCfg.keepAlive)
        ? [...new Set<string>(rawCfg.keepAlive.map(String))].filter((p) => platforms.includes(p as MaitianPlatformId))
        : platforms.filter((p) => (DEFAULT_KEEP_ALIVE_PLATFORMS as readonly string[]).includes(p));

      const source = legacyDb;
      return this.transaction(() => {
        if (typeof rawCfg.pluginDir === "string" && rawCfg.pluginDir.trim() && !this.getSetting("plugin_dir")) {
          if (isUsableMaitianPluginDir(rawCfg.pluginDir.trim())) {
            this.setSetting("plugin_dir", rawCfg.pluginDir.trim());
          }
        }

        const account = existing ?? this.upsertAccount({
          name: accountName,
          profileId,
          rootPath,
          platforms,
          batches: Array.isArray(rawCfg.batches) ? rawCfg.batches : undefined,
          manualPlatforms: manualFromCfg,
          keepAlivePlatforms: keepAliveFromCfg,
          keepAliveMinutes: Number(rawCfg.keepAliveMinutes) || 60,
          sampleHours: Number(rawCfg.sampleHours) || 6,
          feishuWebhook: typeof rawCfg.feishuWebhook === "string" ? rawCfg.feishuWebhook : "",
          xHandle: typeof rawCfg.xHandle === "string" ? rawCfg.xHandle : "",
          enabled: true,
        });
    
        const counts = { episodes: 0, tasks: 0, metrics: 0, samples: 0, followers: 0, logs: 0 };
        if (source) {
          const tables = new Set(
            (source.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((t) => t.name),
          );
          if (tables.has("episodes")) {
            const normalizeDir = (d: string) => resolve(d).replace(/[\\/]+$/, "").toLowerCase();
            const rows = source.query("SELECT * FROM episodes").all() as Array<Record<string, any>>;
            for (const r of rows) {
              const epId = String(r.id);
              const legacyDir = String(r.dir ?? "");
              const current = this.getEpisode(account.id, epId);
              if (current) {
                if (current.dir && legacyDir && normalizeDir(current.dir) !== normalizeDir(legacyDir)) {
                  throw new Error(`旧库导入冲突：期数「${epId}」当前指向 ${current.dir}，旧库指向 ${legacyDir}，已中止导入并回滚`);
                }
              } else {
                this.upsertEpisode(account.id, {
                  id: epId,
                  episode: r.episode != null ? Number(r.episode) : null,
                  name: String(r.name ?? r.id),
                  dir: legacyDir,
                  schedule: r.schedule ? String(r.schedule) : null,
                  createdAt: String(r.created_at),
                });
              }
              counts.episodes++;
            }
          }

          if (tables.has("snapshots")) {
            const rows = source.query("SELECT * FROM snapshots").all() as Array<Record<string, any>>;
            for (const r of rows) {
              this.query(`
                INSERT INTO ops_snapshots (account_id, episode_id, taken_at, project)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(account_id, episode_id) DO UPDATE SET taken_at = excluded.taken_at, project = excluded.project
                WHERE julianday(excluded.taken_at) > julianday(ops_snapshots.taken_at)
              `).run(account.id, String(r.episode_id), String(r.taken_at), String(r.project || "{}"));
            }
          }

          if (tables.has("tasks")) {
            const stateRank: Partial<Record<MaitianTaskState, number>> = {
              filled: 1,
              awaiting_user: 1,
              submission_unknown: 2,
              reviewing: 3,
              scheduled: 4,
              published: 5,
            };
            const rows = source.query("SELECT * FROM tasks").all() as Array<Record<string, any>>;
            for (const r of rows) {
              const p = String(r.platform ?? "").toLowerCase();
              if (p === "bilibili" || !VALID_PLATFORMS.has(p)) continue;
              // Skip overseas placeholder `skipped` rows when those platforms aren't enabled on this account
              if (r.state === "skipped" && !platforms.includes(p as MaitianPlatformId)) continue;
              const updatedMs = Date.parse(String(r.updated_at));
              if (!Number.isFinite(updatedMs)) throw new Error(`Invalid legacy task updated_at: ${r.episode_id}/${p}`);
              const incomingState = String(r.state) as MaitianTaskState;
              const incomingDetail = String(r.detail ?? "");
              const incomingUrl = r.url ? String(r.url).trim() : "";
              const current = this.getTask(account.id, String(r.episode_id), p);
              const incomingHasEvidence = hasPlatformSubmissionEvidence({
                state: incomingState,
                url: incomingUrl,
                publishedAt: null,
                detail: incomingDetail,
              });
              if (current) {
                const currentHasEvidence = hasPlatformSubmissionEvidence(current);
                const curRank = currentHasEvidence
                  ? Math.max(2, stateRank[current.state] ?? 2)
                  : (stateRank[current.state] ?? 0);
                const incRank = incomingHasEvidence
                  ? Math.max(2, stateRank[incomingState] ?? 2)
                  : (stateRank[incomingState] ?? 0);
                const isScanPlaceholder = current.state === "planned" && !currentHasEvidence && current.detail === "";
                if (!(isScanPlaceholder && incomingHasEvidence)) {
                  if (updatedMs <= Date.parse(current.updatedAt)) continue;
                  if (incRank < curRank) continue;
                  if (currentHasEvidence && incRank < 2) continue;
                }
              }
              const mergedUrl = incomingUrl || current?.url || "";
              const mergedDetail = current && UNCONFIRMED_CLICK_RE.test(current.detail)
                && incomingState === "submission_unknown"
                && !UNCONFIRMED_CLICK_RE.test(incomingDetail)
                ? current.detail
                : incomingDetail;
              this.setTask(account.id, String(r.episode_id), p, incomingState, mergedDetail, {
                url: mergedUrl,
                tabId: r.tab_id != null ? Number(r.tab_id) : null,
                updatedAt: String(r.updated_at),
              });
              counts.tasks++;
            }
          }

          if (tables.has("metrics")) {
            const rows = source.query("SELECT * FROM metrics").all() as Array<Record<string, any>>;
            for (const r of rows) {
              const p = String(r.platform ?? "").toLowerCase();
              if (p === "bilibili" || !VALID_PLATFORMS.has(p)) continue;
              if (r.views == null || !Number.isFinite(r.views) || r.views < 0 || !Number.isFinite(Date.parse(r.collected_at))) {
                this.log(account.id, String(r.episode_id), p, "import-warning", "忽略旧库无有效播放数或采集时间的 metrics 记录");
                continue;
              }
              this.query(`
                INSERT INTO ops_metrics (account_id, day, episode_id, platform, views, likes, comments, favorites, shares, extra, collected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id, day, episode_id, platform) DO UPDATE SET views = excluded.views,
                  likes = COALESCE(excluded.likes, ops_metrics.likes), comments = COALESCE(excluded.comments, ops_metrics.comments),
                  favorites = COALESCE(excluded.favorites, ops_metrics.favorites), shares = COALESCE(excluded.shares, ops_metrics.shares),
                  extra = excluded.extra, collected_at = excluded.collected_at
                WHERE julianday(excluded.collected_at) > julianday(ops_metrics.collected_at)
              `).run(
                account.id,
                String(r.day),
                String(r.episode_id),
                p,
                r.views ?? null,
                r.likes ?? null,
                r.comments ?? null,
                r.favorites ?? null,
                r.shares ?? null,
                String(r.extra || "{}"),
                String(r.collected_at),
              );
              counts.metrics++;
            }
          }

          if (tables.has("samples")) {
            const rows = source.query("SELECT * FROM samples").all() as Array<Record<string, any>>;
            for (const r of rows) {
              const p = String(r.platform ?? "").toLowerCase();
              if (p === "bilibili" || !VALID_PLATFORMS.has(p)) continue;
              if (r.views == null || !Number.isFinite(r.views) || r.views < 0 || !Number.isFinite(Date.parse(r.ts))) {
                this.log(account.id, String(r.episode_id), p, "import-warning", "忽略旧库无有效播放数或采集时间的 samples 记录");
                continue;
              }
              this.query(`
                INSERT INTO ops_samples (account_id, ts, episode_id, platform, views, likes, comments, favorites, shares)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id, ts, episode_id, platform) DO NOTHING
              `).run(
                account.id,
                String(r.ts),
                String(r.episode_id),
                p,
                r.views ?? null,
                r.likes ?? null,
                r.comments ?? null,
                r.favorites ?? null,
                r.shares ?? null,
              );
              counts.samples++;
            }
          }

          if (tables.has("followers")) {
            const rows = source.query("SELECT * FROM followers").all() as Array<Record<string, any>>;
            for (const r of rows) {
              const p = String(r.platform ?? "").toLowerCase();
              if (p === "bilibili" || !VALID_PLATFORMS.has(p)) continue;
              this.query(`
                INSERT INTO ops_followers (account_id, day, platform, total, gain, loss, source, collected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id, day, platform) DO UPDATE SET total = excluded.total, gain = excluded.gain, loss = excluded.loss, source = excluded.source, collected_at = excluded.collected_at
                WHERE julianday(excluded.collected_at) > julianday(ops_followers.collected_at) AND NOT (ops_followers.source = 'live' AND excluded.source != 'live')
              `).run(
                account.id,
                String(r.day),
                p,
                r.total ?? null,
                r.gain ?? null,
                r.loss ?? null,
                String(r.source || "live"),
                String(r.collected_at),
              );
              counts.followers++;
            }
          }

          if (tables.has("meta")) {
            const rows = source.query("SELECT * FROM meta").all() as Array<{ key: string; value: string }>;
            const metaMap = new Map(rows.map((r) => [String(r.key), String(r.value)]));
            for (const [k, v] of metaMap) {
              this.query("INSERT INTO ops_meta (account_id, key, value) VALUES (?, ?, ?) ON CONFLICT(account_id, key) DO NOTHING").run(account.id, k, v);
              const loginMatch = k.match(/^login:([a-z0-9_]+)$/);
              if (loginMatch) {
                const p = loginMatch[1]!;
                if (p !== "bilibili" && VALID_PLATFORMS.has(p)) {
                  const since = Number(metaMap.get(`loginSince:${p}`) || 0);
                  const checked = Number(metaMap.get(`keep:${p}`) || since);
                  const status: LoginHealthStatus = v === "ok" ? "ok" : v === "out" ? "expired" : "unknown";
                  const importedHealth = this.query(`
                    INSERT INTO ops_platform_health (account_id, platform, login_status, login_checked_at, login_since, last_error)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(account_id, platform) DO UPDATE SET login_status = excluded.login_status,
                      login_checked_at = excluded.login_checked_at, login_since = excluded.login_since, last_error = excluded.last_error
                    WHERE excluded.login_checked_at > ops_platform_health.login_checked_at
                  `).run(account.id, p, status, checked, status === "ok" ? (since || checked) : 0, status === "expired" ? "历史记录显示登录已过期" : "");
                  if (importedHealth.changes > 0 && (status === "ok" || status === "expired")) {
                    this.setMeta(account.id, `loginConfirmed:${p}`, status);
                  }
                }
              }
            }
          }

          if (tables.has("logs")) {
            const existingKeys = new Set(
              (this.query("SELECT ts, episode_id, platform, action FROM ops_logs WHERE account_id = ?").all(account.id) as Array<Record<string, string>>)
                .map((l) => `${l.ts}|${l.episode_id}|${l.platform}|${l.action}`),
            );
            const rows = source.query("SELECT * FROM logs ORDER BY id ASC").all() as Array<Record<string, any>>;
            const ins = this.query(
              "INSERT INTO ops_logs (account_id, ts, episode_id, platform, action, result) VALUES (?, ?, ?, ?, ?, ?)",
            );
            for (const r of rows) {
              const p = String(r.platform ?? "").toLowerCase();
              if (p.includes("bilibili")) continue;
              const ts = String(r.ts ?? "");
              const eid = String(r.episode_id ?? "");
              const act = String(r.action ?? "");
              const sig = `${ts}|${eid}|${p}|${act}`;
              if (existingKeys.has(sig)) continue;
              existingKeys.add(sig);
              ins.run(account.id, ts, eid, p, act, String(r.result ?? "").slice(0, 2000));
              counts.logs++;
            }
          }
        }

        return {
          dir,
          accountId: account.id,
          accountName: account.name,
          profileId: account.profileId,
          ...counts,
        };
      });
    } finally {
      if (legacyDb) legacyDb.close();
    }
  }
}
