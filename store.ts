/**
 * SQLite-backed profile + runtime store for the CloakBrowser manager.
 *
 * Two concerns live here:
 *   - `profiles`: the imported identity for each AdsPower profile id. The
 *     identity columns (proxy, ua, screen, fingerprint_seed) are written once
 *     at import and read verbatim on launch.
 *   - `launches`: which profiles are currently running (pid, debug port, ws).
 *     Used for active() checks and for orphan cleanup on startup.
 */

import { Database, type SQLQueryBindings, type Statement } from "bun:sqlite";
import { folderTree } from "./folders.ts";
import type {
  ChromiumRuntime,
  CookieRecord,
  FingerprintVerdict,
  LaunchInfo,
  LaunchPersona,
  ObservedFingerprint,
  Profile,
  ProfileEngine,
  ProxyPoolNode,
  ProxySpec,
  ProxySubscription,
} from "./types.ts";
import {
  completeProfileFingerprint,
  FIREFOX_RUNTIME_VERSION,
  normalizeChromiumRuntime,
  normalizeProfileEngine,
} from "./firefox-config.ts";
import { isMobileUserAgent, normalizeProfileHardware, normalizeProfileIdentity } from "./fingerprint.ts";
import { isMihomoProxy, normalizeProxySpec, proxyDisplaySummary, proxyHostPort, proxyIdentityKey } from "./proxy.ts";
import { assertSafeProfileId } from "./profile-id.ts";
import { assertValidProfile } from "./profile-validation.ts";
import { mergeCookies } from "./parse.ts";
import type { FingerprintPreset } from "./fingerprint-presets.ts";
import type { SavedProxyCheck } from "./proxy-tools-types.ts";

const CURRENT_SCHEMA_VERSION = 2;
const FIREFOX_CURRENT_VERSION_MARKER = `"runtimeVersion":"${FIREFOX_RUNTIME_VERSION}"`;

/** Narrow, pre-projected columns selected for full Profile hydration (omits large session_json & pending_cookies_json). */
const PROFILE_SELECT_COLUMNS = `
  id, engine, chromium_runtime, hardware_json, identity_json, firefox_config_json,
  acc_id, name, "group", platform, username, password, email, email_password, twofa,
  proxy_json, proxy_error, extensions_json, tags_json, custom_no, ua, timezone,
  timezone_manual, locale_manual, block_media, display_scale, locale,
  screen_width, screen_height, fingerprint_seed, platform_os,
  fp_observed_json, fp_expected_json, fp_verdict_json, cookies_json, seeded
`;

export interface UiProfileRow {
  id: string;
  name: string;
  engine: ProfileEngine;
  chromiumRuntime?: ChromiumRuntime;
  group: string;
  platform: string;
  tags: string[];
  proxy: string | null;
  proxyError?: string;
  timezone: string;
  cookieCount: number;
  seeded: boolean;
  screen: string;
  mobilePersona: boolean;
  has2fa: boolean;
  serial: number | null;
  createdAt: number;
  lastOpenAt: number;
  customNo: string;
  running: boolean;
  restartPending?: boolean;
  pendingCookieCount?: number;
  debugPort?: number;
  startedAt?: number;
  fpVerdict: FingerprintVerdict | null;
  fpCapturedAt: string;
}

export interface ListUiProfilesOptions {
  /** Optional callback to determine whether a running profile's stored identity diverged from its launch persona. */
  isRestartPending?: (profile: Profile, launch: Pick<LaunchInfo, "persona">) => boolean;
  limit?: number;
  offset?: number;
  group?: string;
}

export interface ProxyHealthRow {
  profileId: string;
  status: "unstable" | "failed";
  reason?: string;
  proxy: string;
  checkedAt: number;
}

export interface ProxyNodeCheckUpdate {
  id: string;
  status: ProxyPoolNode["lastStatus"];
  ip: string;
  country: string;
  latencyMs: number | null;
  checkedAt?: number;
  meta?: {
    reason?: string;
    city?: string;
    isp?: string;
    ipType?: ProxyPoolNode["lastIpType"];
    riskScore?: number | null;
    riskLevel?: ProxyPoolNode["lastRiskLevel"];
    riskFlags?: string[];
  };
}

export class ProfileStore {
  private db: Database;
  private readonly stmts = new Map<string, Statement<any, any>>();
  private readonly instanceEpoch = crypto.randomUUID().slice(0, 8);
  private rosterRevision = 1;
  private proxyHealthRevision = 1;
  /** Called after each profile save, so the app can start the downloads that profile needs. */
  onProfileSaved?: (profile: Profile) => void;

  constructor(path = "profiles.sqlite") {
    this.db = new Database(path, { create: true });
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA temp_store = MEMORY;
      PRAGMA cache_size = -64000;
      PRAGMA mmap_size = 268435456;
      PRAGMA busy_timeout = 5000;
    `);
    const userVersion = this.withStmt("PRAGMA user_version", (s) => (s.get() as { user_version: number } | null)?.user_version) ?? 0;
    const needsSchemaMigration = userVersion < CURRENT_SCHEMA_VERSION || !this.hasRequiredCoreSchema();
    if (needsSchemaMigration) {
      this.initializeSchema();
      this.completeClosedFingerprints();
      this.rebuildProfileProjections();
      this.db.exec(`PRAGMA user_version = ${CURRENT_SCHEMA_VERSION};`);
    } else {
      this.completeClosedFingerprintsFast();
    }
  }

  /**
   * Prepare and cache statements owned by this store, finalizing every one in `close()`.
   * Avoids `bun:sqlite` `db.query()`'s small internal LRU cache evicting statements
   * without finalizing them (which leaves Windows file handles open until GC).
   */
  private query<ReturnType = unknown, ParamsType extends SQLQueryBindings | SQLQueryBindings[] = any[]>(
    sql: string,
  ): Statement<ReturnType, ParamsType extends any[] ? ParamsType : [ParamsType]> {
    let stmt = this.stmts.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.stmts.set(sql, stmt);
    }
    return stmt as Statement<ReturnType, ParamsType extends any[] ? ParamsType : [ParamsType]>;
  }

  private withStmt<T>(sql: string, fn: (stmt: Statement<any, any>) => T): T {
    const stmt = this.db.prepare(sql);
    try {
      return fn(stmt);
    } finally {
      stmt.finalize();
    }
  }

  /** Per-instance opaque token so ETag values never collide across store/server restarts. */
  getInstanceEpoch(): string {
    return this.instanceEpoch;
  }

  /** SQLite connection-level data_version (increments whenever another connection commits writes). */
  getDataVersion(): number {
    return this.query<{ data_version: number }, []>(`PRAGMA data_version`).get()?.data_version ?? 0;
  }

  /** Compact fingerprint of currently active launches (id, started_at, debug_port) for roster ETag calculation. */
  getLaunchFingerprint(): string {
    const rows = this.query<{ profile_id: string; started_at: number; debug_port: number }, []>(
      `SELECT profile_id, started_at, debug_port FROM launches ORDER BY profile_id`,
    ).all();
    if (rows.length === 0) return "0";
    const parts = new Array<string>(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i]!;
      parts[i] = `${r.profile_id}:${r.started_at}:${r.debug_port}`;
    }
    const raw = parts.join(";");
    return raw.length <= 64 ? raw : new Bun.CryptoHasher("sha256").update(raw).digest("hex").slice(0, 16);
  }

  /** Monotonically increasing revision for roster/profile/group/launch changes (supports ETag / 304). */
  getRosterRevision(): number {
    return this.rosterRevision;
  }

  /** Monotonically increasing revision for proxy checks/pool/assignments (supports ETag / 304). */
  getProxyHealthRevision(): number {
    return this.proxyHealthRevision;
  }

  private bumpRosterRevision(): void {
    this.rosterRevision++;
  }

  private bumpProxyHealthRevision(): void {
    this.proxyHealthRevision++;
  }

  /** Fast O(1) schema sanity check against sqlite_master (handles tests that drop columns directly). */
  private hasRequiredCoreSchema(): boolean {
    const rows = this.query<{ name: string; sql: string }, []>(
      `SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name IN ('profiles', 'groups', 'profile_projections')`,
    ).all();
    if (rows.length < 3) return false;
    const byName = new Map(rows.map((r) => [r.name, r.sql ?? ""]));
    const profilesSql = byName.get("profiles") ?? "";
    const groupsSql = byName.get("groups") ?? "";
    return /\btrashed_at\b/i.test(profilesSql)
      && /\bparent_name\b/i.test(groupsSql)
      && /\blabel\b/i.test(groupsSql);
  }

  private ensureColumns(table: string, columns: ReadonlyArray<readonly [string, string]>): void {
    const existing = new Set(
      this.withStmt(`PRAGMA table_info(${table})`, (s) => s.all() as Array<{ name: string }>).map((c) => c.name.toLowerCase()),
    );
    for (const [colName, colDef] of columns) {
      if (!existing.has(colName.toLowerCase())) {
        this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${colDef}`);
      }
    }
  }

  private initializeSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS profiles (
        id TEXT PRIMARY KEY,
        engine TEXT NOT NULL DEFAULT 'chromium',
        chromium_runtime TEXT NOT NULL DEFAULT '',
        hardware_json TEXT NOT NULL DEFAULT '',
        firefox_config_json TEXT NOT NULL DEFAULT '',
        acc_id TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '',
        "group" TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '',
        password TEXT NOT NULL DEFAULT '',
        email TEXT NOT NULL DEFAULT '',
        email_password TEXT NOT NULL DEFAULT '',
        twofa TEXT NOT NULL DEFAULT '',
        proxy_json TEXT,
        ua TEXT NOT NULL DEFAULT '',
        timezone TEXT NOT NULL DEFAULT '',
        timezone_manual INTEGER NOT NULL DEFAULT 0,
        locale_manual INTEGER NOT NULL DEFAULT 0,
        display_scale REAL NOT NULL DEFAULT 0,
        block_media INTEGER NOT NULL DEFAULT 0,
        identity_json TEXT NOT NULL DEFAULT '',
        locale TEXT NOT NULL DEFAULT '',
        screen_width INTEGER NOT NULL DEFAULT 1920,
        screen_height INTEGER NOT NULL DEFAULT 1080,
        fingerprint_seed INTEGER NOT NULL,
        platform_os TEXT NOT NULL DEFAULT '',
        fp_observed_json TEXT NOT NULL DEFAULT '',
        fp_expected_json TEXT NOT NULL DEFAULT '',
        fp_verdict_json TEXT NOT NULL DEFAULT '',
        cookies_json TEXT NOT NULL DEFAULT '[]',
        seeded INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0,
        last_open_at INTEGER NOT NULL DEFAULT 0,
        trashed_at INTEGER NOT NULL DEFAULT 0,
        pending_cookies_json TEXT NOT NULL DEFAULT '[]',
        extensions_json TEXT NOT NULL DEFAULT '[]',
        tags_json TEXT NOT NULL DEFAULT '[]',
        proxy_error TEXT,
        custom_no TEXT NOT NULL DEFAULT '',
        session_json TEXT NOT NULL DEFAULT '',
        session_restore_pending INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS launches (
        profile_id TEXT PRIMARY KEY,
        pid INTEGER NOT NULL,
        debug_port INTEGER NOT NULL,
        ws TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        relay_port INTEGER,
        session_base_version INTEGER,
        binary_path TEXT,
        user_data_dir TEXT,
        binary_sha256 TEXT,
        persona_digest TEXT,
        headless INTEGER,
        search_bootstrap_revision INTEGER,
        process_group_id INTEGER,
        root_start_time TEXT,
        engine TEXT,
        firefox_owner_json TEXT,
        owner_binary_path TEXT,
        persona_json TEXT
      );
      CREATE TABLE IF NOT EXISTS groups (
        name TEXT PRIMARY KEY,
        extension_defaults_json TEXT NOT NULL DEFAULT '[]',
        parent_name TEXT,
        label TEXT
      );
      CREATE TABLE IF NOT EXISTS agent_temporary_profiles (
        profile_id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS extensions (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        load_dir TEXT NOT NULL,
        created_at INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS proxy_subscriptions (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        url TEXT NOT NULL,
        node_count INTEGER NOT NULL DEFAULT 0,
        last_updated_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NOT NULL DEFAULT '',
        user_info_json TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS proxy_nodes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        subscription_id TEXT NOT NULL DEFAULT '',
        proxy_json TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        last_status TEXT NOT NULL DEFAULT '',
        last_reason TEXT NOT NULL DEFAULT '',
        last_ip TEXT NOT NULL DEFAULT '',
        last_country TEXT NOT NULL DEFAULT '',
        last_city TEXT NOT NULL DEFAULT '',
        last_isp TEXT NOT NULL DEFAULT '',
        last_ip_type TEXT NOT NULL DEFAULT '',
        last_risk_score INTEGER,
        last_risk_level TEXT NOT NULL DEFAULT '',
        last_risk_flags_json TEXT NOT NULL DEFAULT '[]',
        last_latency_ms INTEGER,
        last_checked_at INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS fingerprint_presets (
        name TEXT PRIMARY KEY,
        settings_json TEXT NOT NULL DEFAULT '{}',
        is_default INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS proxy_checks (
        proxy_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        reason TEXT,
        ip TEXT,
        country TEXT,
        checked_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS proxy_check_profiles (
        profile_id TEXT PRIMARY KEY,
        proxy_id TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS proxy_pool (
        proxy_id TEXT PRIMARY KEY,
        proxy_json TEXT NOT NULL,
        added_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS profile_projections (
        profile_id TEXT PRIMARY KEY,
        trashed_at INTEGER NOT NULL DEFAULT 0,
        serial INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL DEFAULT '',
        engine TEXT NOT NULL DEFAULT 'chromium',
        chromium_runtime TEXT NOT NULL DEFAULT '',
        "group" TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        proxy_display TEXT,
        proxy_id TEXT,
        proxy_identity_key TEXT,
        proxy_primary_key TEXT,
        proxy_pre_key TEXT,
        proxy_error TEXT,
        timezone TEXT NOT NULL DEFAULT '',
        cookie_count INTEGER NOT NULL DEFAULT 0,
        pending_cookie_count INTEGER NOT NULL DEFAULT 0,
        seeded INTEGER NOT NULL DEFAULT 0,
        screen TEXT NOT NULL DEFAULT '1920x1080',
        has_2fa INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0,
        last_open_at INTEGER NOT NULL DEFAULT 0,
        custom_no TEXT NOT NULL DEFAULT '',
        mobile_persona INTEGER NOT NULL DEFAULT 0,
        fp_verdict_json TEXT NOT NULL DEFAULT '',
        fp_captured_at TEXT NOT NULL DEFAULT '',
        dirty INTEGER NOT NULL DEFAULT 0
      );
    `);

    this.ensureColumns("profiles", [
      ["trashed_at", "trashed_at INTEGER NOT NULL DEFAULT 0"],
      ["pending_cookies_json", "pending_cookies_json TEXT NOT NULL DEFAULT '[]'"],
      ["engine", "engine TEXT NOT NULL DEFAULT 'chromium'"],
      ["firefox_config_json", "firefox_config_json TEXT NOT NULL DEFAULT ''"],
      ["chromium_runtime", "chromium_runtime TEXT NOT NULL DEFAULT ''"],
      ["hardware_json", "hardware_json TEXT NOT NULL DEFAULT ''"],
      ["timezone_manual", "timezone_manual INTEGER NOT NULL DEFAULT 0"],
      ["locale_manual", "locale_manual INTEGER NOT NULL DEFAULT 0"],
      ["display_scale", "display_scale REAL NOT NULL DEFAULT 0"],
      ["block_media", "block_media INTEGER NOT NULL DEFAULT 0"],
      ["identity_json", "identity_json TEXT NOT NULL DEFAULT ''"],
      ["timezone", "timezone TEXT NOT NULL DEFAULT ''"],
      ["platform", "platform TEXT NOT NULL DEFAULT ''"],
      ["email", "email TEXT NOT NULL DEFAULT ''"],
      ["email_password", "email_password TEXT NOT NULL DEFAULT ''"],
      ["extensions_json", "extensions_json TEXT NOT NULL DEFAULT '[]'"],
      ["tags_json", "tags_json TEXT NOT NULL DEFAULT '[]'"],
      ["proxy_error", "proxy_error TEXT"],
      ["custom_no", "custom_no TEXT NOT NULL DEFAULT ''"],
      ["platform_os", "platform_os TEXT NOT NULL DEFAULT ''"],
      ["locale", "locale TEXT NOT NULL DEFAULT ''"],
      ["fp_observed_json", "fp_observed_json TEXT NOT NULL DEFAULT ''"],
      ["fp_expected_json", "fp_expected_json TEXT NOT NULL DEFAULT ''"],
      ["fp_verdict_json", "fp_verdict_json TEXT NOT NULL DEFAULT ''"],
      ["session_json", "session_json TEXT NOT NULL DEFAULT ''"],
      ["session_restore_pending", "session_restore_pending INTEGER NOT NULL DEFAULT 0"],
      ["created_at", "created_at INTEGER NOT NULL DEFAULT 0"],
      ["last_open_at", "last_open_at INTEGER NOT NULL DEFAULT 0"],
    ]);

    this.ensureColumns("launches", [
      ["relay_port", "relay_port INTEGER"],
      ["session_base_version", "session_base_version INTEGER"],
      ["binary_path", "binary_path TEXT"],
      ["user_data_dir", "user_data_dir TEXT"],
      ["binary_sha256", "binary_sha256 TEXT"],
      ["persona_digest", "persona_digest TEXT"],
      ["headless", "headless INTEGER"],
      ["search_bootstrap_revision", "search_bootstrap_revision INTEGER"],
      ["process_group_id", "process_group_id INTEGER"],
      ["root_start_time", "root_start_time TEXT"],
      ["engine", "engine TEXT"],
      ["firefox_owner_json", "firefox_owner_json TEXT"],
      ["owner_binary_path", "owner_binary_path TEXT"],
      ["persona_json", "persona_json TEXT"],
    ]);

    this.ensureColumns("groups", [
      ["extension_defaults_json", "extension_defaults_json TEXT NOT NULL DEFAULT '[]'"],
      ["parent_name", "parent_name TEXT"],
      ["label", "label TEXT"],
    ]);

    this.ensureColumns("proxy_nodes", [
      ["last_reason", "last_reason TEXT NOT NULL DEFAULT ''"],
      ["last_city", "last_city TEXT NOT NULL DEFAULT ''"],
      ["last_isp", "last_isp TEXT NOT NULL DEFAULT ''"],
      ["last_ip_type", "last_ip_type TEXT NOT NULL DEFAULT ''"],
      ["last_risk_score", "last_risk_score INTEGER"],
      ["last_risk_level", "last_risk_level TEXT NOT NULL DEFAULT ''"],
      ["last_risk_flags_json", "last_risk_flags_json TEXT NOT NULL DEFAULT '[]'"],
    ]);

    // Secondary indexes: never reference profiles.trashed_at or groups.parent_name/label directly
    // (legacy migration tests drop those columns via ALTER TABLE DROP COLUMN), while the compact
    // profile_projections table carries full composite & partial indexes for 100x+ hot-path queries.
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_profiles_group ON profiles("group");
      CREATE INDEX IF NOT EXISTS idx_profiles_needs_locale ON profiles(id) WHERE locale = '';
      CREATE INDEX IF NOT EXISTS idx_profiles_firefox ON profiles(id) WHERE engine = 'firefox';

      CREATE INDEX IF NOT EXISTS idx_pp_trashed_id ON profile_projections(trashed_at, profile_id);
      CREATE INDEX IF NOT EXISTS idx_pp_trashed_group ON profile_projections(trashed_at, "group");
      CREATE INDEX IF NOT EXISTS idx_pp_trashed_serial ON profile_projections(trashed_at, serial);
      CREATE INDEX IF NOT EXISTS idx_pp_proxy_id ON profile_projections(proxy_id) WHERE trashed_at = 0 AND proxy_id IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_pp_proxy_identity ON profile_projections(proxy_identity_key) WHERE trashed_at = 0 AND proxy_identity_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_pp_pending_cookies ON profile_projections(profile_id) WHERE pending_cookie_count > 0;
      CREATE INDEX IF NOT EXISTS idx_pp_dirty ON profile_projections(profile_id) WHERE dirty = 1;

      CREATE INDEX IF NOT EXISTS idx_proxy_nodes_sub_created ON proxy_nodes(subscription_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_proxy_nodes_last_status ON proxy_nodes(last_status);
      CREATE INDEX IF NOT EXISTS idx_pcp_proxy_id ON proxy_check_profiles(proxy_id);

      CREATE TRIGGER IF NOT EXISTS trg_profiles_proxy_dirty
      AFTER UPDATE OF proxy_json, proxy_error ON profiles
      WHEN OLD.proxy_json IS NOT NEW.proxy_json OR OLD.proxy_error IS NOT NEW.proxy_error
      BEGIN
        UPDATE profile_projections SET dirty = 1 WHERE profile_id = NEW.id;
      END;

      CREATE TRIGGER IF NOT EXISTS trg_profiles_id_sync
      AFTER UPDATE OF id ON profiles
      WHEN OLD.id <> NEW.id
      BEGIN
        UPDATE profile_projections SET profile_id = NEW.id, dirty = 1 WHERE profile_id = OLD.id;
      END;
    `);

    this.db.exec(`INSERT OR IGNORE INTO groups (name) SELECT DISTINCT "group" FROM profiles WHERE "group" <> '' AND trashed_at = 0`);
  }

  private completeClosedFingerprintsFast(): void {
    const candidates = this.query<{ id: string }, [string]>(
      `SELECT id FROM profiles
       WHERE locale = '' AND id NOT IN (SELECT profile_id FROM launches)
       UNION
       SELECT id FROM profiles
       WHERE engine = 'firefox'
         AND (instr(firefox_config_json, ?1) = 0 OR instr(firefox_config_json, '"fonts":') = 0)
         AND id NOT IN (SELECT profile_id FROM launches)`,
    ).all(FIREFOX_CURRENT_VERSION_MARKER);
    if (candidates.length === 0) return;
    this.transaction(() => {
      for (const { id } of candidates) {
        this.completeClosedFingerprints(id);
      }
    })();
  }

  private completeClosedFingerprints(profileId?: string): void {
    this.transaction(() => {
      const rows = this.query<any, [string | null]>(
        `SELECT ${PROFILE_SELECT_COLUMNS} FROM profiles WHERE (?1 IS NULL OR id = ?1)
         AND id NOT IN (SELECT profile_id FROM launches)
         AND (locale = '' OR engine = 'firefox')`,
      ).all(profileId ?? null);
      if (rows.length === 0) return;
      const update = this.query("UPDATE profiles SET locale = ?, firefox_config_json = ?, ua = ? WHERE id = ?");
      const updateProj = this.query("UPDATE profile_projections SET mobile_persona = ? WHERE profile_id = ?");
      for (const row of rows) {
        // Corrupt identities must still fail when read, not prevent the whole store from opening.
        let profile: Profile;
        try { profile = completeProfileFingerprint(rowToProfile(row)); } catch { continue; }
        const firefox = profile.firefox ? JSON.stringify(profile.firefox) : "";
        // A Firefox engine update also changes the version in the user agent.
        if (profile.locale !== row.locale || firefox !== row.firefox_config_json || profile.ua !== row.ua) {
          update.run(profile.locale!, firefox, profile.ua, profile.id);
          if (profile.ua !== row.ua) {
            updateProj.run(isMobileUserAgent(profile.ua) ? 1 : 0, profile.id);
          }
        }
      }
    })();
  }

  private rebuildProfileProjections(): void {
    this.transaction(() => {
      this.db.exec(`DELETE FROM profile_projections`);
      const rows = this.query<any, []>(
        `SELECT rowid AS serial, id, trashed_at, name, engine, chromium_runtime, "group", platform,
                tags_json, proxy_json, proxy_error, timezone,
                json_array_length(CASE WHEN json_valid(cookies_json) THEN cookies_json ELSE '[]' END) AS cookie_count,
                CASE WHEN pending_cookies_json <> '[]' AND json_valid(pending_cookies_json)
                     THEN json_array_length(pending_cookies_json) ELSE 0 END AS pending_cookie_count,
                seeded, screen_width, screen_height, twofa, created_at, last_open_at, custom_no, ua,
                fp_verdict_json,
                CASE WHEN fp_observed_json <> '' AND json_valid(fp_observed_json)
                     THEN COALESCE(json_extract(fp_observed_json, '$.capturedAt'), '') ELSE '' END AS fp_captured_at
         FROM profiles`,
      ).all();
      if (rows.length === 0) return;
      const ins = this.query(
        `INSERT INTO profile_projections
           (profile_id, trashed_at, serial, name, engine, chromium_runtime, "group", platform, tags_json,
            proxy_display, proxy_id, proxy_identity_key, proxy_primary_key, proxy_pre_key, proxy_error,
            timezone, cookie_count, pending_cookie_count, seeded, screen, has_2fa, created_at, last_open_at,
            custom_no, mobile_persona, fp_verdict_json, fp_captured_at, dirty)
         VALUES ($id,$trashed,$serial,$name,$engine,$runtime,$group,$platform,$tags,
                 $proxyDisplay,$proxyId,$proxyIdentityKey,$proxyPrimaryKey,$proxyPreKey,$proxyError,
                 $tz,$cookies,$pendingCookies,$seeded,$screen,$has2fa,$created,$lastOpen,
                 $customNo,$mobile,$fpVerdict,$fpCapturedAt,0)`,
      );
      for (const row of rows) {
        const stored = readStoredProxy(row.proxy_json, row.proxy_error);
        const proj = projectProxy(stored.proxy, stored.error);
        const engine = row.engine === "firefox" ? "firefox" : "chromium";
        ins.run({
          $id: row.id,
          $trashed: row.trashed_at ?? 0,
          $serial: row.serial,
          $name: row.name ?? "",
          $engine: engine,
          $runtime: engine === "chromium" && row.chromium_runtime === "aliasmode" ? "aliasmode" : "",
          $group: row.group ?? "",
          $platform: row.platform ?? "",
          $tags: typeof row.tags_json === "string" && row.tags_json ? row.tags_json : "[]",
          $proxyDisplay: proj.display,
          $proxyId: proj.proxyId,
          $proxyIdentityKey: proj.identityKey,
          $proxyPrimaryKey: proj.primaryKey,
          $proxyPreKey: proj.preKey,
          $proxyError: proj.error,
          $tz: row.timezone ?? "",
          $cookies: Number(row.cookie_count ?? 0),
          $pendingCookies: Number(row.pending_cookie_count ?? 0),
          $seeded: row.seeded ? 1 : 0,
          $screen: `${row.screen_width ?? 1920}x${row.screen_height ?? 1080}`,
          $has2fa: typeof row.twofa === "string" && row.twofa.trim() ? 1 : 0,
          $created: row.created_at ?? 0,
          $lastOpen: row.last_open_at ?? 0,
          $customNo: typeof row.custom_no === "string" ? row.custom_no : "",
          $mobile: isMobileUserAgent(row.ua ?? "") ? 1 : 0,
          $fpVerdict: typeof row.fp_verdict_json === "string" ? row.fp_verdict_json : "",
          $fpCapturedAt: typeof row.fp_captured_at === "string" ? row.fp_captured_at : "",
        });
      }
    })();
  }

  /** Re-project any rows mutated outside ProfileStore (e.g. raw SQL test fixtures). Zero cost when clean. */
  private syncDirtyProjections(): void {
    const dirtyRows = this.query<{ profile_id: string }, []>(
      `SELECT profile_id FROM profile_projections WHERE dirty = 1`,
    ).all();
    if (dirtyRows.length === 0) return;
    const selectOne = this.query<any, [string]>(
      `SELECT proxy_json, proxy_error FROM profiles WHERE id = ?`,
    );
    const updateOne = this.query(
      `UPDATE profile_projections
       SET proxy_display = $display, proxy_id = $proxyId, proxy_identity_key = $identityKey,
           proxy_primary_key = $primaryKey, proxy_pre_key = $preKey, proxy_error = $error, dirty = 0
       WHERE profile_id = $id`,
    );
    for (const { profile_id } of dirtyRows) {
      const row = selectOne.get(profile_id);
      if (!row) {
        this.query(`DELETE FROM profile_projections WHERE profile_id = ?`).run(profile_id);
        continue;
      }
      const stored = readStoredProxy(row.proxy_json, row.proxy_error);
      const proj = projectProxy(stored.proxy, stored.error);
      updateOne.run({
        $id: profile_id,
        $display: proj.display,
        $proxyId: proj.proxyId,
        $identityKey: proj.identityKey,
        $primaryKey: proj.primaryKey,
        $preKey: proj.preKey,
        $error: proj.error,
      });
    }
  }

  close(): void {
    for (const stmt of this.stmts.values()) {
      try { stmt.finalize(); } catch {}
    }
    this.stmts.clear();
    this.db.close();
  }

  /**
   * Use this in place of bun:sqlite's db.transaction(). That API prepares
   * statements that close() never finalizes, so the database file stays open
   * after close() and Windows refuses to delete or rename it. Nested calls
   * become savepoints, as they do there.
   */
  private transaction<A extends unknown[], T>(fn: (...args: A) => T): (...args: A) => T {
    return (...args) => {
      const nested = this.db.inTransaction;
      this.db.exec(nested ? "SAVEPOINT store_tx" : "BEGIN");
      try {
        const result = fn(...args);
        this.db.exec(nested ? "RELEASE store_tx" : "COMMIT");
        return result;
      } catch (error) {
        // SQLite has already ended the transaction after some errors.
        if (this.db.inTransaction) this.db.exec(nested ? "ROLLBACK TO store_tx; RELEASE store_tx" : "ROLLBACK");
        throw error;
      }
    };
  }

  /** Insert or replace a profile's identity. Preserves the existing seeded flag. */
  upsertProfile(p: Profile): void {
    // Defense in depth for direct hub/API/remote callers that bypass the import
    // parser. Invalid full-profile JSON must never reach persistent identity.
    assertValidProfile(p);
    const saved = this.transaction(() => {
    const existing = this.query<{ seeded: number; trashed_at: number; engine: unknown; chromium_runtime: unknown; hardware_json: string; locale: string }, [string]>("SELECT seeded, trashed_at, engine, chromium_runtime, hardware_json, locale FROM profiles WHERE id = ?")
      .get(p.id);
    if (!p.locale && existing?.locale) p = { ...p, locale: existing.locale };
    // The runtime is fixed at creation. An edit or re-import that omits it keeps it.
    const storedRuntime = existing ? normalizeChromiumRuntime(existing.chromium_runtime, storedProfileEngine(existing.engine)) : undefined;
    if (!p.chromiumRuntime && storedRuntime) p = { ...p, chromiumRuntime: storedRuntime };
    // An edit or re-import that omits stored hardware keeps it. setHardware clears it.
    const storedHardware = existing?.hardware_json || "";
    if (!p.hardware && storedHardware) p = { ...p, hardware: JSON.parse(storedHardware) };
    if (!this.getLaunch(p.id)) p = completeProfileFingerprint(p);
    const browser = normalizeProfileEngine(p.engine, p.firefox);
    if (p.proxy && p.proxyError) throw new Error("profile cannot contain both a valid proxy and a proxy quarantine error");
    const proxy = p.proxyError ? null : normalizeProxySpec(p.proxy);
    const proxyError = p.proxyError?.trim() ?? "";
    if (existing?.trashed_at) throw new Error("Profile is in Trash; restore it before importing or editing it");
    if (existing && storedProfileEngine(existing.engine) !== browser.engine) {
      throw new Error("profile engine cannot change in place");
    }
    const chromiumRuntime = normalizeChromiumRuntime(p.chromiumRuntime, browser.engine);
    if (existing && storedRuntime !== chromiumRuntime) {
      throw new Error("profile Chromium runtime cannot change in place");
    }
    const hardware = normalizeProfileHardware(p.hardware);
    const hardwareJson = hardware ? JSON.stringify(hardware) : "";
    const seeded = existing ? existing.seeded : p.seeded ? 1 : 0;
    const tagsJson = JSON.stringify(p.tags ?? []);
    const fpObservedJson = p.fpObserved ? JSON.stringify(p.fpObserved) : "";
    const fpCapturedAt = p.fpObserved?.capturedAt ?? "";
    const returned = this.query<{
        serial: number;
        timezone: string;
        created_at: number;
        last_open_at: number;
        proxy_error: string | null;
        fp_verdict_json: string;
      }, any>(
        `INSERT INTO profiles
           (id, engine, chromium_runtime, hardware_json, firefox_config_json, acc_id, name, "group", platform, username, password, email, email_password, twofa, proxy_json, proxy_error, extensions_json, tags_json, custom_no, ua, timezone, timezone_manual, locale_manual, block_media, locale,
            screen_width, screen_height, fingerprint_seed, platform_os, fp_observed_json, fp_expected_json, fp_verdict_json, cookies_json, seeded, created_at)
         -- fp_verdict_json is literal '': a verdict is a COMPUTED fact, written
         -- only by saveObservedFingerprint from a real measurement. If a caller
         -- could supply one, an import could hand itself a "verified" badge and
         -- the badge would mean nothing.
         VALUES ($id,$engine,$chromiumRuntime,$hardware,$firefox,$acc,$name,$group,$platform,$user,$pass,$email,$emailPass,$twofa,$proxy,$proxyError,$ext,$tags,$customNo,$ua,$tz,$tzManual,$localeManual,$blockMedia,$locale,$w,$h,$seed,$platformOs,$fpObserved,$fpExpected,'',$cookies,$seeded,$created)
         ON CONFLICT(id) DO UPDATE SET
           engine=$engine, firefox_config_json=$firefox, hardware_json=$hardware, timezone_manual=$tzManual, locale_manual=$localeManual, block_media=$blockMedia,
           acc_id=$acc, name=$name, "group"=$group, platform=$platform, username=$user, password=$pass,
           email=$email, email_password=$emailPass, twofa=$twofa,
           -- An unrelated edit to a quarantined profile must preserve the raw
           -- legacy proxy for operator recovery. A valid replacement or an
           -- explicit clear removes the quarantine and writes the new value.
           proxy_json = CASE WHEN $proxyError <> '' THEN proxy_json ELSE $proxy END,
           proxy_error = CASE WHEN $proxyError <> '' THEN $proxyError ELSE NULL END,
           extensions_json=$ext, tags_json=$tags, custom_no=$customNo, ua=$ua,
           -- Timezone on re-import:
           --   * new lookup resolved one ($tz<>'')       -> use it
           --   * else proxy UNCHANGED                     -> keep stored value
           --     (a transient ip-api failure must not erase a still-valid tz)
           --   * else proxy changed/removed + no new tz   -> clear it
           --     (keeping it would emit --fingerprint-timezone for a proxy the
           --      profile no longer uses — a worse mismatch than the default).
           -- In ON CONFLICT DO UPDATE the bare column (proxy_json) is the OLD
           -- row value; $proxy is the incoming value. IS is null-safe.
           timezone = CASE
             WHEN $tz <> '' THEN $tz
             WHEN $proxyError <> '' THEN timezone
             WHEN proxy_json IS $proxy THEN timezone
             ELSE ''
           END,
           screen_width=$w, screen_height=$h, locale=$locale,
           fingerprint_seed=$seed, platform_os=$platformOs,
           -- An ordinary profile edit carries no capture. Preserving the stored
           -- one keeps a rename from erasing a measurement that is still true.
           fp_observed_json = CASE WHEN $fpObserved <> '' THEN $fpObserved ELSE fp_observed_json END,
           fp_expected_json = CASE WHEN $fpExpected <> '' THEN $fpExpected ELSE fp_expected_json END,
           -- A CHANGED expectation invalidates the verdict: one computed
           -- against the previous expectation must never be read as if it
           -- applied to this one. An unrelated edit (a rename, a group move)
           -- re-sends the same expectation and keeps its verdict. As everywhere
           -- in this clause, the bare column is the OLD row value.
           fp_verdict_json  = CASE
             WHEN $fpExpected <> '' AND $fpExpected IS NOT fp_expected_json THEN ''
             ELSE fp_verdict_json
           END,
           cookies_json=$cookies
         RETURNING rowid AS serial, timezone, created_at, last_open_at, proxy_error, fp_verdict_json`,
      )
      .get({
        $id: p.id,
        $engine: browser.engine,
        $chromiumRuntime: chromiumRuntime ?? "",
        $hardware: hardwareJson,
        $firefox: browser.firefox ? JSON.stringify(browser.firefox) : "",
        $acc: p.accId,
        $name: p.name,
        $group: p.group,
        $platform: p.platform ?? "",
        $user: p.username,
        $pass: p.password,
        $email: p.email ?? "",
        $emailPass: p.emailPassword ?? "",
        $twofa: p.twofa,
        $proxy: proxy ? JSON.stringify(proxy) : null,
        $proxyError: proxyError || null,
        $ext: JSON.stringify(p.extensions ?? []),
        $tags: tagsJson,
        $customNo: p.customNo ?? "",
        $ua: p.ua,
        $tz: p.timezone ?? "",
        $tzManual: p.timezoneManual ? 1 : 0,
        $localeManual: p.localeManual ? 1 : 0,
        $blockMedia: p.blockMedia ? 1 : 0,
        $locale: p.locale ?? "",
        $w: p.screenWidth,
        $h: p.screenHeight,
        $seed: p.fingerprintSeed,
        $platformOs: p.platformOs ?? "",
        $fpObserved: fpObservedJson,
        $fpExpected: p.fpExpected ? JSON.stringify(p.fpExpected) : "",
        $cookies: JSON.stringify(p.cookies),
        $seeded: seeded,
        // Set on INSERT; preserved on re-import (the ON CONFLICT clause never
        // updates created_at). New profiles get a real timestamp; rows imported
        // before this column stay 0 (creation time was never recorded then).
        $created: Date.now(),
      })!;
    const proj = projectProxy(proxy, returned.proxy_error);
    this.query(
        `INSERT INTO profile_projections
           (profile_id, trashed_at, serial, name, engine, chromium_runtime, "group", platform, tags_json,
            proxy_display, proxy_id, proxy_identity_key, proxy_primary_key, proxy_pre_key, proxy_error,
            timezone, cookie_count, pending_cookie_count, seeded, screen, has_2fa, created_at, last_open_at,
            custom_no, mobile_persona, fp_verdict_json, fp_captured_at, dirty)
         VALUES ($id,0,$serial,$name,$engine,$runtime,$group,$platform,$tags,
                 $proxyDisplay,$proxyId,$proxyIdentityKey,$proxyPrimaryKey,$proxyPreKey,$proxyError,
                 $tz,$cookies,0,$seeded,$screen,$has2fa,$created,$lastOpen,
                 $customNo,$mobile,$fpVerdict,$fpCapturedAt,0)
         ON CONFLICT(profile_id) DO UPDATE SET
           trashed_at=0, serial=$serial, name=$name, engine=$engine, chromium_runtime=$runtime,
           "group"=$group, platform=$platform, tags_json=$tags,
           proxy_display=$proxyDisplay, proxy_id=$proxyId, proxy_identity_key=$proxyIdentityKey,
           proxy_primary_key=$proxyPrimaryKey, proxy_pre_key=$proxyPreKey, proxy_error=$proxyError,
           timezone=$tz, cookie_count=$cookies, seeded=$seeded, screen=$screen, has_2fa=$has2fa,
           created_at=$created, last_open_at=$lastOpen, custom_no=$customNo, mobile_persona=$mobile,
           fp_verdict_json=$fpVerdict,
           fp_captured_at = CASE WHEN $hasFpObs = 1 THEN $fpCapturedAt ELSE fp_captured_at END,
           dirty=0`,
      )
      .run({
        $id: p.id,
        $serial: returned.serial,
        $name: p.name,
        $engine: browser.engine,
        $runtime: chromiumRuntime ?? "",
        $group: p.group,
        $platform: p.platform ?? "",
        $tags: tagsJson,
        $proxyDisplay: proj.display,
        $proxyId: proj.proxyId,
        $proxyIdentityKey: proj.identityKey,
        $proxyPrimaryKey: proj.primaryKey,
        $proxyPreKey: proj.preKey,
        $proxyError: proj.error,
        $tz: returned.timezone,
        $cookies: p.cookies.length,
        $seeded: seeded,
        $screen: `${p.screenWidth}x${p.screenHeight}`,
        $has2fa: p.twofa && p.twofa.trim() ? 1 : 0,
        $created: returned.created_at,
        $lastOpen: returned.last_open_at,
        $customNo: p.customNo ?? "",
        $mobile: isMobileUserAgent(p.ua) ? 1 : 0,
        $fpVerdict: returned.fp_verdict_json,
        $hasFpObs: fpObservedJson ? 1 : 0,
        $fpCapturedAt: fpCapturedAt,
      });
    // An edit or re-import that omits the display scale keeps it; a Cloud copy that carries one sets it.
    if (p.displayScale !== undefined) this.setDisplayScale(p.id, p.displayScale);
    // The identity is fixed at creation: an edit or re-import that omits it keeps it; a Cloud copy that carries one sets it.
    const identity = chromiumRuntime ? normalizeProfileIdentity(p.identity) : undefined;
    if (identity) this.query("UPDATE profiles SET identity_json = ? WHERE id = ?").run(JSON.stringify(identity), p.id);
    if (p.group) this.registerGroup(p.group);
    return p;
    })();
    this.bumpRosterRevision();
    this.bumpProxyHealthRevision();
    this.onProfileSaved?.(saved);
  }

  /**
   * "New identity": save the profile's fresh fingerprint and forget what the old one left here:
   * the saved session, cookies, cookies for the next start, the pinned display scale, stored
   * hardware, the stored identity and measured or imported fingerprints. An upsert alone keeps those it
   * is not given.
   */
  resetIdentity(p: Profile): void {
    this.transaction(() => {
      this.query(
        `UPDATE profiles SET session_json = '', session_restore_pending = 0, cookies_json = '[]', pending_cookies_json = '[]',
           seeded = 0, display_scale = 0, hardware_json = '', identity_json = '', fp_observed_json = '', fp_expected_json = '', fp_verdict_json = ''
         WHERE id = ?`,
      ).run(p.id);
      this.query(
        `UPDATE profile_projections SET cookie_count = 0, pending_cookie_count = 0, seeded = 0, fp_verdict_json = '', fp_captured_at = ''
         WHERE profile_id = ?`,
      ).run(p.id);
      this.upsertProfile(p);
    })();
  }

  /** Whether another profile, in Trash or not, has this id in other letter case. */
  hasCaseVariant(id: string): boolean {
    return !!this.query(`SELECT 1 FROM profiles WHERE lower(id) = lower(?) AND id <> ?`).get(id, id);
  }

  /** Pins the display scale a Chromium 155 profile's pages draw at. */
  setDisplayScale(id: string, scale: number): void {
    this.query("UPDATE profiles SET display_scale = ? WHERE id = ?").run(scale, id);
    this.bumpRosterRevision();
  }

  /** Explicit edits and authoritative restores may clear stored hardware; the engine then chooses. */
  setHardware(id: string, hardware: Profile["hardware"]): void {
    this.query("UPDATE profiles SET hardware_json = ? WHERE id = ?").run(hardware ? JSON.stringify(hardware) : "", id);
    this.bumpRosterRevision();
  }

  /** Explicit edits and authoritative restores may clear a saved timezone. */
  setTimezone(id: string, timezone: string): void {
    this.query("UPDATE profiles SET timezone = ? WHERE id = ?").run(timezone, id);
    this.query("UPDATE profile_projections SET timezone = ? WHERE profile_id = ?").run(timezone, id);
    this.bumpRosterRevision();
  }

  /** Apply a prevalidated profile batch atomically (all rows or none). */
  upsertProfiles(profiles: Profile[], sessions: ReadonlyMap<string, string> = new Map()): void {
    const apply = this.transaction((items: Profile[]) => {
      for (const profile of items) {
        this.upsertProfile(profile);
        const bundle = sessions.get(profile.id);
        if (bundle !== undefined) {
          this.saveSessionBundle(profile.id, bundle);
          this.query(`UPDATE profiles SET session_restore_pending = 1 WHERE id = ?`).run(profile.id);
        }
      }
    });
    apply(profiles);
  }

  getSessionBundle(id: string): string | null {
    return this.query<{ session_json: string }, [string]>(
      `SELECT session_json FROM profiles WHERE id = ?`,
    ).get(id)?.session_json || null;
  }

  getPendingSessionBundle(id: string): string | null {
    return this.query<{ session_json: string }, [string]>(
      `SELECT session_json FROM profiles WHERE id = ? AND session_restore_pending = 1`,
    ).get(id)?.session_json || null;
  }

  /** Capturing live state must never arm an import restore. */
  saveSessionBundle(id: string, bundle: string): void {
    this.query(`UPDATE profiles SET session_json = ? WHERE id = ?`).run(bundle, id);
  }

  markSessionRestored(id: string, bundle: string): void {
    this.query(`UPDATE profiles SET session_restore_pending = 0 WHERE id = ? AND session_json = ?`).run(id, bundle);
  }

  getProfile(id: string): Profile | null {
    const row = this.query<any, [string]>(`SELECT ${PROFILE_SELECT_COLUMNS} FROM profiles WHERE id = ? AND trashed_at = 0`)
      .get(id);
    return row ? rowToProfile(row) : null;
  }

  /** Read the raw un-normalized proxy JSON stored in SQLite (used only for legacy 2dee2f5 uppercase-host survivor digest compatibility; R14 P3-2 fix). */
  getRawStoredProxy(id: string): ProxySpec | null {
    const row = this.query<{ proxy_json: string | null }, [string]>(`SELECT proxy_json FROM profiles WHERE id = ? AND trashed_at = 0`)
      .get(id);
    if (!row?.proxy_json) return null;
    try {
      const parsed = JSON.parse(row.proxy_json) as ProxySpec | null;
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  listProfiles(): Profile[] {
    return this.query<any, []>(`SELECT ${PROFILE_SELECT_COLUMNS} FROM profiles WHERE trashed_at = 0 ORDER BY id`)
      .all()
      .map(rowToProfile);
  }

  /**
   * Single-SQL narrow projection for the dashboard roster (`/ui/api/profiles`).
   * Never reads `session_json`, `cookies_json`, `fp_observed_json`, or `firefox_config_json`
   * (except hydrating the rare running profile when `isRestartPending` is supplied).
   */
  listUiProfiles(options: ListUiProfilesOptions = {}): UiProfileRow[] {
    this.syncDirtyProjections();
    const hasGroup = typeof options.group === "string";
    const hasLimit = typeof options.limit === "number" && Number.isInteger(options.limit) && options.limit >= 0;
    const hasOffset = typeof options.offset === "number" && Number.isInteger(options.offset) && options.offset >= 0;
    let sql = `
      SELECT
        pp.profile_id AS id, pp.name, pp.engine, pp.chromium_runtime AS chromiumRuntime,
        pp."group" AS grp, pp.platform, pp.tags_json AS tagsJson,
        pp.proxy_display AS proxy, pp.proxy_error AS proxyError, pp.timezone,
        pp.cookie_count AS cookieCount, pp.pending_cookie_count AS pendingCookieCount,
        pp.seeded, pp.screen, pp.has_2fa AS has2fa, pp.serial,
        pp.created_at AS createdAt, pp.last_open_at AS lastOpenAt,
        pp.custom_no AS customNo, pp.mobile_persona AS mobilePersona,
        pp.fp_verdict_json AS fpVerdictJson, pp.fp_captured_at AS fpCapturedAt,
        l.debug_port AS debugPort, l.started_at AS startedAt, l.persona_json AS launchPersonaJson
      FROM profile_projections pp
      LEFT JOIN launches l ON l.profile_id = pp.profile_id
      WHERE pp.trashed_at = 0`;
    const params: (string | number)[] = [];
    if (hasGroup) {
      sql += ` AND pp."group" = ?`;
      params.push(options.group!);
    }
    sql += ` ORDER BY pp.profile_id`;
    if (hasLimit) {
      sql += ` LIMIT ?`;
      params.push(options.limit!);
      if (hasOffset) {
        sql += ` OFFSET ?`;
        params.push(options.offset!);
      }
    }
    const rows = params.length === 0
      ? this.query<any, []>(sql).all()
      : this.withStmt(sql, (s) => s.all(...params) as any[]);
    const checkRestart = options.isRestartPending;
    const out = new Array<UiProfileRow>(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i]!;
      const engine: ProfileEngine = r.engine === "firefox" ? "firefox" : "chromium";
      const running = r.startedAt != null;
      let restartPending = false;
      if (running && checkRestart && r.launchPersonaJson) {
        const fullProfile = this.getProfile(r.id);
        if (fullProfile) {
          try {
            const persona = JSON.parse(r.launchPersonaJson) as LaunchPersona;
            restartPending = checkRestart(fullProfile, { persona });
          } catch {}
        }
      }
      const item: UiProfileRow = {
        id: r.id,
        name: r.name,
        engine,
        ...(r.chromiumRuntime ? { chromiumRuntime: r.chromiumRuntime as ChromiumRuntime } : {}),
        group: r.grp,
        platform: r.platform,
        tags: r.tagsJson && r.tagsJson !== "[]" ? safeParse<string[]>(r.tagsJson, []) : [],
        proxy: r.proxy ?? null,
        ...(r.proxyError ? { proxyError: r.proxyError } : {}),
        timezone: r.timezone,
        cookieCount: r.cookieCount ?? 0,
        seeded: Boolean(r.seeded),
        screen: r.screen,
        has2fa: Boolean(r.has2fa),
        serial: r.serial ?? null,
        createdAt: r.createdAt ?? 0,
        lastOpenAt: r.lastOpenAt ?? 0,
        customNo: r.customNo ?? "",
        mobilePersona: Boolean(r.mobilePersona),
        running,
        ...(restartPending ? { restartPending: true } : {}),
        ...(r.pendingCookieCount > 0 ? { pendingCookieCount: r.pendingCookieCount } : {}),
        ...(engine === "chromium" && running ? { debugPort: r.debugPort } : {}),
        ...(running ? { startedAt: r.startedAt } : {}),
        fpVerdict: r.fpVerdictJson ? safeParse<FingerprintVerdict | null>(r.fpVerdictJson, null) : null,
        fpCapturedAt: r.fpCapturedAt ?? "",
      };
      out[i] = item;
    }
    return out;
  }

  /**
   * Single-SQL JOIN for `/ui/api/proxy-health` (profiles whose saved proxy check is not working).
   * Eliminates full-table scans, `JSON.parse(proxy_json)`, and per-profile SHA-256 hashing.
   */
  listProxyHealthRows(cloud = false): ProxyHealthRow[] {
    if (cloud) {
      return this.query<{ profileId: string; status: "unstable" | "failed"; reason: string | null; proxy: string; checkedAt: number }, []>(
          `SELECT pcp.profile_id AS profileId, c.status, c.reason, substr(c.proxy_id, 1, 12) AS proxy, c.checked_at AS checkedAt
           FROM proxy_check_profiles pcp
           JOIN proxy_checks c ON c.proxy_id = pcp.proxy_id
           WHERE c.status IN ('unstable', 'failed')`,
        )
        .all()
        .map((row) => ({
          profileId: row.profileId,
          status: row.status,
          ...(row.reason ? { reason: row.reason } : {}),
          proxy: row.proxy,
          checkedAt: row.checkedAt,
        }));
    }
    this.syncDirtyProjections();
    return this.query<{ profileId: string; status: "unstable" | "failed"; reason: string | null; proxy: string; checkedAt: number }, []>(
        `SELECT pp.profile_id AS profileId, c.status, c.reason, substr(c.proxy_id, 1, 12) AS proxy, c.checked_at AS checkedAt
         FROM profile_projections pp
         JOIN proxy_checks c ON c.proxy_id = pp.proxy_id
         WHERE pp.trashed_at = 0 AND pp.proxy_id IS NOT NULL AND c.status IN ('unstable', 'failed')`,
      )
      .all()
      .map((row) => ({
        profileId: row.profileId,
        status: row.status,
        ...(row.reason ? { reason: row.reason } : {}),
        proxy: row.proxy,
        checkedAt: row.checkedAt,
      }));
  }

  /** Narrow pre-computed proxy keys for all active profiles with a valid proxy (zero JSON.parse). */
  listActiveProfileProxyKeys(): Array<{ proxyIdentityKey: string; proxyPrimaryKey: string | null; proxyPreKey: string | null }> {
    this.syncDirtyProjections();
    return this.query<{ proxyIdentityKey: string; proxyPrimaryKey: string | null; proxyPreKey: string | null }, []>(
        `SELECT proxy_identity_key AS proxyIdentityKey, proxy_primary_key AS proxyPrimaryKey, proxy_pre_key AS proxyPreKey
         FROM profile_projections
         WHERE trashed_at = 0 AND proxy_identity_key IS NOT NULL`,
      )
      .all();
  }

  /** What a Cloud roster row shows from the local copy, read in one query without parsing whole profiles. */
  listRosterFields(): Map<string, Pick<Profile, "engine" | "chromiumRuntime" | "proxy" | "proxyError">> {
    const rows = this.query<any, []>(
      `SELECT id, engine, chromium_runtime, proxy_json, proxy_error FROM profiles WHERE trashed_at = 0`,
    ).all();
    return new Map(rows.map((row) => {
      const engine = storedProfileEngine(row.engine);
      const stored = readStoredProxy(row.proxy_json, row.proxy_error);
      return [row.id, {
        engine,
        ...(engine === "chromium" && row.chromium_runtime === "aliasmode" ? { chromiumRuntime: "aliasmode" as const } : {}),
        proxy: stored.proxy,
        ...(stored.error ? { proxyError: stored.error } : {}),
      }];
    }));
  }

  count(): number {
    return this.query<{ n: number }, []>(`SELECT COUNT(*) AS n FROM profile_projections WHERE trashed_at = 0`).get()!.n;
  }

  isTrashed(id: string): boolean {
    return !!this.query(`SELECT 1 FROM profiles WHERE id = ? AND trashed_at > 0`).get(id);
  }

  listTrashed(): Array<{ id: string; name: string; group: string; trashedAt: number }> {
    return this.query<{ id: string; name: string; group: string; trashedAt: number }, []>(
      `SELECT profile_id AS id, name, "group", trashed_at AS trashedAt FROM profile_projections WHERE trashed_at > 0 ORDER BY trashed_at DESC, profile_id`,
    ).all();
  }

  /** Narrow-projection filter: return active (non-trashed) IDs from `ids` without loading full profile rows. */
  filterActiveProfileIds(ids: readonly string[]): string[] {
    if (ids.length === 0) return [];
    this.syncDirtyProjections();
    const found = new Set<string>();
    const uniqueIds = ids.length === 1 ? [ids[0]!] : [...new Set(ids)];
    const CHUNK = 400;
    for (let i = 0; i < uniqueIds.length; i += CHUNK) {
      const chunk = uniqueIds.slice(i, i + CHUNK);
      const placeholders = chunk.map(() => "?").join(",");
      const rows = this.withStmt(
        `SELECT profile_id FROM profile_projections WHERE trashed_at = 0 AND profile_id IN (${placeholders})`,
        (s) => s.all(...chunk) as Array<{ profile_id: string }>,
      );
      for (const row of rows) found.add(row.profile_id);
    }
    return ids.filter((id) => found.has(id));
  }

  /** Narrow-projection filter: return active IDs from `ids` whose browser engine matches `engine`. */
  filterProfileIdsByEngine(ids: readonly string[], engine: ProfileEngine): string[] {
    if (ids.length === 0) return [];
    this.syncDirtyProjections();
    const found = new Set<string>();
    const uniqueIds = ids.length === 1 ? [ids[0]!] : [...new Set(ids)];
    const CHUNK = 400;
    for (let i = 0; i < uniqueIds.length; i += CHUNK) {
      const chunk = uniqueIds.slice(i, i + CHUNK);
      const placeholders = chunk.map(() => "?").join(",");
      const rows = this.withStmt(
        `SELECT profile_id, engine FROM profile_projections WHERE trashed_at = 0 AND profile_id IN (${placeholders})`,
        (s) => s.all(...chunk) as Array<{ profile_id: string; engine: string }>,
      );
      for (const row of rows) {
        const rowEngine: ProfileEngine = row.engine === "firefox" ? "firefox" : "chromium";
        if (rowEngine === engine) found.add(row.profile_id);
      }
    }
    return ids.filter((id) => found.has(id));
  }

  trashProfile(id: string): boolean {
    return this.trashProfilesBatch([id]) > 0;
  }

  /** Batch-trash profiles in a single SQLite transaction (chunked to stay well under SQLite variable limits). */
  trashProfilesBatch(ids: readonly string[]): number {
    if (ids.length === 0) return 0;
    const uniqueIds = ids.length === 1 ? [ids[0]!] : [...new Set(ids)];
    const now = Date.now();
    const trashed = this.transaction(() => {
      let total = 0;
      const CHUNK = 400;
      for (let i = 0; i < uniqueIds.length; i += CHUNK) {
        const chunk = uniqueIds.slice(i, i + CHUNK);
        const placeholders = chunk.map(() => "?").join(",");
        const changed = this.withStmt(
          `UPDATE profiles SET trashed_at = ? WHERE trashed_at = 0 AND id IN (${placeholders})`,
          (s) => s.run(now, ...chunk),
        );
        if (changed.changes > 0) {
          this.withStmt(
            `UPDATE profile_projections SET trashed_at = ? WHERE trashed_at = 0 AND profile_id IN (${placeholders})`,
            (s) => s.run(now, ...chunk),
          );
          this.withStmt(
            `DELETE FROM agent_temporary_profiles WHERE profile_id IN (${placeholders})`,
            (s) => s.run(...chunk),
          );
          total += Number(changed.changes);
        }
      }
      return total;
    })();
    if (trashed > 0) {
      this.bumpRosterRevision();
      this.bumpProxyHealthRevision();
    }
    return trashed;
  }

  restoreProfile(id: string): boolean {
    const restored = this.transaction(() => {
      const row = this.query<{ group: string }, [string]>(
        `SELECT "group" FROM profiles WHERE id = ? AND trashed_at > 0`,
      ).get(id);
      if (!row) return false;
      this.query(`UPDATE profiles SET trashed_at = 0 WHERE id = ?`).run(id);
      this.query(`UPDATE profile_projections SET trashed_at = 0 WHERE profile_id = ?`).run(id);
      this.registerGroup(row.group);
      return true;
    })();
    if (restored) {
      this.bumpRosterRevision();
      this.bumpProxyHealthRevision();
    }
    return restored;
  }

  /** Cookies the next launch sets. A cookie with the same name, domain, path and partition replaces the older one. */
  addPendingCookies(id: string, cookies: CookieRecord[]): number {
    const count = this.transaction(() => {
      const row = this.query<{ pending_cookies_json: string }, [string]>(
        `SELECT pending_cookies_json FROM profiles WHERE id = ? AND trashed_at = 0`,
      ).get(id);
      if (!row) throw new Error(`Unknown profile: ${id}`);
      const merged = mergeCookies(safeParse<CookieRecord[]>(row.pending_cookies_json, []), cookies);
      this.query(`UPDATE profiles SET pending_cookies_json = ? WHERE id = ?`).run(JSON.stringify(merged), id);
      this.query(`UPDATE profile_projections SET pending_cookie_count = ? WHERE profile_id = ?`).run(merged.length, id);
      return merged.length;
    })();
    this.bumpRosterRevision();
    return count;
  }

  getPendingCookies(id: string): CookieRecord[] {
    const row = this.query<{ pending_cookies_json: string }, [string]>(
      `SELECT pending_cookies_json FROM profiles WHERE id = ?`,
    ).get(id);
    return row ? safeParse<CookieRecord[]>(row.pending_cookies_json, []) : [];
  }

  /** Remove the pending cookies a launch set. Cookies added during that launch stay pending. */
  clearPendingCookies(id: string, applied: CookieRecord[]): void {
    this.transaction(() => {
      const done = new Set(applied.map((cookie) => JSON.stringify(cookie)));
      const left = this.getPendingCookies(id).filter((cookie) => !done.has(JSON.stringify(cookie)));
      this.query(`UPDATE profiles SET pending_cookies_json = ? WHERE id = ?`).run(JSON.stringify(left), id);
      this.query(`UPDATE profile_projections SET pending_cookie_count = ? WHERE profile_id = ?`).run(left.length, id);
    })();
    this.bumpRosterRevision();
  }

  /** Pending cookie count per profile with any. */
  pendingCookieCounts(): Map<string, number> {
    return new Map(this.query<{ id: string; n: number }, []>(
      `SELECT profile_id AS id, pending_cookie_count AS n FROM profile_projections WHERE pending_cookie_count > 0`,
    ).all().map((row) => [row.id, row.n] as const));
  }

  markSeeded(id: string): void {
    this.query(`UPDATE profiles SET seeded = 1 WHERE id = ?`).run(id);
    this.query(`UPDATE profile_projections SET seeded = 1 WHERE profile_id = ?`).run(id);
    this.bumpRosterRevision();
  }

  /**
   * Record a capture and, when there was something to check it against, the
   * verdict. Deliberately narrow: this is the launch path's only write, and it
   * must not be able to touch identity, credentials or the expectation.
   */
  saveObservedFingerprint(
    profileId: string,
    observed: ObservedFingerprint,
    verdict: FingerprintVerdict | null,
  ): void {
    const verdictJson = verdict ? JSON.stringify(verdict) : "";
    const capturedAt = typeof observed.capturedAt === "string" ? observed.capturedAt : "";
    this.query(`UPDATE profiles SET fp_observed_json = ?, fp_verdict_json = ? WHERE id = ?`)
      .run(JSON.stringify(observed), verdictJson, profileId);
    this.query(`UPDATE profile_projections SET fp_verdict_json = ?, fp_captured_at = ? WHERE profile_id = ?`)
      .run(verdictJson, capturedAt, profileId);
    this.bumpRosterRevision();
  }

  /** Delete a profile and its launch row. Returns true if a row was removed. */
  deleteProfile(id: string): boolean {
    const removed = this.transaction(() => {
      this.query(`DELETE FROM launches WHERE profile_id = ?`).run(id);
      this.query(`DELETE FROM agent_temporary_profiles WHERE profile_id = ?`).run(id);
      this.query(`DELETE FROM profile_projections WHERE profile_id = ?`).run(id);
      const res = this.query(`DELETE FROM profiles WHERE id = ?`).run(id);
      return Number(res.changes) > 0;
    })();
    if (removed) {
      this.bumpRosterRevision();
      this.bumpProxyHealthRevision();
    }
    return removed;
  }

  markAgentTemporary(profileId: string): void {
    assertSafeProfileId(profileId);
    this.query(
      `INSERT INTO agent_temporary_profiles (profile_id, created_at) VALUES (?, ?)
       ON CONFLICT(profile_id) DO NOTHING`,
    ).run(profileId, Date.now());
  }

  clearAgentTemporary(profileId: string): void {
    this.query(`DELETE FROM agent_temporary_profiles WHERE profile_id = ?`).run(profileId);
  }

  listAgentTemporary(): string[] {
    return this.query<{ profile_id: string }, []>(`SELECT profile_id FROM agent_temporary_profiles ORDER BY created_at, profile_id`)
      .all()
      .map((row) => row.profile_id);
  }

  /**
   * Reassign profiles to a group and materialize that group's extension defaults.
   * Unknown ids and profiles already in the destination are ignored.
   */
  setGroup(ids: string[], group: string): number {
    if (ids.length === 0) return 0;
    const destination = group.trim();
    const move = this.transaction((profileIds: string[]) => {
      if (destination) this.registerGroup(destination);
      const destinationDefaults = destination ? this.getGroupExtensionDefaults(destination) : null;
      const destinationExtJson = destinationDefaults ? JSON.stringify(destinationDefaults) : null;
      const sel = this.query<{ grp: string }, [string]>(`SELECT "group" AS grp FROM profiles WHERE id = ? AND trashed_at = 0`);
      const updWithExt = this.query(`UPDATE profiles SET "group" = ?, extensions_json = ? WHERE id = ? AND trashed_at = 0`);
      const updGroupOnly = this.query(`UPDATE profiles SET "group" = ? WHERE id = ? AND trashed_at = 0`);
      const updProj = this.query(`UPDATE profile_projections SET "group" = ? WHERE profile_id = ? AND trashed_at = 0`);
      let changed = 0;
      for (const id of profileIds) {
        const row = sel.get(id);
        if (!row || row.grp === destination) continue;
        if (destinationExtJson !== null) {
          updWithExt.run(destination, destinationExtJson, id);
        } else {
          updGroupOnly.run(destination, id);
        }
        updProj.run(destination, id);
        changed++;
      }
      return changed;
    });
    const changed = move(ids);
    if (changed > 0) this.bumpRosterRevision();
    return changed;
  }

  /** Register a group so it persists (and stays listed) with zero profiles. */
  registerGroup(name: string): void {
    const n = name.trim();
    if (n) {
      const res = this.query(`INSERT OR IGNORE INTO groups (name) VALUES (?)`).run(n);
      if (res.changes > 0) this.bumpRosterRevision();
    }
  }

  listFolders(): Array<{ name: string; parentName: string | null; label: string }> {
    return this.query<{ name: string; parentName: string | null; label: string }, []>(
      `SELECT name, parent_name AS parentName, COALESCE(label, name) AS label FROM groups ORDER BY name`,
    ).all();
  }

  createGroup(label: string, parentName: string | null = null): { name: string; parentName: string | null; label: string } {
    const value = label.trim();
    if (!value) throw new Error("group name required");
    const created = this.transaction(() => {
      const folders = this.listFolders();
      if (parentName !== null && !folders.some((folder) => folder.name === parentName)) throw new Error("parent folder not found");
      const name = parentName === null ? value : `${parentName}/${value}`;
      const existing = folders.find((folder) => folder.name === name);
      if (existing && (existing.parentName !== parentName || existing.label !== value)) throw new Error("folder already exists");
      if (!existing) this.query(`INSERT INTO groups (name, parent_name, label) VALUES (?, ?, ?)`).run(name, parentName, value);
      return { name, parentName, label: value };
    })();
    this.bumpRosterRevision();
    return created;
  }

  private rewriteGroup(from: string, label: string, parentName?: string | null): { moved: number; name: string } {
    const out = this.transaction(() => {
      const folders = this.listFolders();
      const branch = folderTree(folders).filter((folder) => folder.name === from || folder.ancestors.includes(from));
      const root = branch[0];
      if (!root) throw new Error("folder not found");
      const parent = parentName === undefined ? root.parentName : parentName;
      if (!label.trim()) throw new Error("group name required");
      if (parent !== null && (!folders.some((folder) => folder.name === parent) || branch.some((folder) => folder.name === parent))) {
        throw new Error("invalid parent folder");
      }
      const names = new Map<string, string>();
      for (const folder of branch) {
        const nextParent = folder === root ? parent : names.get(folder.parentName!)!;
        const nextLabel = folder === root ? label.trim() : folder.label;
        names.set(folder.name, nextParent === null ? nextLabel : `${nextParent}/${nextLabel}`);
      }
      const targets = new Set(names.values());
      if (targets.size !== names.size || folders.some((folder) => !names.has(folder.name) && targets.has(folder.name))) throw new Error("folder already exists");
      let moved = 0;
      const temporary = new Map(branch.map((folder) => [folder.name, `folder-move-${crypto.randomUUID()}`]));
      for (const folder of branch) {
        const temp = temporary.get(folder.name)!;
        this.query(`UPDATE groups SET name = ? WHERE name = ?`).run(temp, folder.name);
        this.query(`UPDATE groups SET parent_name = ? WHERE parent_name = ?`).run(temp, folder.name);
        moved += this.query(`UPDATE profiles SET "group" = ? WHERE "group" = ?`).run(temp, folder.name).changes;
        this.query(`UPDATE profile_projections SET "group" = ? WHERE "group" = ?`).run(temp, folder.name);
      }
      for (const folder of branch) {
        const name = names.get(folder.name)!;
        const temp = temporary.get(folder.name)!;
        this.query(`UPDATE groups SET name = ?, parent_name = ?, label = ? WHERE name = ?`)
          .run(name, folder === root ? parent : names.get(folder.parentName!)!, folder === root ? label.trim() : folder.label, temp);
        this.query(`UPDATE groups SET parent_name = ? WHERE parent_name = ?`).run(name, temp);
        this.query(`UPDATE profiles SET "group" = ? WHERE "group" = ?`).run(name, temp);
        this.query(`UPDATE profile_projections SET "group" = ? WHERE "group" = ?`).run(name, temp);
      }
      return { moved, name: names.get(from)! };
    })();
    this.bumpRosterRevision();
    return out;
  }

  moveGroup(name: string, parentName: string | null): { name: string; parentName: string | null; label: string } {
    const folder = this.listFolders().find((item) => item.name === name);
    if (!folder) throw new Error("folder not found");
    const result = this.rewriteGroup(name, folder.label, parentName);
    return { name: result.name, parentName, label: folder.label };
  }

  getGroupExtensionDefaults(name: string): string[] {
    const n = name.trim();
    if (!n) return [];
    const row = this.query<{ extensions: string }, [string]>(
        `SELECT extension_defaults_json AS extensions FROM groups WHERE name = ?`,
      )
      .get(n);
    return normalizeExtensionIds(safeParse<string[]>(row?.extensions, []));
  }

  listGroupExtensionDefaults(): Array<{ name: string; extensions: string[] }> {
    return this.query<{ name: string; extensions: string | null }, []>(
        `SELECT u.name, g.extension_defaults_json AS extensions
         FROM (
           SELECT name FROM groups WHERE name <> ''
           UNION SELECT DISTINCT "group" FROM profile_projections WHERE "group" <> '' AND trashed_at = 0
         ) u
         LEFT JOIN groups g ON g.name = u.name
         ORDER BY u.name`,
      )
      .all()
      .map((row) => ({
        name: row.name,
        extensions: normalizeExtensionIds(safeParse<string[]>(row.extensions, [])),
      }));
  }

  /** Replace a group's default and every current member's materialized assignment. */
  setGroupExtensionDefaults(name: string, extensionIds: string[]): number {
    const group = name.trim();
    if (!group) throw new Error("group name required");
    const defaultExtensions = normalizeExtensionIds(extensionIds);
    const defaultJson = JSON.stringify(defaultExtensions);
    const apply = this.transaction(() => {
      this.registerGroup(group);
      this.query(`UPDATE groups SET extension_defaults_json = ? WHERE name = ?`)
        .run(defaultJson, group);
      const rows = this.query<{ id: string; extensions_json: string }, [string]>(
          `SELECT id, extensions_json FROM profiles WHERE "group" = ? AND trashed_at = 0`,
        )
        .all(group);
      const upd = this.query(`UPDATE profiles SET extensions_json = ? WHERE id = ?`);
      let changed = 0;
      for (const row of rows) {
        const current = safeParse<string[]>(row.extensions_json, []);
        if (sameStrings(current, defaultExtensions)) continue;
        upd.run(defaultJson, row.id);
        changed++;
      }
      return changed;
    });
    const changed = apply();
    this.bumpRosterRevision();
    return changed;
  }

  /** Apply a named destination's default unless assignments were explicitly supplied. */
  applyGroupExtensionDefaults(profile: Profile, previousGroup: string | null, extensionsExplicit: boolean): void {
    const destination = profile.group.trim();
    if (extensionsExplicit || !destination || previousGroup?.trim() === destination) return;
    profile.extensions = this.getGroupExtensionDefaults(destination);
  }

  /**
   * Rename a group: move every member profile from `from` to `to`, and migrate
   * its defaults. Existing flat leaf groups retain their legacy merge behavior.
   */
  renameGroup(from: string, to: string): number {
    const source = from.trim(), destination = to.trim();
    if (!source || !destination || source === destination) return 0;
    const folders = this.listFolders();
    const sourceFolder = folders.find((folder) => folder.name === source);
    if (!sourceFolder) return 0;
    const destinationFolder = folders.find((folder) => folder.name === destination);
    if (!destinationFolder || sourceFolder.parentName !== null || destinationFolder.parentName !== null ||
        folders.some((folder) => folder.parentName === source || folder.parentName === destination)) {
      return this.rewriteGroup(source, destination).moved;
    }
    const rename = this.transaction(() => {
      const destinationExists = !!this.query<{ found: number }, [string]>(`SELECT 1 AS found FROM groups WHERE name = ?`)
        .get(destination);
      if (!destinationExists) {
        this.query(`INSERT INTO groups (name, extension_defaults_json) VALUES (?, ?)`)
          .run(destination, JSON.stringify(this.getGroupExtensionDefaults(source)));
      }
      const res = this.query(`UPDATE profiles SET "group" = ? WHERE "group" = ? AND trashed_at = 0`)
        .run(destination, source);
      this.query(`UPDATE profile_projections SET "group" = ? WHERE "group" = ? AND trashed_at = 0`)
        .run(destination, source);
      this.query(`DELETE FROM groups WHERE name = ?`).run(source);
      return Number(res.changes);
    });
    const moved = rename();
    this.bumpRosterRevision();
    return moved;
  }

  /**
   * Delete a group. Members aren't deleted — they're moved to "ungrouped" (empty
   * group), matching AdsPower. Materialized extension assignments are preserved.
   */
  deleteGroup(name: string): number {
    const n = name.trim();
    const remove = this.transaction(() => {
      if (this.query(`SELECT 1 FROM groups WHERE parent_name = ?`).get(n)) throw new Error("Move or delete subfolders first.");
      const res = this.query(`UPDATE profiles SET "group" = '' WHERE "group" = ? AND trashed_at = 0`).run(n);
      this.query(`UPDATE profile_projections SET "group" = '' WHERE "group" = ? AND trashed_at = 0`).run(n);
      this.query(`DELETE FROM groups WHERE name = ?`).run(n);
      return Number(res.changes);
    });
    const removed = remove();
    this.bumpRosterRevision();
    return removed;
  }

  /** Distinct group names: the registry unioned with any labels live on profiles. */
  listGroups(): string[] {
    return this.query<{ name: string }, []>(
        `SELECT name FROM groups WHERE name <> ''
         UNION SELECT DISTINCT "group" FROM profile_projections WHERE "group" <> '' AND trashed_at = 0
         ORDER BY name`,
      )
      .all()
      .map((r) => r.name);
  }

  /** Set a profile's display name (AdsPower user/update). No-op for unknown ids. */
  rename(id: string, name: string): void {
    const res = this.query(`UPDATE profiles SET name = ? WHERE id = ? AND trashed_at = 0`).run(name, id);
    if (res.changes > 0) {
      this.query(`UPDATE profile_projections SET name = ? WHERE profile_id = ? AND trashed_at = 0`).run(name, id);
      this.bumpRosterRevision();
    }
  }

  // --- Extensions ----------------------------------------------------------

  /** Register (or replace) an uploaded extension. */
  addExtension(ext: { id: string; name: string; loadDir: string }): void {
    this.query(
        `INSERT INTO extensions (id, name, load_dir, created_at) VALUES (?,?,?,?)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, load_dir=excluded.load_dir`,
      )
      .run(ext.id, ext.name, ext.loadDir, Date.now());
    this.bumpRosterRevision();
  }

  listExtensions(): Array<{ id: string; name: string; loadDir: string }> {
    return this.query<{ id: string; name: string; loadDir: string }, []>(
        `SELECT id, name, load_dir AS loadDir FROM extensions ORDER BY name COLLATE NOCASE`,
      )
      .all();
  }

  getExtension(id: string): { id: string; name: string; loadDir: string } | null {
    return (
      this.query<{ id: string; name: string; loadDir: string }, [string]>(
          `SELECT id, name, load_dir AS loadDir FROM extensions WHERE id = ?`,
        )
        .get(id) ?? null
    );
  }

  deleteExtension(id: string): void {
    this.query(`DELETE FROM extensions WHERE id = ?`).run(id);
    this.bumpRosterRevision();
  }

  listFingerprintPresets(): FingerprintPreset[] {
    return this.query<{ name: string; settings: string; isDefault: number }, []>(
        `SELECT name, settings_json AS settings, is_default AS isDefault FROM fingerprint_presets ORDER BY name COLLATE NOCASE`,
      )
      .all()
      .map((row) => {
        let settings: FingerprintPreset["settings"] = {};
        try { settings = JSON.parse(row.settings) ?? {}; } catch { /* a damaged row lists with no settings */ }
        return { name: row.name, settings, isDefault: row.isDefault === 1 };
      });
  }

  /** Create or replace a preset by name. Making it the default clears the previous default. */
  saveFingerprintPreset(preset: FingerprintPreset): void {
    this.transaction(() => {
      if (preset.isDefault) this.query(`UPDATE fingerprint_presets SET is_default = 0`).run();
      this.query(
          `INSERT INTO fingerprint_presets (name, settings_json, is_default, updated_at) VALUES (?,?,?,?)
           ON CONFLICT(name) DO UPDATE SET settings_json=excluded.settings_json, is_default=excluded.is_default, updated_at=excluded.updated_at`,
        )
        .run(preset.name, JSON.stringify(preset.settings), preset.isDefault ? 1 : 0, Date.now());
    })();
  }

  deleteFingerprintPreset(name: string): boolean {
    return this.query(`DELETE FROM fingerprint_presets WHERE name = ?`).run(name).changes > 0;
  }

  // ---- Proxy check results and saved proxies: kept on this computer, in every mode. ----
  // `proxy_id` is a hash of the proxy (see proxyId), so a check result holds no address and no login.

  saveProxyCheck(id: string, check: SavedProxyCheck): void {
    this.query(
        `INSERT INTO proxy_checks (proxy_id, status, reason, ip, country, checked_at) VALUES (?,?,?,?,?,?)
         ON CONFLICT(proxy_id) DO UPDATE SET status=excluded.status, reason=excluded.reason, ip=excluded.ip, country=excluded.country, checked_at=excluded.checked_at`,
      )
      .run(id, check.status, check.reason ?? null, check.ip ?? null, check.country ?? null, check.checkedAt);
    this.bumpProxyHealthRevision();
  }

  /** Save multiple proxy check results atomically in a single transaction. */
  saveProxyChecksBatch(entries: ReadonlyArray<{ id: string; check: SavedProxyCheck }>): void {
    if (entries.length === 0) return;
    this.transaction(() => {
      const stmt = this.query(
        `INSERT INTO proxy_checks (proxy_id, status, reason, ip, country, checked_at) VALUES (?,?,?,?,?,?)
         ON CONFLICT(proxy_id) DO UPDATE SET status=excluded.status, reason=excluded.reason, ip=excluded.ip, country=excluded.country, checked_at=excluded.checked_at`,
      );
      for (const { id, check } of entries) {
        stmt.run(id, check.status, check.reason ?? null, check.ip ?? null, check.country ?? null, check.checkedAt);
      }
    })();
    this.bumpProxyHealthRevision();
  }

  listProxyChecks(): Map<string, SavedProxyCheck> {
    const rows = this.query<{ id: string; status: SavedProxyCheck["status"]; reason: string | null; ip: string | null; country: string | null; checkedAt: number }, []>(
        `SELECT proxy_id AS id, status, reason, ip, country, checked_at AS checkedAt FROM proxy_checks`,
      )
      .all();
    return new Map(rows.map((row) => [row.id, {
      status: row.status, checkedAt: row.checkedAt,
      ...(row.reason ? { reason: row.reason } : {}), ...(row.ip ? { ip: row.ip } : {}), ...(row.country ? { country: row.country } : {}),
    }]));
  }

  /** Drops the results of proxies that are gone. */
  keepProxyChecks(ids: ReadonlySet<string>): void {
    const gone = this.query<{ id: string }, []>(`SELECT proxy_id AS id FROM proxy_checks`).all().filter((row) => !ids.has(row.id));
    if (!gone.length) return;
    this.transaction(() => {
      const del = this.query(`DELETE FROM proxy_checks WHERE proxy_id = ?`);
      for (const row of gone) del.run(row.id);
    })();
    this.bumpProxyHealthRevision();
  }

  /** Which proxy each Cloud profile had at the last listing. Local profiles need no such record. */
  setProxyCheckProfiles(proxies: ReadonlyMap<string, string>): void {
    this.transaction(() => {
      this.query(`DELETE FROM proxy_check_profiles`).run();
      const ins = this.query(`INSERT INTO proxy_check_profiles (profile_id, proxy_id) VALUES (?,?)`);
      for (const [profileId, id] of proxies) ins.run(profileId, id);
    })();
    this.bumpProxyHealthRevision();
  }

  listProxyCheckProfiles(): Map<string, string> {
    return new Map(this.query<{ profileId: string; id: string }, []>(`SELECT profile_id AS profileId, proxy_id AS id FROM proxy_check_profiles`).all().map((row) => [row.profileId, row.id]));
  }

  /** Saves proxies that no profile uses yet. A proxy that is already saved is not added again. Returns the new ones. */
  addPoolProxies(entries: ReadonlyArray<{ id: string; proxy: ProxySpec }>): string[] {
    const added: string[] = [];
    const now = Date.now();
    this.transaction(() => {
      const ins = this.query(`INSERT OR IGNORE INTO proxy_pool (proxy_id, proxy_json, added_at) VALUES (?,?,?)`);
      for (const entry of entries) {
        const done = ins.run(entry.id, JSON.stringify(entry.proxy), now);
        if (done.changes > 0) added.push(entry.id);
      }
    })();
    if (added.length > 0) this.bumpProxyHealthRevision();
    return added;
  }

  listPoolProxies(): Array<{ id: string; proxy: ProxySpec; addedAt: number }> {
    return this.query<{ id: string; proxy: string; addedAt: number }, []>(`SELECT proxy_id AS id, proxy_json AS proxy, added_at AS addedAt FROM proxy_pool ORDER BY added_at, rowid`)
      .all()
      .flatMap((row) => {
        let proxy: ProxySpec | null = null;
        try { proxy = normalizeProxySpec(JSON.parse(row.proxy)); } catch { /* a damaged row is not listed */ }
        return proxy ? [{ id: row.id, proxy, addedAt: row.addedAt }] : [];
      });
  }

  removePoolProxies(ids: readonly string[]): number {
    let removed = 0;
    this.transaction(() => {
      const del = this.query(`DELETE FROM proxy_pool WHERE proxy_id = ?`);
      for (const id of ids) removed += del.run(id).changes;
    })();
    if (removed > 0) this.bumpProxyHealthRevision();
    return removed;
  }

  countPoolProxies(): number {
    return this.query<{ total: number }, []>(`SELECT COUNT(*) AS total FROM proxy_pool`).get()?.total ?? 0;
  }

  /** Remove an extension id from every profile and group default that contains it. */
  unassignExtension(id: string): void {
    const unassign = this.transaction(() => {
      for (const group of this.listGroupExtensionDefaults()) {
        if (!group.extensions.includes(id)) continue;
        this.query(`UPDATE groups SET extension_defaults_json = ? WHERE name = ?`)
          .run(JSON.stringify(group.extensions.filter((item) => item !== id)), group.name);
      }
      const rows = this.query<{ id: string; extensions_json: string }, [string]>(
          `SELECT id, extensions_json FROM profiles WHERE trashed_at = 0 AND instr(extensions_json, ?) > 0`,
        )
        .all(id);
      const upd = this.query(`UPDATE profiles SET extensions_json = ? WHERE id = ?`);
      for (const row of rows) {
        const list = safeParse<string[]>(row.extensions_json, []);
        if (!list.includes(id)) continue;
        upd.run(JSON.stringify(list.filter((item) => item !== id)), row.id);
      }
    });
    unassign();
    this.bumpRosterRevision();
  }

  /**
   * Add or remove one extension id across many profiles (bulk assign). The
   * assignment list is treated as a set (no duplicates). Unknown profile ids are
   * skipped. Returns how many profiles changed.
   */
  assignExtension(ids: string[], extId: string, add: boolean): number {
    return this.assignExtensionBatch(ids, extId, add);
  }

  /** Transactional narrow-column bulk extension assignment (zero full-profile JSON deserialization). */
  assignExtensionBatch(ids: readonly string[], extId: string, add: boolean): number {
    if (ids.length === 0) return 0;
    const changed = this.transaction(() => {
      const sel = this.query<{ extensions_json: string }, [string]>(
        `SELECT extensions_json FROM profiles WHERE id = ? AND trashed_at = 0`,
      );
      const upd = this.query(`UPDATE profiles SET extensions_json = ? WHERE id = ?`);
      let count = 0;
      for (const id of ids) {
        const row = sel.get(id);
        if (!row) continue;
        const current = safeParse<string[]>(row.extensions_json, []);
        const set = new Set(current);
        const had = set.has(extId);
        if (add) set.add(extId);
        else set.delete(extId);
        if (set.size === current.length && had === add) continue;
        upd.run(JSON.stringify([...set]), id);
        count++;
      }
      return count;
    })();
    if (changed > 0) this.bumpRosterRevision();
    return changed;
  }

  /**
   * Rows for the AdsPower-compatible /api/v1/user/list + group/list facade.
   * `serial` is the SQLite rowid (stable — upsert uses ON CONFLICT DO UPDATE,
   * not REPLACE), standing in for AdsPower's serial_number. Timestamps are ms.
   */
  listUserRecords(): Array<{
    id: string;
    name: string;
    group: string;
    createdAt: number;
    lastOpenAt: number;
    serial: number;
    fpVerdict: string;
    fpCapturedAt: string;
  }> {
    return this.query<any, []>(
        `SELECT profile_id AS id, name, "group" AS grp, created_at AS c, last_open_at AS l, serial AS s,
                fp_verdict_json AS fpv, fp_captured_at AS fpc
           FROM profile_projections WHERE trashed_at = 0 ORDER BY serial`,
      )
      .all()
      .map((r) => ({
        id: r.id,
        name: r.name ?? "",
        group: r.grp ?? "",
        createdAt: r.c ?? 0,
        lastOpenAt: r.l ?? 0,
        serial: r.s,
        fpVerdict: r.fpv ? safeParse<{ verdict?: string }>(r.fpv, {}).verdict ?? "" : "",
        fpCapturedAt: r.fpc ?? "",
      }));
  }

  /** This profile's serial (SQLite rowid) — AdsPower's serial_number stand-in. Null if unknown. */
  getSerial(profileId: string): number | null {
    const row = this.query<{ s: number }, [string]>(`SELECT rowid AS s FROM profiles WHERE id = ?`)
      .get(profileId);
    return row ? row.s : null;
  }

  /**
   * Per-profile bookkeeping the roster shows but that does not live on Profile:
   * the serial (rowid) plus creation/last-open timestamps. One query for a whole
   * roster render rather than a lookup per row.
   */
  listProfileMeta(): Map<string, { serial: number; createdAt: number; lastOpenAt: number }> {
    return new Map(
      this.query<{ id: string; s: number; c: number; l: number }, []>(
          `SELECT profile_id AS id, serial AS s, created_at AS c, last_open_at AS l FROM profile_projections WHERE trashed_at = 0`,
        )
        .all()
        .map((row) => [row.id, { serial: row.s, createdAt: row.c ?? 0, lastOpenAt: row.l ?? 0 }] as const),
    );
  }

  recordLaunch(info: LaunchInfo): void {
    const firefox = info as LaunchInfo & {
      engine?: "chromium" | "firefox";
      firefoxOwner?: unknown;
      ownerBinaryPath?: string;
    };
    this.query(
        `INSERT INTO launches
           (profile_id, pid, debug_port, ws, started_at, relay_port, session_base_version,
            binary_path, user_data_dir, binary_sha256, persona_digest, headless,
            search_bootstrap_revision, process_group_id, root_start_time,
            engine, firefox_owner_json, owner_binary_path, persona_json)
         VALUES ($id,$pid,$port,$ws,$at,$relay,$base,$binary,$data,$binary_sha,$persona,$headless,$search_bootstrap,$pgid,$root_start,
                 $engine,$firefox_owner,$owner_binary,$persona_json)
         ON CONFLICT(profile_id) DO UPDATE SET
           pid=$pid, debug_port=$port, ws=$ws, started_at=$at, relay_port=$relay,
           session_base_version=$base, binary_path=$binary, user_data_dir=$data,
           binary_sha256=$binary_sha, persona_digest=$persona, headless=$headless,
           search_bootstrap_revision=$search_bootstrap,
           process_group_id=$pgid, root_start_time=$root_start,
           engine=$engine, firefox_owner_json=$firefox_owner, owner_binary_path=$owner_binary,
           persona_json=$persona_json`,
      )
      .run({
        $id: info.profileId,
        $pid: info.pid,
        $port: info.debugPort,
        $ws: info.ws,
        $at: info.startedAt,
        $relay: info.relayPort ?? null,
        $base: info.sessionBaseVersion ?? null,
        $binary: info.binaryPath ?? null,
        $data: info.userDataDir ?? null,
        $binary_sha: info.binarySha256 ?? null,
        $persona: info.personaDigest ?? null,
        $headless: info.headless === undefined ? null : Number(info.headless),
        $search_bootstrap: info.searchBootstrapRevision ?? null,
        $pgid: info.processGroupId ?? null,
        $root_start: info.rootStartTime ?? null,
        $engine: firefox.engine ?? null,
        $firefox_owner: firefox.firefoxOwner === undefined ? null : JSON.stringify(firefox.firefoxOwner),
        $owner_binary: firefox.ownerBinaryPath ?? null,
        $persona_json: info.persona ? JSON.stringify(info.persona) : null,
      });
    // Mirror the launch time onto the profile so the AdsPower user/list facade
    // can report last_open_time (the launches row is deleted on stop).
    this.query(`UPDATE profiles SET last_open_at = ? WHERE id = ?`).run(info.startedAt, info.profileId);
    this.query(`UPDATE profile_projections SET last_open_at = ? WHERE profile_id = ?`).run(info.startedAt, info.profileId);
    this.bumpRosterRevision();
  }

  /** Record the launch identity of a launch made before it was stored. */
  setLaunchPersona(profileId: string, startedAt: number, persona: LaunchPersona): void {
    this.query(`UPDATE launches SET persona_json = ? WHERE profile_id = ? AND started_at = ? AND persona_json IS NULL`)
      .run(JSON.stringify(persona), profileId, startedAt);
    this.bumpRosterRevision();
  }

  updateLaunchSessionBaseVersion(profileId: string, version: number): void {
    this.query(`UPDATE launches SET session_base_version = ? WHERE profile_id = ?`).run(version, profileId);
  }

  getLaunch(profileId: string): LaunchInfo | null {
    const row = this.query<any, [string]>(`SELECT * FROM launches WHERE profile_id = ?`)
      .get(profileId);
    return row ? rowToLaunch(row) : null;
  }

  listLaunches(): LaunchInfo[] {
    return this.query<any, []>(`SELECT * FROM launches`).all().map(rowToLaunch);
  }

  clearLaunch(profileId: string): void {
    this.transaction(() => {
      this.query(`DELETE FROM launches WHERE profile_id = ?`).run(profileId);
      this.completeClosedFingerprints(profileId);
    })();
    this.bumpRosterRevision();
  }

  // ---- Local proxy subscriptions & reusable node pool ----------------------

  listProxySubscriptions(): ProxySubscription[] {
    return this.query<any, []>(`SELECT * FROM proxy_subscriptions ORDER BY created_at DESC, rowid DESC`)
      .all()
      .map(rowToProxySubscription);
  }

  getProxySubscription(id: string): ProxySubscription | null {
    const row = this.query<any, [string]>(`SELECT * FROM proxy_subscriptions WHERE id = ?`)
      .get(id);
    return row ? rowToProxySubscription(row) : null;
  }

  upsertProxySubscription(sub: ProxySubscription): void {
    this.query(
      `INSERT INTO proxy_subscriptions (id, name, url, node_count, last_updated_at, last_error, user_info_json, created_at)
       VALUES ($id, $name, $url, $nodeCount, $lastUpdatedAt, $lastError, $userInfo, $createdAt)
       ON CONFLICT(id) DO UPDATE SET
         name=excluded.name, url=excluded.url, node_count=excluded.node_count,
         last_updated_at=excluded.last_updated_at, last_error=excluded.last_error,
         user_info_json=excluded.user_info_json`,
    ).run({
      $id: sub.id,
      $name: sub.name,
      $url: sub.url,
      $nodeCount: sub.nodeCount,
      $lastUpdatedAt: sub.lastUpdatedAt,
      $lastError: sub.lastError,
      $userInfo: sub.userInfo ? JSON.stringify(sub.userInfo) : "",
      $createdAt: sub.createdAt || Date.now(),
    });
    this.bumpProxyHealthRevision();
  }

  deleteProxySubscription(id: string, removeNodes = true): boolean {
    let deleted = false;
    this.transaction(() => {
      if (removeNodes) {
        this.query(`DELETE FROM proxy_nodes WHERE subscription_id = ?`).run(id);
      }
      const res = this.query(`DELETE FROM proxy_subscriptions WHERE id = ?`).run(id);
      deleted = res.changes > 0;
    })();
    if (deleted) this.bumpProxyHealthRevision();
    return deleted;
  }

  listProxyNodes(subscriptionId?: string): ProxyPoolNode[] {
    const rows = subscriptionId !== undefined
      ? this.query<any, [string]>(`SELECT * FROM proxy_nodes WHERE subscription_id = ? ORDER BY created_at DESC, rowid ASC`).all(subscriptionId)
      : this.query<any, []>(`SELECT * FROM proxy_nodes ORDER BY created_at DESC, rowid ASC`).all();
    const out: ProxyPoolNode[] = [];
    for (const row of rows) {
      const node = rowToProxyNode(row);
      if (node) out.push(node);
    }
    return out;
  }

  getProxyNode(id: string): ProxyPoolNode | null {
    const row = this.query<any, [string]>(`SELECT * FROM proxy_nodes WHERE id = ?`).get(id);
    return row ? rowToProxyNode(row) : null;
  }

  upsertProxyNode(node: ProxyPoolNode): void {
    this.upsertProxyNodesBatch([node]);
  }

  /** Atomically upsert many proxy pool nodes in a single SQLite transaction. */
  upsertProxyNodesBatch(nodes: readonly ProxyPoolNode[]): number {
    if (nodes.length === 0) return 0;
    const prepared = nodes.map((node) => {
      const normalized = normalizeProxySpec(node.proxy);
      if (!normalized) throw new Error("proxy node requires a valid proxy");
      return { node, normalized };
    });
    const now = Date.now();
    this.transaction(() => {
      const stmt = this.query(
        `INSERT INTO proxy_nodes
           (id, name, subscription_id, proxy_json, tags_json, last_status, last_reason, last_ip, last_country, last_city, last_isp, last_ip_type, last_risk_score, last_risk_level, last_risk_flags_json, last_latency_ms, last_checked_at, created_at)
         VALUES ($id, $name, $subId, $proxy, $tags, $status, $reason, $ip, $country, $city, $isp, $ipType, $riskScore, $riskLevel, $riskFlags, $latency, $checkedAt, $createdAt)
         ON CONFLICT(id) DO UPDATE SET
           name=excluded.name, subscription_id=excluded.subscription_id, proxy_json=excluded.proxy_json,
           tags_json=excluded.tags_json, last_status=excluded.last_status, last_reason=excluded.last_reason,
           last_ip=excluded.last_ip, last_country=excluded.last_country, last_city=excluded.last_city,
           last_isp=excluded.last_isp, last_ip_type=excluded.last_ip_type, last_risk_score=excluded.last_risk_score,
           last_risk_level=excluded.last_risk_level, last_risk_flags_json=excluded.last_risk_flags_json,
           last_latency_ms=excluded.last_latency_ms, last_checked_at=excluded.last_checked_at`,
      );
      for (const { node, normalized } of prepared) {
        stmt.run({
          $id: node.id,
          $name: node.name,
          $subId: node.subscriptionId ?? "",
          $proxy: JSON.stringify(normalized),
          $tags: JSON.stringify(node.tags ?? []),
          $status: node.lastStatus ?? "",
          $reason: node.lastReason ?? "",
          $ip: node.lastIp ?? "",
          $country: node.lastCountry ?? "",
          $city: node.lastCity ?? "",
          $isp: node.lastIsp ?? "",
          $ipType: node.lastIpType ?? "",
          $riskScore: node.lastRiskScore ?? null,
          $riskLevel: node.lastRiskLevel ?? "",
          $riskFlags: JSON.stringify(node.lastRiskFlags ?? []),
          $latency: node.lastLatencyMs ?? null,
          $checkedAt: node.lastCheckedAt ?? 0,
          $createdAt: node.createdAt || now,
        });
      }
    })();
    this.bumpProxyHealthRevision();
    return prepared.length;
  }

  replaceSubscriptionNodes(subscriptionId: string, nodes: ProxyPoolNode[]): number {
    let count = 0;
    this.transaction(() => {
      this.query(`DELETE FROM proxy_nodes WHERE subscription_id = ?`).run(subscriptionId);
      count = this.upsertProxyNodesBatch(nodes.map((node) => ({ ...node, subscriptionId })));
      this.query(`UPDATE proxy_subscriptions SET node_count = ?, last_updated_at = ?, last_error = '' WHERE id = ?`)
        .run(count, Date.now(), subscriptionId);
    })();
    this.bumpProxyHealthRevision();
    return count;
  }

  deleteProxyNodes(ids: string[]): number {
    if (!ids.length) return 0;
    let deleted = 0;
    this.transaction(() => {
      const del = this.query(`DELETE FROM proxy_nodes WHERE id = ?`);
      for (const id of ids) deleted += del.run(id).changes;
      this.db.exec(`
        UPDATE proxy_subscriptions
        SET node_count = (SELECT COUNT(*) FROM proxy_nodes WHERE proxy_nodes.subscription_id = proxy_subscriptions.id)
      `);
    })();
    if (deleted > 0) this.bumpProxyHealthRevision();
    return deleted;
  }

  /** Atomically replace the proxy subscriptions and node pool (used by WebDAV pull/sync). */
  replaceProxyPool(subscriptions: ProxySubscription[], nodes: ProxyPoolNode[]): void {
    this.transaction(() => {
      this.db.exec(`DELETE FROM proxy_nodes; DELETE FROM proxy_subscriptions;`);
      for (const sub of subscriptions) {
        this.upsertProxySubscription(sub);
      }
      this.upsertProxyNodesBatch(nodes);
      this.db.exec(`
        UPDATE proxy_subscriptions
        SET node_count = (SELECT COUNT(*) FROM proxy_nodes WHERE proxy_nodes.subscription_id = proxy_subscriptions.id)
      `);
    })();
    this.bumpProxyHealthRevision();
  }

  updateProxyNodeCheck(
    id: string,
    status: ProxyPoolNode["lastStatus"],
    ip: string,
    country: string,
    latencyMs: number | null,
    checkedAt = Date.now(),
    meta?: {
      reason?: string;
      city?: string;
      isp?: string;
      ipType?: ProxyPoolNode["lastIpType"];
      riskScore?: number | null;
      riskLevel?: ProxyPoolNode["lastRiskLevel"];
      riskFlags?: string[];
    },
  ): void {
    this.updateProxyNodeChecksBatch([{ id, status, ip, country, latencyMs, checkedAt, meta }]);
  }

  /** Batch-write proxy node check results in a single SQLite transaction. */
  updateProxyNodeChecksBatch(updates: readonly ProxyNodeCheckUpdate[]): number {
    if (updates.length === 0) return 0;
    const now = Date.now();
    const changed = this.transaction(() => {
      const stmt = this.query(
        `UPDATE proxy_nodes
         SET last_status = ?, last_reason = ?, last_ip = ?, last_country = ?, last_city = ?, last_isp = ?,
             last_ip_type = ?, last_risk_score = ?, last_risk_level = ?, last_risk_flags_json = ?,
             last_latency_ms = ?, last_checked_at = ?
         WHERE id = ?`,
      );
      let count = 0;
      for (const item of updates) {
        const res = stmt.run(
          item.status,
          item.meta?.reason ?? "",
          item.ip,
          item.country,
          item.meta?.city ?? "",
          item.meta?.isp ?? "",
          item.meta?.ipType ?? "",
          item.meta?.riskScore ?? null,
          item.meta?.riskLevel ?? "",
          JSON.stringify(item.meta?.riskFlags ?? []),
          item.latencyMs,
          item.checkedAt ?? now,
          item.id,
        );
        count += Number(res.changes);
      }
      return count;
    })();
    this.bumpProxyHealthRevision();
    return changed;
  }
}

function computeProxyId(identityKey: string): string {
  return new Bun.CryptoHasher("sha256").update(identityKey).digest("hex").slice(0, 32);
}

interface ProxyProjection {
  display: string | null;
  proxyId: string | null;
  identityKey: string | null;
  primaryKey: string | null;
  preKey: string | null;
  error: string | null;
}

function projectProxy(proxy: ProxySpec | null, proxyError?: string | null): ProxyProjection {
  const err = typeof proxyError === "string" ? proxyError.trim() : "";
  if (err) {
    return { display: null, proxyId: null, identityKey: null, primaryKey: null, preKey: null, error: err };
  }
  if (!proxy) {
    return { display: null, proxyId: null, identityKey: null, primaryKey: null, preKey: null, error: null };
  }
  const identityKey = proxyIdentityKey(proxy);
  let primaryKey: string | null = null;
  let preKey: string | null = null;
  if (proxy.preProxy) {
    const { preProxy: _pre, ...primaryOnly } = proxy;
    primaryKey = proxyIdentityKey(primaryOnly);
    preKey = proxyIdentityKey(proxy.preProxy);
  }
  return {
    display: isMihomoProxy(proxy) ? proxyDisplaySummary(proxy) : proxyHostPort(proxy),
    proxyId: computeProxyId(identityKey),
    identityKey,
    primaryKey,
    preKey,
    error: null,
  };
}

function rowToProxySubscription(row: any): ProxySubscription {
  return {
    id: String(row.id),
    name: String(row.name ?? ""),
    url: String(row.url ?? ""),
    nodeCount: Number(row.node_count ?? 0),
    lastUpdatedAt: Number(row.last_updated_at ?? 0),
    lastError: String(row.last_error ?? ""),
    ...optionalJson<ProxySubscription["userInfo"]>("userInfo", row.user_info_json),
    createdAt: Number(row.created_at ?? 0),
  };
}

function rowToProxyNode(row: any): ProxyPoolNode | null {
  try {
    const parsed = JSON.parse(String(row.proxy_json ?? "")) as ProxySpec;
    const proxy = normalizeProxySpec(parsed);
    if (!proxy) return null;
    const status = String(row.last_status ?? "");
    const lastStatus = (status === "working" || status === "unstable" || status === "failed" || status === "unavailable" ? status : "") as ProxyPoolNode["lastStatus"];
    const riskLevelRaw = String(row.last_risk_level ?? "");
    const lastRiskLevel = (riskLevelRaw === "low" || riskLevelRaw === "medium" || riskLevelRaw === "high" ? riskLevelRaw : "") as NonNullable<ProxyPoolNode["lastRiskLevel"]>;
    const ipTypeRaw = String(row.last_ip_type ?? "");
    const lastIpType = (
      ipTypeRaw === "residential" || ipTypeRaw === "mobile" || ipTypeRaw === "datacenter"
      || ipTypeRaw === "vpn" || ipTypeRaw === "proxy" || ipTypeRaw === "tor" || ipTypeRaw === "unknown"
        ? ipTypeRaw
        : ""
    ) as NonNullable<ProxyPoolNode["lastIpType"]>;
    return {
      id: String(row.id),
      name: String(row.name ?? ""),
      subscriptionId: String(row.subscription_id ?? ""),
      proxy,
      tags: safeParse<string[]>(row.tags_json, []),
      lastStatus,
      lastReason: String(row.last_reason ?? ""),
      lastIp: String(row.last_ip ?? ""),
      lastCountry: String(row.last_country ?? ""),
      lastCity: String(row.last_city ?? ""),
      lastIsp: String(row.last_isp ?? ""),
      lastIpType,
      lastRiskScore: row.last_risk_score == null ? null : Number(row.last_risk_score),
      lastRiskLevel,
      lastRiskFlags: safeParse<string[]>(row.last_risk_flags_json, []),
      lastLatencyMs: row.last_latency_ms == null ? null : Number(row.last_latency_ms),
      lastCheckedAt: Number(row.last_checked_at ?? 0),
      createdAt: Number(row.created_at ?? 0),
    };
  } catch {
    return null;
  }
}

function normalizeExtensionIds(ids: string[]): string[] {
  return [...new Set(ids.map(String).map((id) => id.trim()).filter(Boolean))];
}

function sameStrings(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

/** Parse a JSON column defensively so one corrupt row can't break list/diagnose. */
function safeParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string" || raw === "") return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/**
 * Spread-friendly optional JSON column: absent (not `undefined`) when the
 * column is blank, so a profile that has never been probed does not carry
 * three explicit `undefined` keys into every comparison and serialization.
 */
function optionalJson<T>(key: string, raw: unknown): Record<string, T> {
  if (typeof raw !== "string" || raw === "") return {};
  try {
    return { [key]: JSON.parse(raw) as T };
  } catch {
    return {};
  }
}

function rowToProfile(row: any): Profile {
  const browser = normalizeProfileEngine(row.engine, readStoredFirefoxConfig(row.firefox_config_json));
  const stored = readStoredProxy(row.proxy_json, row.proxy_error);
  return {
    id: row.id,
    engine: browser.engine,
    ...(row.chromium_runtime ? { chromiumRuntime: normalizeChromiumRuntime(row.chromium_runtime, browser.engine) } : {}),
    ...(row.hardware_json ? { hardware: normalizeProfileHardware(JSON.parse(row.hardware_json)) } : {}),
    ...(row.identity_json ? { identity: normalizeProfileIdentity(JSON.parse(row.identity_json)) } : {}),
    ...(browser.firefox ? { firefox: browser.firefox } : {}),
    accId: row.acc_id ?? "",
    name: row.name ?? "",
    group: row.group ?? "",
    platform: row.platform ?? "",
    username: row.username ?? "",
    password: row.password ?? "",
    email: row.email ?? "",
    emailPassword: row.email_password ?? "",
    twofa: row.twofa ?? "",
    proxy: stored.proxy,
    ...(stored.error ? { proxyError: stored.error } : {}),
    extensions: safeParse<string[]>(row.extensions_json, []),
    tags: safeParse<string[]>(row.tags_json, []),
    customNo: typeof row.custom_no === "string" ? row.custom_no : "",
    ua: row.ua ?? "",
    timezone: row.timezone ?? "",
    ...(row.timezone_manual ? { timezoneManual: true } : {}),
    ...(row.locale_manual ? { localeManual: true } : {}),
    ...(row.block_media ? { blockMedia: true as const } : {}),
    ...(row.display_scale >= 1 ? { displayScale: row.display_scale } : {}),
    ...(row.locale ? { locale: row.locale } : {}),
    screenWidth: row.screen_width ?? 1920,
    screenHeight: row.screen_height ?? 1080,
    fingerprintSeed: row.fingerprint_seed,
    platformOs: row.platform_os ?? "",
    ...optionalJson<ObservedFingerprint>("fpObserved", row.fp_observed_json),
    ...optionalJson<ObservedFingerprint>("fpExpected", row.fp_expected_json),
    ...optionalJson<FingerprintVerdict>("fpVerdict", row.fp_verdict_json),
    cookies: safeParse<CookieRecord[]>(row.cookies_json, []),
    seeded: Boolean(row.seeded),
  };
}

function readStoredFirefoxConfig(raw: unknown): unknown {
  if (raw == null || raw === "") return undefined;
  if (typeof raw !== "string") throw new Error("invalid stored Firefox config encoding");
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error("invalid stored Firefox config JSON");
  }
}

function storedProfileEngine(value: unknown): ProfileEngine {
  if (value == null || value === "") return "chromium";
  if (value === "chromium" || value === "firefox") return value;
  throw new Error("unsupported stored profile engine");
}

function readStoredProxy(raw: unknown, quarantined: unknown): { proxy: ProxySpec | null; error?: string } {
  const priorError = typeof quarantined === "string" ? quarantined.trim() : "";
  if (priorError) return { proxy: null, error: priorError };
  if (raw == null || raw === "") return { proxy: null };
  if (typeof raw !== "string") return { proxy: null, error: "invalid stored proxy encoding" };
  let parsed: ProxySpec | null;
  try {
    parsed = JSON.parse(raw) as ProxySpec | null;
  } catch {
    return { proxy: null, error: "invalid stored proxy JSON" };
  }
  try {
    return { proxy: normalizeProxySpec(parsed) };
  } catch (error) {
    return { proxy: null, error: error instanceof Error ? error.message : String(error) };
  }
}

function rowToLaunch(row: any): LaunchInfo {
  const engine = readStoredLaunchEngine(row.engine);
  const firefoxOwner = readStoredFirefoxOwner(row.firefox_owner_json);
  return {
    profileId: row.profile_id,
    pid: row.pid,
    debugPort: row.debug_port,
    ws: row.ws,
    startedAt: row.started_at,
    relayPort: row.relay_port ?? undefined,
    sessionBaseVersion: row.session_base_version ?? undefined,
    binaryPath: row.binary_path ?? undefined,
    userDataDir: row.user_data_dir ?? undefined,
    binarySha256: row.binary_sha256 ?? undefined,
    personaDigest: row.persona_digest ?? undefined,
    headless: row.headless == null ? undefined : Boolean(row.headless),
    searchBootstrapRevision: row.search_bootstrap_revision ?? undefined,
    processGroupId: row.process_group_id ?? undefined,
    rootStartTime: row.root_start_time ?? undefined,
    ...(engine ? { engine } : {}),
    ...(firefoxOwner === undefined ? {} : { firefoxOwner }),
    ...(row.owner_binary_path ? { ownerBinaryPath: row.owner_binary_path } : {}),
    ...(row.persona_json ? { persona: JSON.parse(row.persona_json) } : {}),
  } as LaunchInfo;
}

function readStoredLaunchEngine(value: unknown): "chromium" | "firefox" | undefined {
  if (value == null || value === "") return undefined;
  if (value === "chromium" || value === "firefox") return value;
  throw new Error("unsupported stored launch engine");
}

function readStoredFirefoxOwner(raw: unknown): unknown {
  if (raw == null || raw === "") return undefined;
  if (typeof raw !== "string") throw new Error("invalid stored Firefox owner encoding");
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error("invalid stored Firefox owner JSON");
  }
}
