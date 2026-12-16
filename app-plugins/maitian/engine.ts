/**
 * Maitian Multi-Account Operations Engine, Background Scheduler, and Local HTTP Router.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import type { BuiltInPluginContext, BuiltInPluginDefinition, BuiltInPluginManifest, BuiltInPluginRuntime } from "../registry.ts";
import { buildEpisodeReview, episodeNick, shortEpisodeTitle } from "./review.ts";
import {
  buildAccountAnalytics,
  computeCohort72hCurve,
  computeDailyTraffic,
  computeFollowerStats,
  type MatrixTodoItem,
} from "./analytics.ts";
import { sendMaitianFeishuNotification } from "./feishu.ts";
import {
  auditBundleFingerprint,
  bjDayOf,
  maitianDatabasePath,
  MaitianOpsStore,
  purgeMaitianDataDir,
  resolveMaitianPluginAdapter,
} from "./store.ts";
import {
  AUDIT_STATUS_CN,
  DEFAULT_MAITIAN_PLATFORMS,
  hasPlatformSubmissionEvidence,
  KEEP_ALIVE_URLS,
  LOCKED_TASK_STATES,
  LOGIN_CHECK_URLS,
  MAITIAN_PLUGIN_ID,
  MAITIAN_ROUTE_SLUG,
  PLATFORM_NAMES,
  TASK_STATE_CN,
  UNCONFIRMED_CLICK_RE,
  XHS_DATA_ANALYSIS_URL,
  type ActiveOpsJobView,
  type LoginCheckStatus,
  type MaitianAuditStatus,
  type MaitianPlatformId,
  type MaitianScanResult,
  type MaitianTaskState,
  type OpsAccount,
  type OpsEpisodeRow,
  type OpsMetricInput,
  type OpsTaskRow,
} from "./types.ts";
import {
  isBeijingNightWindow,
  runMaitianIsolatedWorker,
  validateMaitianProjectDir,
  type MaitianWorkerProgress,
  type MaitianWorkerRequest,
} from "./worker.ts";

export const MAITIAN_MANIFEST: BuiltInPluginManifest = {
  id: MAITIAN_PLUGIN_ID,
  routeSlug: MAITIAN_ROUTE_SLUG,
  name: "麦田多账号运营中心 (Maitian Ops)",
  version: "1.0.0",
  navLabel: "Ops Center",
  description: "内置多账号短视频运营矩阵看板、单账号麦田分发工作台、按账号隔离的 CDP 全自动填表/发布引擎与后台持续保活 & 流量粉丝自动采集调度器。",
  highlights: [
    "总账号运营矩阵看板 + 点击下钻单账号专属麦田看板",
    "独立 ops.sqlite 多账号隔离存储，支持一键导入旧麦田目录（自动过滤 B 站历史垃圾）",
    "按账号隔离短生命周期 Worker 驱动环境 CDP，继承抖音双封面、小红书闭源 Shadow DOM、视频号 wujie 全部优化",
    "后台定时保活 + 自动持久化 Cookie 到环境库 + 自动扫描工程/取链/采粉丝与 72h 加密采流量",
  ],
};

function noStoreJson(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

interface PublishProject extends Record<string, any> {
  id: string;
  platforms: Record<string, Record<string, any>>;
}

function parsePublishProject(raw: unknown, path: string): PublishProject {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`${path} 必须是 JSON 对象`);
  const pj = raw as PublishProject;
  if (typeof pj.id !== "string" || !pj.id.trim()) throw new Error(`${path} 缺少工程 ID`);
  if (!pj.platforms || typeof pj.platforms !== "object" || Array.isArray(pj.platforms)
    || Object.values(pj.platforms).some((p) => !p || typeof p !== "object" || Array.isArray(p))) {
    throw new Error(`${path} 的 platforms 必须是平台配置对象`);
  }
  if (pj.schedule != null && pj.schedule !== "" && (typeof pj.schedule !== "string" || !Number.isFinite(Date.parse(pj.schedule)))) {
    throw new Error(`${path} 的计划发布时间无效`);
  }
  if (pj.episode != null && !Number.isFinite(Number(pj.episode))) throw new Error(`${path} 的期数无效`);
  return pj.schedule === "" ? { ...pj, schedule: null } : pj;
}

function readPublishJson(dir: string): PublishProject {
  const path = join(dir, "publish.json");
  return parsePublishProject(JSON.parse(readFileSync(path, "utf8")), path);
}

interface HydratedPublishRecordEntry {
  url: string;
  detail: string;
  publishedAt?: string;
}

function sanitizePublishedRecordUrl(platform: string, rawUrl: unknown): { url: string; invalid: boolean } {
  if (rawUrl === undefined || rawUrl === null) return { url: "", invalid: false };
  if (typeof rawUrl !== "string") return { url: "", invalid: true };
  const trimmed = rawUrl.trim();
  if (!trimmed) return { url: "", invalid: false };
  if (!URL.canParse(trimmed)) return { url: "", invalid: true };
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "https:") return { url: "", invalid: true };
  if (platform === "douyin") {
    return /(^|\.)douyin\.com$/.test(parsed.hostname) && /^\/video\/\d+\/?$/.test(parsed.pathname)
      ? { url: trimmed, invalid: false }
      : { url: "", invalid: true };
  }
  if (platform === "xhs") {
    return /(^|\.)xiaohongshu\.com$/.test(parsed.hostname) && /^\/(?:explore|discovery\/item)\/[\w-]+\/?$/.test(parsed.pathname)
      ? { url: trimmed, invalid: false }
      : { url: "", invalid: true };
  }
  if (platform === "channels") {
    if (!parsed.hostname.endsWith(".video.qq.com") && parsed.hostname !== "channels.weixin.qq.com") {
      return { url: "", invalid: true };
    }
    const keys = parsed.searchParams.getAll("encfilekey");
    if (keys.length > 1 || (keys.length === 1 && !keys[0])) return { url: "", invalid: true };
    return { url: trimmed, invalid: false };
  }
  return parsed.hostname ? { url: trimmed, invalid: false } : { url: "", invalid: true };
}

function normalizeRecordPublishedAt(raw: unknown, maxMs: number): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const ms = Date.parse(trimmed);
  const ceiling = Math.min(maxMs, Date.now());
  if (!Number.isFinite(ms) || ms <= 0 || ms > ceiling) return undefined;
  return new Date(ms).toISOString();
}

function readPublishRecordJson(
  dir: string,
  accountId: string,
  episodeId: string,
  maxMs: number,
): { entries: Map<string, HydratedPublishRecordEntry>; warnings: string[]; hasExplicitAccountId: boolean } {
  const entries = new Map<string, HydratedPublishRecordEntry>();
  const warnings: string[] = [];
  const recordPath = join(dir, "发布记录.json");
  if (!existsSync(recordPath)) return { entries, warnings, hasExplicitAccountId: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(recordPath, "utf8"));
  } catch (error) {
    warnings.push(`无法读取 ${recordPath}：${errorMessage(error)}`);
    return { entries, warnings, hasExplicitAccountId: false };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    warnings.push(`无法读取 ${recordPath}：文件内容必须是 JSON 对象`);
    return { entries, warnings, hasExplicitAccountId: false };
  }
  const record = parsed as Record<string, unknown>;
  const explicitAccountId = typeof record.accountId === "string" ? record.accountId.trim() : "";
  if (explicitAccountId && explicitAccountId !== accountId) {
    return { entries, warnings, hasExplicitAccountId: true };
  }
  const explicitEpisodeId = typeof record.episodeId === "string" ? record.episodeId.trim() : "";
  if (explicitEpisodeId && explicitEpisodeId !== episodeId) {
    warnings.push(`${recordPath} 的工程 ID（${explicitEpisodeId}）与当前期数（${episodeId}）不一致，已忽略`);
    return { entries, warnings, hasExplicitAccountId: Boolean(explicitAccountId) };
  }
  if (!record.platforms || typeof record.platforms !== "object" || Array.isArray(record.platforms)) {
    if (record.platforms !== undefined) warnings.push(`无法读取 ${recordPath}：platforms 字段必须是对象`);
    return { entries, warnings, hasExplicitAccountId: Boolean(explicitAccountId) };
  }
  const fallbackPublishedAt = normalizeRecordPublishedAt(record.updatedAt, maxMs);
  for (const [rawKey, rawItem] of Object.entries(record.platforms as Record<string, unknown>)) {
    const platform = rawKey.trim().toLowerCase();
    if (!platform || platform === "bilibili") continue;
    if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) continue;
    const item = rawItem as Record<string, unknown>;
    const stateText = typeof item.state === "string" ? item.state.trim() : "";
    if (stateText !== "已发布" && stateText !== "published" && stateText !== "已上线") continue;
    const { url, invalid } = sanitizePublishedRecordUrl(platform, item.url);
    if (invalid) {
      warnings.push(`${recordPath} 中 ${PLATFORM_NAMES[platform] || platform} 的链接格式无效，已忽略链接`);
    }
    const detail = typeof item.detail === "string" ? item.detail.trim().slice(0, 200) : "";
    const publishedAt = normalizeRecordPublishedAt(item.publishedAt, maxMs) ?? fallbackPublishedAt;
    // Require either a valid platform URL or clean explicit publish evidence (never hydrate malformed-only entries)
    if (!url && (invalid || (!detail && !publishedAt))) continue;
    entries.set(platform, {
      url,
      detail: detail || "已发布",
      ...(publishedAt ? { publishedAt } : {}),
    });
  }
  return { entries, warnings, hasExplicitAccountId: Boolean(explicitAccountId) };
}

function platformTimeMs(time: number | string): number {
  if (typeof time === "number") return time;
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(time)) return Date.parse(time);
  const match = time.match(/^(\d{4})[年/-](\d{1,2})[月/-](\d{1,2})日?[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
  if (!match) return NaN;
  const [, year, month, day, hour, minute, second = "00"] = match;
  return Date.parse(`${year}-${month!.padStart(2, "0")}-${day!.padStart(2, "0")}T${hour!.padStart(2, "0")}:${minute}:${second}+08:00`);
}

function formatPlatformTime(ms: number): string {
  return new Date(ms + 8 * 3_600_000).toISOString().slice(0, 16).replace("T", " ");
}

function workLinkKey(platform: string, value: string): string {
  if (!URL.canParse(value)) return value;
  const url = new URL(value);
  if (url.protocol !== "https:") return value;
  if (platform === "channels" && url.hostname.endsWith(".video.qq.com")) {
    const key = url.searchParams.get("encfilekey");
    if (key) return key;
  }
  if (platform === "douyin" && /(^|\.)douyin\.com$/.test(url.hostname)) {
    const id = url.pathname.match(/^\/video\/(\d+)\/?$/)?.[1];
    if (id) return id;
  }
  if (platform === "xhs" && /(^|\.)xiaohongshu\.com$/.test(url.hostname)) {
    const id = url.pathname.match(/^\/(?:explore|discovery\/item)\/([\w-]+)\/?$/)?.[1];
    if (id) return id;
  }
  return value;
}

class OpsResultError extends Error {
  constructor(message: string, readonly result: unknown) {
    super(message);
  }
}

interface InternalRunningJob extends ActiveOpsJobView {
  generation: number;
  controller: AbortController;
  promise: Promise<unknown>;
  release?: { episodeId: string; platforms: MaitianPlatformId[] };
}

type PlatformCheck = { status: LoginCheckStatus; url: string; reason: string };
type LinkResult = {
  status: string;
  url: string;
  note?: string;
  time?: string | number | null;
  createTime?: number | null;
  matchedBy?: "id" | "title";
  candidateUrl?: string;
  auditStatus?: MaitianAuditStatus;
  auditReason?: string;
};
type SubmitOutcome = { state: "scheduled" | "published" | "awaiting_user" | "submission_unknown"; detail: string; url?: string };
const METRIC_PLATFORMS: readonly string[] = DEFAULT_MAITIAN_PLATFORMS;
const INTERRUPTED_RELEASE_MESSAGE = "发布任务中断，需先回查平台结果";
const LEGACY_UPLOAD_TIMEOUT = "上传页 60 秒没打开（可能没登录或网络慢）";
const MAX_SYNC_MISS_RETRIES = 3;
const SYNC_MISS_RE = /未找到精确匹配|未找到已登记作品|未找到与已登记媒体身份一致的作品/;

function isWithinDirectory(baseDir: string, candidatePath: string): boolean {
  const rel = relative(baseDir, candidatePath);
  return Boolean(rel && rel !== "." && !rel.startsWith("..") && !isAbsolute(rel));
}

function resolvePathInsideDir(baseDir: string, candidatePath: string): string | null {
  if (!baseDir || !candidatePath) return null;
  const resolvedBase = resolve(baseDir);
  const resolvedCand = resolve(resolvedBase, candidatePath);
  if (!existsSync(resolvedBase) || !existsSync(resolvedCand)) return null;
  const baseReal = realpathSync(resolvedBase);
  const candReal = realpathSync(resolvedCand);
  return isWithinDirectory(baseReal, candReal) ? candReal : null;
}

export function collisionFreeArchiveKey(raw: string): string {
  const base = String(raw || "").replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 48) || "_";
  const hash = createHash("sha256").update(String(raw || "")).digest("hex").slice(0, 12);
  return `${base}-${hash}`;
}

function legacySafeArchiveSegment(raw: string): string {
  const cleaned = String(raw || "").replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "_");
  return cleaned || "_";
}

function detectVerifiedRasterMime(buf: Buffer): "image/png" | "image/jpeg" | "image/webp" | null {
  if (buf.length >= 8 && buf.toString("hex", 0, 8) === "89504e470d0a1a0a") return "image/png";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP") return "image/webp";
  return null;
}

function fileStatSignature(filePath: string): string {
  if (!filePath || !existsSync(filePath)) return "missing";
  const st = statSync(filePath);
  return `${st.size}:${Math.trunc(st.mtimeMs)}`;
}

export function computePlatformMediaFingerprint(epDir: string, project: PublishProject, platform: string): string {
  const p = project.platforms?.[platform] ?? {};
  const videoRel = String(p.video || project.video || "");
  const videoPath = videoRel && epDir ? resolve(epDir, videoRel) : "";
  const coverKeys = Array.isArray(p.covers) ? p.covers.map(String) : Object.keys(project.covers ?? {});
  const coversSig = coverKeys.sort().map((k) => {
    const rel = project.covers?.[k];
    const abs = typeof rel === "string" && rel && epDir ? resolve(epDir, rel) : "";
    return `${k}:${rel || ""}:${fileStatSignature(abs)}`;
  });
  const payload = JSON.stringify({
    platform,
    schedule: project.schedule ?? null,
    videoRel,
    videoSig: fileStatSignature(videoPath),
    coversSig,
    title: p.title ?? "",
    shortTitle: p.shortTitle ?? "",
    body: p.body ?? p.desc ?? p.text ?? p.description ?? p.caption ?? "",
    topics: Array.isArray(p.topics) ? p.topics : Array.isArray(p.tags) ? p.tags : [],
  });
  return createHash("sha256").update(payload).digest("hex");
}

const LOGIN_CHECK_FAILURE_PREFIX = "登录检查失败：";
const JOB_WARNING_LABELS = {
  "keepalive-error": "上次保活失败",
  "doctor-error": "上次登录体检失败",
  "metrics-error": "上次流量采集失败",
  "followers-error": "上次粉丝采集失败",
  "daily-collect-error": "上次每日采集失败",
} as const;

export interface MaitianWorkerRunner {
  <T = any>(
    request: MaitianWorkerRequest,
    onProgress?: (event: MaitianWorkerProgress) => void,
  ): { promise: Promise<T>; abort: () => void };
}

function configuredLegacyMaitianDirs(): string[] {
  const raw = process.env.MAITIAN_LEGACY_DIRS?.trim();
  if (!raw) return [];
  return raw
    .split(/[\r\n;,]+/)
    .map((entry) => entry.trim())
    .filter((dir) => dir.length > 0 && existsSync(join(dir, "config.json")));
}

export class MaitianOpsRuntime implements BuiltInPluginRuntime {
  readonly manifest = MAITIAN_MANIFEST;
  private readonly ctx: BuiltInPluginContext;
  private readonly workerRunner: MaitianWorkerRunner;
  private readonly nowFn: () => number;
  private readonly feishuApiBase?: string;
  private readonly feishuEnvPath?: string;
  private readonly allowLoopbackFeishuHttp: boolean;
  private opsStore: MaitianOpsStore | null = null;
  private schedulerTimer: ReturnType<typeof setInterval> | null = null;
  private schedulerTick: Promise<void> | null = null;
  private stopPromise: Promise<void> | null = null;
  private stopped = false;
  private generation = 0;
  private readonly shutdown = new AbortController();
  private readonly deletedAccountIds = new Set<string>();

  private readonly activeByAccount = new Map<string, InternalRunningJob>();
  private readonly activeByProfile = new Map<string, InternalRunningJob>();
  private readonly profileLastActiveAt = new Map<string, number>();
  private readonly maitianOwnedLaunches = new Map<string, string>();
  private readonly activeStaggerReservations = new Map<string, { accountId: string; accountName: string; ts: number }>();
  private readonly recentJobs: ActiveOpsJobView[] = [];

  constructor(
    ctx: BuiltInPluginContext,
    workerRunner: MaitianWorkerRunner = runMaitianIsolatedWorker,
    options?: { now?: () => number; feishuApiBase?: string; feishuEnvPath?: string; allowLoopbackFeishuHttp?: boolean },
  ) {
    this.ctx = ctx;
    this.workerRunner = workerRunner;
    this.nowFn = options?.now ?? Date.now;
    this.feishuApiBase = options?.feishuApiBase;
    this.feishuEnvPath = options?.feishuEnvPath;
    this.allowLoopbackFeishuHttp = options?.allowLoopbackFeishuHttp === true;
  }

  get store(): MaitianOpsStore {
    if (this.stopped) throw new Error("麦田运营中心已停止");
    if (!this.opsStore) {
      this.opsStore = new MaitianOpsStore(maitianDatabasePath(this.ctx.stateRoot));
    }
    return this.opsStore;
  }

  start(installOptions?: Record<string, unknown>): void {
    const store = this.store;
    if (installOptions && typeof installOptions.pluginDir === "string" && installOptions.pluginDir.trim()) {
      store.saveGlobalSettings({ pluginDir: installOptions.pluginDir.trim() });
    }
    if (!this.schedulerTimer) {
      store.transaction(() => {
        const legacyUploadFailures = store.query<{ accountId: string; episodeId: string; platform: string; state: string; detail: string }, []>(`
          SELECT account_id AS accountId, episode_id AS episodeId, platform, state, detail FROM ops_tasks
          WHERE state IN ('not_logged_in', 'submission_unknown') AND url = ''
        `).all();
        const lastReleaseEvent = store.query<{ action: string; result: string }, [string, string, string]>(`
          SELECT action, result FROM ops_logs WHERE account_id = ? AND episode_id = ? AND platform = ?
          AND action IN ('state', 'submit', 'mark') ORDER BY id DESC LIMIT 1
        `);
        for (const task of legacyUploadFailures) {
          let reason = task.detail;
          if (task.state === "submission_unknown") {
            if (!reason.startsWith(`${INTERRUPTED_RELEASE_MESSAGE}：状态未确认`)) continue;
            const event = lastReleaseEvent.get(task.accountId, task.episodeId, task.platform);
            const prefix = `${PLATFORM_NAMES[task.platform]} → 未登录（`;
            if (event?.action !== "state" || !event.result.startsWith(`${prefix}${LEGACY_UPLOAD_TIMEOUT}`)) continue;
            reason = event.result.slice(prefix.length, -1);
          }
          if (!reason.startsWith(LEGACY_UPLOAD_TIMEOUT)) continue;
          store.setTask(task.accountId, task.episodeId, task.platform, "failed", reason);
          store.log(task.accountId, task.episodeId, task.platform, "release-status-corrected", "上传页超时发生在提交前");
        }
        const interrupted = store.query<{ accountId: string; episodeId: string; platform: string; state: string; detail: string }, []>(`
          SELECT account_id AS accountId, episode_id AS episodeId, platform, state, detail FROM ops_tasks
          WHERE state IN ('pending', 'running', 'awaiting_user', 'failed', 'stopped')
        `).all();
        for (const task of interrupted) {
          if (task.state !== "pending" && task.state !== "running" && !UNCONFIRMED_CLICK_RE.test(task.detail)) continue;
          store.setTask(task.accountId, task.episodeId, task.platform, "submission_unknown", INTERRUPTED_RELEASE_MESSAGE);
          store.log(task.accountId, task.episodeId, task.platform, "release-interrupted", task.detail);
        }
      });
      // Check due background tasks every 60 seconds; unref so CLI tests never hang on exit.
      this.schedulerTimer = setInterval(() => {
        void this.runSchedulerTick().catch((error) => {
          this.ctx.log(`麦田调度执行失败：${errorMessage(error)}`);
        });
      }, 60_000);
      this.schedulerTimer.unref();
    }
  }

  stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    this.stopped = true;
    this.generation++;
    this.shutdown.abort(new Error("麦田运营中心已停止"));
    if (this.schedulerTimer) {
      clearInterval(this.schedulerTimer);
      this.schedulerTimer = null;
    }
    const jobs = [...this.activeByAccount.values()];
    for (const job of jobs) {
      job.controller.abort(new Error("麦田运营中心已停止"));
    }
    this.stopPromise = Promise.allSettled([...jobs.map((job) => job.promise), this.schedulerTick]).then(() => {
      const store = this.opsStore;
      if (store) {
        try {
          for (const job of jobs) {
            if (!job.release || this.deletedAccountIds.has(job.accountId)) continue;
            const { episodeId, platforms } = job.release;
            for (const platform of platforms) {
              const task = store.getTask(job.accountId, episodeId, platform);
              if (task?.state === "pending" || task?.state === "running") {
                store.setTask(job.accountId, episodeId, platform, "stopped", "运营中心已停止");
              }
            }
          }
        } finally {
          store.close();
        }
      }
      this.opsStore = null;
    });
    return this.stopPromise;
  }

  async uninstall(options: { purgeData?: boolean } = {}): Promise<void> {
    await this.stop();
    if (options.purgeData) {
      purgeMaitianDataDir(this.ctx.stateRoot);
    }
  }

  statusSummary(): Record<string, unknown> {
    const store = this.store;
    const settings = store.getGlobalSettings();
    const adapter = resolveMaitianPluginAdapter(settings.pluginDir, this.ctx.stateRoot);
    return {
      accountCount: store.listAccounts().length,
      schedulerEnabled: settings.schedulerEnabled,
      activeJobCount: this.activeByAccount.size,
      adapterFound: adapter.found,
      adapterVersion: adapter.version,
      adapterDir: adapter.dir,
    };
  }

  // ---- Filesystem Project Scanner (`scanPlans`) ----

  private projectDirectoryConflict(existing: OpsEpisodeRow | null, dir: string, project: PublishProject): string | null {
    if (!existing?.dir || relative(existing.dir, dir) === "") return null;
    // An unchanged project may have moved. A copy or edited replacement cannot reuse the old task history.
    if (!existsSync(join(existing.dir, "publish.json"))
      && isDeepStrictEqual(this.store.getSnapshot(existing.accountId, project.id)?.project, project)) return null;
    return `工程 ID ${project.id} 已登记到 ${existing.dir}，请先核对新目录 ${dir}`;
  }

  scanPlansForAccount(account: OpsAccount): MaitianScanResult {
    this.assertAccountActive(account);
    const result: MaitianScanResult = { added: [], updated: [], warnings: [], rootExists: true };
    const projects = new Map<string, { dir: string; project: PublishProject }>();
    const conflicts = new Set<string>();
    const walk = (dir: string, depth: number) => {
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (depth === 0 && (code === "ENOENT" || code === "ENOTDIR")) result.rootExists = false;
        result.warnings.push(`无法扫描工程目录 ${dir}：${errorMessage(error)}`);
        return;
      }
      if (entries.some((e) => e.isFile() && e.name === "publish.json")) {
        let pj: PublishProject;
        try {
          pj = readPublishJson(dir);
        } catch (error) {
          result.warnings.push(`无法读取 ${join(dir, "publish.json")}：${errorMessage(error)}`);
          return;
        }
        const previous = projects.get(pj.id);
        if (previous) {
          conflicts.add(pj.id);
          result.warnings.push(`工程 ID ${pj.id} 重复：${previous.dir} 与 ${dir}`);
          return;
        }
        projects.set(pj.id, { dir, project: pj });
        return;
      }
      if (depth < 3) {
        for (const e of entries) {
          if (e.isDirectory() && !e.name.startsWith(".") && !e.name.startsWith("_") && e.name !== "发布档案") {
            walk(join(dir, e.name), depth + 1);
          }
        }
      }
    };
    walk(account.rootPath, 0);
    for (const [id, { dir, project }] of projects) {
      if (conflicts.has(id)) continue;
      const existing = this.store.getEpisode(account.id, id);
      const conflict = this.projectDirectoryConflict(existing, dir, project);
      if (conflict) {
        result.warnings.push(conflict);
        continue;
      }
      const planned = this.savePlan(account, dir, project, result.warnings);
      if (planned.changed) (existing ? result.updated : result.added).push(planned.episode.name);
    }
    this.store.setMeta(account.id, "scanWarnings", JSON.stringify(result.warnings));
    for (const warning of result.warnings) this.store.log(account.id, "", "", "scan-warning", warning);
    return result;
  }

  registerPlannedDir(account: OpsAccount, dir: string): OpsEpisodeRow {
    const absDir = resolve(dir);
    return this.savePlan(account, absDir, readPublishJson(absDir)).episode;
  }

  private savePlan(account: OpsAccount, dir: string, pj: PublishProject, warningsOut?: string[]): { episode: OpsEpisodeRow; changed: boolean } {
    this.assertAccountActive(account);
    const store = this.store;
    const existing = store.getEpisode(account.id, pj.id);
    const conflict = this.projectDirectoryConflict(existing, dir, pj);
    if (conflict) throw new Error(conflict);
    const metadata = {
      id: pj.id,
      episode: pj.episode != null ? Number(pj.episode) : null,
      name: pj.name ? String(pj.name) : basename(dir),
      dir: resolve(dir),
      schedule: pj.schedule ? String(pj.schedule) : null,
    };
    const snapshotChanged = !isDeepStrictEqual(store.getSnapshot(account.id, pj.id)?.project, pj);
    const metadataChanged = !existing || existing.episode !== metadata.episode || existing.name !== metadata.name
      || existing.dir !== metadata.dir || existing.schedule !== metadata.schedule;
    const currentTasks = new Map(store.listTasks(account.id, pj.id).map((t) => [t.platform, t]));
    const platforms = new Set([...account.platforms, ...currentTasks.keys()]);

    const recordInfo = readPublishRecordJson(metadata.dir, account.id, pj.id, this.nowFn());
    const recordWarnings = [...recordInfo.warnings];
    let hydratedEntries = recordInfo.entries;
    if (hydratedEntries.size > 0 && !recordInfo.hasExplicitAccountId) {
      const sharedOther = store.query<{ cnt: number }, [string, string]>(
        "SELECT COUNT(DISTINCT account_id) AS cnt FROM ops_episodes WHERE dir = ? AND account_id <> ?",
      ).get(metadata.dir, account.id)?.cnt ?? 0;
      if (sharedOther > 0) hydratedEntries = new Map();
    }
    const findDuplicateProfileUrl = (platform: string, candidateUrl: string): string | null => {
      const linkKey = workLinkKey(platform, candidateUrl);
      if (!linkKey) return null;
      const dup = store.query<{ episodeId: string; url: string }, [string, string, string, string]>(`
        SELECT t.episode_id AS episodeId, t.url
        FROM ops_tasks t
        JOIN ops_accounts a ON a.id = t.account_id
        WHERE a.profile_id = ? AND t.platform = ? AND NOT (t.account_id = ? AND t.episode_id = ?) AND t.url <> ''
      `).all(account.profileId, platform, account.id, pj.id).find((candidate) => workLinkKey(platform, candidate.url) === linkKey);
      return dup ? dup.episodeId : null;
    };

    const changes: Array<{
      platform: string;
      state: "planned" | "skipped" | "published";
      detail: string;
      url?: string;
      publishedAt?: string;
      hydrated?: boolean;
    }> = [];
    for (const platform of platforms) {
      const task = currentTasks.get(platform);
      const config = account.platforms.includes(platform as MaitianPlatformId) ? pj.platforms[platform] : undefined;
      const recordEntry = hydratedEntries.get(platform);

      // Already published in DB: never downgrade or overwrite valid data, only backfill missing URL (and publishedAt if empty).
      if (task && task.state === "published") {
        if (!task.url && recordEntry?.url) {
          const dupEp = findDuplicateProfileUrl(platform, recordEntry.url);
          if (dupEp) {
            recordWarnings.push(`${join(metadata.dir, "发布记录.json")} 中 ${PLATFORM_NAMES[platform] || platform} 的链接已关联到 ${dupEp}，已跳过补全`);
          } else {
            changes.push({
              platform,
              state: "published",
              detail: task.detail || recordEntry.detail,
              url: recordEntry.url,
              ...(!task.publishedAt && recordEntry.publishedAt ? { publishedAt: recordEntry.publishedAt } : {}),
              hydrated: true,
            });
          }
        }
        continue;
      }

      if (task && task.state !== "planned" && task.state !== "skipped") continue;
      if (task && task.state === "skipped" && store.getMeta(account.id, `manualSkip:${pj.id}:${platform}`) === "1") continue;
      if (!config && !task) continue;

      // Hydrate new or planned platform from sibling 发布记录.json when explicitly marked 已发布.
      if ((!task || task.state === "planned") && config && !config.skip && recordEntry) {
        const dupEp = recordEntry.url ? findDuplicateProfileUrl(platform, recordEntry.url) : null;
        if (dupEp) {
          recordWarnings.push(`${join(metadata.dir, "发布记录.json")} 中 ${PLATFORM_NAMES[platform] || platform} 的链接已关联到 ${dupEp}，已跳过发布记录同步`);
        } else {
          changes.push({
            platform,
            state: "published",
            detail: recordEntry.detail,
            ...(recordEntry.url ? { url: recordEntry.url } : {}),
            ...(!task?.publishedAt && recordEntry.publishedAt ? { publishedAt: recordEntry.publishedAt } : {}),
            hydrated: true,
          });
          continue;
        }
      }

      const state = !config || config.skip ? "skipped" : "planned";
      const detail = !config ? "工程或账号未启用此平台" : config.skip ? String(config.skip).slice(0, 80) : "";
      if (!task || state !== task.state || detail !== task.detail) changes.push({ platform, state, detail });
    }
    if (recordWarnings.length) {
      if (warningsOut) warningsOut.push(...recordWarnings);
      else for (const w of recordWarnings) store.log(account.id, pj.id, "", "scan-warning", w);
    }
    const changed = metadataChanged || snapshotChanged || changes.length > 0;
    if (changed) {
      store.transaction(() => {
        if (metadataChanged) store.upsertEpisode(account.id, metadata);
        if (snapshotChanged) store.saveSnapshot(account.id, pj.id, pj, true);
        for (const task of changes) {
          store.setTask(account.id, pj.id, task.platform, task.state, task.detail, {
            ...(task.url !== undefined ? { url: task.url } : {}),
            ...(task.publishedAt !== undefined ? { publishedAt: task.publishedAt } : {}),
          });
          if (task.hydrated) {
            store.log(account.id, pj.id, task.platform, "plan-hydrate", task.url ? `从发布记录.json同步为已发布（${task.url}）` : `从发布记录.json同步为已发布（${task.detail}）`);
          }
        }
        store.log(account.id, pj.id, "", existing ? "plan-update" : "plan", metadata.dir);
      });
    }
    return { episode: store.getEpisode(account.id, pj.id)!, changed };
  }

  // ---- Per-Account Isolated Execution & Browser Lifecycle ----

  private isAccountActive(accountId: string, generation = this.generation): boolean {
    return !this.stopped && generation === this.generation && !this.deletedAccountIds.has(accountId);
  }

  private assertAccountActive(account: OpsAccount, generation = this.generation): void {
    if (!this.isAccountActive(account.id, generation)) throw new Error("运营任务已取消");
    const current = this.store.getAccount(account.id);
    if (!current || current.profileId !== account.profileId) throw new Error("运营账号或绑定的浏览器环境已变更");
  }

  private jobWarning(accountId: string, action: string, warning: string): void {
    if (!this.isAccountActive(accountId)) return;
    const job = this.activeByAccount.get(accountId);
    if (job) this.appendJobLog(job, `⚠️ ${warning}`);
    this.store.log(accountId, "", "", action, warning);
    this.ctx.log(warning);
  }

  private appendJobLog(job: InternalRunningJob, line: string): void {
    job.tail.push(line);
    if (job.tail.length > 30) job.tail.shift();
  }

  private async notifyAccount(account: OpsAccount, message: string, overrideWebhook?: string): Promise<boolean> {
    const liveAccount = this.store.getAccount(account.id);
    if (!liveAccount) return false;
    const webhook = overrideWebhook !== undefined ? overrideWebhook : liveAccount.feishuWebhook;
    if (!webhook) return false;
    const signal = this.activeByAccount.get(account.id)?.controller.signal ?? this.shutdown.signal;
    try {
      this.assertAccountActive(account);
      await sendMaitianFeishuNotification(webhook, message, {
        signal,
        apiBase: this.feishuApiBase,
        envPath: this.feishuEnvPath,
        now: this.nowFn,
        allowLoopbackHttp: this.allowLoopbackFeishuHttp,
      });
      return true;
    } catch (error) {
      this.jobWarning(account.id, "feishu-warning", `飞书提醒发送失败：${errorMessage(error)}`);
      return false;
    }
  }

  private async notifyAccountOnce(
    account: OpsAccount,
    dedupeKey: string,
    message: string,
    cooldownMs = 12 * 3_600_000,
  ): Promise<boolean> {
    const liveWebhook = this.store.getAccount(account.id)?.feishuWebhook ?? "";
    if (!liveWebhook) return false;
    const metaKey = `alert:${dedupeKey}`;
    const last = Number(this.store.getMeta(account.id, metaKey) || 0);
    const now = this.nowFn();
    if (last > 0 && now - last < cooldownMs) return false;
    const sent = await this.notifyAccount(account, message);
    if (sent && this.isAccountActive(account.id)) this.store.setMeta(account.id, metaKey, now);
    return sent;
  }

  private findProfileAutoPublishConflict(
    excludeAccountId: string | null,
    profileId: string,
    platforms: readonly string[],
    autoPlatforms: readonly string[],
  ): { otherAccount: OpsAccount; platforms: string[] } | null {
    const pid = profileId.trim();
    if (!pid) return null;
    const autoSet = new Set(autoPlatforms);
    const platSet = new Set(platforms);
    for (const other of this.store.listAccounts()) {
      if (other.id === excludeAccountId || other.profileId !== pid) continue;
      const otherAutoSet = new Set<string>(other.autoPlatforms);
      const overlap = [...new Set([...autoPlatforms, ...other.autoPlatforms])].filter(
        (p) => (autoSet.has(p) && other.platforms.includes(p as MaitianPlatformId))
          || (otherAutoSet.has(p) && platSet.has(p)),
      );
      if (overlap.length > 0) return { otherAccount: other, platforms: overlap };
    }
    return null;
  }

  private assertExclusiveProfileForAutoPublish(account: OpsAccount, autoPlatformsInRun: readonly string[]): void {
    if (!autoPlatformsInRun.length) return;
    for (const other of this.store.listAccounts()) {
      if (other.id === account.id || other.profileId !== account.profileId) continue;
      const overlap = autoPlatformsInRun.filter((p) => other.platforms.includes(p as MaitianPlatformId));
      if (overlap.length > 0) {
        const names = overlap.map((p) => PLATFORM_NAMES[p] || p).join("、");
        throw new Error(
          `同环境防串号拦截：环境 ${account.profileId} 同时绑定了账号「${other.name}」的 ${names}，无法确认当前登录归属，已阻止自动提交；请为不同运营账号绑定独立浏览器环境，或将冲突平台设为「只填不点发布」`,
        );
      }
    }
  }

  private acquirePublishStaggerSlot(
    account: OpsAccount,
    scheduleIso: string | null | undefined,
    autoPlatformsInRun: readonly string[],
    commitPersistent: boolean,
  ): void {
    const settings = this.store.getGlobalSettings();
    const now = this.nowFn();
    const hasAutoSubmit = autoPlatformsInRun.length > 0;
    if (settings.nightPublishGuard && hasAutoSubmit && !scheduleIso && isBeijingNightWindow(now)) {
      throw new Error("凌晨 00:00–07:29 高风控时段禁止立即自动发布，请改在白天 10:00–12:00 / 17:30–21:00 操作或设置白天定时时间");
    }
    if (settings.staggerMinutes > 0 && hasAutoSubmit && !scheduleIso) {
      const windowMs = settings.staggerMinutes * 60_000;
      const rawLast = this.store.getSetting("last_publish_event");
      if (rawLast) {
        const last = JSON.parse(rawLast) as { accountId?: string; accountName?: string; ts?: number };
        const elapsed = now - Number(last.ts || 0);
        if (last.accountId && last.accountId !== account.id && elapsed >= 0 && elapsed < windowMs) {
          const minsAgo = Math.max(1, Math.round(elapsed / 60_000));
          const remainMin = Math.max(1, Math.ceil((windowMs - elapsed) / 60_000));
          throw new Error(
            `双号防风控错峰保护：账号「${last.accountName || last.accountId}」在 ${minsAgo} 分钟前刚提交过作品，需错开至少 ${settings.staggerMinutes} 分钟（剩余 ${remainMin} 分钟），请稍后再发或设置错峰定时`,
          );
        }
      }
      for (const [otherId, reservation] of this.activeStaggerReservations.entries()) {
        const elapsed = now - reservation.ts;
        if (elapsed >= windowMs) {
          this.activeStaggerReservations.delete(otherId);
          continue;
        }
        if (otherId !== account.id && elapsed >= 0 && elapsed < windowMs) {
          const remainMin = Math.max(1, Math.ceil((windowMs - elapsed) / 60_000));
          throw new Error(
            `双号防风控错峰保护：账号「${reservation.accountName || otherId}」正在执行立即发布，需错开至少 ${settings.staggerMinutes} 分钟（剩余 ${remainMin} 分钟），请稍后再发或设置错峰定时`,
          );
        }
      }
      if (commitPersistent) {
        this.recordPublishEvent(account);
      } else {
        this.activeStaggerReservations.set(account.id, { accountId: account.id, accountName: account.name, ts: now });
      }
    }
    if (settings.staggerMinutes > 0 && scheduleIso) {
      const targetMs = Date.parse(scheduleIso);
      if (Number.isFinite(targetMs)) {
        const windowMs = settings.staggerMinutes * 60_000;
        for (const other of this.store.listAccounts()) {
          if (other.id === account.id || !other.enabled) continue;
          for (const otherEp of this.store.listEpisodes(other.id)) {
            if (!otherEp.schedule) continue;
            const otherMs = Date.parse(otherEp.schedule);
            if (!Number.isFinite(otherMs)) continue;
            const activeOther = this.store.listTasks(other.id, otherEp.id).some((t) =>
              t.state === "scheduled" || t.state === "awaiting_user" || t.state === "filled" || t.state === "running"
              || t.state === "submission_unknown" || t.state === "reviewing");
            if (activeOther && Math.abs(otherMs - targetMs) < windowMs) {
              throw new Error(
                `双号定时错峰拦截：账号「${other.name}」的「${shortEpisodeTitle(otherEp.name)}」已排期在 ${formatPlatformTime(otherMs)}，两号定时需至少错开 ${settings.staggerMinutes} 分钟`,
              );
            }
          }
        }
      }
    }
  }

  private recordPublishEvent(account: OpsAccount): void {
    this.store.setSetting("last_publish_event", JSON.stringify({
      accountId: account.id,
      accountName: account.name,
      ts: this.nowFn(),
    }));
  }

  private async runWorker<T>(
    account: OpsAccount,
    request: MaitianWorkerRequest,
    onProgress?: (event: MaitianWorkerProgress) => void,
  ): Promise<T> {
    const job = this.activeByAccount.get(account.id);
    const signal = job?.controller.signal ?? this.shutdown.signal;
    this.assertAccountActive(account, job?.generation);
    signal.throwIfAborted();
    const worker = this.workerRunner<T>(request, onProgress);
    signal.addEventListener("abort", worker.abort, { once: true });
    try {
      const result = await worker.promise;
      this.assertAccountActive(account, job?.generation);
      return result;
    } finally {
      signal.removeEventListener("abort", worker.abort);
    }
  }

  private episodeArchiveDir(accountId: string, episodeId: string): string {
    const root = resolve(dirname(this.store.dbPath), "archives");
    const target = resolve(root, collisionFreeArchiveKey(accountId), collisionFreeArchiveKey(episodeId));
    if (!isWithinDirectory(root, target)) throw new Error("归档路径非法");
    return target;
  }

  private resolveShotPath(accountId: string, ep: OpsEpisodeRow, platform: string): string | null {
    const safePlat = platform.replace(/[^a-z0-9_]/gi, "");
    if (!safePlat) return null;
    const isolated = resolvePathInsideDir(this.episodeArchiveDir(accountId, ep.id), `${safePlat}.jpg`);
    if (isolated) return isolated;
    if (!ep.dir) return null;
    const sharedCount = this.store.query<{ cnt: number }, [string]>(
      "SELECT COUNT(DISTINCT account_id) AS cnt FROM ops_episodes WHERE dir = ?",
    ).get(ep.dir)?.cnt ?? 0;
    if (sharedCount > 1) return null;
    return resolvePathInsideDir(ep.dir, join("发布档案", `${safePlat}.jpg`));
  }

  private pendingManualPlatformsForProfile(profileId: string): string[] {
    const pending = new Set<string>();
    for (const acct of this.store.listAccounts()) {
      if (acct.profileId !== profileId) continue;
      for (const ep of this.store.listEpisodes(acct.id)) {
        for (const t of this.store.listTasks(acct.id, ep.id)) {
          if (t.state === "awaiting_user" || t.state === "filled" || t.state === "submission_unknown") {
            pending.add(t.platform);
          }
        }
      }
    }
    return [...pending];
  }

  private preservePlatformsForAccount(account: OpsAccount): string[] {
    const keep = new Set<string>();
    for (const h of this.store.listPlatformHealth(account.id)) {
      if (h.loginStatus === "expired") keep.add(h.platform);
    }
    for (const ep of this.store.listEpisodes(account.id)) {
      for (const t of this.store.listTasks(account.id, ep.id)) {
        if (t.state === "awaiting_user" || t.state === "filled" || t.state === "submission_unknown" || t.state === "not_logged_in") {
          keep.add(t.platform);
        }
      }
    }
    return [...keep];
  }

  private preservePlatformsForProfile(profileId: string): string[] {
    const keep = new Set<string>();
    for (const acct of this.store.listAccounts()) {
      if (acct.profileId !== profileId) continue;
      for (const p of this.preservePlatformsForAccount(acct)) keep.add(p);
    }
    return [...keep];
  }

  private async withAccountBrowser<T>(
    account: OpsAccount,
    autoClose: boolean | (() => boolean),
    fn: (wsUrl: string, launchKey: string) => Promise<T>,
  ): Promise<T> {
    const generation = this.generation;
    this.assertAccountActive(account, generation);
    const profile = this.ctx.store.getProfile(account.profileId);
    if (!profile) {
      throw new Error(`运营账号「${account.name}」绑定的环境（${account.profileId}）不存在，请在账号配置中重新绑定`);
    }
    if (profile.engine === "firefox") {
      throw new Error(`运营账号「${account.name}」绑定的环境为 Firefox 内核，麦田 CDP 自动化需要绑定 Chromium / CloakBrowser 环境`);
    }

    const autoCloseEnabled = account.autoCloseBrowser && this.store.getGlobalSettings().autoCloseBrowser;
    const launch = await this.ctx.launcher.start(account.profileId, [], { autoNavigate: false });
    const storedLaunch = this.ctx.store.getLaunch(account.profileId);
    const launchKey = storedLaunch ? `${storedLaunch.pid}:${storedLaunch.startedAt}:${launch.ws}` : launch.ws;
    if (!launch.reattached && launchKey) this.maitianOwnedLaunches.set(account.profileId, launchKey);
    this.profileLastActiveAt.set(account.profileId, this.nowFn());

    try {
      this.assertAccountActive(account, generation);
      if (!launch.ws) throw new Error(`环境 ${account.profileId} 未返回可用的 CDP WebSocket 调试地址`);
      const result = await fn(launch.ws, launchKey);
      this.assertAccountActive(account, generation);
      try {
        if (!await this.ctx.launcher.captureLocalSession(account.profileId)) throw new Error("环境未保存会话");
      } catch (error) {
        this.jobWarning(account.id, "session-warning", `环境 Cookie 持久化失败：${errorMessage(error)}`);
      }
      this.assertAccountActive(account, generation);
      return result;
    } finally {
      this.profileLastActiveAt.set(account.profileId, this.nowFn());
      const mayClose = typeof autoClose === "function" ? !this.isAccountActive(account.id, generation) || autoClose() : autoClose;
      if (!launch.reattached && autoCloseEnabled && mayClose) {
        try {
          if (!await this.ctx.launcher.stop(account.profileId)) throw new Error("环境未确认关闭");
          this.profileLastActiveAt.delete(account.profileId);
          this.maitianOwnedLaunches.delete(account.profileId);
        } catch (error) {
          const warning = `关闭后台浏览器失败：${errorMessage(error)}`;
          if (this.isAccountActive(account.id, generation)) this.jobWarning(account.id, "browser-warning", warning);
          else this.ctx.log(warning);
        }
      }
    }
  }

  startAccountJob(
    account: OpsAccount,
    op: string,
    label: string,
    executor: (appendLog: (line: string) => void) => Promise<unknown>,
    targetedCollection = false,
  ): { started: true; job: InternalRunningJob; promise: Promise<unknown> } | { started: false; busyJob: ActiveOpsJobView } {
    this.assertAccountActive(account);
    const existing = this.activeByAccount.get(account.id) ?? this.activeByProfile.get(account.profileId);
    if (existing) {
      return { started: false, busyJob: this.publicJobView(existing) };
    }

    const generation = this.generation;
    const controller = new AbortController();
    const collection = op === "metrics" || op === "followers";
    const terminalOp = targetedCollection ? `${op}-targeted` : op;
    const promise = Promise.resolve().then(async () => {
      try {
        this.assertAccountActive(account, generation);
        const result = await executor((line) => this.appendJobLog(job, line));
        this.assertAccountActive(account, generation);
        job.ok = true;
        this.store.log(account.id, "", "", `${terminalOp}-done`, label);
        return result;
      } catch (error) {
        const msg = errorMessage(error);
        job.ok = false;
        job.error = msg;
        this.appendJobLog(job, `❌ ${msg}`);
        if (this.isAccountActive(account.id, generation)) {
          const outcome = collection && error instanceof OpsResultError ? "partial" : "error";
          this.store.log(account.id, "", "", `${terminalOp}-${outcome}`, msg);
        }
        throw error;
      } finally {
        job.done = true;
        this.activeByAccount.delete(account.id);
        this.activeByProfile.delete(account.profileId);
        if (this.isAccountActive(account.id, generation)) {
          this.recentJobs.unshift(this.publicJobView(job));
          if (this.recentJobs.length > 30) this.recentJobs.pop();
        }
      }
    });
    const job: InternalRunningJob = {
      jobId: `job_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
      accountId: account.id,
      op,
      label,
      startedAt: new Date().toISOString(),
      done: false,
      ok: null,
      tail: [],
      generation,
      controller,
      promise,
    };
    this.activeByAccount.set(account.id, job);
    this.activeByProfile.set(account.profileId, job);
    void promise.catch((error) => this.ctx.log(`麦田任务「${label}」结束：${errorMessage(error)}`));
    return { started: true, job, promise };
  }

  private publicJobView(job: InternalRunningJob | ActiveOpsJobView): ActiveOpsJobView {
    return {
      jobId: job.jobId,
      accountId: job.accountId,
      op: job.op,
      label: job.label,
      startedAt: job.startedAt,
      done: job.done,
      ok: job.ok,
      tail: [...job.tail],
      ...(job.error ? { error: job.error } : {}),
    };
  }

  private currentPluginDir(): string | null {
    const cfg = this.store.getGlobalSettings();
    const resolved = resolveMaitianPluginAdapter(cfg.pluginDir, this.ctx.stateRoot);
    return resolved.found ? resolved.dir : null;
  }

  // ---- Concrete Account Operations ----

  private async recordChecks(account: OpsAccount, op: "keepalive" | "doctor", checks: Record<string, PlatformCheck>) {
    const expired: string[] = [];
    const failed: string[] = [];
    for (const [platform, info] of Object.entries(checks)) {
      const updated = this.store.updatePlatformHealth(account.id, platform, info.status, info.reason);
      this.store.log(account.id, "", platform, op, info.status === "ok" ? "在线" : info.reason);
      if (info.status === "error") failed.push(`${PLATFORM_NAMES[platform]}：${info.reason}`);
      if (updated.changedToExpired) {
        const duration = updated.keptHours > 0 ? `（连续保活 ${updated.keptHours} 小时）` : "";
        expired.push(`${PLATFORM_NAMES[platform]} 登录已过期${duration}：${info.reason}`);
      }
    }
    if (expired.length) await this.notifyAccount(account, `【${account.name}】登录保活提醒\n${expired.join("\n")}`);
    if (failed.length) throw new OpsResultError(LOGIN_CHECK_FAILURE_PREFIX + failed.join("；"), checks);
    return checks;
  }

  async executeKeepAlive(account: OpsAccount, platforms?: string[]) {
    const targets = (platforms ?? account.keepAlivePlatforms)
      .filter((p) => account.platforms.includes(p as MaitianPlatformId) && KEEP_ALIVE_URLS[p]);
    if (!targets.length) return {};
    const urlsByPlatform = Object.fromEntries(targets.map((p) => [p, KEEP_ALIVE_URLS[p]!]));
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const checks = await this.withAccountBrowser(account, true, (wsUrl) =>
      this.runWorker<Record<string, PlatformCheck>>(account, {
        op: "keepalive", wsUrl, payload: { urlsByPlatform, autoCleanupTabs: true, preservePlatforms },
      }));
    this.assertAccountActive(account);
    return this.recordChecks(account, "keepalive", checks);
  }

  async executeDoctor(account: OpsAccount, platforms?: string[]) {
    const pluginDir = this.currentPluginDir();
    if (!pluginDir) throw new Error("尚未配置有效的 maitian-plugin 目录，请先在设置中检查插件路径");
    const targets = (platforms ?? account.platforms)
      .filter((p) => account.platforms.includes(p as MaitianPlatformId) && p !== "zsz");
    if (!targets.length) return {};
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const checks = await this.withAccountBrowser(account, true, (wsUrl) =>
      this.runWorker<Record<string, PlatformCheck>>(account, {
        op: "doctor", wsUrl, pluginDir, payload: { platforms: targets, autoCleanupTabs: true, preservePlatforms },
      }));
    this.assertAccountActive(account);
    return this.recordChecks(account, "doctor", checks);
  }

  async executeOpenForLogin(account: OpsAccount, platforms?: string[]): Promise<{ opened: number; reused?: number }> {
    const targets = (platforms ?? account.platforms).filter((p) => account.platforms.includes(p as MaitianPlatformId));
    const urls = targets.map((p) => LOGIN_CHECK_URLS[p]).filter((u): u is string => !!u);
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    return this.withAccountBrowser(account, false, (wsUrl) =>
      this.runWorker(account, { op: "open-login", wsUrl, payload: { urls, autoCleanupTabs: true, preservePlatforms } }));
  }

  async executeOpenXhsDataCenter(account: OpsAccount): Promise<{ opened: number; reused?: number }> {
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    return this.withAccountBrowser(account, false, (wsUrl) =>
      this.runWorker(account, { op: "open-login", wsUrl, payload: { urls: [XHS_DATA_ANALYSIS_URL], autoCleanupTabs: true, preservePlatforms } }));
  }

  async executeCleanupTabs(account: OpsAccount): Promise<{ skipped?: boolean; totalBefore: number; closed: number; remaining: number; activeEditPlatforms: string[] }> {
    const launch = this.ctx.store.getLaunch(account.profileId);
    if (!launch?.ws) {
      return { skipped: true, totalBefore: 0, closed: 0, remaining: 0, activeEditPlatforms: [] };
    }
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const res = await this.runWorker<{ totalBefore: number; closed: number; remaining: number; activeEditPlatforms: string[] }>(account, {
      op: "cleanup-tabs",
      wsUrl: launch.ws,
      payload: { preservePlatforms, closeFinishedLists: true },
    });
    this.profileLastActiveAt.set(account.profileId, this.nowFn());
    try {
      if (!await this.ctx.launcher.captureLocalSession(account.profileId)) throw new Error("环境未保存会话");
    } catch (error) {
      this.jobWarning(account.id, "session-warning", `清理标签后 Cookie 持久化失败：${errorMessage(error)}`);
    }
    if (res.closed > 0) {
      this.store.log(account.id, "", "", "cleanup-tabs", `清理冗余标签 ${res.closed} 个，剩余 ${res.remaining} 个`);
    }
    return res;
  }

  async executeCloseIdleBrowser(account: OpsAccount, manualTrigger = false): Promise<{ closed: boolean; reason?: string; tabsClosed?: number; activeEditPlatforms?: string[]; userTabCount?: number }> {
    const launch = this.ctx.store.getLaunch(account.profileId);
    if (!launch) {
      this.profileLastActiveAt.delete(account.profileId);
      this.maitianOwnedLaunches.delete(account.profileId);
      return { closed: false, reason: "already_closed" };
    }
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const pendingManual = this.pendingManualPlatformsForProfile(account.profileId);
    if (!launch.ws) {
      this.profileLastActiveAt.set(account.profileId, this.nowFn());
      return { closed: false, reason: "tab_check_unavailable", activeEditPlatforms: pendingManual };
    }
    let tabsClosed = 0;
    try {
      const clean = await this.runWorker<{ totalBefore: number; closed: number; remaining: number; activeEditPlatforms: string[]; userTabCount?: number; hasUserTabs?: boolean }>(account, {
        op: "cleanup-tabs",
        wsUrl: launch.ws,
        payload: { preservePlatforms, closeFinishedLists: true },
      });
      tabsClosed = clean.closed;
      if (clean.activeEditPlatforms.length > 0) {
        this.profileLastActiveAt.set(account.profileId, this.nowFn());
        return { closed: false, reason: "active_edit_tab", tabsClosed, activeEditPlatforms: clean.activeEditPlatforms };
      }
      if (clean.hasUserTabs || (clean.userTabCount ?? 0) > 0) {
        this.profileLastActiveAt.set(account.profileId, this.nowFn());
        return { closed: false, reason: "user_tabs_open", tabsClosed, userTabCount: clean.userTabCount ?? 1 };
      }
      if (pendingManual.length > 0) {
        this.profileLastActiveAt.set(account.profileId, this.nowFn());
        return { closed: false, reason: "pending_manual_task", tabsClosed, activeEditPlatforms: pendingManual };
      }
    } catch (error) {
      if (!this.isAccountActive(account.id)) throw error;
      this.profileLastActiveAt.set(account.profileId, this.nowFn());
      this.jobWarning(account.id, "browser-warning", `关闭空闲窗口前检查标签页失败，已保留浏览器窗口：${errorMessage(error)}`);
      return { closed: false, reason: "tab_check_failed" };
    }
    try {
      await this.ctx.launcher.captureLocalSession(account.profileId);
    } catch (error) {
      this.jobWarning(account.id, "session-warning", `空闲关窗前 Cookie 持久化失败：${errorMessage(error)}`);
    }
    const stopped = await this.ctx.launcher.stop(account.profileId);
    if (!stopped) throw new Error("空闲浏览器窗口未确认关闭");
    this.profileLastActiveAt.delete(account.profileId);
    this.maitianOwnedLaunches.delete(account.profileId);
    this.store.log(
      account.id,
      "",
      "",
      manualTrigger ? "browser-close-idle" : "browser-idle-close",
      `${manualTrigger ? "一键关闭空闲窗口" : "空闲超时自动关窗"}${tabsClosed ? `（顺手清理 ${tabsClosed} 个冗余标签）` : ""}`,
    );
    return { closed: true, tabsClosed };
  }

  async executeFollowers(account: OpsAccount, platforms?: string[]) {
    const targets = (platforms ?? account.platforms)
      .filter((p) => account.platforms.includes(p as MaitianPlatformId) && p !== "zsz");
    if (!targets.length) return {};
    type FollowerResult = { ok: true; total: number; history?: Array<{ day: string; total?: number; gain?: number; loss?: number }> }
      | { ok: false; expired?: boolean; error: string };
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const out = await this.withAccountBrowser(account, true, (wsUrl) =>
      this.runWorker<Record<string, FollowerResult>>(account, {
        op: "followers", wsUrl, payload: { platforms: targets, xHandle: account.xHandle, autoCleanupTabs: true, preservePlatforms },
      }));
    this.assertAccountActive(account);
    const summary: Record<string, { ok: true; total: number; backfilled: number } | { ok: false; expired?: boolean; error: string }> = {};
    const failures: string[] = [];
    const expiredAlerts: string[] = [];
    for (const platform of targets) {
      const r = out[platform];
      if (!r) throw new Error(`粉丝采集未返回 ${PLATFORM_NAMES[platform]} 的结果`);
      if (r.ok) {
        const backfilled = this.store.saveFollowers(account.id, platform, { total: r.total, history: r.history });
        this.store.log(account.id, "", platform, "followers", `总粉丝 ${r.total}（补历史 ${backfilled} 天）`);
        summary[platform] = { ok: true, total: r.total, backfilled };
      } else {
        if (r.expired) {
          const updated = this.store.updatePlatformHealth(account.id, platform, "expired", r.error);
          if (updated.changedToExpired) expiredAlerts.push(`${PLATFORM_NAMES[platform]} 采粉丝时检测到登录已过期：${r.error}`);
        }
        this.store.log(account.id, "", platform, "followers-miss", r.error);
        summary[platform] = r;
        failures.push(`${PLATFORM_NAMES[platform]}：${r.error}`);
      }
    }
    if (expiredAlerts.length) {
      await this.notifyAccountOnce(account, `expired:followers:${targets.join(",")}`, `【${account.name}】登录掉线告警\n${expiredAlerts.join("\n")}`, 4 * 3_600_000);
    }
    if (failures.length) throw new OpsResultError(`粉丝采集失败：${failures.join("；")}`, summary);
    return summary;
  }

  private readEpisodeProject(ep: OpsEpisodeRow): PublishProject | undefined {
    try {
      const project = readPublishJson(ep.dir);
      if (project.id !== ep.id) throw new Error(`工程 ID ${project.id} 与已登记期数 ${ep.id} 不一致`);
      return project;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      // 历史工程目录缺失时，取链与采数仍可使用已保存的文案。
      const snapshot = this.store.getSnapshot(ep.accountId, ep.id);
      if (!snapshot) return undefined;
      const project = parsePublishProject(snapshot.project, `期数 ${ep.id} 的工程快照`);
      if (project.id !== ep.id) throw new Error(`工程快照 ID ${project.id} 与已登记期数 ${ep.id} 不一致`);
      return project;
    }
  }

  async executeMetrics(account: OpsAccount, episodeId?: string, platforms?: string[]) {
    let episodes: OpsEpisodeRow[];
    if (episodeId) {
      const ep = this.store.getEpisode(account.id, episodeId);
      if (!ep) throw new Error(`未找到期数：${episodeId}`);
      episodes = [ep];
    } else {
      episodes = this.store.listEpisodes(account.id);
    }
    const items: Array<{
      episodeId: string;
      platform: string;
      url: string;
      p: Record<string, any>;
      matchPolicy?: { allowTitleBind: boolean; minCreatedAtMs: number };
    }> = [];
    const failures: Array<{ episodeId: string; platform: string; error: string }> = [];
    const unsupportedPlatforms = new Set<string>();
    for (const ep of episodes) {
      const tasks = this.store.listTasks(account.id, ep.id)
        .filter((t) => t.state === "published" && (platforms === undefined || platforms.includes(t.platform)));
      for (const task of tasks) if (!METRIC_PLATFORMS.includes(task.platform)) unsupportedPlatforms.add(task.platform);
      const supported = tasks.filter((task) => METRIC_PLATFORMS.includes(task.platform));
      if (!supported.length) continue;
      const project = this.readEpisodeProject(ep);
      const epCreatedMs = Date.parse(ep.createdAt);
      for (const task of supported) {
        const config = project?.platforms[task.platform];
        if (config) {
          const pubMs = task.publishedAt ? Date.parse(task.publishedAt) : NaN;
          const baseMs = Number.isFinite(epCreatedMs) && Number.isFinite(pubMs)
            ? Math.min(epCreatedMs, pubMs)
            : Number.isFinite(epCreatedMs) ? epCreatedMs : pubMs;
          items.push({
            episodeId: ep.id,
            platform: task.platform,
            url: task.url,
            p: config,
            matchPolicy: {
              allowTitleBind: true,
              minCreatedAtMs: Number.isFinite(baseMs) ? baseMs - 5 * 60_000 : 0,
            },
          });
        } else failures.push({ episodeId: ep.id, platform: task.platform, error: "缺少作品工程的平台配置" });
      }
    }

    type MetricResult = {
      episodeId: string;
      platform: string;
      auditStatus?: MaitianAuditStatus;
      auditReason?: string;
      xhsDataPermission?: "ok" | "unopened" | "pending";
      statusResolved?: boolean;
    } & ({ ok: true; metric: OpsMetricInput } | { ok: false; error?: string });
    const total = items.length + failures.length;
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const results = items.length ? await this.withAccountBrowser(account, true, (wsUrl) =>
      this.runWorker<MetricResult[]>(account, { op: "metrics", wsUrl, payload: { items, autoCleanupTabs: true, preservePlatforms } })) : [];
    this.assertAccountActive(account);
    if (results.length !== items.length || results.some(({ episodeId, platform }, index) =>
      episodeId !== items[index]!.episodeId || platform !== items[index]!.platform)) {
      throw new Error("流量采集返回的作品与请求不一致");
    }

    const day = bjDayOf();
    let updated = 0;
    const auditAlerts: Array<{ key: string; message: string }> = [];
    const healthyPlatforms = new Set<string>();
    const expiredPlatforms = new Set<string>();
    for (const item of results) {
      if (item.xhsDataPermission) {
        this.store.setMeta(account.id, "xhs:dataPermission", item.xhsDataPermission);
      }
      if (item.ok) {
        if (typeof item.metric.views !== "number" || !Number.isSafeInteger(item.metric.views) || item.metric.views < 0) {
          failures.push({ episodeId: item.episodeId, platform: item.platform, error: "平台未返回有效播放数" });
          continue;
        }
        this.store.saveMetric(account.id, day, item.episodeId, item.platform, item.metric);
        this.store.log(account.id, item.episodeId, item.platform, "metrics", `播放 ${item.metric.views}`);
        healthyPlatforms.add(item.platform);
        if (item.auditStatus !== undefined) {
          const auditChange = this.store.setTaskAudit(account.id, item.episodeId, item.platform, item.auditStatus, item.auditReason ?? "");
          if ((item.auditStatus === "rejected" || item.auditStatus === "limited" || item.auditStatus === "deleted" || item.auditStatus === "private") && auditChange.changed) {
            const label = AUDIT_STATUS_CN[item.auditStatus] || item.auditStatus;
            const reason = item.auditReason ? `：${item.auditReason}` : "";
            this.store.log(account.id, item.episodeId, item.platform, "audit-alert", `${label}${reason}`);
            const epRow = this.store.getEpisode(account.id, item.episodeId);
            auditAlerts.push({
              key: `audit:${item.episodeId}:${item.platform}:${item.auditStatus}`,
              message: `【${account.name}】⚠️ 作品审核/限流预警\n期数：${epRow?.name || item.episodeId}\n平台：${PLATFORM_NAMES[item.platform] || item.platform}\n状态：${label}${reason}`,
            });
          }
        }
        updated++;
      } else if (item.statusResolved && item.auditStatus) {
        const reasonText = item.auditReason ?? item.error ?? "";
        const auditChange = this.store.setTaskAudit(account.id, item.episodeId, item.platform, item.auditStatus, reasonText);
        const label = AUDIT_STATUS_CN[item.auditStatus] || item.auditStatus;
        const suffix = reasonText ? `：${reasonText}` : "";
        this.store.log(account.id, item.episodeId, item.platform, "metrics-status", `${label}${suffix}`);
        healthyPlatforms.add(item.platform);
        if ((item.auditStatus === "rejected" || item.auditStatus === "limited" || item.auditStatus === "deleted" || item.auditStatus === "private") && auditChange.changed) {
          this.store.log(account.id, item.episodeId, item.platform, "audit-alert", `${label}${suffix}`);
          const epRow = this.store.getEpisode(account.id, item.episodeId);
          auditAlerts.push({
            key: `audit:${item.episodeId}:${item.platform}:${item.auditStatus}`,
            message: `【${account.name}】⚠️ 作品状态变更预警\n期数：${epRow?.name || item.episodeId}\n平台：${PLATFORM_NAMES[item.platform] || item.platform}\n状态：${label}${suffix}`,
          });
        }
      } else {
        const errMsg = item.error ?? "平台未返回作品流量";
        if (/未登录|登录已过期|重新登录|跳转至登录页/.test(errMsg)) {
          expiredPlatforms.add(item.platform);
        }
        failures.push({ episodeId: item.episodeId, platform: item.platform, error: errMsg });
      }
    }
    const checkedAt = this.nowFn();
    for (const platform of healthyPlatforms) {
      if (expiredPlatforms.has(platform)) continue;
      this.store.updatePlatformHealth(account.id, platform, "ok", "", checkedAt);
    }
    for (const failure of failures) this.store.log(account.id, failure.episodeId, failure.platform, "metrics-error", failure.error);
    if (updated > 0) this.store.setMeta(account.id, "metricsDay", day);
    for (const alert of auditAlerts) {
      await this.notifyAccountOnce(account, alert.key, alert.message);
      this.assertAccountActive(account);
    }
    const result = { updated, total, failures, unsupportedPlatforms: [...unsupportedPlatforms] };
    if (failures.length) throw new OpsResultError(`${failures.length} 项流量采集失败：${failures[0]!.error}`, result);
    return result;
  }

  async executeSync(account: OpsAccount, episodeId: string, platforms?: string[]) {
    const ep = this.store.getEpisode(account.id, episodeId);
    if (!ep) throw new Error(`未找到期数：${episodeId}`);
    const pluginDir = this.currentPluginDir();
    if (!pluginDir) throw new Error("尚未配置有效的 maitian-plugin 目录");
    const project = this.readEpisodeProject(ep);
    if (!project) throw new Error(`无法读取工程和快照：${ep.dir}`);
    const targets = (platforms ?? account.platforms).filter((p) =>
      account.platforms.includes(p as MaitianPlatformId) && project.platforms[p] && !project.platforms[p].skip);
    if (!targets.length) throw new Error("没有可同步的工程平台");
    const tasks = new Map(this.store.listTasks(account.id, ep.id).map((task) => [task.platform, task]));
    const workUrls = Object.fromEntries([...tasks].filter(([, task]) => task.url).map(([platform, task]) => [platform, task.url]));
    const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
    const epCreatedMs = Date.parse(ep.createdAt);
    const matchPolicy: Record<string, { allowTitleBind: boolean; minCreatedAtMs: number }> = {};
    for (const p of DEFAULT_MAITIAN_PLATFORMS) {
      const prev = tasks.get(p);
      matchPolicy[p] = {
        allowTitleBind: Boolean(prev && (prev.state !== "planned" || prev.url || prev.publishedAt)),
        minCreatedAtMs: Number.isFinite(epCreatedMs) ? epCreatedMs - 5 * 60_000 : 0,
      };
    }
    const sharedPlatformOwner = new Map<string, OpsAccount>();
    for (const other of this.store.listAccounts()) {
      if (other.id === account.id || other.profileId !== account.profileId) continue;
      for (const p of targets) {
        if (other.platforms.includes(p as MaitianPlatformId) && !sharedPlatformOwner.has(p)) {
          sharedPlatformOwner.set(p, other);
        }
      }
    }
    const safeTargets = targets.filter((p) => !sharedPlatformOwner.has(p));
    const links = safeTargets.length
      ? await this.withAccountBrowser(account, true, (wsUrl) => this.runWorker<Record<string, LinkResult>>(account, {
        op: "sync", wsUrl, pluginDir, payload: { project, platforms: safeTargets, workUrls, matchPolicy, autoCleanupTabs: true, preservePlatforms },
      }))
      : {};
    this.assertAccountActive(account);

    const failures: Record<string, string> = {};
    const warnings: string[] = [];
    const scheduleMismatches: Array<{ platform: string; expectedAt: string; actualAt: string }> = [];
    const notifications: Array<{ key: string; message: string; cooldownMs?: number }> = [];
    for (const platform of targets) {
      const conflictAccount = sharedPlatformOwner.get(platform);
      if (conflictAccount) {
        const reason = `同环境防串写拦截：环境 ${account.profileId} 同时绑定了账号「${conflictAccount.name}」的${PLATFORM_NAMES[platform]}，无法确认平台登录主体，已拒绝自动回查写入，请为各账号绑定独立浏览器环境`;
        failures[platform] = reason;
        this.store.log(account.id, ep.id, platform, "sync-error", reason);
        continue;
      }
      const link = links[platform];
      if (!link) {
        const reason = "适配器没有返回回查结果";
        failures[platform] = reason;
        this.store.log(account.id, ep.id, platform, "sync-error", reason);
        continue;
      }
      this.store.log(account.id, ep.id, platform, "links", JSON.stringify(link));
      const previous = tasks.get(platform);
      const isRejectedStatus = link.status === "未通过" || link.status === "审核不通过";
      const isDeletedOrPrivate = link.status === "已删除" || link.status === "未公开";
      const nextState: MaitianTaskState | undefined = platform === "douyin" && link.status === "审核中" ? "reviewing"
        : ["定时", "审核中", "转码中"].includes(link.status) ? "scheduled"
        : ["已发布", "已上线"].includes(link.status) ? "published"
        : isRejectedStatus && (link.url || previous?.state === "published") ? "published"
        : undefined;
      const linkKey = workLinkKey(platform, link.url);
      const duplicate = linkKey && this.store.query<{ episodeId: string; accountId: string; url: string }, [string, string, string, string]>(`
        SELECT t.episode_id AS episodeId, t.account_id AS accountId, t.url
        FROM ops_tasks t
        JOIN ops_accounts a ON a.id = t.account_id
        WHERE a.profile_id = ? AND t.platform = ? AND NOT (t.account_id = ? AND t.episode_id = ?) AND t.url <> ''
      `).all(account.profileId, platform, account.id, ep.id).find((candidate) => workLinkKey(platform, candidate.url) === linkKey);
      const titleOnlyRawMs = link.time === undefined || link.time === null ? NaN : platformTimeMs(link.time);
      const titleOnlyEarliestMs = Number.isFinite(link.createTime ?? NaN) && Number.isFinite(titleOnlyRawMs)
        ? Math.min(link.createTime!, titleOnlyRawMs)
        : (Number.isFinite(link.createTime ?? NaN) ? link.createTime! : titleOnlyRawMs);
      const historicalTitleMismatch = DEFAULT_MAITIAN_PLATFORMS.some((p) => p === platform)
        && !previous?.url
        && link.matchedBy === "title"
        && Boolean(nextState)
        && ((previous?.state === "planned" && !previous.publishedAt)
          || (Number.isFinite(epCreatedMs) && Number.isFinite(titleOnlyEarliestMs) && titleOnlyEarliestMs < epCreatedMs - 5 * 60_000));

      if (!nextState || duplicate || historicalTitleMismatch || (previous?.state === "published" && nextState !== "published")) {
        const reason = duplicate ? `平台作品已关联到 ${duplicate.episodeId}`
          : historicalTitleMismatch ? `${PLATFORM_NAMES[platform]}发现同名历史作品（${link.url}），未绑定作品 ID 且可能为历史旧作，已保留待确认，请核对链接后手动标记`
          : nextState ? `已发布作品回查返回 ${link.status}，请核对平台记录`
          : [link.status, link.note].filter(Boolean).join("，");
        failures[platform] = reason;
        if (link.status === "未登录") {
          const updated = this.store.updatePlatformHealth(account.id, platform, "expired", reason);
          if (updated.changedToExpired) {
            notifications.push({
              key: `expired:sync:${platform}`,
              message: `【${account.name}】${PLATFORM_NAMES[platform]} 回查时检测到登录已过期，请尽快扫码登录`,
              cooldownMs: 4 * 3_600_000,
            });
          }
        }
        if (isDeletedOrPrivate && previous?.state === "published") {
          const auditStatus: MaitianAuditStatus = link.status === "已删除" ? "deleted" : "private";
          this.store.setTaskAudit(account.id, ep.id, platform, auditStatus, link.auditReason || reason);
          this.store.setMeta(account.id, `syncMiss:${ep.id}:${platform}`, 0);
          notifications.push({
            key: `audit:${ep.id}:${platform}:${auditStatus}`,
            message: `【${account.name}】⚠️ 作品状态异常\n期数：${ep.name}\n平台：${PLATFORM_NAMES[platform]}\n状态：${reason}`,
          });
        } else if (!duplicate && !historicalTitleMismatch && SYNC_MISS_RE.test(reason)) {
          const missKey = `syncMiss:${ep.id}:${platform}`;
          const misses = Number(this.store.getMeta(account.id, missKey) || 0) + 1;
          this.store.setMeta(account.id, missKey, misses);
          if (misses >= MAX_SYNC_MISS_RETRIES && (previous?.state === "submission_unknown" || previous?.state === "awaiting_user")) {
            const trippedDetail = `提交结果未确认：连续 ${misses} 次回查未在平台找到作品，已自动熔断停止轮询，请人工核对平台后解锁补发（${reason}）`;
            this.store.setTask(account.id, ep.id, platform, "failed", trippedDetail);
            this.store.log(account.id, ep.id, platform, "sync-circuit-open", trippedDetail);
            notifications.push({
              key: `circuit:${ep.id}:${platform}`,
              message: `【${account.name}】🔌 回查连续 ${misses} 次未找到作品已自动熔断\n期数：${ep.name}\n平台：${PLATFORM_NAMES[platform]}\n说明：已停止后台轮询，重发锁已保留，请人工核对后台后解锁`,
            });
          } else if (previous?.state === "submission_unknown") {
            const [detail] = previous.detail.split("；回查：", 1);
            this.store.setTask(account.id, ep.id, platform, "submission_unknown", `${detail}；回查：${reason}`);
          }
        } else if (previous?.state === "submission_unknown") {
          const [detail] = previous.detail.split("；回查：", 1);
          this.store.setTask(account.id, ep.id, platform, "submission_unknown", `${detail}；回查：${reason}`);
        }
        this.store.log(account.id, ep.id, platform, "sync-error", reason);
        continue;
      }

      // Reset miss counter once a concrete platform match is found
      this.store.setMeta(account.id, `syncMiss:${ep.id}:${platform}`, 0);

      const detail = [link.status, link.note].filter(Boolean);
      if (nextState === "scheduled" && project.schedule && link.time) {
        const expectedMs = Date.parse(project.schedule);
        const actualMs = platformTimeMs(link.time);
        if (!Number.isFinite(actualMs)) {
          const warning = `${PLATFORM_NAMES[platform]} 返回的定时时间无法识别：${link.time}`;
          warnings.push(warning);
          detail.push(warning);
          this.store.log(account.id, ep.id, platform, "schedule-warning", warning);
        } else if (Math.abs(actualMs - expectedMs) > 60_000) {
          const expectedAt = new Date(expectedMs).toISOString();
          const actualAt = new Date(actualMs).toISOString();
          scheduleMismatches.push({ platform, expectedAt, actualAt });
          const warning = `${PLATFORM_NAMES[platform]} 定时偏差：计划 ${formatPlatformTime(expectedMs)}，平台 ${formatPlatformTime(actualMs)}（北京时间）`;
          detail.push(warning);
          warnings.push(warning);
          this.store.log(account.id, ep.id, platform, "schedule-warning", warning);
          notifications.push({
            key: `timewarn:${ep.id}:${platform}`,
            message: `【${account.name}】${ep.name}\n${warning}`,
            cooldownMs: 60 * 60_000,
          });
        }
      }
      const resolvedAuditStatus: MaitianAuditStatus | undefined = isRejectedStatus
        ? "rejected"
        : link.auditStatus;
      const resolvedAuditReason: string | undefined = isRejectedStatus
        ? (link.auditReason || link.note || "平台审核未通过")
        : link.auditReason;
      if (resolvedAuditStatus === "rejected" || resolvedAuditStatus === "limited") {
        const label = AUDIT_STATUS_CN[resolvedAuditStatus] || resolvedAuditStatus;
        const auditText = resolvedAuditReason ? `：${resolvedAuditReason}` : "";
        this.store.log(account.id, ep.id, platform, "audit-alert", `${label}${auditText}`);
        notifications.push({
          key: `audit:${ep.id}:${platform}:${resolvedAuditStatus}`,
          message: `【${account.name}】⚠️ 作品审核/限流预警\n期数：${ep.name}\n平台：${PLATFORM_NAMES[platform]}\n状态：${label}${auditText}`,
        });
      }
      const actualMs = link.time === undefined || link.time === null ? NaN : platformTimeMs(link.time);
      this.store.setTask(account.id, ep.id, platform, nextState, detail.join("，"), {
        url: link.url || undefined,
        publishedAt: nextState === "published" && Number.isFinite(actualMs) && actualMs > 0 && actualMs <= Date.now()
          ? new Date(actualMs).toISOString() : undefined,
        ...(resolvedAuditStatus !== undefined ? { auditStatus: resolvedAuditStatus } : {}),
        ...(resolvedAuditReason !== undefined ? { auditReason: resolvedAuditReason } : {}),
      });
    }

    {
      const tasks = this.store.listTasks(account.id, ep.id);
      const record = {
        accountId: account.id,
        episodeId: ep.id,
        updatedAt: new Date().toISOString(),
        platforms: Object.fromEntries(tasks.map((t) => [t.platform, {
          name: PLATFORM_NAMES[t.platform],
          state: TASK_STATE_CN[t.state],
          url: t.url,
          detail: t.detail,
          ...(t.auditStatus ? { auditStatus: t.auditStatus, auditReason: t.auditReason } : {}),
        }])),
      };
      try {
        const archiveDir = this.episodeArchiveDir(account.id, ep.id);
        mkdirSync(archiveDir, { recursive: true });
        writeFileSync(join(archiveDir, "发布记录.json"), `${JSON.stringify(record, null, 2)}\n`, "utf8");
      } catch (error) {
        const warning = `发布记录写入失败：${errorMessage(error)}`;
        warnings.push(warning);
        this.jobWarning(account.id, "sync-warning", warning);
      }
    }
    for (const notification of notifications) {
      await this.notifyAccountOnce(account, notification.key, notification.message, notification.cooldownMs ?? 12 * 3_600_000);
      this.assertAccountActive(account);
    }

    const result = { links, failures, warnings, scheduleMismatches };
    if (Object.keys(failures).length) {
      const detail = Object.entries(failures).map(([p, reason]) => `${PLATFORM_NAMES[p]}：${reason}`);
      throw new OpsResultError(`状态回查失败：${detail.join("；")}`, result);
    }
    return result;
  }

  async executeRun(
    account: OpsAccount,
    opts: { episodeId?: string; dir?: string; platforms?: string[]; fillOnly?: boolean },
    appendLog: (line: string) => void,
  ) {
    const pluginDir = this.currentPluginDir();
    if (!pluginDir) throw new Error("尚未配置有效的 maitian-plugin 目录，请先在运营中心配置插件路径");

    let ep: OpsEpisodeRow;
    if (opts.episodeId) {
      const existing = this.store.getEpisode(account.id, opts.episodeId);
      if (!existing) throw new Error(`未找到期数：${opts.episodeId}`);
      ep = existing;
    } else if (opts.dir) {
      ep = this.registerPlannedDir(account, opts.dir);
    } else {
      throw new Error("必须指定 episodeId 或工程目录 dir");
    }

    const generation = this.generation;
    const validation = await validateMaitianProjectDir(ep.dir, pluginDir);
    this.assertAccountActive(account, generation);
    if (!validation.ok) throw new Error(`发布前工程校验未通过：\n${validation.errors.join("\n")}`);
    const project = parsePublishProject(validation.project, join(ep.dir, "publish.json"));
    if (project.id !== ep.id) throw new Error(`工程 ID ${project.id} 与已登记期数 ${ep.id} 不一致`);
    this.savePlan(account, ep.dir, project);

    const eligible = (p: MaitianPlatformId) => {
      if (!project.platforms[p] || project.platforms[p].skip || (opts.platforms !== undefined && !opts.platforms.includes(p))) return false;
      const task = this.store.getTask(account.id, ep.id, p);
      return !task || (!LOCKED_TASK_STATES.includes(task.state) && task.state !== "pending" && task.state !== "running"
        && task.state !== "skipped"
        && !hasPlatformSubmissionEvidence(task));
    };
    const todo = account.platforms.filter(eligible);
    if (!todo.length) {
      appendLog("本轮没有需要提交的目标平台");
      return { skippedAll: true };
    }
    const batches = account.batches.map((b) => b.filter((p) => todo.includes(p))).filter((b) => b.length > 0);
    const manualPlatforms = opts.fillOnly
      ? [...todo]
      : todo.filter((p) => account.manualPlatforms.includes(p) || !account.autoPlatforms.includes(p));
    const autoPlatformsInRun = opts.fillOnly ? [] : todo.filter((p) => !manualPlatforms.includes(p));
    if (opts.fillOnly && this.store.getGlobalSettings().nightPublishGuard && isBeijingNightWindow(this.nowFn())) {
      throw new Error("凌晨 00:00–07:29 高风控时段禁止 Agent 自动填表，请改在白天时段操作");
    }
    this.assertExclusiveProfileForAutoPublish(account, autoPlatformsInRun);
    this.acquirePublishStaggerSlot(account, project.schedule, autoPlatformsInRun, false);
    const mediaFingerprints = new Map<string, string>();
    for (const p of todo) {
      this.store.setMeta(account.id, `syncMiss:${ep.id}:${p}`, 0);
      this.store.setMeta(account.id, `fillReceipt:${ep.id}:${p}`, "");
      this.store.setTask(account.id, ep.id, p, "pending", "");
      mediaFingerprints.set(p, computePlatformMediaFingerprint(ep.dir, project, p));
    }

    const job = this.activeByAccount.get(account.id);
    if (job) job.release = { episodeId: ep.id, platforms: todo };
    const needsManualAttention = new Set<string>();
    const unfinished = (platform: string) => {
      const state = this.store.getTask(account.id, ep.id, platform)!.state;
      return state === "pending" || state === "running";
    };
    const archiveDir = this.episodeArchiveDir(account.id, ep.id);
    try {
      const result = await this.withAccountBrowser(account, () => needsManualAttention.size === 0, (wsUrl, launchKey) => {
        if (!isDeepStrictEqual(readPublishJson(ep.dir), project)) throw new Error("浏览器启动期间工程已变更，请重新校验后发布");
        const preservePlatforms = this.preservePlatformsForProfile(account.profileId);
        return this.runWorker<Record<string, unknown>>(account, {
          op: "run", wsUrl, pluginDir, payload: { epDir: ep.dir, archiveDir, project, batches, manualPlatforms, autoCleanupTabs: true, preservePlatforms },
        }, (event) => {
          this.assertAccountActive(account, generation);
          const { platform, state } = event;
          if (!platform || !todo.includes(platform as MaitianPlatformId)) {
            throw new Error("发布 Worker 返回了无效的平台");
          }
          if (event.kind === "log") {
            this.store.log(account.id, ep.id, platform, "release-diagnostics", event.message);
            return;
          }
          if (!state || !Object.hasOwn(TASK_STATE_CN, state)) {
            throw new Error("发布 Worker 返回了无效的任务进度");
          }
          if (state === "submission_unknown") {
            this.assertExclusiveProfileForAutoPublish(account, [platform]);
            this.acquirePublishStaggerSlot(account, project.schedule, [platform], true);
          }
          const label = TASK_STATE_CN[state];
          const detail = event.detail ?? "";
          const changed = this.store.setTask(account.id, ep.id, platform, state as MaitianTaskState, detail, {
            url: event.url, tabId: event.tabId,
          });
          if (state === "filled" || state === "awaiting_user") {
            this.store.setMeta(account.id, `fillReceipt:${ep.id}:${platform}`, JSON.stringify({
              launchKey,
              targetId: event.targetId ?? "",
              mediaFingerprint: mediaFingerprints.get(platform) ?? "",
            }));
          } else if (state === "published" || state === "scheduled" || state === "failed" || state === "skipped") {
            this.store.setMeta(account.id, `fillReceipt:${ep.id}:${platform}`, "");
          }
          if (changed) {
            const line = `${PLATFORM_NAMES[platform]} → ${label}${detail ? `（${detail}）` : ""}`;
            appendLog(line);
            this.store.log(account.id, ep.id, platform, "state", line);
          }
          if (state === "filled" || state === "awaiting_user" || state === "submission_unknown" || state === "not_logged_in") needsManualAttention.add(platform);
          else needsManualAttention.delete(platform);
        });
      });
      this.assertAccountActive(account, generation);
      const missing = todo.filter(unfinished);
      if (missing.length) throw new Error(`发布 Worker 未返回最终状态：${missing.map((p) => PLATFORM_NAMES[p]).join("、")}`);
      if (autoPlatformsInRun.length > 0 && !project.schedule) this.recordPublishEvent(account);
      if (todo.includes("douyin") && this.store.getTask(account.id, ep.id, "douyin")?.state === "submission_unknown") {
        result.douyin = await this.reconcileDouyinSubmission(account, ep.id);
      }
      const postTasks = this.store.listTasks(account.id, ep.id).filter((task) => todo.includes(task.platform as MaitianPlatformId));
      const alertLines = postTasks
        .filter((task) => task.state === "awaiting_user" || task.state === "submission_unknown" || task.state === "not_logged_in")
        .map((task) => `${PLATFORM_NAMES[task.platform]}：${TASK_STATE_CN[task.state]}${task.detail ? `（${task.detail}）` : ""}`);
      if (alertLines.length) {
        await this.notifyAccountOnce(
          account,
          `release:${ep.id}:${postTasks.map((t) => `${t.platform}:${t.state}`).join(",")}`,
          `【${account.name}】发布需人工关注 · ${ep.name}\n${alertLines.join("\n")}`,
          30 * 60_000,
        );
      }
      const failures = postTasks
        .filter((task) => task.state === "failed" || task.state === "not_logged_in" || task.state === "submission_unknown");
      if (failures.length) throw new OpsResultError(
        failures.map((task) => `${PLATFORM_NAMES[task.platform]}：${task.detail}`).join("；"), result,
      );
      return result;
    } catch (error) {
      if (this.isAccountActive(account.id, generation)) {
        this.assertAccountActive(account, generation);
        const reason = errorMessage(error);
        for (const platform of todo.filter(unfinished)) {
          this.store.setTask(account.id, ep.id, platform, "failed", reason);
          this.store.log(account.id, ep.id, platform, "state", reason);
        }
      }
      throw error;
    } finally {
      this.activeStaggerReservations.delete(account.id);
    }
  }

  private async reconcileDouyinSubmission(account: OpsAccount, episodeId: string) {
    await this.executeSync(account, episodeId, ["douyin"]);
    const { state, detail, url } = this.store.getTask(account.id, episodeId, "douyin")!;
    return { state, detail, url };
  }

  async executeSubmitOne(account: OpsAccount, episodeId: string, platform: string) {
    const ep = this.store.getEpisode(account.id, episodeId);
    if (!ep) throw new Error(`未找到期数：${episodeId}`);
    const name = PLATFORM_NAMES[platform];
    if (!account.platforms.includes(platform as MaitianPlatformId)) throw new Error(`本账号未启用平台：${platform}`);
    if (!DEFAULT_MAITIAN_PLATFORMS.some((p) => p === platform)) throw new Error(`${name} 不支持补提交`);
    const project = readPublishJson(ep.dir);
    if (project.id !== ep.id) throw new Error(`工程 ID ${project.id} 与已登记期数 ${ep.id} 不一致`);
    const config = project.platforms[platform];
    if (!config || config.skip) throw new Error(`工程未启用 ${name} 或已标记跳过，拒绝补提交`);
    const task = this.store.getTask(account.id, ep.id, platform);
    if (!task || (task.state !== "filled" && task.state !== "awaiting_user") || hasPlatformSubmissionEvidence(task)) {
      throw new Error(`${name} 当前为「${task ? TASK_STATE_CN[task.state] : "未填表"}」，只有已填好或待点发布的任务可补提交`);
    }
    this.assertExclusiveProfileForAutoPublish(account, [platform]);
    const rawReceipt = this.store.getMeta(account.id, `fillReceipt:${ep.id}:${platform}`);
    const fillReceipt = rawReceipt
      ? (JSON.parse(rawReceipt) as { launchKey?: string; targetId?: string; mediaFingerprint?: string })
      : null;
    if (!fillReceipt?.launchKey || !fillReceipt?.targetId || !fillReceipt?.mediaFingerprint) {
      throw new Error("缺少完整的填表凭据（浏览器启动实例、目标标签页或素材指纹），请重新填表后再补提交");
    }
    const currentFingerprint = computePlatformMediaFingerprint(ep.dir, project, platform);
    if (fillReceipt.mediaFingerprint !== currentFingerprint) {
      throw new Error("视频或发布素材在填表后已变更，请重新填表后再补提交");
    }
    this.acquirePublishStaggerSlot(account, project.schedule, [platform], false);
    this.store.setMeta(account.id, `syncMiss:${ep.id}:${platform}`, 0);

    const pluginDir = this.currentPluginDir();
    const archiveDir = this.episodeArchiveDir(account.id, ep.id);
    let outcome: SubmitOutcome;
    try {
      outcome = await this.withAccountBrowser(account, false, (wsUrl, launchKey) => {
        if (!isDeepStrictEqual(readPublishJson(ep.dir), project)) throw new Error("浏览器启动期间工程已变更，请核对后补提交");
        if (computePlatformMediaFingerprint(ep.dir, project, platform) !== currentFingerprint) {
          throw new Error("浏览器启动期间视频或素材已变更，请重新填表后再补提交");
        }
        if (fillReceipt.launchKey !== launchKey) {
          throw new Error("浏览器已重启，原填表页面已失效，请重新填表后再补提交");
        }
        return this.runWorker<SubmitOutcome>(account, {
          op: "submit",
          wsUrl,
          pluginDir,
          payload: {
            platform,
            epDir: ep.dir,
            archiveDir,
            project,
            expectedTargetId: fillReceipt.targetId,
          },
        }, (event) => {
          if (event.kind !== "task" || event.platform !== platform || event.state !== "submission_unknown") {
            throw new Error("补提交 Worker 返回了无效的提交进度");
          }
          this.assertAccountActive(account);
          this.assertExclusiveProfileForAutoPublish(account, [platform]);
          this.acquirePublishStaggerSlot(account, project.schedule, [platform], true);
          this.store.setTask(account.id, ep.id, platform, "submission_unknown", INTERRUPTED_RELEASE_MESSAGE);
        });
      });
    } finally {
      this.activeStaggerReservations.delete(account.id);
    }
    this.assertAccountActive(account);
    if (!project.schedule) this.recordPublishEvent(account);
    if (outcome.state === "published" || outcome.state === "scheduled") {
      this.store.setMeta(account.id, `fillReceipt:${ep.id}:${platform}`, "");
    }
    this.store.setTask(account.id, ep.id, platform, outcome.state, outcome.detail, { url: outcome.url });
    this.store.log(account.id, ep.id, platform, "submit", `${TASK_STATE_CN[outcome.state]} ${outcome.detail}`);
    if (outcome.state === "awaiting_user" || outcome.state === "submission_unknown") {
      await this.notifyAccountOnce(
        account,
        `submit:${ep.id}:${platform}:${outcome.state}`,
        `【${account.name}】${name} 补提交需关注 · ${ep.name}\n状态：${TASK_STATE_CN[outcome.state]}（${outcome.detail}）`,
        30 * 60_000,
      );
    }
    if (platform === "douyin" && outcome.state === "submission_unknown") return this.reconcileDouyinSubmission(account, ep.id);
    if (outcome.state === "awaiting_user" || outcome.state === "submission_unknown") throw new OpsResultError(outcome.detail, outcome);
    return outcome;
  }

  // ---- Background Scheduler Tick ----

  private dailyCollectionComplete(accountId: string, day: string): boolean {
    return this.store.getMeta(accountId, "sched:daily:followers") === day
      && this.store.getMeta(accountId, "sched:daily:metrics") === day;
  }

  async executeDailyCollection(account: OpsAccount, now = Date.now()) {
    const day = bjDayOf(now);
    const generation = this.generation;
    const results: Record<string, unknown> = {};
    const failures: string[] = [];
    for (const [step, execute] of [
      ["followers", () => this.executeFollowers(account)],
      ["metrics", () => this.executeMetrics(account)],
    ] as const) {
      this.assertAccountActive(account, generation);
      const key = `sched:daily:${step}`;
      if (this.store.getMeta(account.id, key) === day) continue;
      try {
        results[step] = await execute();
      } catch (error) {
        this.assertAccountActive(account, generation);
        if (error instanceof OpsResultError) results[step] = error.result;
        failures.push(errorMessage(error));
        continue;
      }
      this.assertAccountActive(account, generation);
      this.store.setMeta(account.id, key, day);
      this.store.log(account.id, "", "", `${step}-done`, "每日自动采集");
    }
    if (failures.length) throw new OpsResultError(failures.join("；"), { day, results });
    this.store.setMeta(account.id, "sched:dailyDay", day);
    return { day, results };
  }

  runSchedulerTick(now = Date.now()): Promise<void> {
    if (this.stopped || this.schedulerTick) return Promise.resolve();
    this.schedulerTick = Promise.resolve().then(() => this.runDueTasks(now)).finally(() => {
      this.schedulerTick = null;
    });
    return this.schedulerTick;
  }

  private async runDueTasks(now: number): Promise<void> {
    if (this.stopped || !this.store.getGlobalSettings().schedulerEnabled) return;
    const accounts = this.store.listAccounts().filter((a) => a.enabled);
    const every = (accountId: string, key: string, intervalMs: number): boolean => {
      const last = Number(this.store.getMeta(accountId, key));
      if (now - last < intervalMs) return false;
      this.store.setMeta(accountId, key, now);
      return true;
    };

    for (const candidate of accounts) {
      if (this.stopped) return;
      if (!this.isAccountActive(candidate.id)) continue;
      const account = this.store.getAccount(candidate.id);
      if (!account?.enabled) continue;

      if (every(account.id, "sched:scanPlans", 30 * 60_000)) {
        const { added } = this.scanPlansForAccount(account);
        if (added.length) {
          await this.notifyAccount(account, `【${account.name}】新增分发计划 ${added.length} 期：\n${added.join("\n")}`);
          if (!this.isAccountActive(account.id)) continue;
          if (this.store.getAccount(account.id)?.profileId !== account.profileId) continue;
        }
      }

      if (this.activeByAccount.has(account.id) || this.activeByProfile.has(account.profileId)) continue;

      if (account.keepAlivePlatforms.some((p) => KEEP_ALIVE_URLS[p])
        && every(account.id, "sched:keepAlive", account.keepAliveMinutes * 60_000)) {
        this.startAccountJob(account, "keepalive", "后台自动保活", () => this.executeKeepAlive(account));
        continue;
      }

      const today = bjDayOf(now);
      const hour = new Date(now + 8 * 3_600_000).getUTCHours();
      if (account.autoCollect && hour >= 10 && !this.dailyCollectionComplete(account.id, today)
        && every(account.id, "sched:dailyAttempt", 5 * 60_000)) {
        this.startAccountJob(account, "daily-collect", "每日自动采粉丝与流量", () => this.executeDailyCollection(account, now));
        continue;
      }

      const episodes = this.store.listEpisodes(account.id);
      const health = this.store.listPlatformHealth(account.id);
      let triggeredJob = false;
      for (const ep of episodes) {
        const createdMs = Date.parse(ep.createdAt);
        const schedMs = ep.schedule ? Date.parse(ep.schedule) : 0;
        const recent = now < Math.max(schedMs, createdMs) + 24 * 3_600_000;
        const afterSchedule = schedMs === 0 || now >= schedMs + 5 * 60_000;
        const unsettled = this.store.listTasks(account.id, ep.id).filter((t) => {
          if (t.auditStatus === "rejected" || t.auditStatus === "deleted") return false;
          const misses = Number(this.store.getMeta(account.id, `syncMiss:${ep.id}:${t.platform}`) || 0);
          if (misses >= MAX_SYNC_MISS_RETRIES) return false;
          return t.state === "submission_unknown" || t.state === "reviewing" || (afterSchedule && t.state === "scheduled")
            || (t.state === "not_logged_in" && health.some((h) => h.platform === t.platform && h.loginStatus === "ok"))
            || (recent && (t.state === "awaiting_user" || (afterSchedule && t.state === "published" && (!t.publishedAt || (!t.url && t.platform !== "channels")))));
        });
        const interval = recent ? 30 * 60_000 : 6 * 3_600_000;
        if (!unsettled.length || !every(account.id, `sched:sync:${ep.id}`, interval)) continue;
        this.startAccountJob(account, "sync", `自动取链接 · ${shortEpisodeTitle(ep.name)}`, () =>
          this.executeSync(account, ep.id, unsettled.map((t) => t.platform)));
        triggeredJob = true;
        break;
      }
      if (triggeredJob || !account.autoCollect) continue;

      for (const ep of episodes) {
        const sampling = this.store.listTasks(account.id, ep.id).filter((task) => {
          if (task.state !== "published" || !task.publishedAt || !METRIC_PLATFORMS.includes(task.platform)) return false;
          const elapsed = now - Date.parse(task.publishedAt);
          return elapsed > 30 * 60_000 && elapsed < 72 * 3_600_000;
        });
        if (!sampling.length) continue;
        if (!every(account.id, `sched:sample:${ep.id}`, account.sampleHours * 3_600_000)) continue;
        this.startAccountJob(account, "metrics", `72h加密采样 · ${shortEpisodeTitle(ep.name)}`,
          () => this.executeMetrics(account, ep.id, sampling.map((task) => task.platform)), true);
        break;
      }
    }

    // Idle browser reaper: only auto-close windows opened by Maitian (never manually opened user browsers)
    const settings = this.store.getGlobalSettings();
    const idleMs = settings.idleCloseBrowserMinutes > 0 ? settings.idleCloseBrowserMinutes * 60_000 : 0;
    const seenProfiles = new Set<string>();
    for (const account of this.store.listAccounts()) {
      if (this.stopped) return;
      if (!this.isAccountActive(account.id)) continue;
      if (seenProfiles.has(account.profileId)) continue;
      seenProfiles.add(account.profileId);
      const launch = this.ctx.store.getLaunch(account.profileId);
      if (!launch) {
        this.profileLastActiveAt.delete(account.profileId);
        this.maitianOwnedLaunches.delete(account.profileId);
        continue;
      }
      const currentLaunchKey = `${launch.pid}:${launch.startedAt}:${launch.ws ?? ""}`;
      if (this.maitianOwnedLaunches.get(account.profileId) !== currentLaunchKey) {
        this.maitianOwnedLaunches.delete(account.profileId);
        continue;
      }
      if (!account.enabled || !account.autoCloseBrowser) continue;
      if (this.activeByAccount.has(account.id) || this.activeByProfile.has(account.profileId)) {
        this.profileLastActiveAt.set(account.profileId, now);
        continue;
      }
      const lastActive = this.profileLastActiveAt.get(account.profileId);
      if (lastActive === undefined) {
        this.profileLastActiveAt.set(account.profileId, now);
        continue;
      }
      if (settings.autoCloseBrowser && idleMs > 0 && now - lastActive >= idleMs) {
        this.startAccountJob(account, "close-idle-browser", "空闲超时自动清理并关窗", () =>
          this.executeCloseIdleBrowser(account, false));
      }
    }
  }

  // ---- View Builders (Matrix Layer 1 + Single-Account Layer 2) ----

  private buildPlatformHealth(account: OpsAccount, records: ReadonlyMap<string, ReturnType<MaitianOpsStore["listPlatformHealth"]>[number]>, now: number) {
    return account.platforms.map((platform) => {
      const health = records.get(platform);
      const expiredWithCheckError = health?.loginStatus === "error"
        && this.store.getMeta(account.id, `loginConfirmed:${platform}`) === "expired";
      return {
        platform,
        name: PLATFORM_NAMES[platform]!,
        status: expiredWithCheckError ? "expired" as const : health?.loginStatus ?? "unknown" as const,
        keptHours: health && health.loginSince > 0 ? Math.max(0, Number(((now - health.loginSince) / 3_600_000).toFixed(1))) : null,
        checkedAt: health?.loginCheckedAt ?? 0,
        lastError: expiredWithCheckError ? `已确认需要重新登录，最近复查失败：${health.lastError}` : health?.lastError ?? "",
      };
    });
  }

  private accountWarnings(
    account: OpsAccount, hasProfile: boolean, rootPathExists: boolean,
    platformHealth: ReturnType<MaitianOpsRuntime["buildPlatformHealth"]>,
    failedTaskCount: number,
    auditIssues: Array<{ episodeName: string; platform: string; auditStatus: MaitianAuditStatus; auditReason: string }> = [],
  ): string[] {
    if (!account.enabled) return [];
    const warnings: string[] = [];
    if (!hasProfile) warnings.push(`绑定的浏览器环境不存在：${account.profileId}`);
    if (!rootPathExists) warnings.push(`工程根目录不存在：${account.rootPath}`);
    if (failedTaskCount) warnings.push(`${failedTaskCount} 条作品发布记录异常或待核对`);
    if (auditIssues.length) {
      const rejectedCount = auditIssues.filter((x) => x.auditStatus === "rejected").length;
      const limitedCount = auditIssues.filter((x) => x.auditStatus === "limited").length;
      const summaryParts = [
        rejectedCount ? `${rejectedCount} 条未通过/下架` : "",
        limitedCount ? `${limitedCount} 条流量减少/限流` : "",
      ].filter(Boolean);
      const first = auditIssues[0]!;
      const platName = PLATFORM_NAMES[first.platform] || first.platform;
      const reasonBrief = first.auditReason ? `（${first.auditReason.slice(0, 60)}）` : "";
      warnings.push(`审核/限流预警：${summaryParts.join("、")}，最近「${shortEpisodeTitle(first.episodeName)}」${platName}${reasonBrief}`);
    }
    for (const h of platformHealth) {
      if (h.status === "expired") warnings.push(`${h.name}已掉线：${h.lastError}`);
      if (h.status === "error") warnings.push(`${h.name}检查失败：${h.lastError}`);
    }
    const scanWarnings = this.store.getMeta(account.id, "scanWarnings");
    if (scanWarnings) warnings.push(...JSON.parse(scanWarnings) as string[]);
    const collectionFailures = this.store.query<{ action: string; episodeId: string; platform: string; result: string }, [string]>(`
      SELECT action, episode_id AS episodeId, platform, result FROM (
        SELECT action, episode_id, platform, result, id, ROW_NUMBER() OVER (
          PARTITION BY episode_id, platform, CASE WHEN action IN ('metrics', 'metrics-error') THEN 'metrics' ELSE 'followers' END
          ORDER BY id DESC
        ) AS latest
        FROM ops_logs WHERE account_id = ? AND platform <> ''
          AND action IN ('metrics', 'metrics-error', 'followers', 'followers-miss')
      ) WHERE latest = 1 AND action IN ('metrics-error', 'followers-miss') ORDER BY id DESC
    `).all(account.id).filter((failure) => account.platforms.includes(failure.platform as MaitianPlatformId)
      && (failure.action !== "metrics-error" || (METRIC_PLATFORMS.includes(failure.platform)
        && this.store.getTask(account.id, failure.episodeId, failure.platform)?.state === "published")));
    for (const [action, label] of [["metrics-error", "作品流量"], ["followers-miss", "平台粉丝"]] as const) {
      const failed = collectionFailures.filter((row) => row.action === action);
      if (!failed.length) continue;
      const first = failed[0]!;
      const subject = first.episodeId ? `${first.episodeId} · ` : "";
      warnings.push(`${failed.length} 项${label}尚未采到，${subject}${PLATFORM_NAMES[first.platform]}：${first.result}`);
    }
    const terminalJobs = this.store.query<{ action: keyof typeof JOB_WARNING_LABELS; result: string; checkedAt: string | null }, [string]>(`
      SELECT action, result, strftime('%Y-%m-%d %H:%M', ts, '+8 hours') AS checkedAt FROM (
        SELECT id, action, result, ts, ROW_NUMBER() OVER (
          PARTITION BY CASE
            WHEN action IN ('keepalive-error', 'keepalive-done', 'doctor-error', 'doctor-done') THEN 'login'
            ELSE SUBSTR(action, 1, INSTR(action, '-') - 1)
          END
          ORDER BY id DESC
        ) AS latest
        FROM ops_logs WHERE account_id = ? AND episode_id = '' AND platform = ''
          AND action IN ('keepalive-error', 'keepalive-done', 'doctor-error', 'doctor-done',
            'metrics-error', 'metrics-done', 'metrics-partial', 'followers-error', 'followers-done', 'followers-partial',
            'daily-collect-error', 'daily-collect-done')
      ) WHERE latest = 1 AND action LIKE '%-error' ORDER BY id DESC
    `).all(account.id);
    for (const job of terminalJobs) {
      if (job.result.startsWith(LOGIN_CHECK_FAILURE_PREFIX)) continue;
      if ((job.action === "metrics-error" && /^\d+ 项流量采集失败：/.test(job.result))
        || (job.action === "followers-error" && job.result.startsWith("粉丝采集失败："))) continue;
      const firstLine = job.result.split("\n", 1)[0]!;
      const detail = /^\s*\d+\s*\|/.test(firstLine) ? "运行脚本报错，详见任务记录" : firstLine;
      const checkedAt = job.checkedAt === null ? "" : `（${job.checkedAt}）`;
      warnings.push(`${JOB_WARNING_LABELS[job.action]}${checkedAt}：${detail}`);
    }
    return warnings;
  }

  private buildFollowerStats(accountId: string, platforms: readonly string[], days = 90) {
    return computeFollowerStats(this.store, accountId, platforms, days, this.nowFn());
  }

  private buildEpisodeView(account: OpsAccount, ep: OpsEpisodeRow, full = false) {
    const snap = this.store.getSnapshot(account.id, ep.id);
    const pj = snap?.project;
    let totalViews = 0;
    let totalInteractions = 0;

    const tasks = this.store.listTasks(account.id, ep.id).map((t) => {
      const m = this.store.latestEpisodeMetric(account.id, ep.id, t.platform);
      if (m) {
        totalViews += m.views ?? 0;
        totalInteractions += (m.likes ?? 0) + (m.comments ?? 0) + (m.favorites ?? 0) + (m.shares ?? 0);
      }
      const pCopy = pj?.platforms?.[t.platform];
      const ack = this.store.getAuditAck(account.id, ep.id, t.platform, t.auditStatus, t.auditReason);
      return {
        platform: t.platform,
        name: PLATFORM_NAMES[t.platform] || t.platform,
        state: t.state,
        stateCn: TASK_STATE_CN[t.state] || t.state,
        detail: t.detail,
        url: t.url,
        updatedAt: t.updatedAt,
        publishedAt: t.publishedAt,
        auditStatus: t.auditStatus,
        auditReason: t.auditReason,
        auditAcked: ack.acked,
        auditAckedAt: ack.ackedAt,
        auditVersion: ack.auditVersion,
        auditFingerprint: ack.fingerprint,
        syncMissCount: Number(this.store.getMeta(account.id, `syncMiss:${ep.id}:${t.platform}`) || 0),
        metric: m
          ? {
              day: m.day,
              views: m.views,
              likes: m.likes,
              comments: m.comments,
              favorites: m.favorites,
              shares: m.shares,
              extra: m.extra,
            }
          : null,
        ...(full
          ? {
              copy: {
                title: String(pCopy?.title || pCopy?.shortTitle || ""),
                shortTitle: String(pCopy?.shortTitle || ""),
                body: String(pCopy?.desc || pCopy?.body || pCopy?.text || pCopy?.description || pCopy?.caption || ""),
                topics: Array.isArray(pCopy?.topics) ? pCopy.topics : Array.isArray(pCopy?.tags) ? pCopy.tags : [],
                covers: Array.isArray(pCopy?.covers) ? pCopy.covers : [],
              },
              hasShot: this.resolveShotPath(account.id, ep, t.platform) !== null,
            }
          : {}),
      };
    });

    const base = {
      id: ep.id,
      episode: ep.episode,
      name: ep.name,
      short: shortEpisodeTitle(ep.name),
      nick: episodeNick(ep.name, pj),
      schedule: ep.schedule,
      createdAt: ep.createdAt,
      dir: ep.dir,
      dirExists: !!(ep.dir && existsSync(ep.dir)),
      covers: pj?.covers ? Object.keys(pj.covers) : [],
      durationSec: pj?.durationSec ? Number(pj.durationSec) : 0,
      tasks,
      views: totalViews,
      interactions: totalInteractions,
    };

    if (!full) return base;
    const publicationTimes = tasks.filter((task) => task.state === "published" && task.publishedAt)
      .map((task) => Date.parse(task.publishedAt!));
    const pubMs = Math.min(...publicationTimes);
    return {
      ...base,
      logs: this.store.recentLogs(account.id, ep.id, 200),
      metricsHistory: this.store.listMetrics(account.id, ep.id),
      samplesHistory: this.store.listSamples(account.id, ep.id),
      cohort72h: computeCohort72hCurve(this.store, account.id, ep.id),
      snapshotAt: snap?.takenAt ?? null,
      reviews: tasks.some((task) => task.state === "published")
        ? [1, 3, 7]
            .filter((age) => Date.now() >= pubMs + age * 86_400_000 || age === 1)
            .map((age) => buildEpisodeReview(this.store, account.id, ep, age))
        : [],
    };
  }

  buildMatrixOverview() {
    const settings = this.store.getGlobalSettings();
    const adapter = resolveMaitianPluginAdapter(settings.pluginDir, this.ctx.stateRoot);
    const launches = new Map(this.ctx.store.listLaunches().map((l) => [l.profileId, l]));
    const profileMeta = this.ctx.store.listProfileMeta();
    const accounts = this.store.listAccounts();
    const healthByAccount = new Map<string, Map<string, ReturnType<MaitianOpsStore["listPlatformHealth"]>[number]>>();
    for (const h of this.store.listPlatformHealth()) {
      let m = healthByAccount.get(h.accountId);
      if (!m) {
        m = new Map();
        healthByAccount.set(h.accountId, m);
      }
      m.set(h.platform, h);
    }

    const now = this.nowFn();
    const growth = this.store.metricGrowthSince(now - 7 * 86_400_000, now);
    let matrixTotalFans = 0;
    let matrixTodayFansSum = 0;
    let matrixTodayFansCount = 0;
    let matrixWeekFansSum = 0;
    let matrixWeekFansCount = 0;
    let matrixTotalViews = 0;
    let matrixTotalInteractions = 0;
    let warningCount = 0;
    const weekCoverageNotes: string[] = [];
    const todoItems: MatrixTodoItem[] = [];
    const matrixDailyMap = new Map<string, {
      day: string;
      views: number;
      interactions: number;
      fansNet: number;
      byPlatform: Record<string, number>;
      byAccount: Record<string, number>;
    }>();
    const platformTotals: Record<string, { views: number; interactions: number; fans: number }> = {};

    const ensureDayRow = (day: string) => {
      let row = matrixDailyMap.get(day);
      if (!row) {
        row = { day, views: 0, interactions: 0, fansNet: 0, byPlatform: {}, byAccount: {} };
        matrixDailyMap.set(day, row);
      }
      return row;
    };

    const accountCards = accounts.map((account) => {
      const profile = this.ctx.store.getProfile(account.profileId);
      const launch = launches.get(account.profileId);
      const serial = profileMeta.get(account.profileId)?.serial ?? null;
      const fans = this.buildFollowerStats(account.id, account.platforms, 90);
      matrixTotalFans += fans.total;
      if (fans.today !== null) {
        matrixTodayFansSum += fans.today;
        matrixTodayFansCount++;
      }
      if (fans.week !== null) {
        matrixWeekFansSum += fans.week;
        matrixWeekFansCount++;
      }
      if (fans.weekCoverageNote) weekCoverageNotes.push(`${account.name}：${fans.weekCoverageNote}`);

      for (const [pf, stat] of Object.entries(fans.platforms)) {
        const pt = (platformTotals[pf] ||= { views: 0, interactions: 0, fans: 0 });
        pt.fans += stat.total ?? 0;
      }
      for (const list of Object.values(fans.dailyNet)) {
        for (const pt of list.slice(-30)) {
          ensureDayRow(pt.day).fansNet += pt.net;
        }
      }

      const episodes = this.store.listEpisodes(account.id);
      const episodeViews = episodes.map((ep) => this.buildEpisodeView(account, ep, false));
      // Only genuinely published episodes qualify for "latest published episode"
      const publishedSorted = episodeViews.filter((ev) =>
        ev.tasks.some((t) => t.state === "published"),
      );
      const latestEpisode = publishedSorted[0] ?? null;

      const platformViews: Record<string, number> = {};
      let acctTotalViews = 0;
      let acctTotalInteractions = 0;
      for (const ev of episodeViews) {
        acctTotalViews += ev.views;
        acctTotalInteractions += ev.interactions;
        for (const t of ev.tasks) {
          const v = t.metric?.views ?? 0;
          const inter = t.metric ? (t.metric.likes ?? 0) + (t.metric.comments ?? 0) + (t.metric.favorites ?? 0) + (t.metric.shares ?? 0) : 0;
          if (v > 0) {
            platformViews[t.platform] = (platformViews[t.platform] ?? 0) + v;
            const pt = (platformTotals[t.platform] ||= { views: 0, interactions: 0, fans: 0 });
            pt.views += v;
            pt.interactions += inter;
          }
        }
      }
      matrixTotalViews += acctTotalViews;
      matrixTotalInteractions += acctTotalInteractions;

      const acctGrowth7d = this.store.metricGrowthSince(now - 7 * 86_400_000, now, account.id);
      const acctDaily = computeDailyTraffic(this.store, account.id, 30, now);
      for (const d of acctDaily) {
        const mRow = ensureDayRow(d.day);
        mRow.views += d.totalViews;
        mRow.interactions += d.totalInteractions;
        mRow.byAccount[account.id] = (mRow.byAccount[account.id] ?? 0) + d.totalViews;
        for (const [pf, b] of Object.entries(d.byPlatform)) {
          mRow.byPlatform[pf] = (mRow.byPlatform[pf] ?? 0) + b.views;
        }
      }

      const platformHealth = this.buildPlatformHealth(account, healthByAccount.get(account.id) ?? new Map(), now);
      const rootPathExists = existsSync(account.rootPath);
      const xhsDataPermission = this.store.getMeta(account.id, "xhs:dataPermission") ?? "";

      const failedTaskCount = episodeViews.reduce(
        (n, ev) => n + ev.tasks.filter((t) => t.state === "failed" || t.state === "not_logged_in" || t.state === "submission_unknown").length,
        0,
      );
      const runningTaskCount = episodeViews.reduce(
        (n, ev) => n + ev.tasks.filter((t) => t.state === "running" || t.state === "pending").length,
        0,
      );
      const auditIssues = episodeViews.flatMap((ev) =>
        ev.tasks
          .filter((t) => (t.auditStatus === "rejected" || t.auditStatus === "limited") && !t.auditAcked)
          .map((t) => ({ episodeId: ev.id, episodeName: ev.name, platform: t.platform, auditStatus: t.auditStatus, auditReason: t.auditReason, auditVersion: t.auditVersion })),
      );
      const warnings = this.accountWarnings(account, !!profile, rootPathExists, platformHealth, failedTaskCount, auditIssues);
      warningCount += warnings.length;

      // Aggregate actionable todo items for the top Matrix Action Strip
      const rejected = auditIssues.filter((i) => i.auditStatus === "rejected");
      if (rejected.length > 0) {
        todoItems.push({
          kind: "audit_rejected",
          severity: "danger",
          accountId: account.id,
          accountName: account.name,
          episodeId: rejected[0]!.episodeId,
          platform: rejected[0]!.platform,
          label: `${account.name} · 审核未通过 ${rejected.length} 篇`,
          count: rejected.length,
          auditFingerprint: auditBundleFingerprint(rejected),
        });
      }
      const limited = auditIssues.filter((i) => i.auditStatus === "limited");
      if (limited.length > 0) {
        todoItems.push({
          kind: "audit_limited",
          severity: "warn",
          accountId: account.id,
          accountName: account.name,
          episodeId: limited[0]!.episodeId,
          platform: limited[0]!.platform,
          label: `${account.name} · 流量减少提醒 ${limited.length} 篇`,
          count: limited.length,
          auditFingerprint: auditBundleFingerprint(limited),
        });
      }
      const awaiting = episodeViews.flatMap((ev) =>
        ev.tasks.filter((t) => t.state === "awaiting_user" || t.state === "filled").map((t) => ({ episodeId: ev.id, platform: t.platform })),
      );
      if (awaiting.length > 0) {
        todoItems.push({
          kind: "awaiting_user",
          severity: "accent",
          accountId: account.id,
          accountName: account.name,
          episodeId: awaiting[0]!.episodeId,
          platform: awaiting[0]!.platform,
          label: `${account.name} · 待人工点发布 ${awaiting.length} 项`,
          count: awaiting.length,
        });
      }
      const unknownSub = episodeViews.flatMap((ev) =>
        ev.tasks.filter((t) => t.state === "submission_unknown").map((t) => ({ episodeId: ev.id, platform: t.platform })),
      );
      if (unknownSub.length > 0) {
        todoItems.push({
          kind: "submission_unknown",
          severity: "warn",
          accountId: account.id,
          accountName: account.name,
          episodeId: unknownSub[0]!.episodeId,
          platform: unknownSub[0]!.platform,
          label: `${account.name} · 待确认发布结果 ${unknownSub.length} 项`,
          count: unknownSub.length,
        });
      }
      const expiredPfs = platformHealth.filter((h) => h.status === "expired");
      if (expiredPfs.length > 0) {
        todoItems.push({
          kind: "login_expired",
          severity: "danger",
          accountId: account.id,
          accountName: account.name,
          platform: expiredPfs[0]!.platform,
          label: `${account.name} · ${expiredPfs.map((h) => h.name).join("、")}登录掉线`,
          count: expiredPfs.length,
        });
      }
      if (xhsDataPermission === "unopened") {
        todoItems.push({
          kind: "xhs_permission",
          severity: "warn",
          accountId: account.id,
          accountName: account.name,
          platform: "xhs",
          label: `${account.name} · 小红书数据权限未开通`,
          count: 1,
        });
      }

      const activeJob = this.activeByAccount.get(account.id);

      return {
        account,
        profile: profile
          ? {
              id: profile.id,
              name: profile.name,
              serial,
              customNo: profile.customNo ?? "",
              engine: profile.engine === "firefox" ? "firefox" : "chromium",
              running: !!launch,
              debugPort: launch?.debugPort ?? null,
            }
          : null,
        rootPathExists,
        warnings,
        auditWarningCount: auditIssues.length,
        xhsDataPermission,
        platformHealth,
        fans: {
          total: fans.total,
          today: fans.today,
          week: fans.week,
          month: fans.month,
          hasData: fans.hasData,
          weekPartial: fans.weekPartial,
          weekCoverageNote: fans.weekCoverageNote,
          platforms: fans.platforms,
          spark14d: fans.spark14d,
        },
        traffic: {
          totalViews: acctTotalViews,
          totalInteractions: acctTotalInteractions,
          interactionRate: acctTotalViews > 0 ? Number(((acctTotalInteractions / acctTotalViews) * 100).toFixed(2)) : null,
          views7d: acctGrowth7d.views,
          interactions7d: acctGrowth7d.interactions,
          platformViews,
          views7dDaily: acctDaily.slice(-7).map((d) => ({ day: d.day, views: d.totalViews, interactions: d.totalInteractions })),
        },
        latestEpisode: latestEpisode
          ? {
              id: latestEpisode.id,
              episode: latestEpisode.episode,
              name: latestEpisode.name,
              short: latestEpisode.short,
              nick: latestEpisode.nick,
              schedule: latestEpisode.schedule,
              coverKey: latestEpisode.covers.includes("4x3") ? "4x3" : (latestEpisode.covers[0] ?? ""),
              views: latestEpisode.views,
              interactions: latestEpisode.interactions,
              tasks: latestEpisode.tasks,
            }
          : null,
        episodeCount: episodeViews.length,
        publishedCount: publishedSorted.length,
        failedTaskCount,
        runningTaskCount,
        metricsDay: this.store.getMeta(account.id, "metricsDay") ?? "",
        activeJob: activeJob ? this.publicJobView(activeJob) : null,
      };
    });

    const defaultLegacyCandidates = configuredLegacyMaitianDirs();

    const runningProfiles = new Set(accountCards.filter((c) => c.profile?.running).map((c) => c.account.profileId));
    const idleBrowserCount = [...runningProfiles].filter((pid) => !this.activeByProfile.has(pid)).length;
    const matrixDaily = [...matrixDailyMap.values()].sort((a, b) => a.day.localeCompare(b.day)).slice(-30);

    return {
      ok: true,
      settings,
      adapter,
      legacyCandidates: defaultLegacyCandidates,
      kpi: {
        accountCount: accounts.length,
        enabledAccountCount: accounts.filter((a) => a.enabled).length,
        totalFans: matrixTotalFans,
        todayFans: matrixTodayFansCount > 0 ? matrixTodayFansSum : null,
        weekFans: matrixWeekFansCount > 0 ? matrixWeekFansSum : null,
        weekFansCoverageNote: weekCoverageNotes.join("；"),
        totalViews: matrixTotalViews,
        totalInteractions: matrixTotalInteractions,
        interactionRate: matrixTotalViews > 0 ? Number(((matrixTotalInteractions / matrixTotalViews) * 100).toFixed(2)) : null,
        views7d: growth.views,
        interactions7d: growth.interactions,
        warningCount,
        activeJobCount: this.activeByAccount.size,
        runningBrowserCount: runningProfiles.size,
        idleBrowserCount,
      },
      todoItems,
      platformTotals,
      matrixDaily,
      accounts: accountCards,
      recentJobs: this.recentJobs.slice(0, 12),
      now: new Date().toISOString(),
    };
  }

  buildAccountOverview(accountId: string) {
    const account = this.store.getAccount(accountId);
    if (!account) return null;

    const profile = this.ctx.store.getProfile(account.profileId);
    const launch = this.ctx.store.getLaunch(account.profileId);
    const serial = this.ctx.store.getSerial(account.profileId);
    const fans = this.buildFollowerStats(account.id, account.platforms, 90);
    const episodes = this.store.listEpisodes(account.id).map((ep) => this.buildEpisodeView(account, ep, false));
    const hMap = new Map(this.store.listPlatformHealth(account.id).map((h) => [h.platform, h]));
    const now = this.nowFn();

    const platformHealth = this.buildPlatformHealth(account, hMap, now);
    const rootPathExists = existsSync(account.rootPath);
    const failedTaskCount = episodes.reduce((n, ep) => n + ep.tasks.filter((t) =>
      t.state === "failed" || t.state === "not_logged_in" || t.state === "submission_unknown").length, 0);
    const auditIssues = episodes.flatMap((ep) =>
      ep.tasks
        .filter((t) => (t.auditStatus === "rejected" || t.auditStatus === "limited") && !t.auditAcked)
        .map((t) => ({ episodeId: ep.id, episodeName: ep.name, platform: t.platform, auditStatus: t.auditStatus, auditReason: t.auditReason, auditVersion: t.auditVersion })),
    );
    const ackedAuditCount = episodes.reduce(
      (n, ep) => n + ep.tasks.filter((t) => (t.auditStatus === "rejected" || t.auditStatus === "limited") && t.auditAcked).length,
      0,
    );

    const activeJob = this.activeByAccount.get(account.id);

    return {
      ok: true,
      account,
      profile: profile
        ? {
            id: profile.id,
            name: profile.name,
            serial,
            customNo: profile.customNo ?? "",
            engine: profile.engine === "firefox" ? "firefox" : "chromium",
            running: !!launch,
            debugPort: launch?.debugPort ?? null,
          }
        : null,
      rootPathExists,
      warnings: this.accountWarnings(account, !!profile, rootPathExists, platformHealth, failedTaskCount, auditIssues),
      auditWarningCount: auditIssues.length,
      ackedAuditCount,
      auditFingerprint: auditIssues.length > 0 ? auditBundleFingerprint(auditIssues) : "",
      xhsDataPermission: this.store.getMeta(account.id, "xhs:dataPermission") ?? "",
      metricsDay: this.store.getMeta(account.id, "metricsDay") ?? "",
      platformHealth,
      fans,
      episodes,
      feed: this.store.recentLogs(account.id, undefined, 25).reverse(),
      activeJob: activeJob ? this.publicJobView(activeJob) : null,
      recentJobs: this.recentJobs.filter((j) => j.accountId === account.id).slice(0, 8),
      now: new Date().toISOString(),
    };
  }

  buildAccountAnalytics(accountId: string, days = 30) {
    const account = this.store.getAccount(accountId);
    if (!account) return null;
    return buildAccountAnalytics(this.store, account, days, this.nowFn());
  }

  // ---- Protected Profile Guard & Controlled Agent/MCP Bridge (1B + 2B) ----

  getProtectedProfileGuard(profileId: string): {
    protected: boolean;
    accountIds: string[];
    accountNames: string[];
    busy: boolean;
    busyLabel?: string;
    nightGuardActive: boolean;
  } {
    if (this.stopped) {
      return { protected: false, accountIds: [], accountNames: [], busy: false, nightGuardActive: false };
    }
    const bound = this.store.listAccounts().filter((a) => a.profileId === profileId);
    if (bound.length === 0) {
      return { protected: false, accountIds: [], accountNames: [], busy: false, nightGuardActive: false };
    }
    const activeJob = this.activeByProfile.get(profileId)
      ?? bound.map((a) => this.activeByAccount.get(a.id)).find(Boolean);
    const settings = this.store.getGlobalSettings();
    const nightGuardActive = settings.nightPublishGuard && isBeijingNightWindow(this.nowFn());
    return {
      protected: true,
      accountIds: bound.map((a) => a.id),
      accountNames: bound.map((a) => a.name),
      busy: Boolean(activeJob),
      ...(activeJob ? { busyLabel: activeJob.label } : {}),
      nightGuardActive,
    };
  }

  recordAgentAudit(profileId: string, action: string, detail: string, episodeId = "", platform = ""): void {
    if (this.stopped) return;
    const bound = this.store.listAccounts().filter((a) => a.profileId === profileId);
    for (const acct of bound) {
      this.store.log(acct.id, episodeId, platform, action, `[Agent/MCP] ${detail}`);
    }
  }

  private resolveAccountParam(accountIdOrName?: string): OpsAccount {
    const raw = String(accountIdOrName ?? "").trim();
    const accounts = this.store.listAccounts();
    if (!raw) {
      if (accounts.length === 1) return accounts[0]!;
      throw new Error(`请指定 accountId（当前账号：${accounts.map((a) => `${a.id}=${a.name}`).join("，")}）`);
    }
    const direct = this.store.getAccount(raw);
    if (direct) return direct;
    const byName = accounts.find((a) => a.name === raw || a.name.includes(raw));
    if (byName) return byName;
    throw new Error(`未找到麦田运营账号：${raw}`);
  }

  async agentMaitianCall(method: string, params: Record<string, unknown>): Promise<unknown> {
    if (this.stopped) throw new Error("麦田运营中心已停止");

    if (method === "maitian.matrix") {
      const overview = this.buildMatrixOverview();
      return {
        kpi: overview.kpi,
        todoItems: overview.todoItems,
        platformTotals: overview.platformTotals,
        accounts: overview.accounts.map((a) => ({
          id: a.account.id,
          name: a.account.name,
          profileId: a.account.profileId,
          enabled: a.account.enabled,
          running: a.profile?.running ?? false,
          fans: { total: a.fans.total, today: a.fans.today, week: a.fans.week, weekCoverageNote: a.fans.weekCoverageNote, platforms: a.fans.platforms },
          traffic: {
            totalViews: a.traffic.totalViews,
            totalInteractions: a.traffic.totalInteractions,
            interactionRate: a.traffic.interactionRate,
            views7d: a.traffic.views7d,
            interactions7d: a.traffic.interactions7d,
            platformViews: a.traffic.platformViews,
          },
          platformHealth: a.platformHealth,
          warnings: a.warnings,
          auditWarningCount: a.auditWarningCount,
          xhsDataPermission: a.xhsDataPermission,
          publishedCount: a.publishedCount,
          latestEpisode: a.latestEpisode ? { id: a.latestEpisode.id, name: a.latestEpisode.name, views: a.latestEpisode.views, interactions: a.latestEpisode.interactions } : null,
          activeJob: a.activeJob,
        })),
        now: overview.now,
      };
    }

    if (method === "maitian.account") {
      const account = this.resolveAccountParam(typeof params.accountId === "string" ? params.accountId : undefined);
      const days = typeof params.days === "number" && Number.isFinite(params.days) ? params.days : 30;
      const overview = this.buildAccountOverview(account.id)!;
      const analytics = this.buildAccountAnalytics(account.id, days)!;
      return {
        account: { id: account.id, name: account.name, profileId: account.profileId, platforms: account.platforms, enabled: account.enabled },
        platformHealth: overview.platformHealth,
        warnings: overview.warnings,
        xhsDataPermission: overview.xhsDataPermission,
        activeJob: overview.activeJob,
        analytics,
      };
    }

    if (method === "maitian.episode") {
      const account = this.resolveAccountParam(typeof params.accountId === "string" ? params.accountId : undefined);
      const epId = String(params.episodeId ?? "").trim();
      if (!epId) throw new Error("请指定 episodeId");
      const ep = this.store.getEpisode(account.id, epId);
      if (!ep) throw new Error(`账号「${account.name}」下未找到期数：${epId}`);
      return {
        accountId: account.id,
        accountName: account.name,
        episode: this.buildEpisodeView(account, ep, true),
      };
    }

    if (method === "maitian.scan") {
      const targetId = typeof params.accountId === "string" && params.accountId.trim() ? params.accountId.trim() : undefined;
      const targets = targetId ? [this.resolveAccountParam(targetId)] : this.store.listAccounts().filter((a) => a.enabled);
      const scanned = targets.map((acct) => {
        const res = this.scanPlansForAccount(acct);
        this.store.log(acct.id, "", "", "agent-scan", `[Agent/MCP] 扫描工程：新增 ${res.added.length}，更新 ${res.updated.length}`);
        return { accountId: acct.id, name: acct.name, ...res };
      });
      return { scanned };
    }

    if (method === "maitian.cleanup_browsers") {
      const targetId = typeof params.accountId === "string" && params.accountId.trim() ? params.accountId.trim() : undefined;
      const mode = params.mode === "tabs" ? "tabs" : "idle";
      if (mode === "tabs") {
        const account = this.resolveAccountParam(targetId);
        this.store.log(account.id, "", "", "agent-cleanup-tabs", "[Agent/MCP] 触发清理多余标签页");
        const launched = this.startAccountJob(account, "cleanup-tabs", "Agent 触发清理多余标签页", () => this.executeCleanupTabs(account));
        if (!launched.started) throw new Error(`账号「${account.name}」正忙于「${launched.busyJob.label}」`);
        const result = await launched.promise;
        return { accountId: account.id, mode: "tabs", result };
      }
      const targets = targetId ? [this.resolveAccountParam(targetId)] : this.store.listAccounts();
      const seenProfiles = new Set<string>();
      const closed: string[] = [];
      const skipped: Array<{ accountId: string; name: string; reason: string }> = [];
      for (const acct of targets) {
        if (seenProfiles.has(acct.profileId)) continue;
        seenProfiles.add(acct.profileId);
        if (!this.ctx.store.getLaunch(acct.profileId)) continue;
        const launched = this.startAccountJob(acct, "close-idle-browser", "Agent 清理并关闭空闲窗口", () =>
          this.executeCloseIdleBrowser(acct, false));
        if (!launched.started) {
          skipped.push({ accountId: acct.id, name: acct.name, reason: `忙碌：${launched.busyJob.label}` });
          continue;
        }
        await launched.promise;
        if (!this.ctx.store.getLaunch(acct.profileId)) {
          closed.push(acct.profileId);
          this.store.log(acct.id, "", "", "agent-cleanup-browsers", "[Agent/MCP] 已安全关闭空闲浏览器");
        } else {
          skipped.push({ accountId: acct.id, name: acct.name, reason: "仍有未提交编辑页，已保留窗口" });
        }
      }
      return { mode: "idle", closed, skipped };
    }

    // Browser-backed guarded actions: enforce night guard + busy lock + audit log
    const enforceAgentBrowserGuard = (account: OpsAccount, opName: string) => {
      const settings = this.store.getGlobalSettings();
      if (settings.nightPublishGuard && isBeijingNightWindow(this.nowFn())) {
        this.store.log(account.id, "", "", "agent-guard-blocked", `[Agent/MCP] 凌晨保护时段拦截 ${opName}`);
        throw new Error(`凌晨 00:00–07:29 保护时段禁止 Agent 触发 ${opName}，请改在白天执行`);
      }
    };

    if (method === "maitian.collect") {
      const account = this.resolveAccountParam(typeof params.accountId === "string" ? params.accountId : undefined);
      const kind = params.kind === "followers" ? "followers" : params.kind === "daily" ? "daily-collect" : "metrics";
      const episodeId = typeof params.episodeId === "string" && params.episodeId.trim() ? params.episodeId.trim() : undefined;
      const platforms = Array.isArray(params.platforms) ? params.platforms.map(String) : undefined;
      enforceAgentBrowserGuard(account, kind);
      this.store.log(account.id, episodeId ?? "", "", `agent-${kind}`, `[Agent/MCP] 触发采集 ${kind}`);
      const launched = this.startAccountJob(
        account,
        kind,
        `Agent 触发采集 · ${kind}`,
        () => kind === "followers"
          ? this.executeFollowers(account, platforms)
          : kind === "daily-collect"
            ? this.executeDailyCollection(account)
            : this.executeMetrics(account, episodeId, platforms),
        Boolean(episodeId || platforms),
      );
      if (!launched.started) throw new Error(`账号「${account.name}」正忙于「${launched.busyJob.label}」`);
      if (params.wait === true) {
        const result = await launched.promise;
        return { job: this.publicJobView(launched.job), result };
      }
      return { job: this.publicJobView(launched.job) };
    }

    if (method === "maitian.sync") {
      const account = this.resolveAccountParam(typeof params.accountId === "string" ? params.accountId : undefined);
      const episodeId = String(params.episodeId ?? "").trim();
      if (!episodeId) throw new Error("maitian.sync 需要指定 episodeId");
      const platforms = Array.isArray(params.platforms) ? params.platforms.map(String) : undefined;
      enforceAgentBrowserGuard(account, "sync");
      this.store.log(account.id, episodeId, "", "agent-sync", "[Agent/MCP] 触发状态与链接回查");
      const launched = this.startAccountJob(account, "sync", `Agent 回查状态 · ${episodeId}`, () => this.executeSync(account, episodeId, platforms));
      if (!launched.started) throw new Error(`账号「${account.name}」正忙于「${launched.busyJob.label}」`);
      if (params.wait === true) {
        const result = await launched.promise;
        return { job: this.publicJobView(launched.job), result };
      }
      return { job: this.publicJobView(launched.job) };
    }

    if (method === "maitian.fill_draft") {
      const account = this.resolveAccountParam(typeof params.accountId === "string" ? params.accountId : undefined);
      const episodeId = String(params.episodeId ?? "").trim();
      if (!episodeId) throw new Error("maitian.fill_draft 需要指定 episodeId");
      const platforms = Array.isArray(params.platforms) ? params.platforms.map(String) : undefined;
      enforceAgentBrowserGuard(account, "fill_draft");
      this.store.log(account.id, episodeId, "", "agent-fill-draft", `[Agent/MCP] 触发只填表不点发布（平台：${platforms?.join(",") || "全部"}）`);
      const launched = this.startAccountJob(
        account,
        "run",
        `Agent 只填表草稿 · ${episodeId}`,
        (appendLog) => this.executeRun(account, { episodeId, platforms, fillOnly: true }, appendLog),
      );
      if (!launched.started) throw new Error(`账号「${account.name}」正忙于「${launched.busyJob.label}」`);
      if (params.wait === true) {
        const result = await launched.promise;
        return { fillOnly: true, job: this.publicJobView(launched.job), result };
      }
      return { fillOnly: true, job: this.publicJobView(launched.job) };
    }

    throw new Error(`不支持的麦田 MCP 方法：${method}`);
  }

  // ---- HTTP Request Handler (`/ui/api/plugins/maitian/*`) ----

  async handleRequest(req: Request, subPath: string): Promise<Response> {
    if (this.stopped) return noStoreJson({ ok: false, error: "麦田运营中心已停止" }, 503);
    const url = new URL(req.url);
    const method = req.method;

    try {
      // GET /ui/api/plugins/maitian/matrix (or /)
      if ((subPath === "/" || subPath === "/matrix") && method === "GET") {
        return noStoreJson(this.buildMatrixOverview());
      }

      // POST /ui/api/plugins/maitian/settings
      if (subPath === "/settings" && method === "POST") {
        const body = (await req.json()) as Record<string, unknown>;
        const settings = this.store.saveGlobalSettings({
          ...(typeof body.pluginDir === "string" ? { pluginDir: body.pluginDir } : {}),
          ...(typeof body.schedulerEnabled === "boolean" ? { schedulerEnabled: body.schedulerEnabled } : {}),
          ...(typeof body.autoCloseBrowser === "boolean" ? { autoCloseBrowser: body.autoCloseBrowser } : {}),
          ...(typeof body.idleCloseBrowserMinutes === "number" && Number.isFinite(body.idleCloseBrowserMinutes)
            ? { idleCloseBrowserMinutes: body.idleCloseBrowserMinutes }
            : {}),
          ...(typeof body.nightPublishGuard === "boolean" ? { nightPublishGuard: body.nightPublishGuard } : {}),
          ...(typeof body.staggerMinutes === "number" && Number.isFinite(body.staggerMinutes)
            ? { staggerMinutes: body.staggerMinutes }
            : {}),
        });
        const adapter = resolveMaitianPluginAdapter(settings.pluginDir, this.ctx.stateRoot);
        return noStoreJson({ ok: true, settings, adapter });
      }

      // POST /ui/api/plugins/maitian/import-legacy
      if (subPath === "/import-legacy" && method === "POST") {
        const body = (await req.json()) as { dirs?: unknown; dir?: unknown; profileId?: unknown };
        const rawDirs = Array.isArray(body.dirs)
          ? body.dirs.map(String).map((s) => s.trim()).filter(Boolean)
          : typeof body.dir === "string" && body.dir.trim()
            ? [body.dir.trim()]
            : configuredLegacyMaitianDirs();

        if (!rawDirs.length) {
          return noStoreJson({ ok: false, error: "请填写要导入的麦田实例目录路径（包含 config.json 的目录）" }, 400);
        }
        const overrideProfileId = typeof body.profileId === "string" && body.profileId.trim() ? body.profileId.trim() : undefined;
        const imported = [];
        const failures: Array<{ dir: string; error: string }> = [];
        for (const dir of rawDirs) {
          try {
            imported.push(this.store.importLegacyInstance(dir, rawDirs.length === 1 ? overrideProfileId : undefined));
          } catch (error) {
            failures.push({ dir, error: errorMessage(error) });
          }
        }
        return noStoreJson({ ok: failures.length === 0, imported, failures });
      }

      // POST /ui/api/plugins/maitian/matrix/action
      if (subPath === "/matrix/action" && method === "POST") {
        const body = (await req.json()) as { type?: unknown };
        const type = String(body.type ?? "");
        const enabledAccounts = this.store.listAccounts().filter((a) => a.enabled);
        if (type === "scan") {
          const scanned = enabledAccounts.filter((a) => this.isAccountActive(a.id))
            .map((a) => ({ accountId: a.id, name: a.name, ...this.scanPlansForAccount(a) }));
          return noStoreJson({ ok: true, scanned });
        }
        if (type === "close-idle-browsers") {
          const started: ActiveOpsJobView[] = [];
          const skippedBusy: string[] = [];
          const seenProfiles = new Set<string>();
          for (const account of this.store.listAccounts()) {
            if (!this.isAccountActive(account.id) || seenProfiles.has(account.profileId)) continue;
            seenProfiles.add(account.profileId);
            if (!this.ctx.store.getLaunch(account.profileId)) continue;
            const res = this.startAccountJob(account, "close-idle-browser", "清理标签并关闭空闲窗口", () =>
              this.executeCloseIdleBrowser(account, true));
            if (res.started) started.push(this.publicJobView(res.job));
            else skippedBusy.push(account.name);
          }
          return noStoreJson({ ok: true, started, skippedBusy });
        }
        if (!["keepalive", "doctor", "followers", "metrics"].includes(type)) {
          return noStoreJson({ ok: false, error: `不支持的批量操作：${type}` }, 400);
        }
        const started: ActiveOpsJobView[] = [];
        const skippedBusy: string[] = [];
        for (const account of enabledAccounts) {
          if (!this.isAccountActive(account.id)) continue;
          const labelMap: Record<string, string> = {
            keepalive: "全矩阵保活",
            doctor: "全矩阵登录体检",
            followers: "全矩阵采粉丝",
            metrics: "全矩阵采流量",
          };
          const res = this.startAccountJob(account, type, labelMap[type]!, () =>
            type === "keepalive" ? this.executeKeepAlive(account)
              : type === "doctor" ? this.executeDoctor(account)
              : type === "followers" ? this.executeFollowers(account)
              : this.executeMetrics(account),
          );
          if (res.started) started.push(this.publicJobView(res.job));
          else skippedBusy.push(account.name);
        }
        return noStoreJson({ ok: true, started, skippedBusy });
      }

      // GET / POST /ui/api/plugins/maitian/accounts
      if (subPath === "/accounts" && method === "GET") {
        return noStoreJson({ ok: true, accounts: this.store.listAccounts() });
      }
      if (subPath === "/accounts" && method === "POST") {
        const body = (await req.json()) as Record<string, any>;
        const reqProfileId = String(body.profileId ?? "").trim();
        const reqPlatforms = Array.isArray(body.platforms) ? body.platforms.map((x) => String(x).trim().toLowerCase()) : [...DEFAULT_MAITIAN_PLATFORMS];
        const reqManual = Array.isArray(body.manualPlatforms)
          ? body.manualPlatforms.map((x) => String(x).trim().toLowerCase())
          : reqPlatforms.filter((p) => p === "xhs");
        const reqAuto = Array.isArray(body.autoPlatforms)
          ? body.autoPlatforms.map((x) => String(x).trim().toLowerCase()).filter((p) => reqPlatforms.includes(p) && !reqManual.includes(p))
          : reqPlatforms.filter((p) => !reqManual.includes(p));
        const profileConflict = this.findProfileAutoPublishConflict(null, reqProfileId, reqPlatforms, reqAuto);
        if (profileConflict) {
          const names = profileConflict.platforms.map((p) => PLATFORM_NAMES[p] || p).join("、");
          return noStoreJson({
            ok: false,
            error: `环境 ${reqProfileId} 已被账号「${profileConflict.otherAccount.name}」绑定同平台自动发布（${names}），请为不同运营账号选择独立浏览器环境，或将冲突平台改为「只填不点发布」`,
          }, 409);
        }
        const account = this.store.upsertAccount({
          name: String(body.name ?? ""),
          profileId: reqProfileId,
          rootPath: String(body.rootPath ?? ""),
          platforms: Array.isArray(body.platforms) ? body.platforms : [...DEFAULT_MAITIAN_PLATFORMS],
          batches: Array.isArray(body.batches) ? body.batches : undefined,
          autoPlatforms: Array.isArray(body.autoPlatforms) ? body.autoPlatforms : undefined,
          manualPlatforms: Array.isArray(body.manualPlatforms) ? body.manualPlatforms : undefined,
          keepAlivePlatforms: Array.isArray(body.keepAlivePlatforms) ? body.keepAlivePlatforms : undefined,
          keepAliveMinutes: body.keepAliveMinutes != null ? Number(body.keepAliveMinutes) : 60,
          sampleHours: body.sampleHours != null ? Number(body.sampleHours) : 6,
          autoCollect: body.autoCollect !== false,
          autoCloseBrowser: body.autoCloseBrowser !== false,
          feishuWebhook: typeof body.feishuWebhook === "string" ? body.feishuWebhook : "",
          xHandle: typeof body.xHandle === "string" ? body.xHandle : "",
          enabled: body.enabled !== false,
        });
        const scan = this.scanPlansForAccount(account);
        return noStoreJson({ ok: true, account, scan });
      }

      // Account-scoped routes: /accounts/:accountId[/...]
      const acctMatch = subPath.match(/^\/accounts\/([^/]+)(\/.*)?$/);
      if (acctMatch) {
        const accountId = decodeURIComponent(acctMatch[1]!);
        const rest = acctMatch[2] || "";
        if (this.deletedAccountIds.has(accountId)) return noStoreJson({ ok: false, error: "运营账号已删除或正在删除" }, 404);

        if (!rest && method === "PATCH") {
          const body = (await req.json()) as Record<string, any>;
          if (this.deletedAccountIds.has(accountId)) return noStoreJson({ ok: false, error: "运营账号已删除或正在删除" }, 404);
          const cur = this.store.getAccount(accountId);
          if (!cur) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          if (body.expectedUpdatedAt !== undefined && String(body.expectedUpdatedAt) !== cur.updatedAt) {
            return noStoreJson({ ok: false, error: "账号配置已在其他窗口被修改，请刷新后重试" }, 409);
          }
          const profileId = body.profileId === undefined ? cur.profileId : String(body.profileId).trim();
          const running = this.activeByAccount.get(accountId);
          if (profileId !== cur.profileId && running) {
            return noStoreJson({ ok: false, error: "账号有在途任务，请待任务结束后再换绑环境" }, 409);
          }
          if (running?.op === "run" || running?.op === "submit") {
            const fields = ["rootPath", "platforms", "batches", "autoPlatforms", "manualPlatforms"] as const;
            if (fields.some((field) => body[field] !== undefined && !isDeepStrictEqual(body[field], cur[field]))) {
              return noStoreJson({ ok: false, error: "账号正在处理发布，请待任务结束后再修改发布配置" }, 409);
            }
          }
          const nextPlatforms = Array.isArray(body.platforms) ? body.platforms.map((x: unknown) => String(x).trim().toLowerCase()) : cur.platforms;
          const nextManual = Array.isArray(body.manualPlatforms)
            ? body.manualPlatforms.map((x: unknown) => String(x).trim().toLowerCase()).filter((p: string) => nextPlatforms.includes(p))
            : cur.manualPlatforms.filter((p) => nextPlatforms.includes(p));
          const nextAuto = Array.isArray(body.autoPlatforms)
            ? body.autoPlatforms.map((x: unknown) => String(x).trim().toLowerCase()).filter((p: string) => nextPlatforms.includes(p) && !nextManual.includes(p))
            : cur.autoPlatforms.filter((p) => nextPlatforms.includes(p) && !nextManual.includes(p));
          const profileConflict = this.findProfileAutoPublishConflict(cur.id, profileId, nextPlatforms, nextAuto);
          if (profileConflict) {
            const names = profileConflict.platforms.map((p) => PLATFORM_NAMES[p] || p).join("、");
            return noStoreJson({
              ok: false,
              error: `环境 ${profileId} 已被账号「${profileConflict.otherAccount.name}」绑定同平台自动发布（${names}），请为不同运营账号选择独立浏览器环境，或将冲突平台改为「只填不点发布」`,
            }, 409);
          }
          const updated = this.store.upsertAccount({
            id: cur.id,
            name: body.name !== undefined ? String(body.name) : cur.name,
            profileId,
            rootPath: body.rootPath !== undefined ? String(body.rootPath) : cur.rootPath,
            platforms: Array.isArray(body.platforms) ? body.platforms : cur.platforms,
            batches: Array.isArray(body.batches) ? body.batches : cur.batches,
            autoPlatforms: Array.isArray(body.autoPlatforms) ? body.autoPlatforms : cur.autoPlatforms,
            manualPlatforms: Array.isArray(body.manualPlatforms) ? body.manualPlatforms : cur.manualPlatforms,
            keepAlivePlatforms: Array.isArray(body.keepAlivePlatforms) ? body.keepAlivePlatforms : cur.keepAlivePlatforms,
            keepAliveMinutes: body.keepAliveMinutes !== undefined ? Number(body.keepAliveMinutes) : cur.keepAliveMinutes,
            sampleHours: body.sampleHours !== undefined ? Number(body.sampleHours) : cur.sampleHours,
            autoCollect: typeof body.autoCollect === "boolean" ? body.autoCollect : cur.autoCollect,
            autoCloseBrowser: typeof body.autoCloseBrowser === "boolean" ? body.autoCloseBrowser : cur.autoCloseBrowser,
            feishuWebhook: body.feishuWebhook !== undefined ? String(body.feishuWebhook) : cur.feishuWebhook,
            xHandle: body.xHandle !== undefined ? String(body.xHandle) : cur.xHandle,
            enabled: typeof body.enabled === "boolean" ? body.enabled : cur.enabled,
          });
          return noStoreJson({ ok: true, account: updated });
        }

        if (!rest && method === "DELETE") {
          if (!this.store.getAccount(accountId)) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          this.deletedAccountIds.add(accountId);
          const running = this.activeByAccount.get(accountId);
          if (running) {
            running.controller.abort(new Error("运营账号正在删除"));
            await Promise.allSettled([running.promise]);
          }
          this.store.deleteAccount(accountId);
          const archiveRoot = join(dirname(this.store.dbPath), "archives");
          rmSync(join(archiveRoot, collisionFreeArchiveKey(accountId)), { recursive: true, force: true });
          const legacyDir = legacySafeArchiveSegment(accountId);
          if (!this.store.listAccounts().some((other) => legacySafeArchiveSegment(other.id) === legacyDir)) {
            rmSync(join(archiveRoot, legacyDir), { recursive: true, force: true });
          }
          for (let i = this.recentJobs.length - 1; i >= 0; i--) {
            if (this.recentJobs[i]!.accountId === accountId) this.recentJobs.splice(i, 1);
          }
          return noStoreJson({ ok: true, deleted: true });
        }

        if (rest === "/overview" && method === "GET") {
          const view = this.buildAccountOverview(accountId);
          if (!view) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          return noStoreJson(view);
        }

        if (rest === "/analytics" && method === "GET") {
          const daysRaw = Number(url.searchParams.get("days") ?? 30);
          const days = Number.isFinite(daysRaw) && daysRaw > 0 ? daysRaw : 30;
          const analytics = this.buildAccountAnalytics(accountId, days);
          if (!analytics) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          return noStoreJson({ ok: true, analytics });
        }

        const epMatch = rest.match(/^\/episodes\/([^/]+)$/);
        if (epMatch && method === "GET") {
          const account = this.store.getAccount(accountId);
          if (!account) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          const ep = this.store.getEpisode(accountId, decodeURIComponent(epMatch[1]!));
          if (!ep) return noStoreJson({ ok: false, error: "未找到该期内容" }, 404);
          return noStoreJson({ ok: true, episode: this.buildEpisodeView(account, ep, true) });
        }

        if (rest === "/media" && method === "GET") {
          const account = this.store.getAccount(accountId);
          if (!account) return new Response("not found", { status: 404 });
          const episodeId = url.searchParams.get("episodeId") || "";
          const ep = this.store.getEpisode(accountId, episodeId);
          if (!ep) return new Response("not found", { status: 404 });

          let filePath = "";
          if (url.searchParams.get("kind") === "shot") {
            const platform = (url.searchParams.get("platform") || "").replace(/[^a-z0-9_]/gi, "");
            filePath = this.resolveShotPath(account.id, ep, platform) ?? "";
          } else {
            if (!ep.dir) return new Response("not found", { status: 404 });
            const pj = this.readEpisodeProject(ep);
            if (!pj?.covers) return new Response("not found", { status: 404 });
            const covers = pj.covers;
            const key = url.searchParams.get("key") || "4x3";
            const rel = covers[key] || Object.values(covers)[0];
            if (typeof rel === "string" && rel) {
              filePath = resolvePathInsideDir(ep.dir, rel) ?? "";
            }
          }

          if (!filePath || !existsSync(filePath)) {
            return new Response("not found", { status: 404 });
          }
          const bytes = readFileSync(filePath);
          const mime = detectVerifiedRasterMime(bytes);
          if (!mime) {
            return new Response("仅支持 PNG / JPEG / WebP 栅格图片预览", {
              status: 415,
              headers: { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff" },
            });
          }
          return new Response(bytes, {
            headers: {
              "Content-Type": mime,
              "Cache-Control": "max-age=300",
              "X-Content-Type-Options": "nosniff",
              "Content-Security-Policy": "default-src 'none'; sandbox",
              "Content-Disposition": "inline",
            },
          });
        }

        if (rest === "/action" && method === "POST") {
          const body = (await req.json()) as Record<string, any>;
          if (this.deletedAccountIds.has(accountId)) return noStoreJson({ ok: false, error: "运营账号已删除或正在删除" }, 404);
          const account = this.store.getAccount(accountId);
          if (!account) return noStoreJson({ ok: false, error: "未找到该运营账号" }, 404);
          const type = String(body.type ?? "");
          const wait = body.wait === true;

          // Synchronous / metadata-only actions
          if (type === "plan") {
            if (typeof body.dir === "string" && body.dir.trim()) {
              const ep = this.registerPlannedDir(account, body.dir.trim());
              return noStoreJson({ ok: true, episode: this.buildEpisodeView(account, ep, false) });
            }
            return noStoreJson({ ok: true, ...this.scanPlansForAccount(account) });
          }

          if (type === "validate") {
            const dir = typeof body.dir === "string" && body.dir.trim()
              ? resolve(body.dir.trim())
              : body.episodeId
                ? this.store.getEpisode(account.id, String(body.episodeId))?.dir ?? ""
                : "";
            if (!dir) return noStoreJson({ ok: false, error: "请提供要校验的工程目录或 episodeId" }, 400);
            const report = await validateMaitianProjectDir(dir, this.currentPluginDir());
            return noStoreJson({ ok: true, validation: report });
          }

          if (type === "test-webhook") {
            const webhookUrl = typeof body.feishuWebhook === "string" && body.feishuWebhook.trim()
              ? body.feishuWebhook.trim()
              : account.feishuWebhook;
            if (!webhookUrl) {
              return noStoreJson({ ok: false, error: "请先在账号配置中填写飞书机器人 Webhook 地址" }, 400);
            }
            const sent = await this.notifyAccount(
              account,
              `【${account.name}】麦田运营中心告警测试成功 ✅\n后续将实时推送：待确认、回查异常、登录过期、审核未通过/限流提醒。`,
              webhookUrl,
            );
            if (!sent) return noStoreJson({ ok: false, error: "飞书测试消息发送失败，请检查 Webhook 地址与网络连通性" }, 422);
            this.store.log(account.id, "", "", "feishu-test", "测试告警发送成功");
            return noStoreJson({ ok: true, sent: true });
          }

          if (type === "mark") {
            const episodeId = String(body.episodeId ?? "");
            const platform = String(body.platform ?? "");
            const state = String(body.state ?? "") as MaitianTaskState;
            if (!episodeId || !account.platforms.includes(platform as MaitianPlatformId) || !Object.hasOwn(TASK_STATE_CN, state)) {
              return noStoreJson({ ok: false, error: "episodeId、platform 或目标状态不合法" }, 400);
            }
            if (!this.store.getEpisode(account.id, episodeId)) return noStoreJson({ ok: false, error: "未找到该期内容" }, 404);
            if (this.activeByAccount.has(accountId)) return noStoreJson({ ok: false, error: "账号有在途任务，请待任务结束后再标记" }, 409);
            const current = this.store.getTask(account.id, episodeId, platform);
            if (body.expectedUpdatedAt !== undefined && body.expectedUpdatedAt !== current?.updatedAt) {
              return noStoreJson({ ok: false, error: "平台状态已变化，请核对最新记录后再保存" }, 409);
            }
            const unconfirmedAbsent = current
              && (current.state === "submission_unknown" || (current.state === "failed" && UNCONFIRMED_CLICK_RE.test(current.detail)))
              && !current.url
              && !current.publishedAt
              && body.confirmReconciled === true
              && body.confirmNotOnPlatform === true;
            if (current && hasPlatformSubmissionEvidence(current)
                && !unconfirmedAbsent
                && state !== "reviewing" && state !== "published" && state !== "scheduled" && state !== "submission_unknown") {
              return noStoreJson({ ok: false, error: `${PLATFORM_NAMES[platform] || platform}已有提交或发布记录，未人工核对平台不存在前不能重新开放发布` }, 409);
            }
            this.store.setTask(account.id, episodeId, platform, state, String(body.detail ?? "人工标记"), {
              url: typeof body.url === "string" ? body.url.trim() : undefined,
            });
            this.store.setMeta(account.id, `manualSkip:${episodeId}:${platform}`, state === "skipped" ? "1" : "");
            this.store.setMeta(account.id, `syncMiss:${episodeId}:${platform}`, 0);
            if (state === "planned" || state === "failed" || state === "skipped" || state === "published" || state === "scheduled") {
              this.store.setMeta(account.id, `fillReceipt:${episodeId}:${platform}`, "");
            }
            if (body.clearAudit === true) {
              this.store.setTaskAudit(account.id, episodeId, platform, "", "");
            }
            this.store.log(account.id, episodeId, platform, "mark", `${state} ${body.detail ?? ""}`);
            return noStoreJson({ ok: true });
          }

          if (type === "ack-audit") {
            const nowIso = new Date(this.nowFn()).toISOString();
            const scope = typeof body.scope === "string" ? body.scope.trim() : "";
            const expectedFp = typeof body.expectedFingerprint === "string" ? body.expectedFingerprint.trim().toLowerCase() : "";
            if (!/^[a-f0-9]{16}$/.test(expectedFp)) {
              return noStoreJson({ ok: false, error: "缺少有效的告警指纹 expectedFingerprint，请刷新后重试" }, 400);
            }
            if (scope === "task") {
              const epId = typeof body.episodeId === "string" ? body.episodeId.trim() : "";
              const pf = typeof body.platform === "string" ? body.platform.trim() : "";
              if (!epId || !pf) {
                return noStoreJson({ ok: false, error: "单条归档必须提供非空的 episodeId 和 platform" }, 400);
              }
              const ep = this.store.getEpisode(account.id, epId);
              if (!ep) return noStoreJson({ ok: false, error: "未找到该期内容" }, 404);
              const task = this.store.getTask(account.id, epId, pf);
              if (!task || (task.auditStatus !== "rejected" && task.auditStatus !== "limited")) {
                return noStoreJson({ ok: false, error: "该平台当前没有可归档的审核或流量提醒" }, 400);
              }
              const currentAck = this.store.getAuditAck(account.id, epId, pf, task.auditStatus, task.auditReason);
              if (currentAck.fingerprint !== expectedFp) {
                return noStoreJson({ ok: false, error: "该作品的审核或流量提醒已变化，请刷新查看最新平台提示后再确认" }, 409);
              }
              this.store.ackTaskAudit(account.id, epId, pf, task.auditStatus, task.auditReason, nowIso);
              this.store.log(
                account.id,
                epId,
                pf,
                "audit-ack",
                `标记已知悉：${ep.name}（${PLATFORM_NAMES[pf] || pf} · ${AUDIT_STATUS_CN[task.auditStatus] || task.auditStatus}）`,
              );
              return noStoreJson({ ok: true, acknowledgedCount: 1 });
            }
            if (scope === "account") {
              if (body.episodeId !== undefined || body.platform !== undefined) {
                return noStoreJson({ ok: false, error: "批量归档（scope=account）不允许携带单条字段 episodeId 或 platform" }, 400);
              }
              const rawStatus = typeof body.auditStatus === "string" ? body.auditStatus.trim() : "";
              if (rawStatus !== "rejected" && rawStatus !== "limited" && rawStatus !== "all") {
                return noStoreJson({ ok: false, error: "批量归档的 auditStatus 必须是 rejected、limited 或 all" }, 400);
              }
              const targetStatuses: ReadonlyArray<"rejected" | "limited"> = rawStatus === "all"
                ? ["rejected", "limited"]
                : [rawStatus];
              const outcome = this.store.transaction(() => {
                const pending: Array<{ episodeId: string; platform: string; auditStatus: "rejected" | "limited"; auditReason: string; auditVersion: number }> = [];
                for (const ep of this.store.listEpisodes(account.id)) {
                  for (const t of this.store.listTasks(account.id, ep.id)) {
                    if (t.auditStatus !== "rejected" && t.auditStatus !== "limited") continue;
                    if (!targetStatuses.includes(t.auditStatus)) continue;
                    const ack = this.store.getAuditAck(account.id, ep.id, t.platform, t.auditStatus, t.auditReason);
                    if (ack.acked) continue;
                    pending.push({
                      episodeId: ep.id,
                      platform: t.platform,
                      auditStatus: t.auditStatus,
                      auditReason: t.auditReason,
                      auditVersion: ack.auditVersion,
                    });
                  }
                }
                if (pending.length === 0 || auditBundleFingerprint(pending) !== expectedFp) {
                  return { conflict: true as const, acknowledgedCount: 0 };
                }
                for (const item of pending) {
                  this.store.ackTaskAudit(account.id, item.episodeId, item.platform, item.auditStatus, item.auditReason, nowIso);
                }
                const label = rawStatus === "all" ? "审核与流量提醒" : (AUDIT_STATUS_CN[rawStatus] || rawStatus);
                this.store.log(account.id, "", "", "audit-ack", `批量标记已知悉（${pending.length} 项 · ${label}）`);
                return { conflict: false as const, acknowledgedCount: pending.length };
              });
              if (outcome.conflict) {
                return noStoreJson({ ok: false, error: "该账号的审核或流量提醒已发生变化，请刷新查看最新提醒后再操作" }, 409);
              }
              return noStoreJson({ ok: true, acknowledgedCount: outcome.acknowledgedCount });
            }
            return noStoreJson({ ok: false, error: "请明确指定归档范围 scope（task 或 account）" }, 400);
          }

          if (type === "unack-audit") {
            const epId = typeof body.episodeId === "string" ? body.episodeId.trim() : "";
            const pf = typeof body.platform === "string" ? body.platform.trim() : "";
            if (!epId || !pf) {
              return noStoreJson({ ok: false, error: "请提供有效的 episodeId 和 platform" }, 400);
            }
            const ep = this.store.getEpisode(account.id, epId);
            if (!ep) return noStoreJson({ ok: false, error: "未找到该期内容" }, 404);
            const task = this.store.getTask(account.id, epId, pf);
            if (!task) {
              return noStoreJson({ ok: false, error: "未找到该平台的任务记录" }, 404);
            }
            const currentAck = this.store.getAuditAck(account.id, epId, pf, task.auditStatus, task.auditReason);
            if (body.expectedAckedAt !== undefined && String(body.expectedAckedAt) !== currentAck.ackedAt) {
              return noStoreJson({ ok: false, error: "该审核确认记录已变化，请刷新后再操作" }, 409);
            }
            this.store.clearTaskAuditAck(account.id, epId, pf);
            this.store.log(account.id, epId, pf, "audit-unack", `恢复审核提醒：${ep.name}（${PLATFORM_NAMES[pf] || pf}）`);
            return noStoreJson({ ok: true });
          }

          // Browser-backed isolated Worker actions
          const platforms = Array.isArray(body.platforms) ? body.platforms.map(String) : undefined;
          const episodeId = typeof body.episodeId === "string" && body.episodeId.trim() ? body.episodeId.trim() : undefined;
          if (type === "run" && body.force === true) {
            return noStoreJson({ ok: false, error: "已填好、已提交或需回查的作品不能强制重发" }, 409);
          }
          const labelByOp: Record<string, string> = {
            keepalive: "登录保活检查",
            doctor: "登录体检",
            "open-login": "打开平台创作者后台",
            "open-xhs-data": "打开小红书数据权限申请页",
            "cleanup-tabs": "清理多余与僵尸标签页",
            followers: "采集各平台粉丝数",
            metrics: episodeId ? `采集单期流量 · ${episodeId}` : "采集已发布作品流量",
            "daily-collect": "每日采粉丝与流量",
            sync: `同步状态与作品链接 · ${episodeId ?? ""}`,
            submit: `单平台补提交 · ${PLATFORM_NAMES[String(body.platform ?? "")] || body.platform}`,
            run: `全自动填表发布 · ${episodeId || body.dir || ""}`,
          };
          if (!Object.hasOwn(labelByOp, type)) {
            return noStoreJson({ ok: false, error: `不支持的操作类型：${type}` }, 400);
          }

          const launched = this.startAccountJob(account, type, labelByOp[type]!, (appendLog) => {
            switch (type) {
              case "keepalive":
                return this.executeKeepAlive(account, platforms);
              case "doctor":
                return this.executeDoctor(account, platforms);
              case "open-login":
                return this.executeOpenForLogin(account, platforms);
              case "open-xhs-data":
                return this.executeOpenXhsDataCenter(account);
              case "cleanup-tabs":
                return this.executeCleanupTabs(account);
              case "followers":
                return this.executeFollowers(account, platforms);
              case "metrics":
                return this.executeMetrics(account, episodeId, platforms);
              case "daily-collect":
                return this.executeDailyCollection(account);
              case "sync":
                if (!episodeId) throw new Error("sync 需要指定 episodeId");
                return this.executeSync(account, episodeId, platforms);
              case "submit":
                if (!episodeId || !body.platform) throw new Error("submit 需要指定 episodeId 和 platform");
                return this.executeSubmitOne(account, episodeId, String(body.platform));
              case "run":
                return this.executeRun(
                  account,
                  {
                    episodeId,
                    dir: typeof body.dir === "string" ? body.dir.trim() : undefined,
                    platforms,
                  },
                  appendLog,
                );
              default:
                throw new Error(`未知操作：${type}`);
            }
          }, (type === "metrics" || type === "followers") && (episodeId !== undefined || platforms !== undefined));

          if (!launched.started) {
            return noStoreJson(
              { ok: false, error: `该账号或绑定环境正在执行「${launched.busyJob.label}」，请等它完成后再试`, busyJob: launched.busyJob },
              409,
            );
          }

          if (wait) {
            try {
              const result = await launched.promise;
              return noStoreJson({ ok: true, job: this.publicJobView(launched.job), result });
            } catch (error) {
              if (!(error instanceof OpsResultError)) throw error;
              return noStoreJson({ ok: false, error: error.message, job: this.publicJobView(launched.job), result: error.result }, 422);
            }
          }
          return noStoreJson({ ok: true, job: this.publicJobView(launched.job) });
        }
      }

      return noStoreJson({ ok: false, error: `Unknown Maitian Ops endpoint: ${method} ${subPath}` }, 404);
    } catch (error) {
      return noStoreJson({ ok: false, error: errorMessage(error) }, this.stopped ? 503 : 400);
    }
  }
}

export const MAITIAN_PLUGIN_DEFINITION: BuiltInPluginDefinition = {
  manifest: MAITIAN_MANIFEST,
  create: (ctx) => new MaitianOpsRuntime(ctx),
  purgeInactiveData: (stateRoot) => purgeMaitianDataDir(stateRoot),
};

export const BUILTIN_PLUGIN_DEFINITIONS: readonly BuiltInPluginDefinition[] = [
  MAITIAN_PLUGIN_DEFINITION,
];
