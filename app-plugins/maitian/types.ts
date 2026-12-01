/**
 * Domain types & constants for the Built-in Maitian Multi-Account Operations Center (`maitian-ops`).
 */

export const MAITIAN_PLUGIN_ID = "maitian-ops";
export const MAITIAN_ROUTE_SLUG = "maitian";
export const MAITIAN_EXTENSION_ID = "eaaipbilkhibicihiollecmbpneikpnj";

/** Clean domestic 3-platform default (strictly excludes Bilibili). */
export const DEFAULT_MAITIAN_PLATFORMS = ["douyin", "xhs", "channels"] as const;
/** Risk-isolated defaults: Xiaohongshu stays manual-submit; only Channels runs hourly keepalive. */
export const DEFAULT_MANUAL_PLATFORMS = ["xhs"] as const;
export const DEFAULT_KEEP_ALIVE_PLATFORMS = ["channels"] as const;
export const XHS_DATA_ANALYSIS_URL = "https://creator.xiaohongshu.com/statistics/data-analysis";
export const SUPPORTED_MAITIAN_PLATFORMS = [
  "douyin",
  "xhs",
  "channels",
  "youtube",
  "x",
  "instagram",
  "zsz",
] as const;

export type MaitianPlatformId = (typeof SUPPORTED_MAITIAN_PLATFORMS)[number];

export const PLATFORM_NAMES: Record<string, string> = {
  douyin: "抖音",
  xhs: "小红书",
  channels: "视频号",
  youtube: "YouTube",
  x: "X",
  instagram: "Instagram",
  zsz: "知识站",
};

export const LOGIN_CHECK_URLS: Record<string, string> = {
  douyin: "https://creator.douyin.com/creator-micro/content/upload",
  xhs: "https://creator.xiaohongshu.com/publish/publish?source=official&target=video",
  channels: "https://channels.weixin.qq.com/platform/post/create",
  youtube: "https://studio.youtube.com/",
  x: "https://x.com/home",
  instagram: "https://www.instagram.com/",
};

export const KEEP_ALIVE_URLS: Record<string, string> = {
  douyin: "https://creator.douyin.com/web/api/media/user/info/",
  xhs: "https://creator.xiaohongshu.com/publish/publish?source=official&target=video",
  channels: "https://channels.weixin.qq.com/platform/post/list",
  youtube: "https://studio.youtube.com/",
  x: "https://x.com/home",
  instagram: "https://www.instagram.com/",
};

export type MaitianTaskState =
  | "planned"
  | "pending"
  | "running"
  | "filled"
  | "awaiting_user"
  | "submission_unknown"
  | "reviewing"
  | "scheduled"
  | "published"
  | "failed"
  | "not_logged_in"
  | "stopped"
  | "skipped";

export const LOCKED_TASK_STATES: ReadonlyArray<MaitianTaskState> = [
  "filled",
  "awaiting_user",
  "submission_unknown",
  "reviewing",
  "scheduled",
  "published",
];

export const UNCONFIRMED_CLICK_RE = /已点击|未重试点击|提交后|提交结果未确认/;

export function hasPlatformSubmissionEvidence(
  task: Pick<OpsTaskRow, "state" | "url" | "publishedAt" | "detail">,
): boolean {
  return Boolean(task.url || task.publishedAt || UNCONFIRMED_CLICK_RE.test(task.detail)
    || task.state === "submission_unknown" || task.state === "reviewing"
    || task.state === "scheduled" || task.state === "published");
}

export const TASK_STATE_CN: Record<string, string> = {
  planned: "计划中",
  pending: "等待",
  running: "进行中",
  filled: "已填好",
  awaiting_user: "待点发布",
  submission_unknown: "待确认发布结果",
  reviewing: "审核中",
  scheduled: "已定时",
  published: "已发布",
  failed: "异常",
  not_logged_in: "未登录",
  stopped: "已停止",
  skipped: "跳过",
};

export type MaitianAuditStatus = "" | "ok" | "limited" | "rejected" | "deleted" | "private";

export const AUDIT_STATUS_CN: Record<string, string> = {
  ok: "正常",
  limited: "流量减少/限流",
  rejected: "审核未通过",
  deleted: "已删除",
  private: "未公开",
};

export type LoginCheckStatus = "ok" | "expired" | "error";
export type LoginHealthStatus = LoginCheckStatus | "unknown";

export interface MaitianScanResult {
  added: string[];
  updated: string[];
  warnings: string[];
  rootExists: boolean;
}

export interface OpsAccount {
  id: string;
  name: string;
  profileId: string;
  rootPath: string;
  platforms: MaitianPlatformId[];
  batches: MaitianPlatformId[][];
  autoPlatforms: MaitianPlatformId[];
  manualPlatforms: MaitianPlatformId[];
  keepAlivePlatforms: MaitianPlatformId[];
  keepAliveMinutes: number;
  sampleHours: number;
  autoCollect: boolean;
  autoCloseBrowser: boolean;
  feishuWebhook: string;
  xHandle: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface OpsAccountInput {
  id?: string;
  name: string;
  profileId: string;
  rootPath: string;
  platforms?: string[];
  batches?: string[][];
  autoPlatforms?: string[];
  manualPlatforms?: string[];
  keepAlivePlatforms?: string[];
  keepAliveMinutes?: number;
  sampleHours?: number;
  autoCollect?: boolean;
  autoCloseBrowser?: boolean;
  feishuWebhook?: string;
  xHandle?: string;
  enabled?: boolean;
}

export interface OpsPlatformHealth {
  accountId: string;
  platform: string;
  loginStatus: LoginHealthStatus;
  loginCheckedAt: number;
  loginSince: number;
  lastError: string;
}

export interface OpsEpisodeRow {
  accountId: string;
  id: string;
  episode: number | null;
  name: string;
  dir: string;
  schedule: string | null;
  createdAt: string;
}

export interface OpsTaskRow {
  accountId: string;
  episodeId: string;
  platform: string;
  state: MaitianTaskState;
  detail: string;
  url: string;
  tabId: number | null;
  updatedAt: string;
  publishedAt: string | null;
  auditStatus: MaitianAuditStatus;
  auditReason: string;
}

export interface OpsMetricInput {
  views?: number | null;
  likes?: number | null;
  comments?: number | null;
  favorites?: number | null;
  shares?: number | null;
  extra?: Record<string, unknown>;
}

export interface OpsMetricRow {
  accountId: string;
  day: string;
  episodeId: string;
  platform: string;
  views: number | null;
  likes: number | null;
  comments: number | null;
  favorites: number | null;
  shares: number | null;
  extra: Record<string, unknown>;
  collectedAt: string;
}

export interface OpsSampleRow {
  accountId: string;
  ts: string;
  episodeId: string;
  platform: string;
  views: number | null;
  likes: number | null;
  comments: number | null;
  favorites: number | null;
  shares: number | null;
}

export interface OpsFollowerRow {
  accountId: string;
  day: string;
  platform: string;
  total: number | null;
  gain: number | null;
  loss: number | null;
  source: string;
  collectedAt: string;
}

export interface OpsLogRow {
  id: number;
  accountId: string;
  ts: string;
  episodeId: string;
  platform: string;
  action: string;
  result: string;
}

export interface MaitianPluginAdapterStatus {
  found: boolean;
  dir: string | null;
  version: string | null;
  source: "configured" | "auto" | "extension" | null;
  adapters: string[];
  error?: string;
}

export interface OpsGlobalSettings {
  pluginDir: string;
  schedulerEnabled: boolean;
  autoCloseBrowser: boolean;
  idleCloseBrowserMinutes: number;
  nightPublishGuard: boolean;
  staggerMinutes: number;
}

export interface ActiveOpsJobView {
  jobId: string;
  accountId: string;
  op: string;
  label: string;
  startedAt: string;
  done: boolean;
  ok: boolean | null;
  tail: string[];
  error?: string;
}

export interface LegacyImportResultItem {
  dir: string;
  accountId: string;
  accountName: string;
  profileId: string;
  episodes: number;
  tasks: number;
  metrics: number;
  samples: number;
  followers: number;
  logs: number;
}
