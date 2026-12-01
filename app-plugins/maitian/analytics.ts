/**
 * Maitian Multi-Account Analytics Engine.
 *
 * Single source of truth for:
 *  - Baseline-safe follower statistics & daily net gains (never collapsing to null on short-history platforms)
 *  - Per-work baseline-aware daily incremental traffic (avoiding fake backfill spikes & surfacing negative revisions)
 *  - Same-age episode ranking (Day 1 / Day 3 / Day 7 reusing `review.ts`)
 *  - Server-side normalized per-platform quality funnel with self-medians
 *  - 72-hour post-publish cohort velocity bands (P25 / P50 / P75 from `ops_samples`)
 *  - Plain-Chinese automated operational insights
 */

import { bjDayOf, type MaitianOpsStore } from "./store.ts";
import { episodeNick, shortEpisodeTitle, snapshotAtAge } from "./review.ts";
import {
  PLATFORM_NAMES,
  SUPPORTED_MAITIAN_PLATFORMS,
  type OpsAccount,
  type OpsEpisodeRow,
  type OpsMetricRow,
  type OpsTaskRow,
} from "./types.ts";

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
export const COHORT_HOURS = [0, 6, 12, 18, 24, 36, 48, 60, 72] as const;

export interface FollowerPoint {
  day: string;
  total: number;
  gain: number | null;
  source: string;
}

export interface FollowerDailyNetPoint {
  day: string;
  net: number;
  gapDays: number;
  source: string;
}

export interface PlatformFollowerStat {
  id: string;
  name: string;
  total: number | null;
  today: number | null;
  week: number | null;
  month: number | null;
  day: string | null;
  firstDay: string | null;
  recordDays: number;
  weekBaselineDay: string | null;
  weekPartial: boolean;
  monthBaselineDay: string | null;
  monthPartial: boolean;
}

export interface AccountFollowerAnalytics {
  total: number;
  today: number | null;
  week: number | null;
  month: number | null;
  hasData: boolean;
  weekPartial: boolean;
  weekCoverageNote: string;
  platforms: Record<string, PlatformFollowerStat>;
  series: Record<string, FollowerPoint[]>;
  dailyNet: Record<string, FollowerDailyNetPoint[]>;
  spark14d: Array<{ day: string; total: number }>;
}

export interface DailyTrafficPlatformBucket {
  views: number;
  interactions: number;
  likes: number;
  comments: number;
  favorites: number;
  shares: number;
  gapDays: number;
  negativeDelta: boolean;
}

export interface DailyTrafficRow {
  day: string;
  totalViews: number;
  totalInteractions: number;
  interactionRate: number | null;
  maxGapDays: number;
  hasNegative: boolean;
  byPlatform: Record<string, DailyTrafficPlatformBucket>;
}

export interface NormalizedFunnelMetrics {
  impressions: number | null;
  ctr: number | null;
  bounce2s: number | null;
  fastSwipe: number | null;
  completion5s: number | null;
  completion: number | null;
  avgWatchSec: number | null;
  watchRatio: number | null;
  profileVisits: number | null;
  followGain: number | null;
  recommends: number | null;
}

export interface PlatformFunnelSummary {
  platform: string;
  name: string;
  sampleCount: number;
  dataPermission: string;
  medians: NormalizedFunnelMetrics;
  latest: NormalizedFunnelMetrics | null;
  fansPer1kViews: number | null;
}

export interface EpisodeRankItem {
  id: string;
  episode: number | null;
  name: string;
  short: string;
  nick: string;
  coverKey: string;
  schedule: string | null;
  createdAt: string;
  publishedAt: string | null;
  ageHours: number | null;
  durationSec: number;
  views: number;
  interactions: number;
  interactionRate: number | null;
  followGain: number | null;
  day1Views: number | null;
  day3Views: number | null;
  day7Views: number | null;
  cohortBeatPct: number | null;
  beatCohort: boolean;
  auditSeverity: "" | "limited" | "rejected";
  byPlatform: Record<string, {
    views: number;
    interactions: number;
    likes: number;
    comments: number;
    favorites: number;
    shares: number;
    state: string;
    auditStatus: string;
    auditReason: string;
    auditAcked: boolean;
    url: string;
    funnel: NormalizedFunnelMetrics | null;
  }>;
}

export interface Cohort72hBand {
  hours: readonly number[];
  sampleCount: number;
  lowSample: boolean;
  p25: Array<number | null>;
  p50: Array<number | null>;
  p75: Array<number | null>;
}

export interface AccountInsightItem {
  tag: string;
  tone: "good" | "info" | "warn";
  text: string;
}

export interface MatrixTodoItem {
  kind: "audit_rejected" | "audit_limited" | "awaiting_user" | "submission_unknown" | "login_expired" | "xhs_permission";
  severity: "danger" | "warn" | "accent";
  accountId: string;
  accountName: string;
  episodeId?: string;
  platform?: string;
  label: string;
  count: number;
  auditFingerprint?: string;
}

export interface AccountAnalyticsPayload {
  accountId: string;
  days: number;
  metricsDay: string;
  summary: {
    totalViews: number;
    totalInteractions: number;
    interactionRate: number | null;
    views7d: number;
    interactions7d: number;
    publishedEpisodes: number;
    avgViewsPerEpisode: number | null;
    platformTotals: Record<string, { views: number; interactions: number; interactionRate: number | null; works: number }>;
  };
  followers: AccountFollowerAnalytics;
  publishMarks: Array<{ day: string; episodeId: string; nick: string; name: string }>;
  trafficDaily: DailyTrafficRow[];
  episodeRank: EpisodeRankItem[];
  funnel: PlatformFunnelSummary[];
  cohort72h: Cohort72hBand;
  insights: AccountInsightItem[];
}

function diffDays(dayA: string, dayB: string): number {
  const a = Date.parse(`${dayA}T00:00:00Z`);
  const b = Date.parse(`${dayB}T00:00:00Z`);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return 1;
  return Math.max(1, Math.round((a - b) / DAY_MS));
}

function median(values: number[]): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
}

function quantile(values: number[], q: number): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  if (sorted.length === 1) return sorted[0]!;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo]!;
  return sorted[lo]! + (sorted[hi]! - sorted[lo]!) * (pos - lo);
}

/** Parse numeric / percentage ("7.9%") / duration ("13.0s") values from `ops_metrics.extra`. */
export function parseExtraNumber(raw: unknown): number | null {
  if (typeof raw === "number") return Number.isFinite(raw) ? raw : null;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "-" || trimmed === "—" || trimmed === "–") return null;
  const cleaned = trimmed.replace(/,/g, "").replace(/[%s秒次人个]+$/i, "").trim();
  const num = Number(cleaned);
  return Number.isFinite(num) ? num : null;
}

export function normalizeFunnelMetrics(
  extra: Record<string, unknown> | undefined | null,
  durationSec = 0,
): NormalizedFunnelMetrics | null {
  if (!extra || typeof extra !== "object") return null;
  const impressions = parseExtraNumber(extra["曝光量"] ?? extra["封面曝光"]);
  const ctr = parseExtraNumber(extra["封面点击率"]);
  const bounce2s = parseExtraNumber(extra["2s跳出率"]);
  const fastSwipe = parseExtraNumber(extra["快速划走率"]);
  const completion5s = parseExtraNumber(extra["5s完播率"]);
  const completion = parseExtraNumber(extra["完播率"]);
  const avgWatchSec = parseExtraNumber(extra["平均播放时长"] ?? extra["人均观看时长"]);
  const profileVisits = parseExtraNumber(extra["主页访问量"]);
  const followGain = parseExtraNumber(extra["吸粉量"] ?? extra["单篇涨粉"] ?? extra["单篇关注增量"]);
  const recommends = parseExtraNumber(extra["推荐"]);
  const watchRatio = avgWatchSec !== null && durationSec > 0
    ? Number(Math.min(100, (avgWatchSec / durationSec) * 100).toFixed(1))
    : null;
  const any = [
    impressions, ctr, bounce2s, fastSwipe, completion5s, completion,
    avgWatchSec, watchRatio, profileVisits, followGain, recommends,
  ].some((v) => v !== null);
  if (!any) return null;
  return {
    impressions,
    ctr,
    bounce2s,
    fastSwipe,
    completion5s,
    completion,
    avgWatchSec,
    watchRatio,
    profileVisits,
    followGain,
    recommends,
  };
}

function interactionSum(m: { likes: number | null; comments: number | null; favorites: number | null; shares: number | null }): number {
  return (m.likes ?? 0) + (m.comments ?? 0) + (m.favorites ?? 0) + (m.shares ?? 0);
}

/**
 * Baseline-safe follower stats & daily net gains.
 * Fixes two legacy distortions:
 *  1) Exact-day lookup turning 7d gain into null whenever one platform has < 7 days or a skipped day.
 *  2) Adding 0 for platforms before their first collected day (creating artificial step jumps).
 */
export function computeFollowerStats(
  store: MaitianOpsStore,
  accountId: string,
  platforms: readonly string[],
  days = 90,
  nowMs = Date.now(),
): AccountFollowerAnalytics {
  const clampedDays = Math.max(14, Math.min(180, Math.round(days)));
  const rows = store.listFollowers(accountId, clampedDays);
  const byPlatform: Record<string, FollowerPoint[]> = {};
  for (const r of rows) {
    if (r.total == null) continue;
    (byPlatform[r.platform] ||= []).push({
      day: r.day,
      total: r.total,
      gain: r.gain,
      source: r.source,
    });
  }

  const todayDay = bjDayOf(nowMs);
  const yesterdayDay = bjDayOf(nowMs - DAY_MS);
  const sevenDaysAgo = bjDayOf(nowMs - 7 * DAY_MS);
  const thirtyDaysAgo = bjDayOf(nowMs - 30 * DAY_MS);

  const dailyNet: Record<string, FollowerDailyNetPoint[]> = {};
  const perPlatform: PlatformFollowerStat[] = platforms
    .filter((p) => p !== "zsz")
    .map((p) => {
      const list = byPlatform[p] || [];
      const nets: FollowerDailyNetPoint[] = [];
      for (let i = 1; i < list.length; i++) {
        const prev = list[i - 1]!;
        const cur = list[i]!;
        nets.push({
          day: cur.day,
          net: cur.total - prev.total,
          gapDays: diffDays(cur.day, prev.day),
          source: cur.source,
        });
      }
      dailyNet[p] = nets;

      if (!list.length) {
        return {
          id: p,
          name: PLATFORM_NAMES[p] || p,
          total: null,
          today: null,
          week: null,
          month: null,
          day: null,
          firstDay: null,
          recordDays: 0,
          weekBaselineDay: null,
          weekPartial: false,
          monthBaselineDay: null,
          monthPartial: false,
        };
      }

      const last = list[list.length - 1]!;
      const first = list[0]!;

      // Today gain: prefer exact yesterday when latest is today; otherwise previous recorded day if gap <= 1 day
      let todayVal: number | null = null;
      if (last.day === todayDay) {
        const prev = [...list].reverse().find((x) => x.day <= yesterdayDay);
        if (prev && diffDays(last.day, prev.day) <= 2) {
          todayVal = last.total - prev.total;
        }
      }

      const findWindowDelta = (cutoffDay: string): { delta: number | null; baselineDay: string | null; partial: boolean } => {
        if (list.length < 2) return { delta: null, baselineDay: null, partial: false };
        // Latest record <= cutoffDay
        const exactOrBefore = [...list].reverse().find((x) => x.day <= cutoffDay);
        if (exactOrBefore && exactOrBefore.day < last.day) {
          return {
            delta: last.total - exactOrBefore.total,
            baselineDay: exactOrBefore.day,
            partial: false,
          };
        }
        // Fallback: earliest record inside window (marks partial coverage clearly instead of wiping out the KPI!)
        if (first.day < last.day) {
          return {
            delta: last.total - first.total,
            baselineDay: first.day,
            partial: true,
          };
        }
        return { delta: null, baselineDay: null, partial: false };
      };

      const weekRes = findWindowDelta(sevenDaysAgo);
      const monthRes = findWindowDelta(thirtyDaysAgo);

      return {
        id: p,
        name: PLATFORM_NAMES[p] || p,
        total: last.total,
        today: todayVal,
        week: weekRes.delta,
        month: monthRes.delta,
        day: last.day,
        firstDay: first.day,
        recordDays: list.length,
        weekBaselineDay: weekRes.baselineDay,
        weekPartial: weekRes.partial,
        monthBaselineDay: monthRes.baselineDay,
        monthPartial: monthRes.partial,
      };
    });

  const known = perPlatform.filter((p) => p.total != null);
  const withToday = perPlatform.filter((p) => p.today !== null);
  const withWeek = perPlatform.filter((p) => p.week !== null);
  const withMonth = perPlatform.filter((p) => p.month !== null);

  const partialNotes = perPlatform
    .filter((p) => p.weekPartial && p.weekBaselineDay)
    .map((p) => `${p.name}仅 ${p.recordDays} 天（按 ${p.weekBaselineDay!.slice(5)} 起算）`);
  const missingWeekNames = perPlatform
    .filter((p) => p.week === null && p.total !== null)
    .map((p) => `${p.name}待补基线`);
  const coverageNotes = [...partialNotes, ...missingWeekNames];

  // Build 14-day total sparkline using each platform ONLY from its first recorded day forward
  const allDays = [...new Set(rows.map((r) => r.day))].sort().slice(-14);
  const spark14d = allDays.map((day) => {
    let sum = 0;
    for (const p of perPlatform) {
      const list = byPlatform[p.id];
      if (!list || !list.length || day < list[0]!.day) continue;
      let val = list[0]!.total;
      for (const item of list) {
        if (item.day <= day) val = item.total;
        else break;
      }
      sum += val;
    }
    return { day, total: sum };
  });

  return {
    total: known.reduce((s, p) => s + (p.total ?? 0), 0),
    today: withToday.length ? withToday.reduce((s, p) => s + p.today!, 0) : null,
    week: withWeek.length ? withWeek.reduce((s, p) => s + p.week!, 0) : null,
    month: withMonth.length ? withMonth.reduce((s, p) => s + p.month!, 0) : null,
    hasData: known.length > 0,
    weekPartial: coverageNotes.length > 0,
    weekCoverageNote: coverageNotes.join(" · "),
    platforms: Object.fromEntries(perPlatform.map((item) => [item.id, item])),
    series: byPlatform,
    dailyNet,
    spark14d,
  };
}

/**
 * Per-(episode, platform) baseline-aware daily incremental traffic.
 * Avoids fake backfill spikes when older works enter `ops_metrics` mid-history,
 * and preserves negative platform revisions with `negativeDelta: true`.
 */
export function computeDailyTraffic(
  store: MaitianOpsStore,
  accountId: string,
  days = 30,
  nowMs = Date.now(),
): DailyTrafficRow[] {
  const clampedDays = Math.max(7, Math.min(90, Math.round(days)));
  const cutoffDay = bjDayOf(nowMs - clampedDays * DAY_MS);
  const metrics = store.listMetrics(accountId).filter((m) => typeof m.views === "number" && m.views >= 0);
  const tasks = store.listTasks(accountId);
  const taskMap = new Map<string, OpsTaskRow>();
  for (const t of tasks) taskMap.set(`${t.episodeId}|${t.platform}`, t);

  const bySeries = new Map<string, OpsMetricRow[]>();
  for (const m of metrics) {
    const key = `${m.episodeId}|${m.platform}`;
    const list = bySeries.get(key) ?? [];
    list.push(m);
    bySeries.set(key, list);
  }

  const dayMap = new Map<string, Record<string, DailyTrafficPlatformBucket>>();
  const ensureBucket = (day: string, platform: string): DailyTrafficPlatformBucket => {
    let perDay = dayMap.get(day);
    if (!perDay) {
      perDay = {};
      dayMap.set(day, perDay);
    }
    let b = perDay[platform];
    if (!b) {
      b = { views: 0, interactions: 0, likes: 0, comments: 0, favorites: 0, shares: 0, gapDays: 1, negativeDelta: false };
      perDay[platform] = b;
    }
    return b;
  };

  for (const [key, list] of bySeries.entries()) {
    list.sort((a, b) => a.day.localeCompare(b.day));
    const task = taskMap.get(key);
    const pubDay = task?.publishedAt ? bjDayOf(Date.parse(task.publishedAt)) : null;

    for (let i = 0; i < list.length; i++) {
      const cur = list[i]!;
      const curViews = cur.views ?? 0;
      const curLikes = cur.likes ?? 0;
      const curComments = cur.comments ?? 0;
      const curFav = cur.favorites ?? 0;
      const curShares = cur.shares ?? 0;

      if (i === 0) {
        // Only treat initial observation as true growth when work was published within/after the window
        const publishedInWindow = pubDay !== null && pubDay >= cutoffDay && cur.day >= pubDay;
        if (publishedInWindow && cur.day >= cutoffDay) {
          const b = ensureBucket(cur.day, cur.platform);
          b.views += curViews;
          b.likes += curLikes;
          b.comments += curComments;
          b.favorites += curFav;
          b.shares += curShares;
          b.interactions += curLikes + curComments + curFav + curShares;
        }
        continue;
      }

      if (cur.day < cutoffDay) continue;
      const prev = list[i - 1]!;
      const dViews = curViews - (prev.views ?? 0);
      const dLikes = curLikes - (prev.likes ?? 0);
      const dComments = curComments - (prev.comments ?? 0);
      const dFav = curFav - (prev.favorites ?? 0);
      const dShares = curShares - (prev.shares ?? 0);
      const dInter = dLikes + dComments + dFav + dShares;
      const gapDays = diffDays(cur.day, prev.day);

      const b = ensureBucket(cur.day, cur.platform);
      b.views += dViews;
      b.likes += dLikes;
      b.comments += dComments;
      b.favorites += dFav;
      b.shares += dShares;
      b.interactions += dInter;
      if (gapDays > b.gapDays) b.gapDays = gapDays;
      if (dViews < 0) b.negativeDelta = true;
    }
  }

  return [...dayMap.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([day, byPlatform]) => {
      let totalViews = 0;
      let totalInteractions = 0;
      let maxGapDays = 1;
      let hasNegative = false;
      for (const b of Object.values(byPlatform)) {
        totalViews += b.views;
        totalInteractions += b.interactions;
        if (b.gapDays > maxGapDays) maxGapDays = b.gapDays;
        if (b.negativeDelta) hasNegative = true;
      }
      const interactionRate = totalViews > 0
        ? Number(((totalInteractions / totalViews) * 100).toFixed(2))
        : null;
      return {
        day,
        totalViews,
        totalInteractions,
        interactionRate,
        maxGapDays,
        hasNegative,
        byPlatform,
      };
    });
}

export function computeCohort72hCurve(
  store: MaitianOpsStore,
  accountId: string,
  excludeEpisodeId?: string,
): Cohort72hBand {
  const episodes = store.listEpisodes(accountId);
  const samples = store.listSamples(accountId);
  const byEp = new Map<string, Array<{ tsMs: number; platform: string; views: number }>>();

  for (const s of samples) {
    if (s.views == null || s.views < 0) continue;
    const rawTs = s.ts.length === 16 ? `${s.ts}:59.999Z` : s.ts;
    const tsMs = Date.parse(rawTs);
    if (!Number.isFinite(tsMs)) continue;
    const list = byEp.get(s.episodeId) ?? [];
    list.push({ tsMs, platform: s.platform, views: s.views });
    byEp.set(s.episodeId, list);
  }

  const buckets: number[][] = COHORT_HOURS.map(() => []);
  let validEpisodes = 0;

  for (const ep of episodes) {
    if (excludeEpisodeId && ep.id === excludeEpisodeId) continue;
    const pubIso = store.getEpisodePublishedAt(accountId, ep.id);
    if (!pubIso) continue;
    const pubMs = Date.parse(pubIso);
    if (!Number.isFinite(pubMs)) continue;
    const epSamples = byEp.get(ep.id);
    if (!epSamples || epSamples.length < 2) continue;

    // Group per platform so total at hour H sums latest known <= H per platform
    const perPf = new Map<string, Array<{ hr: number; views: number }>>();
    for (const s of epSamples) {
      const hr = (s.tsMs - pubMs) / HOUR_MS;
      if (hr < -1 || hr > 96) continue;
      const arr = perPf.get(s.platform) ?? [];
      arr.push({ hr: Math.max(0, hr), views: s.views });
      perPf.set(s.platform, arr);
    }
    if (perPf.size === 0) continue;
    for (const arr of perPf.values()) arr.sort((a, b) => a.hr - b.hr);

    let contributed = false;
    COHORT_HOURS.forEach((hr, idx) => {
      let sum = 0;
      let hasAny = false;
      for (const arr of perPf.values()) {
        let latestVal: number | null = null;
        for (const pt of arr) {
          if (pt.hr <= hr + 0.5) latestVal = pt.views;
          else break;
        }
        if (latestVal !== null) {
          sum += latestVal;
          hasAny = true;
        }
      }
      if (hasAny) {
        buckets[idx]!.push(sum);
        contributed = true;
      }
    });
    if (contributed) validEpisodes++;
  }

  return {
    hours: COHORT_HOURS,
    sampleCount: validEpisodes,
    lowSample: validEpisodes < 3,
    p25: buckets.map((vals) => { const v = quantile(vals, 0.25); return v === null ? null : Math.round(v); }),
    p50: buckets.map((vals) => { const v = quantile(vals, 0.5); return v === null ? null : Math.round(v); }),
    p75: buckets.map((vals) => { const v = quantile(vals, 0.75); return v === null ? null : Math.round(v); }),
  };
}

export function buildAccountAnalytics(
  store: MaitianOpsStore,
  account: OpsAccount,
  days = 30,
  nowMs = Date.now(),
): AccountAnalyticsPayload {
  const clampedDays = Math.max(7, Math.min(180, Math.round(days)));
  const followers = computeFollowerStats(store, account.id, account.platforms, Math.max(90, clampedDays), nowMs);
  const trafficDaily = computeDailyTraffic(store, account.id, clampedDays, nowMs);
  const growth7d = store.metricGrowthSince(nowMs - 7 * DAY_MS, nowMs, account.id);
  const episodes = store.listEpisodes(account.id);
  const xhsDataPermission = store.getMeta(account.id, "xhs:dataPermission") ?? "";

  const platformTotals: Record<string, { views: number; interactions: number; interactionRate: number | null; works: number }> = {};
  for (const p of account.platforms) {
    platformTotals[p] = { views: 0, interactions: 0, interactionRate: null, works: 0 };
  }

  const funnelValuesByPf = new Map<string, {
    samples: NormalizedFunnelMetrics[];
    latest: NormalizedFunnelMetrics | null;
    totalViews: number;
    totalFollowGain: number;
  }>();

  const rawRank: EpisodeRankItem[] = [];
  const publishMarks: Array<{ day: string; episodeId: string; nick: string; name: string }> = [];

  for (const ep of episodes) {
    const snap = store.getSnapshot(account.id, ep.id);
    const pj = snap?.project;
    const durationSec = pj?.durationSec ? Number(pj.durationSec) : 0;
    const coverKeys = pj?.covers ? Object.keys(pj.covers) : [];
    const coverKey = coverKeys.includes("4x3") ? "4x3" : coverKeys.includes("3x4") ? "3x4" : (coverKeys[0] ?? "");
    const tasks = store.listTasks(account.id, ep.id);
    const pubAt = store.getEpisodePublishedAt(account.id, ep.id);
    const isPublished = tasks.some((t) => t.state === "published");
    const nick = episodeNick(ep.name, pj);

    const markIso = pubAt || ep.schedule;
    if (isPublished && markIso) {
      const mMs = Date.parse(markIso);
      if (Number.isFinite(mMs)) {
        publishMarks.push({ day: bjDayOf(mMs), episodeId: ep.id, nick, name: ep.name });
      }
    }

    let epViews = 0;
    let epInter = 0;
    let epFollowGain = 0;
    let hasFollowGain = false;
    let auditSeverity: "" | "limited" | "rejected" = "";
    const byPlatform: EpisodeRankItem["byPlatform"] = {};

    for (const t of tasks) {
      const ack = store.getAuditAck(account.id, ep.id, t.platform, t.auditStatus, t.auditReason);
      if (!ack.acked) {
        if (t.auditStatus === "rejected") auditSeverity = "rejected";
        else if (t.auditStatus === "limited" && auditSeverity !== "rejected") auditSeverity = "limited";
      }

      const m = store.latestEpisodeMetric(account.id, ep.id, t.platform);
      const views = m?.views ?? 0;
      const inter = m ? interactionSum(m) : 0;
      const funnel = m ? normalizeFunnelMetrics(m.extra, durationSec) : null;

      if (m && typeof m.views === "number") {
        epViews += views;
        epInter += inter;
        const pt = (platformTotals[t.platform] ||= { views: 0, interactions: 0, interactionRate: null, works: 0 });
        pt.views += views;
        pt.interactions += inter;
        pt.works += 1;
      }

      if (funnel) {
        if (funnel.followGain !== null) {
          epFollowGain += funnel.followGain;
          hasFollowGain = true;
        }
        const entry = funnelValuesByPf.get(t.platform) ?? { samples: [], latest: null, totalViews: 0, totalFollowGain: 0 };
        entry.samples.push(funnel);
        if (!entry.latest) entry.latest = funnel;
        entry.totalViews += views;
        if (funnel.followGain !== null) entry.totalFollowGain += funnel.followGain;
        funnelValuesByPf.set(t.platform, entry);
      }

      byPlatform[t.platform] = {
        views,
        interactions: inter,
        likes: m?.likes ?? 0,
        comments: m?.comments ?? 0,
        favorites: m?.favorites ?? 0,
        shares: m?.shares ?? 0,
        state: t.state,
        auditStatus: t.auditStatus,
        auditReason: t.auditReason,
        auditAcked: ack.acked,
        url: t.url,
        funnel,
      };
    }

    if (!isPublished && epViews === 0) continue;

    const ageHours = pubAt ? Math.max(0, Math.round((nowMs - Date.parse(pubAt)) / HOUR_MS)) : null;
    const d1 = pubAt ? snapshotAtAge(store, account.id, ep, 1, nowMs) : null;
    const d3 = pubAt ? snapshotAtAge(store, account.id, ep, 3, nowMs) : null;
    const d7 = pubAt ? snapshotAtAge(store, account.id, ep, 7, nowMs) : null;

    rawRank.push({
      id: ep.id,
      episode: ep.episode,
      name: ep.name,
      short: shortEpisodeTitle(ep.name),
      nick,
      coverKey,
      schedule: ep.schedule,
      createdAt: ep.createdAt,
      publishedAt: pubAt,
      ageHours,
      durationSec,
      views: epViews,
      interactions: epInter,
      interactionRate: epViews > 0 ? Number(((epInter / epViews) * 100).toFixed(2)) : null,
      followGain: hasFollowGain ? epFollowGain : null,
      day1Views: d1 && d1.rows.length > 0 ? d1.views : null,
      day3Views: d3 && d3.rows.length > 0 ? d3.views : null,
      day7Views: d7 && d7.rows.length > 0 ? d7.views : null,
      cohortBeatPct: null,
      beatCohort: false,
      auditSeverity,
      byPlatform,
    });
  }

  // Compute same-age Day 1 median (fallback cumulative median) to mark outperforming works
  const d1Pool = rawRank.map((r) => r.day1Views).filter((v): v is number => v !== null && v > 0);
  const d1Median = median(d1Pool);
  const allMedian = median(rawRank.map((r) => r.views).filter((v) => v > 0));
  for (const item of rawRank) {
    const refVal = item.day1Views !== null && d1Median && d1Median > 0 ? item.day1Views : item.views;
    const refBase = item.day1Views !== null && d1Median && d1Median > 0 ? d1Median : allMedian;
    if (refBase && refBase > 0 && refVal > 0) {
      const pct = Math.round(((refVal - refBase) / refBase) * 100);
      item.cohortBeatPct = pct;
      item.beatCohort = pct >= 15;
    }
  }
  rawRank.sort((a, b) => b.views - a.views);

  let totalViews = 0;
  let totalInteractions = 0;
  for (const pt of Object.values(platformTotals)) {
    totalViews += pt.views;
    totalInteractions += pt.interactions;
    pt.interactionRate = pt.views > 0 ? Number(((pt.interactions / pt.views) * 100).toFixed(2)) : null;
  }

  const metricMedian = (samples: NormalizedFunnelMetrics[], key: keyof NormalizedFunnelMetrics): number | null => {
    const vals = samples.map((s) => s[key]).filter((v): v is number => v !== null);
    const med = median(vals);
    return med === null ? null : Number(med.toFixed(1));
  };

  const funnel: PlatformFunnelSummary[] = account.platforms
    .filter((p) => SUPPORTED_MAITIAN_PLATFORMS.includes(p as typeof SUPPORTED_MAITIAN_PLATFORMS[number]))
    .map((p) => {
      const entry = funnelValuesByPf.get(p);
      const samples = entry?.samples ?? [];
      const fansPer1k = entry && entry.totalViews >= 100 && entry.totalFollowGain > 0
        ? Number(((entry.totalFollowGain / entry.totalViews) * 1000).toFixed(1))
        : null;
      return {
        platform: p,
        name: PLATFORM_NAMES[p] || p,
        sampleCount: samples.length,
        dataPermission: p === "xhs" ? xhsDataPermission : "ok",
        latest: entry?.latest ?? null,
        fansPer1kViews: fansPer1k,
        medians: {
          impressions: metricMedian(samples, "impressions"),
          ctr: metricMedian(samples, "ctr"),
          bounce2s: metricMedian(samples, "bounce2s"),
          fastSwipe: metricMedian(samples, "fastSwipe"),
          completion5s: metricMedian(samples, "completion5s"),
          completion: metricMedian(samples, "completion"),
          avgWatchSec: metricMedian(samples, "avgWatchSec"),
          watchRatio: metricMedian(samples, "watchRatio"),
          profileVisits: metricMedian(samples, "profileVisits"),
          followGain: metricMedian(samples, "followGain"),
          recommends: metricMedian(samples, "recommends"),
        },
      };
    });

  const cohort72h = computeCohort72hCurve(store, account.id);
  const insights = computeAccountInsights(followers, rawRank, platformTotals, funnel);

  return {
    accountId: account.id,
    days: clampedDays,
    metricsDay: store.getMeta(account.id, "metricsDay") ?? "",
    summary: {
      totalViews,
      totalInteractions,
      interactionRate: totalViews > 0 ? Number(((totalInteractions / totalViews) * 100).toFixed(2)) : null,
      views7d: growth7d.views,
      interactions7d: growth7d.interactions,
      publishedEpisodes: rawRank.length,
      avgViewsPerEpisode: rawRank.length > 0 ? Math.round(totalViews / rawRank.length) : null,
      platformTotals,
    },
    followers,
    publishMarks,
    trafficDaily,
    episodeRank: rawRank,
    funnel,
    cohort72h,
    insights,
  };
}

function computeAccountInsights(
  followers: AccountFollowerAnalytics,
  episodes: EpisodeRankItem[],
  platformTotals: Record<string, { views: number; interactions: number; interactionRate: number | null; works: number }>,
  funnel: PlatformFunnelSummary[],
): AccountInsightItem[] {
  const out: AccountInsightItem[] = [];

  // 1. 7-day follower leader
  const weekPfs = Object.values(followers.platforms)
    .filter((p) => p.week !== null && p.week > 0)
    .sort((a, b) => b.week! - a.week!);
  if (weekPfs.length > 0) {
    const top = weekPfs[0]!;
    const sumW = weekPfs.reduce((s, x) => s + x.week!, 0);
    const share = sumW > 0 ? Math.round((top.week! / sumW) * 100) : 100;
    out.push({
      tag: "涨粉",
      tone: "good",
      text: weekPfs.length > 1
        ? `近 7 天涨粉最多的是${top.name}（+${top.week}），占可比合计 +${sumW} 的 ${share}%。`
        : `近 7 天${top.name}净增 +${top.week} 粉。`,
    });
  }

  // 2. Peak single-day follower lift & closest publish
  const dayNetSums = new Map<string, number>();
  for (const list of Object.values(followers.dailyNet)) {
    for (const pt of list) {
      if (pt.gapDays === 1) dayNetSums.set(pt.day, (dayNetSums.get(pt.day) ?? 0) + pt.net);
    }
  }
  const recentNets = [...dayNetSums.entries()].sort(([a], [b]) => a.localeCompare(b)).slice(-14);
  if (recentNets.length >= 3) {
    const peak = recentNets.reduce((best, cur) => (cur[1] > best[1] ? cur : best));
    const others = recentNets.filter(([d]) => d !== peak[0]).map(([, v]) => Math.max(0, v));
    const avg = others.length ? others.reduce((s, v) => s + v, 0) / others.length : 0;
    if (peak[1] >= 5 && avg > 0 && peak[1] >= avg * 1.5) {
      out.push({
        tag: "爆发日",
        tone: "good",
        text: `${peak[0].slice(5)} 单日净涨 +${peak[1]} 粉，达到近两周其余日均的 ${(peak[1] / avg).toFixed(1)} 倍。`,
      });
    }
  }

  // 3. Top episode traffic concentration
  const topEp = episodes[0];
  if (topEp && topEp.views >= 100) {
    const bestPf = Object.entries(topEp.byPlatform)
      .filter(([, m]) => m.views > 0)
      .sort((a, b) => b[1].views - a[1].views)[0];
    if (bestPf) {
      const share = Math.round((bestPf[1].views / topEp.views) * 100);
      out.push({
        tag: "播放",
        tone: "info",
        text: `头部作品「${topEp.nick}」累计 ${topEp.views.toLocaleString("en-US")} 播，其中 ${share}% 来自${PLATFORM_NAMES[bestPf[0]] || bestPf[0]}。`,
      });
    }
  }

  // 4. Platform interaction rate comparison
  const irList = Object.entries(platformTotals)
    .filter(([, v]) => v.views >= 200 && v.interactionRate !== null)
    .sort((a, b) => b[1].interactionRate! - a[1].interactionRate!);
  if (irList.length >= 2) {
    const [hiP, hi] = irList[0]!;
    const [loP, lo] = irList[irList.length - 1]!;
    const xhsFunnel = funnel.find((f) => f.platform === hiP);
    const fanNote = xhsFunnel?.fansPer1kViews ? `，每千次播放涨粉 ${xhsFunnel.fansPer1kViews} 个` : "";
    out.push({
      tag: "互动",
      tone: "info",
      text: `${PLATFORM_NAMES[hiP] || hiP}互动率 ${hi.interactionRate}% 领跑（${PLATFORM_NAMES[loP] || loP} ${lo.interactionRate}%）${fanNote}。`,
    });
  }

  // 5. Audit & funnel diagnostics
  const rejectedCount = episodes.filter((e) => e.auditSeverity === "rejected").length;
  const limitedCount = episodes.filter((e) => e.auditSeverity === "limited").length;
  if (rejectedCount > 0 || limitedCount > 0) {
    const parts: string[] = [];
    if (rejectedCount > 0) parts.push(`${rejectedCount} 期审核未通过`);
    if (limitedCount > 0) parts.push(`${limitedCount} 期流量减少提醒`);
    out.push({
      tag: "风控",
      tone: "warn",
      text: `当前有 ${parts.join("、")}，点击作品行即可查看平台具体原因与优化建议。`,
    });
  } else {
    const dyFunnel = funnel.find((f) => f.platform === "douyin");
    if (dyFunnel?.medians.bounce2s !== null && dyFunnel && dyFunnel.medians.bounce2s! >= 40) {
      out.push({
        tag: "诊断",
        tone: "warn",
        text: `抖音 2 秒跳出率中位数 ${dyFunnel.medians.bounce2s}% 偏高，建议新稿继续收紧前 3 秒画面冲击。`,
      });
    }
  }

  return out.slice(0, 5);
}
