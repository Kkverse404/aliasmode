/**
 * Multi-Account Cohort Review (Day 1 / Day 3 / Day 7 same-age comparison) & Weekly Summary.
 * Ported from `maitian-tech/src/review.mjs` and scoped cleanly per `accountId`.
 */

import { bjDayOf, type MaitianOpsStore } from "./store.ts";
import { PLATFORM_NAMES, SUPPORTED_MAITIAN_PLATFORMS, type OpsEpisodeRow } from "./types.ts";

const DAY_MS = 86_400_000;

export interface EpisodeAgeReview {
  episodeId: string;
  ageDays: number;
  targetDay: string;
  partial: boolean;
  thisTotalViews: number;
  thisTotalInteractions: number;
  cohortAvgViews: number | null;
  cohortCount: number;
  verdict: string;
  summaryText: string;
  rows: Array<{ platform: string; name: string; views: number; interactions: number }>;
}

export function shortEpisodeTitle(name: string): string {
  const parts = String(name || "").split(/[｜|]/);
  return (parts.length > 1 ? parts[parts.length - 1]! : parts[0]!).trim();
}

export function episodeNick(name: string, project?: Record<string, any> | null): string {
  if (project && typeof project.nick === "string" && project.nick.trim()) return project.nick.trim();
  const base = shortEpisodeTitle(name);
  return (base.split(/[，,？?！!：:。]/)[0]?.trim() || base).slice(0, 18);
}

export function metricAtTime(
  store: MaitianOpsStore,
  accountId: string,
  episodeId: string,
  platform: string,
  targetMs: number,
  publishedAt: string,
): { views: number; likes: number; comments: number; favorites: number; shares: number } | null {
  const chosen = store.query(`
    SELECT * FROM (
      SELECT views, likes, comments, favorites, shares, collected_at AS observed_at, 1 AS priority
      FROM ops_metrics WHERE account_id = ? AND episode_id = ? AND platform = ?
      UNION ALL
      SELECT views, likes, comments, favorites, shares,
        CASE WHEN length(ts) = 16 THEN ts || ':59.999Z' ELSE ts END AS observed_at, 0 AS priority
      FROM ops_samples WHERE account_id = ? AND episode_id = ? AND platform = ?
    ) WHERE typeof(views) IN ('integer', 'real') AND views >= 0
      AND julianday(observed_at) >= julianday(?) AND julianday(observed_at) <= julianday(?)
    ORDER BY julianday(observed_at) DESC, priority DESC LIMIT 1
  `).get(accountId, episodeId, platform, accountId, episodeId, platform, publishedAt, new Date(targetMs).toISOString()) as Record<string, any> | null;
  if (!chosen) return null;
  return {
    views: Number(chosen.views),
    likes: Number(chosen.likes) || 0,
    comments: Number(chosen.comments) || 0,
    favorites: Number(chosen.favorites) || 0,
    shares: Number(chosen.shares) || 0,
  };
}

function interactionCount(m: { likes: number; comments: number; favorites: number; shares: number }): number {
  return (m.likes || 0) + (m.comments || 0) + (m.favorites || 0) + (m.shares || 0);
}

export function snapshotAtAge(store: MaitianOpsStore, accountId: string, ep: OpsEpisodeRow, ageDays: number, now: number) {
  const publishedAt = store.getEpisodePublishedAt(accountId, ep.id);
  const tasks = store.listTasks(accountId, ep.id)
    .filter(task => SUPPORTED_MAITIAN_PLATFORMS.includes(task.platform as typeof SUPPORTED_MAITIAN_PLATFORMS[number])
      && (task.publishedAt !== null || task.state === "published"));
  const rows = tasks.flatMap(task => {
    if (task.publishedAt === null) return [];
    const target = Math.min(now, Date.parse(task.publishedAt) + ageDays * DAY_MS);
    const m = metricAtTime(store, accountId, ep.id, task.platform, target, task.publishedAt);
    return m === null ? [] : [{ platform: task.platform, m }];
  });
  const partial = publishedAt === null || tasks.some(task => task.publishedAt === null
    || Date.parse(task.publishedAt) + ageDays * DAY_MS > now);
  const missing = rows.length < tasks.length;
  const views = rows.reduce((sum, r) => sum + r.m.views, 0);
  const interactions = rows.reduce((sum, r) => sum + interactionCount(r.m), 0);
  return { publishedAt, partial, missing, rows, views, interactions };
}

export function buildEpisodeReview(
  store: MaitianOpsStore,
  accountId: string,
  ep: OpsEpisodeRow,
  ageDays: number,
): EpisodeAgeReview {
  const now = Date.now();
  const cur = snapshotAtAge(store, accountId, ep, ageDays, now);
  const targetMs = cur.publishedAt === null ? null : Date.parse(cur.publishedAt) + ageDays * DAY_MS;
  const partial = cur.partial;
  const platforms = cur.rows.map((r) => r.platform).sort().join(",");
  const cohort = cur.publishedAt === null || cur.partial || cur.missing ? [] : store.listEpisodes(accountId)
    .filter(other => other.id !== ep.id)
    .map(other => snapshotAtAge(store, accountId, other, ageDays, now))
    .filter(snap => snap.publishedAt !== null && Date.parse(snap.publishedAt) < Date.parse(cur.publishedAt!)
      && !snap.partial && !snap.missing && snap.rows.length > 0
      && snap.rows.map(r => r.platform).sort().join(",") === platforms);
  const cohortAvgViews = cohort.length === 0 ? null : cohort.reduce((sum, snap) => sum + snap.views, 0) / cohort.length;
  const verdict = cur.publishedAt === null ? "发布时间未确认"
    : partial ? "部分平台发布时间未确认或未到复盘时间"
    : cur.rows.length === 0 ? "暂无截止前数据"
    : cur.missing ? "部分平台缺少截止前数据"
    : cohortAvgViews === null ? "暂无同龄基准"
    : cur.views > cohortAvgViews ? "高于同龄均值" : cur.views < cohortAvgViews ? "低于同龄均值" : "持平同龄均值";
  const rows = cur.rows.map((r) => ({
    platform: r.platform,
    name: PLATFORM_NAMES[r.platform]!,
    views: r.m.views,
    interactions: interactionCount(r.m),
  }));
  const fmt = (n: number) => Math.round(n).toLocaleString("en-US");
  const lines = [
    `📈 ${ep.name}｜发布 ${ageDays} 天复盘`,
    `全平台播放 ${fmt(cur.views)}，互动 ${fmt(cur.interactions)}｜${verdict}`,
  ];
  if (cohortAvgViews !== null) lines.push(`同龄基准：${cohort.length} 期，平均播放 ${fmt(cohortAvgViews)}`);
  for (const row of rows) lines.push(`${row.name}：播放 ${fmt(row.views)}｜互动 ${fmt(row.interactions)}`);
  return {
    episodeId: ep.id,
    ageDays,
    targetDay: targetMs === null ? "" : bjDayOf(targetMs),
    partial,
    thisTotalViews: cur.views,
    thisTotalInteractions: cur.interactions,
    cohortAvgViews,
    cohortCount: cohort.length,
    verdict,
    summaryText: lines.join("\n"),
    rows,
  };
}
