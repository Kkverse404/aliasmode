/**
 * Lightweight, zero-dependency React SVG charts & official platform logos for
 * the Maitian Multi-Account Operations Center.
 *
 * Design guarantees:
 *  - Uses `ResizeObserver` real pixel width so axis labels stay crisp at 11px across wide & narrow viewports.
 *  - Zero hardcoded hex colors in SVG strokes/fills; reads CSS custom properties (`--pf-*`, `--accent`, `--line-soft`, `--muted`) so Light & Dark themes switch natively.
 *  - Cold-start safe: never stretches tiny counts (<10) or <3 days into misleading steep cliffs.
 *  - Shared interactive hover crosshair + floating tooltip.
 */

import React, { useEffect, useMemo, useRef, useState } from "react";
import type {
  AccountAnalyticsPayload,
  AccountFollowerAnalytics,
  Cohort72hBand,
  DailyTrafficRow,
  EpisodeRankItem,
  PlatformFunnelSummary,
} from "./api.ts";
import type { EpisodeAgeReview } from "../app-plugins/maitian/review.ts";

export const PLATFORM_ORDER = ["channels", "xhs", "douyin", "youtube", "x", "instagram"] as const;

export const PLATFORM_LABEL: Record<string, string> = {
  channels: "视频号",
  xhs: "小红书",
  douyin: "抖音",
  youtube: "YouTube",
  x: "X",
  instagram: "Instagram",
};

export function pfColor(platform: string): string {
  switch (platform) {
    case "channels": return "var(--pf-channels)";
    case "xhs": return "var(--pf-xhs)";
    case "douyin": return "var(--pf-douyin)";
    case "youtube": return "var(--pf-youtube)";
    case "x": return "var(--pf-x)";
    case "instagram": return "var(--pf-instagram)";
    default: return "var(--accent)";
  }
}

export function pfSoft(platform: string): string {
  switch (platform) {
    case "channels": return "var(--pf-channels-soft)";
    case "xhs": return "var(--pf-xhs-soft)";
    case "douyin": return "var(--pf-douyin-soft)";
    case "youtube": return "var(--pf-youtube-soft)";
    case "x": return "var(--pf-x-soft)";
    case "instagram": return "var(--pf-instagram-soft)";
    default: return "var(--accent-soft)";
  }
}

export function fmtCompact(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  const abs = Math.abs(n);
  if (abs >= 100_000) return `${(n / 10_000).toFixed(1)}万`;
  return Math.round(n).toLocaleString("en-US");
}

export function fmtSigned(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return `${n > 0 ? "+" : ""}${Math.round(n).toLocaleString("en-US")}`;
}

export function niceMax(v: number, minSpan = 10): number {
  const safe = Math.max(v, minSpan);
  const p = Math.pow(10, Math.floor(Math.log10(safe)));
  const m = safe / p;
  const step = m <= 1 ? 1 : m <= 1.5 ? 1.5 : m <= 2 ? 2 : m <= 3 ? 3 : m <= 4 ? 4 : m <= 5 ? 5 : m <= 7.5 ? 7.5 : 10;
  return Math.ceil(step * p);
}

function fmtTick(v: number): string {
  if (v === 0) return "0";
  if (Math.abs(v) >= 10_000) return `${(v / 10_000).toFixed(1)}w`;
  if (Math.abs(v) >= 1_000) return `${(v / 1_000).toFixed(v % 1000 === 0 ? 0 : 1)}k`;
  return String(Math.round(v));
}

/** Pick non-overlapping X-axis tick indices anchored at the rightmost (latest) date. */
function pickTickIndices(xs: number[], minGapPx = 44): Set<number> {
  const keep = new Set<number>();
  if (xs.length === 0) return keep;
  let lastX = Infinity;
  for (let i = xs.length - 1; i >= 0; i--) {
    const x = xs[i]!;
    if (lastX - x >= minGapPx) {
      keep.add(i);
      lastX = x;
    }
  }
  return keep;
}

function useContainerWidth(minWidth = 260): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(460);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const next = Math.max(minWidth, Math.floor(el.clientWidth));
      setWidth((prev) => (Math.abs(prev - next) >= 2 ? next : prev));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [minWidth]);
  return [ref, width];
}

// ============================================================================
// 1. Official Maitian Platform Vector Logos
// ============================================================================

const LOGO_PATHS: Record<string, { d?: string; stroke?: string }> = {
  douyin: {
    d: "M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z",
  },
  xhs: {
    d: "M22.405 9.879c.002.016.01.02.07.019h.725a.797.797 0 0 0 .78-.972.794.794 0 0 0-.884-.618.795.795 0 0 0-.692.794c0 .101-.002.666.001.777zm-11.509 4.808c-.203.001-1.353.004-1.685.003a2.528 2.528 0 0 1-.766-.126.025.025 0 0 0-.03.014L7.7 16.127a.025.025 0 0 0 .01.032c.111.06.336.124.495.124.66.01 1.32.002 1.981 0 .01 0 .02-.006.023-.015l.712-1.545a.025.025 0 0 0-.024-.036zM.477 9.91c-.071 0-.076.002-.076.01a.834.834 0 0 0-.01.08c-.027.397-.038.495-.234 3.06-.012.24-.034.389-.135.607-.026.057-.033.042.003.112.046.092.681 1.523.787 1.74.008.015.011.02.017.02.008 0 .033-.026.047-.044.147-.187.268-.391.371-.606.306-.635.44-1.325.486-1.706.014-.11.021-.22.03-.33l.204-2.616.022-.293c.003-.029 0-.033-.03-.034zm7.203 3.757a1.427 1.427 0 0 1-.135-.607c-.004-.084-.031-.39-.235-3.06a.443.443 0 0 0-.01-.082c-.004-.011-.052-.008-.076-.008h-1.48c-.03.001-.034.005-.03.034l.021.293c.076.982.153 1.964.233 2.946.05.4.186 1.085.487 1.706.103.215.223.419.37.606.015.018.037.051.048.049.02-.003.742-1.642.804-1.765.036-.07.03-.055.003-.112zm3.861-.913h-.872a.126.126 0 0 1-.116-.178l1.178-2.625a.025.025 0 0 0-.023-.035l-1.318-.003a.148.148 0 0 1-.135-.21l.876-1.954a.025.025 0 0 0-.023-.035h-1.56c-.01 0-.02.006-.024.015l-.926 2.068c-.085.169-.314.634-.399.938a.534.534 0 0 0-.02.191.46.46 0 0 0 .23.378.981.981 0 0 0 .46.119h.59c.041 0-.688 1.482-.834 1.972a.53.53 0 0 0-.023.172.465.465 0 0 0 .23.398c.15.092.342.12.475.12l1.66-.001c.01 0 .02-.006.023-.015l.575-1.28a.025.025 0 0 0-.024-.035zm-6.93-4.937H3.1a.032.032 0 0 0-.034.033c0 1.048-.01 2.795-.01 6.829 0 .288-.269.262-.28.262h-.74c-.04.001-.044.004-.04.047.001.037.465 1.064.555 1.263.01.02.03.033.051.033.157.003.767.009.938-.014.153-.02.3-.06.438-.132.3-.156.49-.419.595-.765.052-.172.075-.353.075-.533.002-2.33 0-4.66-.007-6.991a.032.032 0 0 0-.032-.032zm11.784 6.896c0-.014-.01-.021-.024-.022h-1.465c-.048-.001-.049-.002-.05-.049v-4.66c0-.072-.005-.07.07-.07h.863c.08 0 .075.004.075-.074V8.393c0-.082.006-.076-.08-.076h-3.5c-.064 0-.075-.006-.075.073v1.445c0 .083-.006.077.08.077h.854c.075 0 .07-.004.07.07v4.624c0 .095.008.084-.085.084-.37 0-1.11-.002-1.304 0-.048.001-.06.03-.06.03l-.697 1.519s-.014.025-.008.036c.006.01.013.008.058.008 1.748.003 3.495.002 5.243.002.03-.001.034-.006.035-.033v-1.539zm4.177-3.43c0 .013-.007.023-.02.024-.346.006-.692.004-1.037.004-.014-.002-.022-.01-.022-.024-.005-.434-.007-.869-.01-1.303 0-.072-.006-.071.07-.07l.733-.003c.041 0 .081.002.12.015.093.025.16.107.165.204.006.431.002 1.153.001 1.153zm2.67.244a1.953 1.953 0 0 0-.883-.222h-.18c-.04-.001-.04-.003-.042-.04V10.21c0-.132-.007-.263-.025-.394a1.823 1.823 0 0 0-.153-.53 1.533 1.533 0 0 0-.677-.71 2.167 2.167 0 0 0-1-.258c-.153-.003-.567 0-.72 0-.07 0-.068.004-.068-.065V7.76c0-.031-.01-.041-.046-.039H17.93s-.016 0-.023.007c-.006.006-.008.012-.008.023v.546c-.008.036-.057.015-.082.022h-.95c-.022.002-.028.008-.03.032v1.481c0 .09-.004.082.082.082h.913c.082 0 .072.128.072.128V11.19s.003.117-.06.117h-1.482c-.068 0-.06.082-.06.082v1.445s-.01.068.064.068h1.457c.082 0 .076-.006.076.079v3.225c0 .088-.007.081.082.081h1.43c.09 0 .082.007.082-.08v-3.27c0-.029.006-.035.033-.035l2.323-.003c.098 0 .191.02.28.061a.46.46 0 0 1 .274.407c.008.395.003.79.003 1.185 0 .259-.107.367-.33.367h-1.218c-.023.002-.029.008-.028.033.184.437.374.871.57 1.303a.045.045 0 0 0 .04.026c.17.005.34.002.51.003.15-.002.517.004.666-.01a2.03 2.03 0 0 0 .408-.075c.59-.18.975-.698.976-1.313v-1.981c0-.128-.01-.254-.034-.38 0 .078-.029-.641-.724-.998z",
  },
  channels: {
    stroke: "M12 12c-2.4-3.9-4.6-5.8-6.9-5.8-2.2 0-3.6 2.2-3.6 5.8s1.4 5.8 3.6 5.8c2.3 0 4.5-1.9 6.9-5.8zm0 0c2.4 3.9 4.6 5.8 6.9 5.8 2.2 0 3.6-2.2 3.6-5.8s-1.4-5.8-3.6-5.8c-2.3 0-4.5 1.9-6.9 5.8z",
  },
  youtube: {
    d: "M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z",
  },
  x: {
    d: "M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z",
  },
  instagram: {
    stroke: "M7 2.5h10A4.5 4.5 0 0 1 21.5 7v10a4.5 4.5 0 0 1-4.5 4.5H7A4.5 4.5 0 0 1 2.5 17V7A4.5 4.5 0 0 1 7 2.5zM12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8zM17.3 6.7h.01",
  },
};

export function PlatformLogo({ platform, size = 22 }: { platform: string; size?: number }) {
  const spec = LOGO_PATHS[platform];
  return (
    <span
      className={`mt-pf-logo pf-${platform}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      {spec ? (
        <svg viewBox="0 0 24 24" width={Math.round(size * 0.62)} height={Math.round(size * 0.62)}>
          {spec.stroke ? (
            <path d={spec.stroke} fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinejoin="round" />
          ) : (
            <path d={spec.d} fill="currentColor" />
          )}
        </svg>
      ) : (
        <span style={{ fontSize: Math.max(9, Math.round(size * 0.45)), fontWeight: 700 }}>
          {(PLATFORM_LABEL[platform] || platform).slice(0, 1)}
        </span>
      )}
    </span>
  );
}

// ============================================================================
// 2. Shared Hover Tooltip Primitive
// ============================================================================

interface HoverTip {
  x: number;
  y: number;
  title: string;
  lines: Array<{ label: string; value: string; color?: string }>;
  footer?: string;
}

function ChartTooltip({ tip }: { tip: HoverTip | null }) {
  if (!tip) return null;
  return (
    <div
      className="mt-chart-tooltip"
      style={{ left: tip.x, top: tip.y }}
      role="status"
    >
      <div className="mt-chart-tooltip-title">{tip.title}</div>
      {tip.lines.map((line, idx) => (
        <div key={idx} className="mt-chart-tooltip-row">
          <span className="mt-chart-tooltip-label">
            {line.color && <i className="mt-dot" style={{ background: line.color }} />}
            {line.label}
          </span>
          <b>{line.value}</b>
        </div>
      ))}
      {tip.footer && <div className="mt-chart-tooltip-foot">{tip.footer}</div>}
    </div>
  );
}

// ============================================================================
// 3. Sparkline, MiniBars & Cold-Start Dot Bar
// ============================================================================

export function SparklineSvg({
  values,
  color = "var(--accent)",
  softColor,
  width = 84,
  height = 28,
  label = "趋势图",
}: {
  values: number[];
  color?: string;
  softColor?: string;
  width?: number;
  height?: number;
  label?: string;
}) {
  if (values.length < 3) {
    return (
      <div className="mt-cold-dots" style={{ width }} title={`${label}（数据不足 3 天）`}>
        {[0, 1, 2, 3, 4].map((i) => (
          <span
            key={i}
            style={{ background: i < values.length && (values[i] ?? 0) > 0 ? color : "var(--line)" }}
          />
        ))}
      </div>
    );
  }
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = Math.max(10, max - min);
  const pts = values.map((v, i) => [
    3 + (i / (values.length - 1)) * (width - 6),
    height - 4 - ((v - min) / span) * (height - 9),
  ]);
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]!.toFixed(1)},${p[1]!.toFixed(1)}`).join(" ");
  const poly = `3,${height - 2} ${pts.map((p) => `${p[0]!.toFixed(1)},${p[1]!.toFixed(1)}`).join(" ")} ${(width - 3).toFixed(1)},${height - 2}`;
  const last = pts[pts.length - 1]!;
  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className="mt-spark-svg"
      role="img"
      aria-label={label}
    >
      {softColor && <polygon points={poly} fill={softColor} />}
      <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx={last[0]!.toFixed(1)} cy={last[1]!.toFixed(1)} r="2.8" fill={color} />
    </svg>
  );
}

export function MiniBarsSvg({
  values,
  color = "var(--accent)",
  width = 88,
  height = 24,
  label = "近 7 日柱图",
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
  label?: string;
}) {
  if (!values.length) return <div className="muted" style={{ fontSize: 11 }}>暂无日数据</div>;
  const max = Math.max(1, ...values.map((v) => Math.max(0, v)));
  const gap = 3;
  const bw = Math.max(4, (width - gap * (values.length - 1)) / values.length);
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label}>
      {values.map((v, i) => {
        const clamped = Math.max(0, v);
        const bh = clamped > 0 ? Math.max(3, (clamped / max) * (height - 3)) : 2;
        return (
          <rect
            key={i}
            x={(i * (bw + gap)).toFixed(1)}
            y={(height - bh).toFixed(1)}
            width={bw.toFixed(1)}
            height={bh.toFixed(1)}
            rx="2"
            fill={clamped > 0 ? color : "var(--line)"}
            opacity={i === values.length - 1 ? 1 : 0.65}
          />
        );
      })}
    </svg>
  );
}

export function ColdStartDotBar({
  values,
  color,
  firstDay,
  daysCount,
}: {
  values: number[];
  color: string;
  firstDay: string | null;
  daysCount: number;
}) {
  const slots = values.length >= 4 ? values.slice(-8) : [...Array(Math.max(0, 6 - values.length)).fill(0), ...values];
  return (
    <div className="mt-cold-box">
      <div className="mt-cold-bar">
        {slots.map((v, idx) => (
          <span key={idx} style={{ background: v > 0 ? color : "var(--line)" }} />
        ))}
      </div>
      <div className="muted" style={{ fontSize: 11 }}>
        {firstDay ? `始采 ${firstDay.slice(5)} · 已采 ${daysCount} 天` : "等待首次采数"}（冷启动保护，小基数不画陡折线）
      </div>
    </div>
  );
}

// ============================================================================
// 4. Matrix Layer 1 — Dual-Axis Daily Views & Net Followers Combo Chart
// ============================================================================

export function MatrixDailyComboChart({
  rows,
  accounts,
}: {
  rows: Array<{
    day: string;
    views: number;
    interactions: number;
    fansNet: number;
    byPlatform: Record<string, number>;
    byAccount: Record<string, number>;
  }>;
  accounts: Array<{ id: string; name: string }>;
}) {
  const [range, setRange] = useState<7 | 14 | 30>(14);
  const [splitBy, setSplitBy] = useState<"platform" | "account">("platform");
  const [containerRef, width] = useContainerWidth(300);
  const [tip, setTip] = useState<HoverTip | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const visible = useMemo(() => rows.slice(-range), [rows, range]);
  const accountColors = ["var(--accent)", "var(--pf-channels)", "var(--pf-xhs)", "var(--success)"];

  if (!visible.length) {
    return (
      <div className="ops-panel">
        <div className="ops-panel-head">
          <h3>矩阵每日新增播放 & 净涨粉联动</h3>
        </div>
        <div className="muted" style={{ fontSize: 12.5, padding: "28px 0", textAlign: "center" }}>
          暂无每日流量趋势数据，点击右上角「全量采流量 / 采粉丝」即可生成。
        </div>
      </div>
    );
  }

  const h = 216;
  const padL = 44;
  const padR = 40;
  const padT = 18;
  const padB = 26;
  const plotW = Math.max(120, width - padL - padR);
  const plotH = h - padT - padB;
  const maxViews = niceMax(Math.max(10, ...visible.map((r) => Math.max(0, r.views))), 100);
  const maxFans = niceMax(Math.max(5, ...visible.map((r) => Math.max(0, r.fansNet))), 10);
  const slotW = plotW / visible.length;
  const barW = Math.min(34, Math.max(8, slotW * 0.56));
  const syV = (v: number) => padT + plotH - (Math.max(0, v) / maxViews) * plotH;
  const syF = (v: number) => padT + plotH - (Math.max(0, v) / maxFans) * plotH;

  const fanPoints = visible.map((r, i) => ({
    x: padL + i * slotW + slotW / 2,
    y: syF(r.fansNet),
    val: r.fansNet,
  }));
  const fanPath = fanPoints.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");

  const activePlatforms = PLATFORM_ORDER.filter((p) => visible.some((r) => (r.byPlatform[p] ?? 0) > 0));
  const visibleTicks = pickTickIndices(visible.map((_, i) => padL + i * slotW + slotW / 2), 46);

  return (
    <div className="ops-panel mt-chart-card">
      <div className="ops-panel-head">
        <div>
          <h3>矩阵每日新增播放 & 净涨粉联动</h3>
          <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
            左轴柱图为每日新增播放，右轴桃色折线为每日净涨粉 · 悬停查看分项明细
          </div>
        </div>
        <div className="ops-toolbar-group">
          <div className="mt-seg">
            <button type="button" className={splitBy === "platform" ? "active" : ""} onClick={() => setSplitBy("platform")}>
              按平台拆解
            </button>
            <button type="button" className={splitBy === "account" ? "active" : ""} onClick={() => setSplitBy("account")}>
              按账号对比
            </button>
          </div>
          <div className="mt-seg">
            {([7, 14, 30] as const).map((d) => (
              <button key={d} type="button" className={range === d ? "active" : ""} onClick={() => setRange(d)}>
                {d}天
              </button>
            ))}
          </div>
        </div>
      </div>

      <div ref={containerRef} className="mt-chart-stage" onMouseLeave={() => { setTip(null); setHoverIdx(null); }}>
        <svg width={width} height={h} role="img" aria-label="矩阵每日新增播放与净涨粉联动图">
          {[0, 0.5, 1].map((ratio) => {
            const v = maxViews * ratio;
            const y = syV(v);
            return (
              <g key={ratio}>
                <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="var(--line-soft)" strokeDasharray={ratio === 0 ? undefined : "3 3"} />
                <text x={padL - 7} y={y + 3.5} textAnchor="end" fontSize="11" fill="var(--muted)">{fmtTick(v)}</text>
              </g>
            );
          })}
          {[0, 0.5, 1].map((ratio) => {
            const f = Math.round(maxFans * ratio);
            const y = syF(f);
            return (
              <text key={ratio} x={width - padR + 7} y={y + 3.5} textAnchor="start" fontSize="11" fill="var(--accent-2-ink)">
                +{f}
              </text>
            );
          })}

          {visible.map((r, i) => {
            const cx = padL + i * slotW + slotW / 2;
            const x = cx - barW / 2;
            const segments = splitBy === "platform"
              ? activePlatforms.map((pf) => ({ key: pf, label: PLATFORM_LABEL[pf] || pf, val: Math.max(0, r.byPlatform[pf] ?? 0), color: pfColor(pf) })).filter((s) => s.val > 0)
              : accounts.map((a, idx) => ({ key: a.id, label: a.name, val: Math.max(0, r.byAccount[a.id] ?? 0), color: accountColors[idx % accountColors.length]! })).filter((s) => s.val > 0);

            let acc = 0;
            const rects = segments.map((seg, j) => {
              const yBottom = syV(acc);
              const yTop = syV(acc + seg.val);
              acc += seg.val;
              const hh = Math.max(2, yBottom - yTop - (j < segments.length - 1 ? 1 : 0));
              return (
                <rect
                  key={seg.key}
                  x={x}
                  y={yTop}
                  width={barW}
                  height={hh}
                  rx={j === segments.length - 1 ? 3 : 1}
                  fill={seg.color}
                  opacity={hoverIdx === null || hoverIdx === i ? 0.92 : 0.45}
                />
              );
            });

            return (
              <g
                key={r.day}
                onMouseMove={(e) => {
                  const box = containerRef.current?.getBoundingClientRect();
                  if (!box) return;
                  setHoverIdx(i);
                  setTip({
                    x: Math.min(box.width - 190, Math.max(8, e.clientX - box.left + 12)),
                    y: Math.max(4, e.clientY - box.top - 12),
                    title: `${r.day} · 新增播放 ${fmtCompact(r.views)}`,
                    lines: [
                      ...segments.map((s) => ({ label: s.label, value: fmtCompact(s.val), color: s.color })),
                      { label: "当日净涨粉", value: fmtSigned(r.fansNet), color: "var(--accent-2)" },
                      { label: "新增互动", value: fmtCompact(r.interactions) },
                    ],
                  });
                }}
              >
                {hoverIdx === i && (
                  <rect x={padL + i * slotW} y={padT} width={slotW} height={plotH} fill="var(--surface-hover)" opacity="0.5" rx="4" />
                )}
                <rect x={padL + i * slotW} y={padT} width={slotW} height={plotH} fill="transparent" />
                {rects}
                {visibleTicks.has(i) && (
                  <text x={cx} y={h - 6} textAnchor="middle" fontSize="11" fill="var(--muted)">
                    {r.day.slice(5)}
                  </text>
                )}
              </g>
            );
          })}

          {fanPoints.length >= 2 && (
            <path d={fanPath} fill="none" stroke="var(--accent-2)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" pointerEvents="none" />
          )}
          {fanPoints.map((p, i) => (
            <circle
              key={i}
              cx={p.x}
              cy={p.y}
              r={hoverIdx === i ? 4.5 : 3}
              fill="var(--surface)"
              stroke="var(--accent-2)"
              strokeWidth="2"
              pointerEvents="none"
            />
          ))}
        </svg>
        <ChartTooltip tip={tip} />
      </div>

      <div className="mt-chart-legend">
        {splitBy === "platform"
          ? activePlatforms.map((pf) => (
              <span key={pf}><i className="mt-dot" style={{ background: pfColor(pf) }} />{PLATFORM_LABEL[pf] || pf}</span>
            ))
          : accounts.map((a, idx) => (
              <span key={a.id}><i className="mt-dot" style={{ background: accountColors[idx % accountColors.length] }} />{a.name}</span>
            ))}
        <span><i className="mt-line-swatch" style={{ background: "var(--accent-2)" }} />每日净涨粉（右轴）</span>
      </div>
    </div>
  );
}

// ============================================================================
// 5. Layer 2 — Account Followers Chart (Daily Net + Publish Marks / Stacked Area / Small Multiples)
// ============================================================================

export function AccountFollowerChart({
  fans,
  publishMarks,
}: {
  fans: AccountFollowerAnalytics;
  publishMarks: Array<{ day: string; episodeId: string; nick: string; name: string }>;
}) {
  const [mode, setMode] = useState<"net" | "stacked" | "small">("net");
  const [range, setRange] = useState<14 | 30 | 90>(14);
  const [hiddenPfs, setHiddenPfs] = useState<Set<string>>(() => new Set());
  const [containerRef, width] = useContainerWidth(280);
  const [tip, setTip] = useState<HoverTip | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const platforms = useMemo(
    () => PLATFORM_ORDER.filter((p) => fans.platforms[p] !== undefined && (fans.series[p]?.length ?? 0) > 0),
    [fans],
  );
  const visiblePlatforms = platforms.filter((p) => !hiddenPfs.has(p));

  const marksByDay = useMemo(() => {
    const map = new Map<string, string>();
    for (const m of publishMarks) {
      const prev = map.get(m.day);
      map.set(m.day, prev ? `${prev} / ${m.nick}` : m.nick);
    }
    return map;
  }, [publishMarks]);

  const togglePf = (pf: string) => {
    setHiddenPfs((prev) => {
      const next = new Set(prev);
      if (next.has(pf)) next.delete(pf);
      else if (visiblePlatforms.length > 1) next.add(pf);
      return next;
    });
  };

  // All recorded days within range
  const allDays = useMemo(() => {
    const set = new Set<string>();
    for (const pf of visiblePlatforms) {
      for (const pt of fans.series[pf] ?? []) set.add(pt.day);
    }
    return [...set].sort().slice(-range);
  }, [fans, visiblePlatforms, range]);

  if (platforms.length === 0) {
    return (
      <div className="ops-panel">
        <div className="ops-panel-head"><h3>粉丝</h3></div>
        <div className="muted" style={{ fontSize: 12.5, padding: "28px 0", textAlign: "center" }}>
          暂无粉丝历史数据，点击上方「采粉丝」即可拉取。
        </div>
      </div>
    );
  }

  const h = 166;
  const padL = 36;
  const padR = 10;
  const padT = 24;
  const padB = 22;
  const plotW = Math.max(120, width - padL - padR);
  const plotH = h - padT - padB;

  const renderNetBars = () => {
    const netByDay = new Map<string, Record<string, { net: number; gapDays: number; source: string }>>();
    for (const pf of visiblePlatforms) {
      for (const pt of fans.dailyNet[pf] ?? []) {
        const entry = netByDay.get(pt.day) ?? {};
        entry[pf] = { net: pt.net, gapDays: pt.gapDays, source: pt.source };
        netByDay.set(pt.day, entry);
      }
    }
    const days = allDays;
    if (!days.length) return <div className="muted" style={{ fontSize: 12, padding: "24px 0" }}>暂无日增记录</div>;
    const rows = days.map((day) => {
      const rec = netByDay.get(day) ?? {};
      let pos = 0;
      let neg = 0;
      for (const pf of visiblePlatforms) {
        const v = rec[pf]?.net ?? 0;
        if (v > 0) pos += v;
        else if (v < 0) neg += v;
      }
      return { day, rec, pos, neg, tot: pos + neg };
    });
    const maxPos = niceMax(Math.max(5, ...rows.map((r) => r.pos)), 10);
    const band = plotW / rows.length;
    const bw = Math.min(22, Math.max(4, band * 0.58));
    const sy = (v: number) => padT + plotH - (Math.max(0, v) / maxPos) * plotH;
    const netTicks = pickTickIndices(rows.map((_, i) => padL + i * band + band / 2), 46);
    let lastLabX = -1e9;

    return (
      <svg width={width} height={h} role="img" aria-label="每日净涨粉堆叠柱与发布日标注">
        {[0, 0.5, 1].map((ratio) => {
          const val = Math.round(maxPos * ratio);
          const y = sy(val);
          return (
            <g key={ratio}>
              <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="var(--line-soft)" strokeDasharray={ratio === 0 ? undefined : "3 3"} />
              <text x={padL - 6} y={y + 3.5} textAnchor="end" fontSize="11" fill="var(--muted)">{val ? `+${val}` : "0"}</text>
            </g>
          );
        })}
        {rows.map((r, i) => {
          const cx = padL + i * band + band / 2;
          const x = cx - bw / 2;
          const mark = marksByDay.get(r.day);
          let showLab = "";
          if (mark && cx - lastLabX >= 84) {
            lastLabX = cx;
            showLab = mark.length > 9 ? `${mark.slice(0, 8)}…` : mark;
          }
          const segs = visiblePlatforms
            .map((pf) => ({ pf, val: Math.max(0, r.rec[pf]?.net ?? 0), gap: r.rec[pf]?.gapDays ?? 1 }))
            .filter((s) => s.val > 0);
          let acc = 0;

          return (
            <g
              key={r.day}
              onMouseMove={(e) => {
                const box = containerRef.current?.getBoundingClientRect();
                if (!box) return;
                setHoverIdx(i);
                setTip({
                  x: Math.min(box.width - 190, Math.max(8, e.clientX - box.left + 12)),
                  y: Math.max(4, e.clientY - box.top - 12),
                  title: `${r.day}${mark ? ` · 发布「${mark}」` : ""}`,
                  lines: visiblePlatforms.map((pf) => ({
                    label: PLATFORM_LABEL[pf] || pf,
                    value: r.rec[pf] ? `${fmtSigned(r.rec[pf]!.net)}${r.rec[pf]!.gapDays > 1 ? ` (${r.rec[pf]!.gapDays}天合并)` : ""}` : "无记录",
                    color: pfColor(pf),
                  })),
                  footer: `合计净增：${fmtSigned(r.tot)} 粉`,
                });
              }}
            >
              {hoverIdx === i && <rect x={padL + i * band} y={padT} width={band} height={plotH} fill="var(--surface-hover)" opacity="0.55" rx="3" />}
              <rect x={padL + i * band} y={padT} width={band} height={plotH} fill="transparent" />
              {mark && (
                <>
                  <line x1={cx} x2={cx} y1={padT - 5} y2={padT + plotH} stroke="var(--accent)" strokeOpacity="0.45" strokeDasharray="3 3" strokeWidth="1.2" />
                  {showLab && (
                    <text x={cx} y={padT - 9} textAnchor={i > rows.length - 3 ? "end" : "middle"} fontSize="10.5" fontWeight="600" fill="var(--accent)">
                      {showLab}
                    </text>
                  )}
                </>
              )}
              {segs.map((s, j) => {
                const yBottom = sy(acc);
                const yTop = sy(acc + s.val);
                acc += s.val;
                const hh = Math.max(2, yBottom - yTop - (j < segs.length - 1 ? 1.5 : 0));
                return (
                  <rect
                    key={s.pf}
                    x={x}
                    y={yTop}
                    width={bw}
                    height={hh}
                    rx={j === segs.length - 1 ? 3 : 1}
                    fill={pfColor(s.pf)}
                    opacity={hoverIdx === null || hoverIdx === i ? 0.92 : 0.45}
                  />
                );
              })}
              {r.neg < 0 && (
                <rect x={x} y={padT + plotH - 3} width={bw} height={3} rx="1" fill="var(--danger)" />
              )}
              {netTicks.has(i) && (
                <text x={cx} y={h - 5} textAnchor="middle" fontSize="11" fill="var(--muted)">{r.day.slice(5)}</text>
              )}
            </g>
          );
        })}
      </svg>
    );
  };

  const renderStackedArea = () => {
    if (allDays.length < 2) return <div className="muted" style={{ fontSize: 12, padding: "24px 0" }}>采集满 2 天后将绘制累计堆叠面积图</div>;
    // Honest stacking: each platform contributes ONLY from its own first recorded day forward
    const points = allDays.map((day) => {
      const vals: Record<string, number | null> = {};
      let sum = 0;
      for (const pf of visiblePlatforms) {
        const list = fans.series[pf] ?? [];
        if (!list.length || day < list[0]!.day) {
          vals[pf] = null;
          continue;
        }
        let latest = list[0]!.total;
        for (const pt of list) {
          if (pt.day <= day) latest = pt.total;
          else break;
        }
        vals[pf] = latest;
        sum += latest;
      }
      return { day, vals, sum };
    });

    const maxY = niceMax(Math.max(10, ...points.map((p) => p.sum)), 10);
    const sx = (i: number) => padL + (i / (points.length - 1)) * plotW;
    const sy = (v: number) => padT + plotH - (v / maxY) * plotH;
    const areaTicks = pickTickIndices(points.map((_, i) => sx(i)), 46);

    // Build cumulative top arrays per visible platform
    const layers: Array<{ pf: string; top: number[]; bot: number[] }> = [];
    let prevTop = points.map(() => 0);
    for (const pf of visiblePlatforms) {
      const nextTop = points.map((pt, idx) => prevTop[idx]! + (pt.vals[pf] ?? 0));
      layers.push({ pf, top: nextTop, bot: prevTop });
      prevTop = nextTop;
    }

    return (
      <svg width={width} height={h} role="img" aria-label="多平台粉丝累计堆叠面积图">
        {[0, 0.5, 1].map((ratio) => {
          const val = Math.round(maxY * ratio);
          const y = sy(val);
          return (
            <g key={ratio}>
              <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="var(--line-soft)" strokeDasharray={ratio === 0 ? undefined : "3 3"} />
              <text x={padL - 6} y={y + 3.5} textAnchor="end" fontSize="11" fill="var(--muted)">{fmtTick(val)}</text>
            </g>
          );
        })}
        {layers.map((layer) => {
          const polyPts =
            layer.top.map((v, i) => `${sx(i).toFixed(1)},${sy(v).toFixed(1)}`).join(" ") +
            " " +
            layer.bot.map((v, i) => `${sx(i).toFixed(1)},${sy(v).toFixed(1)}`).reverse().join(" ");
          const pathD = layer.top.map((v, i) => `${i === 0 ? "M" : "L"}${sx(i).toFixed(1)},${sy(v).toFixed(1)}`).join(" ");
          return (
            <g key={layer.pf}>
              <polygon points={polyPts} fill={pfSoft(layer.pf)} />
              <path d={pathD} fill="none" stroke={pfColor(layer.pf)} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </g>
          );
        })}
        {hoverIdx !== null && points[hoverIdx] && (
          <line x1={sx(hoverIdx)} x2={sx(hoverIdx)} y1={padT} y2={padT + plotH} stroke="var(--muted)" strokeDasharray="3 3" strokeWidth="1" />
        )}
        {points.map((pt, i) => (
          <g
            key={pt.day}
            onMouseMove={(e) => {
              const box = containerRef.current?.getBoundingClientRect();
              if (!box) return;
              setHoverIdx(i);
              setTip({
                x: Math.min(box.width - 190, Math.max(8, e.clientX - box.left + 12)),
                y: Math.max(4, e.clientY - box.top - 12),
                title: `${pt.day} · 合计 ${fmtCompact(pt.sum)} 粉`,
                lines: visiblePlatforms.map((pf) => ({
                  label: PLATFORM_LABEL[pf] || pf,
                  value: pt.vals[pf] === null ? "未开始采集" : `${fmtCompact(pt.vals[pf])} 粉`,
                  color: pfColor(pf),
                })),
              });
            }}
          >
            <rect
              x={sx(i) - plotW / Math.max(1, points.length * 2)}
              y={padT}
              width={plotW / Math.max(1, points.length)}
              height={plotH}
              fill="transparent"
            />
            {areaTicks.has(i) && (
              <text x={sx(i)} y={h - 5} textAnchor="middle" fontSize="11" fill="var(--muted)">{pt.day.slice(5)}</text>
            )}
          </g>
        ))}
      </svg>
    );
  };

  const renderSmallMultiples = () => (
    <div className="mt-small-multiples">
      {platforms.map((pf) => {
        const stat = fans.platforms[pf]!;
        const list = (fans.series[pf] ?? []).slice(-range);
        const vals = list.map((x) => x.total);
        const isCold = (stat.total ?? 0) < 10 || list.length < 3;
        return (
          <div key={pf} className="mt-small-card">
            <div className="mt-small-head">
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 700 }}>
                <PlatformLogo platform={pf} size={18} />
                {stat.name}
              </span>
              <b>{fmtCompact(stat.total)}</b>
            </div>
            {isCold ? (
              <ColdStartDotBar values={vals} color={pfColor(pf)} firstDay={stat.firstDay} daysCount={stat.recordDays} />
            ) : (
              <>
                <SparklineSvg values={vals} color={pfColor(pf)} softColor={pfSoft(pf)} width={160} height={46} label={`${stat.name}粉丝曲线`} />
                <div className="muted" style={{ fontSize: 11, display: "flex", justifyContent: "space-between" }}>
                  <span>始采 {stat.firstDay?.slice(5)}</span>
                  <span>近7天 {fmtSigned(stat.week)}</span>
                </div>
              </>
            )}
          </div>
        );
      })}
    </div>
  );

  return (
    <div className="ops-panel mt-fans-panel">
      <div className="ops-panel-head">
        <h3>粉丝</h3>
        <div className="ops-toolbar-group">
          <div className="mt-seg">
            <button type="button" className={mode === "net" ? "active" : ""} onClick={() => setMode("net")}>每日净增</button>
            <button type="button" className={mode === "stacked" ? "active" : ""} onClick={() => setMode("stacked")}>累计堆叠</button>
            <button type="button" className={mode === "small" ? "active" : ""} onClick={() => setMode("small")}>分平台</button>
          </div>
          <div className="mt-seg">
            {([14, 30, 90] as const).map((d) => (
              <button key={d} type="button" className={range === d ? "active" : ""} onClick={() => setRange(d)}>
                {d === 90 ? "全部" : `${d}天`}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="mt-fans-headline">
        <div className="mt-fans-big">{fmtCompact(fans.total)}</div>
        <div className="ops-toolbar-group" style={{ gap: 6 }}>
          <span className="mt-gpill">今日 <b className={(fans.today ?? 0) < 0 ? "neg" : ""}>{fmtSigned(fans.today)}</b></span>
          <span className="mt-gpill" title={fans.weekCoverageNote || "完整 7 天口径"}>
            近 7 天 <b className={(fans.week ?? 0) < 0 ? "neg" : ""}>{fmtSigned(fans.week)}</b>
          </span>
          {fans.month !== null && (
            <span className="mt-gpill">近 30 天 <b className={fans.month < 0 ? "neg" : ""}>{fmtSigned(fans.month)}</b></span>
          )}
        </div>
      </div>

      <div className="mt-chart-legend" style={{ justifyContent: "space-between" }}>
        <span className="muted" style={{ fontSize: 11.5 }}>
          {mode === "net" ? "蓝虚线标出哪天发了哪一期（点击平台名可开关图层）" : mode === "stacked" ? "各平台自首采日起算，纵轴从 0 起" : "各平台独立纵轴缩放"}
        </span>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {platforms.map((pf) => {
            const off = hiddenPfs.has(pf);
            return (
              <button
                key={pf}
                type="button"
                className={`mt-legend-btn${off ? " off" : ""}`}
                onClick={() => togglePf(pf)}
              >
                <i className="mt-dot" style={{ background: pfColor(pf) }} />
                {PLATFORM_LABEL[pf] || pf}
              </button>
            );
          })}
        </div>
      </div>

      <div ref={containerRef} className="mt-chart-stage" onMouseLeave={() => { setTip(null); setHoverIdx(null); }}>
        {mode === "net" ? renderNetBars() : mode === "stacked" ? renderStackedArea() : renderSmallMultiples()}
        <ChartTooltip tip={tip} />
      </div>

      {fans.weekCoverageNote && (
        <div className="muted" style={{ fontSize: 11.5 }}>
          口径说明：{fans.weekCoverageNote}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// 6. Layer 2 — Account Daily Traffic Chart (Stacked Views + Interaction Rate Line)
// ============================================================================

export function AccountDailyTrafficChart({ rows }: { rows: DailyTrafficRow[] }) {
  const [containerRef, width] = useContainerWidth(280);
  const [tip, setTip] = useState<HoverTip | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (!rows.length) {
    return (
      <div className="ops-panel">
        <div className="ops-panel-head"><h3>每日新增播放 & 互动率走势</h3></div>
        <div className="muted" style={{ fontSize: 12.5, padding: "28px 0", textAlign: "center" }}>
          暂无可比日增播放记录，连续采集 2 天流量后将自动绘制。
        </div>
      </div>
    );
  }

  const h = 210;
  const padL = 42;
  const padR = 38;
  const padT = 18;
  const padB = 24;
  const plotW = Math.max(120, width - padL - padR);
  const plotH = h - padT - padB;
  const maxViews = niceMax(Math.max(10, ...rows.map((r) => Math.max(0, r.totalViews))), 50);
  const maxIr = niceMax(Math.max(5, ...rows.map((r) => r.interactionRate ?? 0)), 10);
  const band = plotW / rows.length;
  const bw = Math.min(30, Math.max(6, band * 0.56));
  const syV = (v: number) => padT + plotH - (Math.max(0, v) / maxViews) * plotH;
  const syIr = (v: number) => padT + plotH - (Math.max(0, v) / maxIr) * plotH;
  const activePfs = PLATFORM_ORDER.filter((p) => rows.some((r) => (r.byPlatform[p]?.views ?? 0) > 0));
  const trafficTicks = pickTickIndices(rows.map((_, i) => padL + i * band + band / 2), 46);

  const irPts = rows
    .map((r, i) => (r.interactionRate === null ? null : { x: padL + i * band + band / 2, y: syIr(r.interactionRate), val: r.interactionRate, i }))
    .filter((p): p is { x: number; y: number; val: number; i: number } => p !== null);
  const irPath = irPts.map((p, idx) => `${idx === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");

  return (
    <div className="ops-panel mt-chart-card">
      <div className="ops-panel-head">
        <div>
          <h3>每日新增播放 & 互动率走势</h3>
          <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
            单作品基线增量，杜绝补录假尖峰 · 桃线为当日互动率（右轴）
          </div>
        </div>
      </div>
      <div ref={containerRef} className="mt-chart-stage" onMouseLeave={() => { setTip(null); setHoverIdx(null); }}>
        <svg width={width} height={h} role="img" aria-label="每日新增播放与互动率走势">
          {[0, 0.5, 1].map((ratio) => {
            const v = maxViews * ratio;
            const y = syV(v);
            return (
              <g key={ratio}>
                <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="var(--line-soft)" strokeDasharray={ratio === 0 ? undefined : "3 3"} />
                <text x={padL - 6} y={y + 3.5} textAnchor="end" fontSize="11" fill="var(--muted)">{fmtTick(v)}</text>
              </g>
            );
          })}
          {[0, 0.5, 1].map((ratio) => {
            const ir = Math.round(maxIr * ratio);
            return (
              <text key={ratio} x={width - padR + 6} y={syIr(ir) + 3.5} fontSize="11" fill="var(--accent-2-ink)">
                {ir}%
              </text>
            );
          })}

          {rows.map((r, i) => {
            const cx = padL + i * band + band / 2;
            const x = cx - bw / 2;
            const segs = activePfs
              .map((pf) => ({ pf, val: Math.max(0, r.byPlatform[pf]?.views ?? 0) }))
              .filter((s) => s.val > 0);
            let acc = 0;

            return (
              <g
                key={r.day}
                onMouseMove={(e) => {
                  const box = containerRef.current?.getBoundingClientRect();
                  if (!box) return;
                  setHoverIdx(i);
                  const noteParts: string[] = [];
                  if (r.maxGapDays > 1) noteParts.push(`含 ${r.maxGapDays} 天跨档累积`);
                  if (r.hasNegative) noteParts.push("含平台回算负修正");
                  setTip({
                    x: Math.min(box.width - 190, Math.max(8, e.clientX - box.left + 12)),
                    y: Math.max(4, e.clientY - box.top - 12),
                    title: `${r.day} · 新增播放 ${fmtCompact(r.totalViews)}`,
                    lines: [
                      ...activePfs.map((pf) => ({
                        label: PLATFORM_LABEL[pf] || pf,
                        value: fmtCompact(r.byPlatform[pf]?.views ?? 0),
                        color: pfColor(pf),
                      })),
                      { label: "当日互动率", value: r.interactionRate === null ? "—" : `${r.interactionRate}%`, color: "var(--accent-2)" },
                    ],
                    footer: noteParts.length ? noteParts.join(" · ") : undefined,
                  });
                }}
              >
                {hoverIdx === i && <rect x={padL + i * band} y={padT} width={band} height={plotH} fill="var(--surface-hover)" opacity="0.55" rx="3" />}
                <rect x={padL + i * band} y={padT} width={band} height={plotH} fill="transparent" />
                {segs.map((s, j) => {
                  const yB = syV(acc);
                  const yT = syV(acc + s.val);
                  acc += s.val;
                  return (
                    <rect
                      key={s.pf}
                      x={x}
                      y={yT}
                      width={bw}
                      height={Math.max(2, yB - yT - (j < segs.length - 1 ? 1 : 0))}
                      rx={j === segs.length - 1 ? 3 : 1}
                      fill={pfColor(s.pf)}
                      opacity={hoverIdx === null || hoverIdx === i ? 0.92 : 0.45}
                    />
                  );
                })}
                {trafficTicks.has(i) && (
                  <text x={cx} y={h - 5} textAnchor="middle" fontSize="11" fill="var(--muted)">{r.day.slice(5)}</text>
                )}
              </g>
            );
          })}

          {irPts.length >= 2 && (
            <path d={irPath} fill="none" stroke="var(--accent-2)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" pointerEvents="none" />
          )}
          {irPts.map((p) => (
            <circle key={p.i} cx={p.x} cy={p.y} r={hoverIdx === p.i ? 4.5 : 3} fill="var(--surface)" stroke="var(--accent-2)" strokeWidth="2" pointerEvents="none" />
          ))}
        </svg>
        <ChartTooltip tip={tip} />
      </div>
      <div className="mt-chart-legend">
        {activePfs.map((pf) => (
          <span key={pf}><i className="mt-dot" style={{ background: pfColor(pf) }} />{PLATFORM_LABEL[pf] || pf}</span>
        ))}
        <span><i className="mt-line-swatch" style={{ background: "var(--accent-2)" }} />互动率（右轴）</span>
      </div>
    </div>
  );
}

// ============================================================================
// 7. Layer 2 — Episode Performance Ranking (Cumulative / Same-Age D1 / D3 / D7)
// ============================================================================

export function EpisodeRankChart({
  episodes,
  onSelectEpisode,
}: {
  episodes: EpisodeRankItem[];
  onSelectEpisode: (episodeId: string) => void;
}) {
  const [cohort, setCohort] = useState<"all" | "d1" | "d3" | "d7">("all");
  const [metric, setMetric] = useState<"views" | "interactions" | "followGain">("views");

  const ranked = useMemo(() => {
    const score = (e: EpisodeRankItem): number => {
      if (metric === "interactions") return e.interactions;
      if (metric === "followGain") return e.followGain ?? -1;
      if (cohort === "d1") return e.day1Views ?? -1;
      if (cohort === "d3") return e.day3Views ?? -1;
      if (cohort === "d7") return e.day7Views ?? -1;
      return e.views;
    };
    return episodes
      .map((ep) => ({ ep, val: score(ep) }))
      .filter((item) => item.val >= 0)
      .sort((a, b) => b.val - a.val)
      .slice(0, 10);
  }, [episodes, cohort, metric]);

  const maxVal = Math.max(1, ...ranked.map((r) => r.val));

  return (
    <div className="ops-panel">
      <div className="ops-panel-head">
        <div>
          <h3>作品表现榜（按平台分段着色 · 支持同龄公平对比）</h3>
          <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
            点击任意一行直达该期 72 小时起量曲线与复盘弹窗
          </div>
        </div>
        <div className="ops-toolbar-group">
          <div className="mt-seg">
            <button type="button" className={metric === "views" ? "active" : ""} onClick={() => setMetric("views")}>播放</button>
            <button type="button" className={metric === "interactions" ? "active" : ""} onClick={() => setMetric("interactions")}>互动</button>
            <button type="button" className={metric === "followGain" ? "active" : ""} onClick={() => setMetric("followGain")}>涨粉</button>
          </div>
          {metric === "views" && (
            <div className="mt-seg">
              <button type="button" className={cohort === "all" ? "active" : ""} onClick={() => setCohort("all")}>累计</button>
              <button type="button" className={cohort === "d1" ? "active" : ""} onClick={() => setCohort("d1")}>第1天</button>
              <button type="button" className={cohort === "d3" ? "active" : ""} onClick={() => setCohort("d3")}>第3天</button>
              <button type="button" className={cohort === "d7" ? "active" : ""} onClick={() => setCohort("d7")}>第7天</button>
            </div>
          )}
        </div>
      </div>

      {ranked.length === 0 ? (
        <div className="muted" style={{ fontSize: 12.5, padding: "20px 0", textAlign: "center" }}>
          当前口径下暂无符合条件的作品数据。
        </div>
      ) : (
        <div className="mt-rank-list">
          {ranked.map(({ ep, val }, idx) => {
            const pctTotal = (val / maxVal) * 100;
            const totalBase = Math.max(1, ep.views);
            const segs = PLATFORM_ORDER
              .map((pf) => ({ pf, v: metric === "interactions" ? (ep.byPlatform[pf]?.interactions ?? 0) : (ep.byPlatform[pf]?.views ?? 0) }))
              .filter((s) => s.v > 0);
            const segSum = Math.max(1, segs.reduce((s, x) => s + x.v, 0));

            return (
              <button
                key={ep.id}
                type="button"
                className="mt-rank-row"
                onClick={() => onSelectEpisode(ep.id)}
              >
                <div className="mt-rank-top">
                  <div className="mt-rank-title">
                    <span className={`mt-rank-idx${idx < 3 ? " top" : ""}`}>{idx + 1}</span>
                    <span className="mt-rank-name" title={ep.name}>{ep.short}</span>
                    {ep.beatCohort && (
                      <span className="ops-state-pill published">
                        跑赢同龄{ep.cohortBeatPct && ep.cohortBeatPct > 0 ? ` +${ep.cohortBeatPct}%` : ""}
                      </span>
                    )}
                    {ep.auditSeverity === "rejected" && <span className="ops-state-pill audit-rejected">未通过</span>}
                    {ep.auditSeverity === "limited" && <span className="ops-state-pill audit-limited">限流提醒</span>}
                  </div>
                  <div className="mt-rank-nums">
                    <b>{fmtCompact(val)}</b>
                    {metric === "views" && <span className="muted">互动 {fmtCompact(ep.interactions)}</span>}
                    {ep.interactionRate !== null && metric !== "followGain" && (
                      <span className="muted">{ep.interactionRate}%</span>
                    )}
                    {metric === "followGain" && <span className="muted">播放 {fmtCompact(totalBase)}</span>}
                  </div>
                </div>
                <div className="mt-rank-track">
                  <div className="mt-rank-fill" style={{ width: `${Math.max(2, pctTotal).toFixed(1)}%` }}>
                    {metric === "followGain" ? (
                      <span style={{ width: "100%", background: "var(--accent)" }} />
                    ) : (
                      segs.map((s) => (
                        <span
                          key={s.pf}
                          style={{ width: `${(s.v / segSum) * 100}%`, background: pfColor(s.pf) }}
                          title={`${PLATFORM_LABEL[s.pf]} ${fmtCompact(s.v)}`}
                        />
                      ))
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// 8. Layer 2 — Per-Platform Quality Funnel Panel (Self-Benchmark Only!)
// ============================================================================

export function PlatformFunnelPanel({
  funnel,
  onOpenXhsPermission,
}: {
  funnel: PlatformFunnelSummary[];
  onOpenXhsPermission?: () => void;
}) {
  const renderMetricBar = (
    label: string,
    latestVal: number | null,
    medianVal: number | null,
    unit: string,
    maxScale: number,
    color: string,
    lowerIsBetter = false,
  ) => {
    const val = latestVal ?? medianVal;
    if (val === null) return null;
    const pctVal = Math.min(100, Math.max(3, (val / maxScale) * 100));
    const pctBench = medianVal !== null ? Math.min(100, Math.max(3, (medianVal / maxScale) * 100)) : null;
    const isGood = medianVal === null
      ? true
      : lowerIsBetter ? val <= medianVal : val >= medianVal;
    return (
      <div key={label} className="mt-funnel-metric">
        <div className="mt-funnel-metric-head">
          <span>{label}{lowerIsBetter ? " ↓" : ""}</span>
          <span className={isGood ? "mt-good-tx" : "mt-warn-tx"}>
            <b>{val}{unit}</b>
            {medianVal !== null && <span className="muted"> · 自身中位 {medianVal}{unit}</span>}
          </span>
        </div>
        <div className="mt-funnel-track">
          <div className="mt-funnel-bar" style={{ width: `${pctVal.toFixed(1)}%`, background: color }} />
          {pctBench !== null && (
            <div className="mt-funnel-tick" style={{ left: `${pctBench.toFixed(1)}%` }} title={`历史中位数 ${medianVal}${unit}`} />
          )}
        </div>
      </div>
    );
  };

  return (
    <div className="ops-panel">
      <div className="ops-panel-head">
        <div>
          <h3>账号级内容质量漏斗（仅与本平台历史中位数对比）</h3>
          <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
            三平台曝光口径不同不跨平台混比 · 竖黑线为本平台自身中位数 · 跳出率/划走率越低越好
          </div>
        </div>
      </div>

      <div className="mt-funnel-grid">
        {funnel.map((pf) => {
          const color = pfColor(pf.platform);
          const m = pf.medians;
          const l = pf.latest;
          const rows = pf.platform === "xhs"
            ? [
                renderMetricBar("封面点击率", l?.ctr ?? null, m.ctr, "%", 18, color, false),
                renderMetricBar("人均观看占比", l?.watchRatio ?? null, m.watchRatio, "%", 100, color, false),
                renderMetricBar("千次播放涨粉", pf.fansPer1kViews, pf.fansPer1kViews, "粉", 30, color, false),
              ].filter(Boolean)
            : pf.platform === "channels"
              ? [
                  renderMetricBar("快速划走率", l?.fastSwipe ?? null, m.fastSwipe, "%", 100, color, true),
                  renderMetricBar("完播率", l?.completion ?? null, m.completion, "%", 35, color, false),
                  renderMetricBar("人均观看占比", l?.watchRatio ?? null, m.watchRatio, "%", 100, color, false),
                ].filter(Boolean)
              : [
                  renderMetricBar("2 秒跳出率", l?.bounce2s ?? null, m.bounce2s, "%", 100, color, true),
                  renderMetricBar("5 秒完播率", l?.completion5s ?? null, m.completion5s, "%", 100, color, false),
                  renderMetricBar("完播率", l?.completion ?? null, m.completion, "%", 35, color, false),
                ].filter(Boolean);

          return (
            <div key={pf.platform} className="mt-funnel-card">
              <div className="mt-funnel-card-head">
                <span style={{ display: "inline-flex", alignItems: "center", gap: 7, fontWeight: 700 }}>
                  <PlatformLogo platform={pf.platform} size={20} />
                  {pf.name}
                </span>
                <span className="muted" style={{ fontSize: 11.5 }}>
                  {pf.sampleCount > 0 ? `${pf.sampleCount} 期样本` : "暂无漏斗样本"}
                </span>
              </div>
              {pf.platform === "xhs" && pf.dataPermission === "unopened" ? (
                <div className="mt-funnel-empty">
                  <span>小红书数据中心权限未开通，暂无法读取曝光与封面点击率。</span>
                  {onOpenXhsPermission && (
                    <button type="button" className="btn xs primary" onClick={onOpenXhsPermission}>
                      前往申请权限
                    </button>
                  )}
                </div>
              ) : rows.length === 0 ? (
                <div className="muted" style={{ fontSize: 12, padding: "10px 0" }}>
                  等待采集更多作品漏斗明细（完播率 / 点击率 / 跳出率）。
                </div>
              ) : (
                <div className="mt-funnel-rows">{rows}</div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ============================================================================
// 9. Layer 3 — Episode Detail 72h Velocity Curve + Cohort IQR Band & Review Bullets
// ============================================================================

export function Episode72hVelocityChart({
  samples,
  publishedAt,
  cohort,
}: {
  samples: Array<{ ts: string; platform: string; views: number | null }>;
  publishedAt: string | null;
  cohort?: Cohort72hBand;
}) {
  const [containerRef, width] = useContainerWidth(320);
  const [tip, setTip] = useState<HoverTip | null>(null);

  const series = useMemo(() => {
    const valid = samples.filter((s) => typeof s.views === "number" && s.views >= 0);
    if (!valid.length) return [];
    const parsed = valid
      .map((s) => {
        const iso = s.ts.length === 16 ? `${s.ts}:59.999Z` : s.ts;
        const ms = Date.parse(iso);
        return Number.isFinite(ms) ? { platform: s.platform, ms, views: s.views! } : null;
      })
      .filter((x): x is { platform: string; ms: number; views: number } => x !== null)
      .sort((a, b) => a.ms - b.ms);
    if (!parsed.length) return [];
    const baseMs = publishedAt && Number.isFinite(Date.parse(publishedAt))
      ? Date.parse(publishedAt)
      : parsed[0]!.ms;
    const byPf = new Map<string, Array<{ hr: number; views: number }>>();
    for (const pt of parsed) {
      const hr = Math.max(0, Math.min(72, (pt.ms - baseMs) / 3_600_000));
      const arr = byPf.get(pt.platform) ?? [];
      arr.push({ hr, views: pt.views });
      byPf.set(pt.platform, arr);
    }
    return PLATFORM_ORDER
      .filter((pf) => (byPf.get(pf)?.length ?? 0) > 0)
      .map((pf) => ({ platform: pf, pts: byPf.get(pf)! }));
  }, [samples, publishedAt]);

  if (!series.length) {
    return (
      <div className="muted" style={{ fontSize: 12.5, padding: "22px 0", textAlign: "center" }}>
        暂无高频采样点。新作品发布头 72 小时每 6 小时自动采样，攒够 2 次后自动画出起量曲线。
      </div>
    );
  }

  const h = 224;
  const padL = 46;
  const padR = 76;
  const padT = 18;
  const padB = 28;
  const plotW = Math.max(160, width - padL - padR);
  const plotH = h - padT - padB;

  const maxFromSeries = Math.max(10, ...series.flatMap((s) => s.pts.map((p) => p.views)));
  const maxFromCohort = cohort && !cohort.lowSample
    ? Math.max(0, ...cohort.p75.filter((v): v is number => v !== null))
    : 0;
  const maxY = niceMax(Math.max(maxFromSeries, maxFromCohort), 50);
  const sx = (hr: number) => padL + (Math.min(72, Math.max(0, hr)) / 72) * plotW;
  const sy = (v: number) => padT + plotH - (v / maxY) * plotH;

  // Build shaded P25-P75 band when >= 3 historical cohort episodes exist
  let bandPoly = "";
  let medianPath = "";
  if (cohort && !cohort.lowSample) {
    const validHours = cohort.hours
      .map((hr, idx) => ({ hr, p25: cohort.p25[idx], p50: cohort.p50[idx], p75: cohort.p75[idx] }))
      .filter((item) => item.p25 !== null && item.p75 !== null && item.p50 !== null);
    if (validHours.length >= 2) {
      bandPoly =
        validHours.map((item) => `${sx(item.hr).toFixed(1)},${sy(item.p75!).toFixed(1)}`).join(" ") +
        " " +
        validHours.map((item) => `${sx(item.hr).toFixed(1)},${sy(item.p25!).toFixed(1)}`).reverse().join(" ");
      medianPath = validHours
        .map((item, idx) => `${idx === 0 ? "M" : "L"}${sx(item.hr).toFixed(1)},${sy(item.p50!).toFixed(1)}`)
        .join(" ");
    }
  }

  return (
    <div className="mt-72h-wrap">
      <div className="ops-panel-head" style={{ marginBottom: 6 }}>
        <div>
          <h4 style={{ margin: 0, fontSize: 14 }}>发布后 72 小时起量曲线</h4>
          <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
            {cohort && !cohort.lowSample
              ? `灰色阴影带为本账号历史同龄 25%–75% 区间，虚线为历史中位数（n=${cohort.sampleCount} 期）`
              : `历史同龄高频样本不足 3 期（当前 n=${cohort?.sampleCount ?? 0}），暂仅展示本期各平台走势`}
          </div>
        </div>
      </div>

      <div ref={containerRef} className="mt-chart-stage" onMouseLeave={() => setTip(null)}>
        <svg width={width} height={h} role="img" aria-label="发布后 72 小时各平台起量曲线">
          {[0, 0.33, 0.66, 1].map((ratio) => {
            const v = Math.round(maxY * ratio);
            const y = sy(v);
            return (
              <g key={ratio}>
                <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="var(--line-soft)" strokeDasharray={ratio === 0 ? undefined : "3 3"} />
                <text x={padL - 7} y={y + 3.5} textAnchor="end" fontSize="11" fill="var(--muted)">{fmtTick(v)}</text>
              </g>
            );
          })}
          {[0, 12, 24, 36, 48, 60, 72].map((hr) => (
            <g key={hr}>
              <line x1={sx(hr)} x2={sx(hr)} y1={padT} y2={padT + plotH} stroke="var(--line-soft)" strokeOpacity="0.55" />
              <text x={sx(hr)} y={h - 7} textAnchor="middle" fontSize="11" fill="var(--muted)">{hr}h</text>
            </g>
          ))}

          {bandPoly && <polygon points={bandPoly} fill="var(--muted)" opacity="0.14" />}
          {medianPath && <path d={medianPath} fill="none" stroke="var(--muted)" strokeWidth="1.5" strokeDasharray="5 4" />}

          {series.map((s) => {
            const pathD = s.pts.map((pt, idx) => `${idx === 0 ? "M" : "L"}${sx(pt.hr).toFixed(1)},${sy(pt.views).toFixed(1)}`).join(" ");
            const last = s.pts[s.pts.length - 1]!;
            const col = pfColor(s.platform);
            return (
              <g key={s.platform}>
                <path d={pathD} fill="none" stroke={col} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
                {s.pts.map((pt, idx) => (
                  <circle
                    key={idx}
                    cx={sx(pt.hr)}
                    cy={sy(pt.views)}
                    r="3.4"
                    fill="var(--surface)"
                    stroke={col}
                    strokeWidth="2"
                    style={{ cursor: "pointer" }}
                    onMouseMove={(e) => {
                      const box = containerRef.current?.getBoundingClientRect();
                      if (!box) return;
                      setTip({
                        x: Math.min(box.width - 170, Math.max(8, e.clientX - box.left + 10)),
                        y: Math.max(4, e.clientY - box.top - 10),
                        title: `发布后 ${pt.hr.toFixed(1)} 小时`,
                        lines: [{ label: PLATFORM_LABEL[s.platform] || s.platform, value: `${fmtCompact(pt.views)} 播`, color: col }],
                      });
                    }}
                  />
                ))}
                <text x={width - padR + 6} y={sy(last.views) + 4} fontSize="11" fontWeight="600" fill={col}>
                  {PLATFORM_LABEL[s.platform]} {fmtTick(last.views)}
                </text>
              </g>
            );
          })}
        </svg>
        <ChartTooltip tip={tip} />
      </div>
    </div>
  );
}

export function EpisodeReviewBulletList({ reviews }: { reviews: EpisodeAgeReview[] }) {
  const maxVal = Math.max(
    10,
    ...reviews.flatMap((r) => [r.thisTotalViews, r.cohortAvgViews ?? 0]),
  );

  return (
    <div className="mt-bullet-list">
      {reviews.map((rev) => {
        const curPct = Math.min(100, Math.max(2, (rev.thisTotalViews / maxVal) * 100));
        const avgPct = rev.cohortAvgViews !== null
          ? Math.min(100, Math.max(2, (rev.cohortAvgViews / maxVal) * 100))
          : null;
        const diffPct = rev.cohortAvgViews && rev.cohortAvgViews >= 100
          ? Math.round(((rev.thisTotalViews - rev.cohortAvgViews) / rev.cohortAvgViews) * 100)
          : null;
        const badgeCls = rev.partial
          ? "scheduled"
          : rev.verdict.includes("高于")
            ? "published"
            : rev.verdict.includes("低于")
              ? "failed"
              : "";
        return (
          <div key={rev.ageDays} className="mt-bullet-card">
            <div className="mt-bullet-head">
              <strong>
                发布后第 {rev.ageDays} 天{rev.targetDay ? ` (${rev.targetDay.slice(5)})` : ""}
              </strong>
              <span className={`ops-state-pill ${badgeCls}`}>
                {rev.verdict}
                {diffPct !== null ? ` (${diffPct >= 0 ? "+" : ""}${diffPct}%)` : ""}
              </span>
            </div>
            <div className="mt-bullet-track">
              <div className="mt-bullet-bar" style={{ width: `${curPct.toFixed(1)}%` }} />
              {avgPct !== null && (
                <div
                  className="mt-bullet-tick"
                  style={{ left: `${avgPct.toFixed(1)}%` }}
                  title={`历史同龄均值 ${fmtCompact(rev.cohortAvgViews)}（${rev.cohortCount} 期）`}
                />
              )}
            </div>
            <div className="mt-bullet-meta">
              <span>本期播放 <b>{fmtCompact(rev.rows.length ? rev.thisTotalViews : null)}</b> · 互动 {fmtCompact(rev.rows.length ? rev.thisTotalInteractions : null)}</span>
              <span>
                {rev.cohortAvgViews !== null
                  ? `同龄均值 ${fmtCompact(rev.cohortAvgViews)} (${rev.cohortCount} 期)`
                  : "暂无符合条件的同龄基准"}
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
