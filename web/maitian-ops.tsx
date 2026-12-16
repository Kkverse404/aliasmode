import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "./i18n.tsx";
import { useConfirm } from "./confirm.tsx";
import {
  closeProfile,
  createMaitianAccount,
  deleteMaitianAccount,
  fetchBuiltInPlugins,
  fetchMaitianAccountAnalytics,
  fetchMaitianAccountOverview,
  fetchMaitianEpisodeDetail,
  fetchMaitianMatrix,
  fetchMaitianMediaBlob,
  importMaitianLegacy,
  installBuiltInPlugin,
  maitianMediaUrl,
  MaitianAccountNotFoundError,
  MaitianActionError,
  openProfile,
  saveMaitianSettings,
  scriptsDesktopAvailable,
  triggerMaitianAccountAction,
  triggerMaitianMatrixAction,
  uninstallBuiltInPlugin,
  updateMaitianAccount,
  type AccountAnalyticsPayload,
  type BuiltInPluginItemView,
  type MaitianAccountConfigView,
  type MaitianAccountOverview,
  type MaitianEpisodeTaskView,
  type MaitianEpisodeView,
  type MaitianMatrixAccountCardView,
  type MaitianMatrixOverview,
  type MaitianPlatformHealthView,
  type MatrixTodoItem,
  type UiProfile,
} from "./api.ts";
import {
  AccountDailyTrafficChart,
  AccountFollowerChart,
  ColdStartDotBar,
  Episode72hVelocityChart,
  EpisodeRankChart,
  EpisodeReviewBulletList,
  MatrixDailyComboChart,
  MiniBarsSvg,
  PLATFORM_LABEL,
  PLATFORM_ORDER,
  PlatformFunnelPanel,
  PlatformLogo,
  SparklineSvg,
  fmtCompact,
  pfColor,
  pfSoft,
} from "./maitian-charts.tsx";

function MaitianMediaImage({ src, alt, className }: { src: string; alt: string; className?: string }) {
  const desktop = scriptsDesktopAvailable();
  const [blobUrl, setBlobUrl] = useState<string | null>(null);

  useEffect(() => {
    if (!desktop) {
      setBlobUrl(null);
      return;
    }
    let active = true;
    let objectUrl: string | null = null;
    const ctrl = new AbortController();
    void fetchMaitianMediaBlob(src, ctrl.signal)
      .then((blob) => {
        if (!active || !blob) return;
        objectUrl = URL.createObjectURL(blob);
        setBlobUrl(objectUrl);
      })
      .catch(() => {});
    return () => {
      active = false;
      ctrl.abort();
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [desktop, src]);

  const resolvedSrc = desktop ? blobUrl : src;
  if (!resolvedSrc) return null;
  return <img className={className} src={resolvedSrc} alt={alt} />;
}

const DOMESTIC_PLATFORMS = [
  { id: "douyin", name: "抖音" },
  { id: "xhs", name: "小红书" },
  { id: "channels", name: "视频号" },
] as const;

const ALL_PLATFORM_OPTIONS = [
  { id: "douyin", name: "抖音" },
  { id: "xhs", name: "小红书" },
  { id: "channels", name: "视频号" },
  { id: "youtube", name: "YouTube" },
  { id: "x", name: "X" },
  { id: "instagram", name: "Instagram" },
  { id: "zsz", name: "知识站" },
] as const;

const MANUAL_MARK_STATES = [
  { value: "published", label: "已发布" },
  { value: "scheduled", label: "已定时" },
  { value: "awaiting_user", label: "待点发布" },
  { value: "skipped", label: "跳过" },
  { value: "planned", label: "重置为计划中" },
  { value: "failed", label: "标记异常" },
] as const;

function fmtNum(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) return "—";
  return value.toLocaleString();
}

function fmtSigned(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) return "—";
  if (value > 0) return `+${value.toLocaleString()}`;
  return value.toLocaleString();
}

function fmtRelTime(msOrIso: number | string | null | undefined): string {
  if (!msOrIso) return "—";
  const ts = typeof msOrIso === "number" ? msOrIso : Date.parse(msOrIso);
  if (!Number.isFinite(ts) || ts <= 0) return "—";
  const diffMin = Math.round((Date.now() - ts) / 60_000);
  if (diffMin < 1) return "刚刚";
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  return `${Math.round(diffHr / 24)} 天前`;
}

function bjDateKey(isoOrNull: string | null | undefined): string {
  const ms = isoOrNull ? Date.parse(isoOrNull) : NaN;
  if (!Number.isFinite(ms)) return "";
  return new Date(ms + 8 * 3_600_000).toISOString().slice(0, 10);
}

function taskPillMeta(t: Pick<MaitianEpisodeTaskView, "state" | "stateCn" | "auditStatus" | "auditAcked">): { cls: string; label: string } {
  if (t.auditStatus === "rejected") {
    return t.auditAcked ? { cls: "audit-acked", label: "已知悉 · 未通过" } : { cls: "audit-rejected", label: "未通过/下架" };
  }
  if (t.auditStatus === "deleted") return { cls: "audit-rejected", label: "已删除" };
  if (t.auditStatus === "private") return { cls: "audit-limited", label: "已转私密" };
  if (t.auditStatus === "limited") {
    return t.auditAcked ? { cls: "audit-acked", label: "已知悉 · 流量减少" } : { cls: "audit-limited", label: "流量减少" };
  }
  if (t.state === "submission_unknown") return { cls: "awaiting_user", label: "待确认发布结果" };
  return { cls: t.state, label: t.stateCn };
}

const FUNNEL_METRIC_KEYS = [
  "2s跳出率",
  "5s完播率",
  "完播率",
  "平均播放时长",
  "曝光量",
  "封面点击率",
  "人均观看时长",
  "单篇涨粉",
  "主页访问量",
  "吸粉量",
  "封面曝光",
  "单篇关注增量",
  "快速划走率",
  "推荐",
] as const;

function formatFunnelEntries(extra: Record<string, unknown> | undefined): Array<{ label: string; value: string }> {
  if (!extra) return [];
  const out: Array<{ label: string; value: string }> = [];
  const seen = new Set<string>();
  const formatVal = (k: string, v: unknown): string | null => {
    if (v == null || v === "") return null;
    if (typeof v === "number") {
      if (!Number.isFinite(v)) return null;
      if (k.includes("率")) return `${v}%`;
      if (k.includes("时长")) return `${v}s`;
      return v.toLocaleString();
    }
    if (typeof v === "string") return v;
    return null;
  };
  for (const key of FUNNEL_METRIC_KEYS) {
    if (!(key in extra)) continue;
    const formatted = formatVal(key, extra[key]);
    if (formatted !== null) {
      out.push({ label: key, value: formatted });
      seen.add(key);
    }
  }
  for (const [key, val] of Object.entries(extra)) {
    if (seen.has(key) || key === "审核状态" || key === "审核建议" || key === "审核原因" || key === "dataPermission") continue;
    const formatted = formatVal(key, val);
    if (formatted !== null) out.push({ label: key, value: formatted });
  }
  return out;
}

function episodeNeedsAttention(ep: MaitianEpisodeView): boolean {
  return ep.tasks.some((t) =>
    ((t.auditStatus === "rejected" || t.auditStatus === "limited") && !t.auditAcked)
    || t.auditStatus === "deleted"
    || t.auditStatus === "private"
    || t.state === "failed"
    || t.state === "not_logged_in"
    || t.state === "submission_unknown"
    || t.state === "awaiting_user"
    || t.state === "stopped",
  );
}

// ============================================================================
// 1. Settings -> Plugin Center Panel (内置插件中心：一键安装 / 启用 / 卸载)
// ============================================================================

const MAITIAN_PLUGIN_HIGHLIGHTS = [
  "Multi-account operations matrix dashboard with one-click drill-down into each account workspace",
  "Isolated ops.sqlite multi-account storage with one-click legacy Maitian directory import",
  "Per-account isolated short-lived CDP workers for automated publishing and form filling",
  "Scheduled background keep-alive, cookie persistence, project scanning, and 72h traffic & follower analytics",
] as const;

export function PluginCenterPanel({
  installedPlugins,
  onInstalledPluginsChange,
  onOpenOpsCenter,
}: {
  installedPlugins: string[];
  onInstalledPluginsChange: (next: string[]) => void;
  onOpenOpsCenter: () => void;
}) {
  const { t } = useTranslation();
  const [plugins, setPlugins] = useState<BuiltInPluginItemView[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [pluginDirInput, setPluginDirInput] = useState("");
  const [uninstallTarget, setUninstallTarget] = useState<BuiltInPluginItemView | null>(null);
  const [purgeData, setPurgeData] = useState(false);

  const reload = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const res = await fetchBuiltInPlugins();
      setPlugins(res.plugins);
      onInstalledPluginsChange(res.installedPlugins);
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setLoading(false);
    }
  }, [onInstalledPluginsChange]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const doInstall = async (plugin: BuiltInPluginItemView) => {
    setBusyId(plugin.id);
    setErr(null);
    try {
      const res = await installBuiltInPlugin(
        plugin.id,
        pluginDirInput.trim() ? { pluginDir: pluginDirInput.trim() } : undefined,
      );
      onInstalledPluginsChange(res.installedPlugins);
      await reload();
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  const confirmUninstall = async () => {
    if (!uninstallTarget) return;
    setBusyId(uninstallTarget.id);
    setErr(null);
    try {
      const res = await uninstallBuiltInPlugin(uninstallTarget.id, purgeData);
      onInstalledPluginsChange(res.installedPlugins);
      setUninstallTarget(null);
      setPurgeData(false);
      await reload();
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <h2 className="sect-title">{t("Built-in Plugins")}</h2>
      <p className="formnote" style={{ marginBottom: 12 }}>
        {t("Enable official built-in modules on demand. When no plugins are installed, AliasMode stays a clean fingerprint browser (zero extra sidebar items, zero background schedulers, zero plugin database files).")}
      </p>
      {err && <div className="modal-err" role="alert">{err}</div>}
      {loading && plugins.length === 0 ? (
        <div className="settings-card"><div className="card-body"><p className="muted">{t("Loading plugin center…")}</p></div></div>
      ) : (
        plugins.map((plugin) => {
          const isInst = plugin.installed || installedPlugins.includes(plugin.id);
          const summary = plugin.summary;
          return (
            <div key={plugin.id} className="ops-plugin-card">
              <div className="ops-card-head">
                <div className="ops-card-title">
                  <h3>
                    {plugin.id === "maitian-ops" ? t("Maitian Multi-Account Ops Center") : plugin.name}
                    <span className="chip mono">v{plugin.version}</span>
                    <span className={`ops-state-pill ${isInst ? "published" : ""}`}>
                      {isInst ? t("Installed & Enabled") : t("Not installed")}
                    </span>
                  </h3>
                  <span className="muted" style={{ fontSize: 13 }}>
                    {plugin.id === "maitian-ops"
                      ? t("Manage multi-platform content accounts, scheduled publishing, keep-alive, and traffic analytics.")
                      : plugin.description}
                  </span>
                </div>
              </div>

              <ul className="ops-plugin-highlights">
                {(plugin.id === "maitian-ops" ? MAITIAN_PLUGIN_HIGHLIGHTS : plugin.highlights).map((line, idx) => (
                  <li key={idx}>{t(line)}</li>
                ))}
              </ul>

              {isInst ? (
                <>
                  <div className="ops-banner" style={{ padding: "10px 12px" }}>
                    <div style={{ fontSize: 12 }}>
                      <strong>{t("External maitian-plugin adapter:")}</strong>{" "}
                      {summary?.adapterFound ? (
                        <span className="ops-delta up">{t("Ready (v{version}) · {dir}", { version: String(summary.adapterVersion ?? ""), dir: String(summary.adapterDir ?? "") })}</span>
                      ) : (
                        <span className="ops-delta down">{t("Not detected (configure directory in Ops Center)")}</span>
                      )}
                      {typeof plugin.summary?.accountCount === "number" && (
                        <span className="muted" style={{ marginLeft: 12 }}>
                          {t("Managed accounts: {count}", { count: plugin.summary.accountCount })}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="ops-toolbar-group">
                    <button type="button" className="btn primary" onClick={onOpenOpsCenter}>
                      {t("Open Ops Center")}
                    </button>
                    <button
                      type="button"
                      className="btn danger"
                      disabled={busyId === plugin.id}
                      onClick={() => {
                        setPurgeData(false);
                        setUninstallTarget(plugin);
                      }}
                    >
                      {t("Uninstall plugin…")}
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <label className="fld">
                    <span>{t("External maitian-plugin adapter directory (optional; leave blank to auto-detect)")}</span>
                    <input
                      className="input mono"
                      placeholder={t("e.g. /path/to/maitian-plugin/0.5.1_0 or C:/path/to/maitian-plugin")}
                      value={pluginDirInput}
                      onChange={(e) => setPluginDirInput(e.target.value)}
                    />
                  </label>
                  <div className="ops-toolbar-group">
                    <button
                      type="button"
                      className="btn primary"
                      disabled={busyId === plugin.id}
                      onClick={() => void doInstall(plugin)}
                    >
                      {busyId === plugin.id ? t("Installing & enabling…") : t("Install & Enable")}
                    </button>
                  </div>
                </>
              )}
            </div>
          );
        })
      )}

      {uninstallTarget && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true" aria-labelledby="uninstall-plugin-title">
            <div className="modal-head" id="uninstall-plugin-title">
              {t("Uninstall “{name}”", { name: uninstallTarget.id === "maitian-ops" ? t("Maitian Multi-Account Ops Center") : uninstallTarget.name })}
              <button
                type="button"
                className="modal-close"
                aria-label={t("Close")}
                disabled={busyId !== null}
                onClick={() => setUninstallTarget(null)}
              >
                ✕
              </button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <p className="hint">
                {t("Uninstalling stops all background keep-alive and auto-collection schedulers and removes Ops Center from the sidebar. Choose how to handle plugin history:")}
              </p>
              <label className="ops-choice-card">
                <input
                  type="radio"
                  name="purge-mode"
                  checked={!purgeData}
                  onChange={() => setPurgeData(false)}
                />
                <div>
                  <strong>{t("Keep plugin history data (recommended)")}</strong>
                  <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                    {t("Keeps account configs, episodes, follower trends, and analytics in plugins/maitian/ops.sqlite so reinstalling restores everything losslessly.")}
                  </div>
                </div>
              </label>
              <label className="ops-choice-card danger">
                <input
                  type="radio"
                  name="purge-mode"
                  checked={purgeData}
                  onChange={() => setPurgeData(true)}
                />
                <div>
                  <strong>{t("Permanently erase plugin database")}</strong>
                  <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                    {t("Permanently deletes plugins/maitian and all ops history (does not affect AliasMode browser profiles or cookies).")}
                  </div>
                </div>
              </label>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn ghost" disabled={busyId !== null} onClick={() => setUninstallTarget(null)}>
                {t("Cancel")}
              </button>
              <button
                type="button"
                className={purgeData ? "btn solid-danger" : "btn danger"}
                disabled={busyId !== null}
                onClick={() => void confirmUninstall()}
              >
                {busyId ? t("Uninstalling…") : purgeData ? t("Uninstall & erase data") : t("Uninstall (keep history)")}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

// ============================================================================
// 2. Dual-Layer Maitian Multi-Account Operations Center Page (Maitian Fusion)
// ============================================================================

interface AccountFormFields {
  name: string;
  profileId: string;
  rootPath: string;
  platforms: string[];
  autoPlatforms: string[];
  manualPlatforms: string[];
  keepAlivePlatforms: string[];
  keepAliveMinutes: number;
  sampleHours: number;
  autoCollect: boolean;
  autoCloseBrowser: boolean;
  feishuWebhook: string;
  xHandle: string;
  enabled: boolean;
}

interface AccountFormState extends AccountFormFields {
  id?: string;
  expectedUpdatedAt?: string;
  original?: AccountFormFields;
}

const BLANK_ACCOUNT_FORM: AccountFormState = {
  name: "",
  profileId: "",
  rootPath: "",
  platforms: ["douyin", "xhs", "channels"],
  autoPlatforms: ["douyin", "channels"],
  manualPlatforms: ["xhs"],
  keepAlivePlatforms: ["channels"],
  keepAliveMinutes: 60,
  sampleHours: 6,
  autoCollect: true,
  autoCloseBrowser: true,
  feishuWebhook: "",
  xHandle: "",
  enabled: true,
};

export function MaitianOpsPage({
  active,
  profiles,
  onProfilesChanged,
}: {
  active: boolean;
  profiles: UiProfile[];
  onProfilesChanged: () => Promise<void> | void;
}) {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [matrix, setMatrix] = useState<MaitianMatrixOverview | null>(null);
  const [selectedAccountId, setSelectedAccountId] = useState<string | null>(null);
  const [accountView, setAccountView] = useState<MaitianAccountOverview | null>(null);
  const [analytics, setAnalytics] = useState<AccountAnalyticsPayload | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const analyticsKeyRef = useRef<string>("");
  const analyticsSeqRef = useRef(0);
  const [accountSectionTab, setAccountSectionTab] = useState<"matrix" | "traffic" | "funnel" | "calendar">("matrix");
  const [matrixCohort, setMatrixCohort] = useState<"all" | "d1" | "d3" | "d7">("all");
  const [heroIndex, setHeroIndex] = useState(0);
  const [episodeFilter, setEpisodeFilter] = useState<"all" | "attention" | "planned" | "published">("all");
  const [staggerDraft, setStaggerDraft] = useState<string>("");
  const [idleCloseDraft, setIdleCloseDraft] = useState<string>("");
  const editingSettingRef = useRef<"stagger" | "idleClose" | null>(null);

  const [loading, setLoading] = useState(false);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [accountLoadError, setAccountLoadError] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [importFailures, setImportFailures] = useState<Array<{ dir: string; error: string }>>([]);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Modals
  const [showOpsSettingsModal, setShowOpsSettingsModal] = useState(false);
  const [showPluginModal, setShowPluginModal] = useState(false);
  const [pluginDirDraft, setPluginDirDraft] = useState("");

  const [showImportModal, setShowImportModal] = useState(false);
  const [importDirsText, setImportDirsText] = useState("");
  const [importing, setImporting] = useState(false);

  const [accountModal, setAccountModal] = useState<AccountFormState | null>(null);
  const [savingAccount, setSavingAccount] = useState(false);

  const [planDirModal, setPlanDirModal] = useState(false);
  const [planDirInput, setPlanDirInput] = useState("");

  const [detailModal, setDetailModal] = useState<{ accountId: string; episode: MaitianEpisodeView } | null>(null);
  const [detailTab, setDetailTab] = useState<"review" | "publish" | "logs">("review");
  const [detailLoading, setDetailLoading] = useState(false);
  const [markDrafts, setMarkDrafts] = useState<Record<string, { state: string; url: string; expectedUpdatedAt: string }>>({});
  const [unlockUnknown, setUnlockUnknown] = useState<Record<string, boolean>>({});
  const [validationResult, setValidationResult] = useState<{ ok: boolean; errors: string[]; warnings: string[] } | null>(null);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const selectedAccountRef = useRef(selectedAccountId);
  const activeRef = useRef(active);
  const loadSequence = useRef(0);
  const loadInFlight = useRef<number | null>(null);
  const detailSequence = useRef(0);
  const detailRef = useRef(detailModal);
  activeRef.current = active;

  const selectAccount = (id: string | null) => {
    selectedAccountRef.current = id;
    loadSequence.current++;
    loadInFlight.current = null;
    analyticsSeqRef.current++;
    analyticsKeyRef.current = "";
    detailSequence.current++;
    detailRef.current = null;
    setDetailModal(null);
    setDetailTab("review");
    setMarkDrafts({});
    setUnlockUnknown({});
    setValidationResult(null);
    setDetailLoading(false);
    setAccountView(null);
    setAnalytics(null);
    setAnalyticsLoading(false);
    setAccountLoadError(null);
    setEpisodeFilter("all");
    setAccountSectionTab("matrix");
    setMatrixCohort("all");
    setHeroIndex(0);
    setSelectedAccountId(id);
  };

  const closeDetail = () => {
    detailSequence.current++;
    detailRef.current = null;
    setDetailModal(null);
    setMarkDrafts({});
    setUnlockUnknown({});
    setValidationResult(null);
    setDetailLoading(false);
  };

  useEffect(() => {
    if (active) return;
    loadSequence.current++;
    loadInFlight.current = null;
    detailSequence.current++;
    detailRef.current = null;
    setDetailModal(null);
    setMarkDrafts({});
    setDetailLoading(false);
  }, [active]);

  const loadAll = useCallback(async () => {
    if (!activeRef.current || selectedAccountRef.current !== selectedAccountId) return;
    const sequence = ++loadSequence.current;
    loadInFlight.current = sequence;
    const current = () => activeRef.current && sequence === loadSequence.current && selectedAccountRef.current === selectedAccountId;
    try {
      const m = await fetchMaitianMatrix();
      if (!current()) return;
      setMatrix(m);
      if (editingSettingRef.current !== "stagger") setStaggerDraft(String(m.settings.staggerMinutes ?? 30));
      if (editingSettingRef.current !== "idleClose") setIdleCloseDraft(String(m.settings.idleCloseBrowserMinutes ?? 15));
      if (selectedAccountId) {
        const av = await fetchMaitianAccountOverview(selectedAccountId);
        if (!current()) return;
        setAccountView(av);
        setAccountLoadError(null);
        const detail = detailRef.current;
        const detailVersion = detailSequence.current;
        if (detail && detail.accountId === selectedAccountId) {
          const episode = await fetchMaitianEpisodeDetail(detail.accountId, detail.episode.id);
          if (!current() || detailVersion !== detailSequence.current || detailRef.current !== detail) return;
          const updated = { accountId: detail.accountId, episode };
          detailRef.current = updated;
          setDetailModal(updated);
        }
      }
    } catch (error) {
      if (!current()) return;
      if (error instanceof MaitianAccountNotFoundError) {
        selectAccount(null);
        setErrMsg(error.message);
      } else if (selectedAccountId) {
        setAccountLoadError(error instanceof Error ? error.message : String(error));
      } else {
        setErrMsg(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (loadInFlight.current === sequence) loadInFlight.current = null;
    }
  }, [selectedAccountId]);

  useEffect(() => {
    if (!active) return;
    setLoading(true);
    void loadAll().finally(() => {
      if (selectedAccountRef.current === selectedAccountId && activeRef.current) setLoading(false);
    });
  }, [active, loadAll]);

  const hasRunningJob = Boolean(
    (matrix?.kpi.activeJobCount ?? 0) > 0 || (accountView?.activeJob && !accountView.activeJob.done),
  );

  useEffect(() => {
    if (!active) return;
    const ms = hasRunningJob ? 1800 : 5000;
    const tick = () => {
      if (document.hidden) return;
      if (loadInFlight.current === null) void loadAll();
    };
    const timer = window.setInterval(tick, ms);
    const onVisibility = () => {
      if (!document.hidden && loadInFlight.current === null) void loadAll();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [active, hasRunningJob, loadAll]);

  // Decoupled on-demand analytics fetch: triggers ONLY on account change, metricsDay/fans update, or job completion
  const analyticsVersionKey = selectedAccountId && accountView && accountView.account.id === selectedAccountId
    ? [
        selectedAccountId,
        accountView.metricsDay ?? "",
        accountView.episodes.length,
        accountView.fans.total,
        accountView.recentJobs.filter((j) => j.done).length,
        accountView.auditWarningCount ?? 0,
        accountView.ackedAuditCount ?? 0,
      ].join("|")
    : "";

  useEffect(() => {
    if (!active || !selectedAccountId || !analyticsVersionKey) return;
    if (analyticsVersionKey === analyticsKeyRef.current) return;
    analyticsKeyRef.current = analyticsVersionKey;
    const seq = ++analyticsSeqRef.current;
    setAnalyticsLoading(true);
    void fetchMaitianAccountAnalytics(selectedAccountId, 30)
      .then((payload) => {
        if (!activeRef.current || selectedAccountRef.current !== selectedAccountId || seq !== analyticsSeqRef.current) return;
        setAnalytics(payload);
      })
      .catch(() => {
        // Reset key so next refresh can retry if transient
        if (seq === analyticsSeqRef.current) analyticsKeyRef.current = "";
      })
      .finally(() => {
        if (seq === analyticsSeqRef.current) setAnalyticsLoading(false);
      });
  }, [active, selectedAccountId, analyticsVersionKey]);

  const openEpisodeModal = async (accountId: string, epId: string, initialTab: "review" | "publish" | "logs" = "review") => {
    const sequence = ++detailSequence.current;
    setDetailTab(initialTab);
    setDetailLoading(true);
    setErrMsg(null);
    try {
      const ep = await fetchMaitianEpisodeDetail(accountId, epId);
      if (!activeRef.current || selectedAccountRef.current !== accountId || sequence !== detailSequence.current) return;
      const detail = { accountId, episode: ep };
      detailRef.current = detail;
      setDetailModal(detail);
      setMarkDrafts({});
      setUnlockUnknown({});
      setValidationResult(null);
    } catch (error) {
      if (!activeRef.current || selectedAccountRef.current !== accountId || sequence !== detailSequence.current) return;
      setErrMsg(error instanceof Error ? error.message : String(error));
    } finally {
      if (sequence === detailSequence.current) setDetailLoading(false);
    }
  };


  const chromiumProfiles = profiles.filter((p) => p.engine !== "firefox");

  const openNewAccountModal = () => {
    setAccountModal({
      ...BLANK_ACCOUNT_FORM,
      profileId: chromiumProfiles[0]?.id ?? "",
    });
  };

  const openEditAccountModal = (acct: MaitianAccountConfigView) => {
    const base: AccountFormFields = {
      name: acct.name,
      profileId: acct.profileId,
      rootPath: acct.rootPath,
      platforms: [...acct.platforms],
      autoPlatforms: [...acct.autoPlatforms],
      manualPlatforms: [...acct.manualPlatforms],
      keepAlivePlatforms: [...acct.keepAlivePlatforms],
      keepAliveMinutes: acct.keepAliveMinutes,
      sampleHours: acct.sampleHours,
      autoCollect: acct.autoCollect,
      autoCloseBrowser: acct.autoCloseBrowser,
      feishuWebhook: acct.feishuWebhook,
      xHandle: acct.xHandle || "",
      enabled: acct.enabled,
    };
    setAccountModal({
      id: acct.id,
      expectedUpdatedAt: acct.updatedAt,
      original: {
        ...base,
        platforms: [...base.platforms],
        autoPlatforms: [...base.autoPlatforms],
        manualPlatforms: [...base.manualPlatforms],
        keepAlivePlatforms: [...base.keepAlivePlatforms],
      },
      ...base,
    });
  };

  const submitAccountModal = async () => {
    if (!accountModal) return;
    setSavingAccount(true);
    setErrMsg(null);
    try {
      const normalized: AccountFormFields = {
        name: accountModal.name.trim(),
        profileId: accountModal.profileId,
        rootPath: accountModal.rootPath.trim(),
        platforms: accountModal.platforms,
        autoPlatforms: accountModal.autoPlatforms,
        manualPlatforms: accountModal.manualPlatforms,
        keepAlivePlatforms: accountModal.keepAlivePlatforms,
        keepAliveMinutes: accountModal.keepAliveMinutes,
        sampleHours: accountModal.sampleHours,
        autoCollect: accountModal.autoCollect,
        autoCloseBrowser: accountModal.autoCloseBrowser,
        feishuWebhook: accountModal.feishuWebhook.trim(),
        xHandle: accountModal.xHandle.trim().replace(/^@+/, ""),
        enabled: accountModal.enabled,
      };
      if (accountModal.id) {
        const patch: Record<string, unknown> = {};
        const orig = accountModal.original;
        for (const key of Object.keys(normalized) as Array<keyof AccountFormFields>) {
          if (!orig || JSON.stringify(normalized[key]) !== JSON.stringify(orig[key])) {
            patch[key] = normalized[key];
          }
        }
        if (accountModal.expectedUpdatedAt) patch.expectedUpdatedAt = accountModal.expectedUpdatedAt;
        await updateMaitianAccount(accountModal.id, patch);
        setBannerMsg(`已保存账号「${accountModal.name}」配置`);
      } else {
        const created = await createMaitianAccount({ ...normalized });
        setBannerMsg(`已创建运营账号「${created.account.name}」，新增 ${created.scan.added.length} 期，更新 ${created.scan.updated.length} 期${created.scan.warnings.length ? `；扫描告警：${created.scan.warnings.join("；")}` : ""}`);
      }
      setAccountModal(null);
      await loadAll();
    } catch (error) {
      setErrMsg(error instanceof Error ? error.message : String(error));
    } finally {
      setSavingAccount(false);
    }
  };

  const removeCurrentAccount = async (acct: MaitianAccountConfigView) => {
    const ok = await confirm({
      title: t("Remove operations account"),
      message: t('Remove account "{name}" from Ops Center? This only removes Maitian ops records and will not delete the bound AliasMode browser profile.', { name: acct.name }),
      confirmLabel: t("Remove"),
      danger: true,
    });
    if (!ok) {
      return;
    }
    try {
      await deleteMaitianAccount(acct.id);
      if (selectedAccountId === acct.id) {
        selectAccount(null);
      }
      setAccountModal(null);
      setBannerMsg(`已移除运营账号「${acct.name}」`);
      await loadAll();
    } catch (error) {
      setErrMsg(error instanceof Error ? error.message : String(error));
    }
  };

  const toggleProfileBrowser = async (profileId: string, running: boolean, e?: React.MouseEvent) => {
    e?.stopPropagation();
    setBusyAction(`browser:${profileId}`);
    setErrMsg(null);
    try {
      const r = running ? await closeProfile(profileId) : await openProfile(profileId);
      if (r?.ok === false) throw new Error(r.error || "环境操作失败");
      await Promise.all([loadAll(), Promise.resolve(onProfilesChanged())]);
    } catch (error) {
      setErrMsg(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyAction(null);
    }
  };

  const saveSettings = async (patch: Parameters<typeof saveMaitianSettings>[0]) => {
    setSavingSettings(true);
    setErrMsg(null);
    try {
      const saved = await saveMaitianSettings(patch);
      if (patch.pluginDir !== undefined) {
        setShowPluginModal(false);
        setBannerMsg(saved.adapter.found ? `插件适配器就绪：v${saved.adapter.version}` : `已保存路径；未检测到有效插件：${saved.adapter.error}`);
      } else {
        setBannerMsg("设置已保存");
      }
      await loadAll();
    } catch (error) {
      setErrMsg(`设置保存失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setSavingSettings(false);
    }
  };

  const runMatrixBatch = async (type: "scan" | "keepalive" | "doctor" | "followers" | "metrics" | "close-idle-browsers", label: string) => {
    setBusyAction(`matrix:${type}`);
    setErrMsg(null);
    try {
      if (type === "scan") {
        const res = await triggerMaitianMatrixAction(type);
        const totalAdded = res.scanned.reduce((n, s) => n + s.added.length, 0);
        const totalUpdated = res.scanned.reduce((n, s) => n + s.updated.length, 0);
        const warnings = res.scanned.flatMap((s) => s.warnings.map((warning) => `${s.name}：${warning}`));
        setBannerMsg(`全矩阵扫描完成，新增 ${totalAdded} 期，更新 ${totalUpdated} 期${warnings.length ? `；扫描告警：${warnings.join("；")}` : ""}`);
      } else {
        const res = await triggerMaitianMatrixAction(type);
        const cnt = res.started.length;
        const busy = res.skippedBusy.length ? `（跳过忙碌账号：${res.skippedBusy.join("、")}）` : "";
        setBannerMsg(`已并发启动 ${cnt} 个账号的「${label}」任务${busy}`);
      }
      await loadAll();
    } catch (error) {
      setErrMsg(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyAction(null);
    }
  };

  const runAccountOp = async (accountId: string, payload: Record<string, unknown>, successHint?: string) => {
    const selectionAtStart = selectedAccountRef.current;
    const detailAtStart = detailRef.current;
    const detailSequenceAtStart = detailSequence.current;
    const key = `${accountId}:${String(payload.type)}:${String(payload.episodeId ?? "")}`;
    setBusyAction(key);
    setErrMsg(null);
    try {
      const res = payload.type === "plan" && !payload.dir
        ? await triggerMaitianAccountAction(accountId, { type: "plan" })
        : await triggerMaitianAccountAction(accountId, payload);
      if (!activeRef.current || selectedAccountRef.current !== selectionAtStart) return;
      if (payload.type === "plan") {
        if (payload.dir) {
          setBannerMsg("工程目录已登记");
        } else {
          setBannerMsg(`扫描完成，新增 ${res.added.length} 期，更新 ${res.updated.length} 期${res.warnings.length ? `；扫描告警：${res.warnings.join("；")}` : ""}`);
        }
      } else if (payload.type === "validate") {
        const v = res.validation as { ok: boolean; errors: string[]; warnings: string[] } | undefined;
        if (v) setValidationResult(v);
        setBannerMsg(v?.ok ? "V3 合规体检通过 ✅" : `V3 合规体检发现 ${v?.errors.length ?? 0} 项拦截问题`);
        return;
      } else if (payload.type === "mark") {
        const detail = detailRef.current;
        if (detailSequence.current !== detailSequenceAtStart || !detail || !detailAtStart || detail.accountId !== detailAtStart.accountId || detail.episode.id !== detailAtStart.episode.id) return;
        setBannerMsg(successHint || "状态已更新");
        setMarkDrafts((drafts) => {
          const platform = String(payload.platform);
          const draft = drafts[platform];
          if (!draft || draft.expectedUpdatedAt !== payload.expectedUpdatedAt || draft.state !== payload.state || draft.url !== payload.url) return drafts;
          const next = { ...drafts };
          delete next[platform];
          return next;
        });
        setUnlockUnknown((prev) => {
          const next = { ...prev };
          delete next[String(payload.platform)];
          return next;
        });
      } else if (payload.type === "ack-audit") {
        const count = Number(res.acknowledgedCount ?? 0);
        const targetLabel = successHint || "审核/流量提醒";
        setBannerMsg(count > 0 ? `已将 ${count} 项${targetLabel}标记为已知悉（作品详情中可随时恢复）` : "当前没有待处理的审核提醒");
      } else if (payload.type === "unack-audit") {
        setBannerMsg(successHint || "已恢复该项审核/流量提醒");
      } else {
        setBannerMsg(successHint || `已启动任务：${res.job?.label ?? payload.type}`);
      }
      await loadAll();
      return true;
    } catch (error) {
      if (activeRef.current && selectedAccountRef.current === selectionAtStart) {
        setErrMsg(`账号 ${accountId} 操作失败：${error instanceof Error ? error.message : String(error)}`);
        if (error instanceof MaitianActionError && error.status === 409) await loadAll();
      }
      return false;
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportLegacy = async () => {
    const dirs = importDirsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    setImporting(true);
    setImportFailures([]);
    setErrMsg(null);
    try {
      const result = await importMaitianLegacy(dirs.length ? { dirs } : {});
      const summary = result.imported
        .map((it) => `${it.accountName}（${it.episodes} 期 / ${it.followers} 条粉丝记录）`)
        .join("；");
      setBannerMsg(`导入结果：成功 ${result.imported.length} 套，失败 ${result.failures.length} 套${summary ? `：${summary}` : ""}`);
      setImportFailures(result.failures);
      if (result.failures.length === 0) setShowImportModal(false);
      await loadAll();
    } catch (error) {
      setErrMsg(error instanceof Error ? error.message : String(error));
    } finally {
      setImporting(false);
    }
  };

  const jumpToTodo = (item: MatrixTodoItem) => {
    if (item.kind === "xhs_permission") {
      void runAccountOp(item.accountId, { type: "open-xhs-data" }, `正在打开「${item.accountName}」小红书数据看板供申请权限`);
      return;
    }
    if (item.kind === "login_expired" && item.platform) {
      void runAccountOp(item.accountId, { type: "open-login", platforms: [item.platform] }, `正在打开「${item.accountName}」后台供扫码登录`);
      return;
    }
    selectAccount(item.accountId);
    if (item.episodeId) {
      void openEpisodeModal(item.accountId, item.episodeId, "publish");
    }
  };

  const dismissAuditTodo = (item: MatrixTodoItem) => {
    if (item.kind !== "audit_rejected" && item.kind !== "audit_limited") return;
    if (!item.auditFingerprint) return;
    const auditStatus = item.kind === "audit_rejected" ? "rejected" : "limited";
    const kindLabel = auditStatus === "rejected" ? "审核未通过" : "流量减少提醒";
    void runAccountOp(
      item.accountId,
      { type: "ack-audit", scope: "account", auditStatus, expectedFingerprint: item.auditFingerprint },
      `「${item.accountName}」${kindLabel}`,
    );
  };

  const renderTaskAuditBox = (accountId: string, episodeId: string, t: MaitianEpisodeTaskView) => {
    if (t.auditStatus !== "rejected" && t.auditStatus !== "limited") return null;
    const acked = Boolean(t.auditAcked);
    const shortTitle = t.auditStatus === "rejected" ? "审核未通过 / 下架" : "流量减少 / 需优化";
    return (
      <div className={`ops-audit-box ${acked ? "acked" : t.auditStatus}`}>
        <div className="ops-audit-box-head">
          <strong style={{ minWidth: 0 }}>
            {acked
              ? `✓ 已知悉 · ${shortTitle}`
              : t.auditStatus === "rejected"
                ? `⛔ ${shortTitle}`
                : `⚠️ ${shortTitle}`}
          </strong>
          {acked ? (
            <button
              type="button"
              className="btn xs ghost"
              style={{ flexShrink: 0 }}
              disabled={busyAction !== null}
              onClick={() => void runAccountOp(
                accountId,
                { type: "unack-audit", episodeId, platform: t.platform, expectedAckedAt: t.auditAckedAt ?? "" },
                `已恢复「${t.name}」的审核提醒`,
              )}
            >
              恢复提醒
            </button>
          ) : (
            <button
              type="button"
              className="btn xs"
              style={{ flexShrink: 0 }}
              disabled={busyAction !== null || !t.auditFingerprint}
              onClick={() => void runAccountOp(
                accountId,
                { type: "ack-audit", scope: "task", episodeId, platform: t.platform, expectedFingerprint: t.auditFingerprint },
                `「${t.name}」审核提醒`,
              )}
            >
              已知悉
            </button>
          )}
        </div>
        {t.auditReason && <div style={{ marginTop: 4 }}>{t.auditReason}</div>}
      </div>
    );
  };

  const renderHealthLamp = (h: MaitianPlatformHealthView, accountId: string, compact = false) => {
    const statusLabel =
      h.status === "ok"
        ? h.keptHours != null && h.keptHours > 0
          ? compact ? `在线 ${h.keptHours}h` : `在线 · 保活 ${h.keptHours}h`
          : "在线"
        : h.status === "expired"
          ? "已掉线"
          : h.status === "error"
            ? compact ? "检查失败" : `检查失败：${h.lastError}`
          : "待体检";
    return (
      <span
        key={h.platform}
        className={`ops-lamp ${h.status}`}
        title={h.lastError || (h.checkedAt ? `上次检查：${new Date(h.checkedAt).toLocaleString()}` : "尚未检测")}
      >
        {!compact && <PlatformLogo platform={h.platform} size={15} />}
        <span className="ops-lamp-dot" />
        <span>{compact ? statusLabel : `${h.name}：${statusLabel}`}</span>
        {h.status === "expired" && (
          <button
            type="button"
            className="btn xs danger"
            style={{ padding: "1px 6px", height: 20 }}
            onClick={(e) => {
              e.stopPropagation();
              void runAccountOp(accountId, { type: "open-login", platforms: [h.platform] }, `正在打开${h.name}创作者后台供扫码登录`);
            }}
          >
            去扫码
          </button>
        )}
      </span>
    );
  };

  // Matrix 14d aggregated follower sparkline
  const matrixFanSpark14d = useMemo(() => {
    const accounts = matrix?.accounts ?? [];
    const daySet = new Set<string>();
    for (const a of accounts) {
      for (const pt of a.fans.spark14d ?? []) daySet.add(pt.day);
    }
    const days = [...daySet].sort().slice(-14);
    return days.map((day) => {
      let sum = 0;
      for (const a of accounts) {
        const list = a.fans.spark14d ?? [];
        if (!list.length || day < list[0]!.day) continue;
        let latest = list[0]!.total;
        for (const pt of list) {
          if (pt.day <= day) latest = pt.total;
          else break;
        }
        sum += latest;
      }
      return sum;
    });
  }, [matrix?.accounts]);

  // Layer 2 Hero candidates (published or having views first, fallback to latest episodes)
  const heroCandidates = useMemo(() => {
    const eps = accountView?.episodes ?? [];
    const pub = eps.filter((ep) => ep.tasks.some((t) => t.state === "published") || ep.views > 0);
    return (pub.length > 0 ? pub : eps).slice(0, 5);
  }, [accountView?.episodes]);

  const rankById = useMemo(() => {
    const map = new Map<string, NonNullable<AccountAnalyticsPayload["episodeRank"]>[number]>();
    for (const r of analytics?.episodeRank ?? []) map.set(r.id, r);
    return map;
  }, [analytics?.episodeRank]);

  const funnelByPlatform = useMemo(() => {
    const map = new Map<string, NonNullable<AccountAnalyticsPayload["funnel"]>[number]>();
    for (const f of analytics?.funnel ?? []) map.set(f.platform, f);
    return map;
  }, [analytics?.funnel]);

  // Calendar days helper for Layer 2 calendar view
  const calendarDays = useMemo(() => {
    const todayMs = Date.now() + 8 * 3_600_000;
    const todayStr = new Date(todayMs).toISOString().slice(0, 10);
    const out: Array<{ day: string; isToday: boolean; items: MaitianEpisodeView[] }> = [];
    const byDay = new Map<string, MaitianEpisodeView[]>();
    for (const ep of accountView?.episodes ?? []) {
      const d = bjDateKey(ep.schedule || ep.createdAt);
      if (!d) continue;
      const arr = byDay.get(d) ?? [];
      arr.push(ep);
      byDay.set(d, arr);
    }
    // Show past 20 days + today + next 7 days (28 days = 4 clean rows of 7)
    for (let offset = -20; offset <= 7; offset++) {
      const d = new Date(todayMs + offset * 86_400_000).toISOString().slice(0, 10);
      out.push({ day: d, isToday: d === todayStr, items: byDay.get(d) ?? [] });
    }
    return out;
  }, [accountView?.episodes]);

  const episodeFilterCounts = useMemo(() => {
    const all = accountView?.episodes ?? [];
    let attention = 0;
    let planned = 0;
    let published = 0;
    for (const ep of all) {
      if (episodeNeedsAttention(ep)) attention++;
      if (ep.tasks.some((t) => t.state === "published")) published++;
      if (ep.tasks.every((t) => t.state === "planned" || t.state === "skipped")) planned++;
    }
    return { all: all.length, attention, planned, published };
  }, [accountView?.episodes]);

  const filteredEpisodes = useMemo(() => {
    const all = accountView?.episodes ?? [];
    if (episodeFilter === "attention") return all.filter(episodeNeedsAttention);
    if (episodeFilter === "planned") return all.filter((ep) => ep.tasks.every((t) => t.state === "planned" || t.state === "skipped"));
    if (episodeFilter === "published") return all.filter((ep) => ep.tasks.some((t) => t.state === "published"));
    return all;
  }, [accountView?.episodes, episodeFilter]);

  if (!active) return null;

  return (
    <div className="ops-wrap">
      {errMsg && (
        <div className="error" role="alert">
          <span>{errMsg}</span>
          <button type="button" className="dismiss" onClick={() => setErrMsg(null)}>✕</button>
        </div>
      )}
      {accountLoadError && (
        <div className="error" role="alert">{t("Failed to refresh account dashboard: {error}. Retrying automatically.", { error: accountLoadError })}</div>
      )}
      {bannerMsg && (
        <div className="notice" role="status" onClick={() => setBannerMsg(null)}>
          {bannerMsg}
        </div>
      )}

      {/* ====================================================================
          LAYER 1: 总账号运营矩阵看板（麦田融合版）
          ==================================================================== */}
      {!selectedAccountId && (
        <>
          {matrix && !matrix.adapter.found && (
            <div className="ops-banner warn">
              <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap", fontSize: 13 }}>
                <span>
                  <strong>{t("External publishing adapter not ready:")}</strong>{" "}
                  {matrix.adapter.error || t("Specify the maitian-plugin directory containing manifest.json")}
                </span>
                <button
                  type="button"
                  className="btn xs primary"
                  onClick={() => {
                    setPluginDirDraft(matrix.settings.pluginDir || matrix.adapter.dir || "");
                    setShowPluginModal(true);
                  }}
                >
                  {t("Configure plugin path")}
                </button>
              </div>
            </div>
          )}

          {/* Top Action & Status Toolbar */}
          <div className="ops-toolbar">
            <div className="ops-toolbar-group">
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => void runMatrixBatch("scan", t("Scan new projects"))}
              >
                {t("Scan all")}
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => void runMatrixBatch("metrics", t("Collect platform traffic"))}
              >
                {t("Collect traffic")}
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => void runMatrixBatch("followers", t("Collect followers"))}
              >
                {t("Collect followers")}
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => void runMatrixBatch("keepalive", t("Matrix keep-alive"))}
              >
                {t("Keep-alive now")}
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null}
                onClick={() => void runMatrixBatch("doctor", t("Login health check"))}
              >
                {t("Login check")}
              </button>
              <button
                type="button"
                className="btn"
                disabled={busyAction !== null || (matrix?.kpi.idleBrowserCount ?? 0) === 0}
                title={t("Clean redundant tabs, save cookies, and close idle browser windows with no active tasks")}
                onClick={() => void runMatrixBatch("close-idle-browsers", t("Close idle browsers"))}
              >
                {t("Close idle windows")}{(matrix?.kpi.idleBrowserCount ?? 0) > 0 ? ` (${matrix?.kpi.idleBrowserCount})` : ""}
              </button>
              <button type="button" className="btn ghost" disabled={loading} onClick={() => void loadAll()}>
                {t("Refresh")}
              </button>
            </div>
            <div className="ops-toolbar-group">
              <button
                type="button"
                className="btn"
                onClick={() => setShowOpsSettingsModal(true)}
                title={t("Manage background keep-alive schedules, quiet hours, idle closing, and account staggering")}
              >
                {t("Ops settings")}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setImportDirsText((matrix?.legacyCandidates ?? []).join("\n"));
                  setShowImportModal(true);
                }}
              >
                {t("Import legacy")}
              </button>
              <button type="button" className="btn primary" onClick={openNewAccountModal}>
                {t("+ Add account")}
              </button>
            </div>
          </div>

          {/* Today Action Strip */}
          {matrix && (
            <div className={`mt-todo-strip${matrix.todoItems.length === 0 ? " clean" : ""}`}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <strong style={{ fontSize: 12.5 }}>
                  {matrix.todoItems.length > 0 ? `今日待办 (${matrix.todoItems.length})` : "今日状态良好"}
                </strong>
                {matrix.todoItems.length === 0 ? (
                  <span className="muted" style={{ fontSize: 12 }}>
                    全矩阵无审核拦截、掉线账号或滞留待发项 · {matrix.kpi.enabledAccountCount}/{matrix.kpi.accountCount} 套账号运行中
                    {matrix.settings.nightPublishGuard !== false ? " · 凌晨禁发保护已开启" : ""}
                  </span>
                ) : (
                  <div className="mt-todo-pills">
                    {matrix.todoItems.map((item, idx) => {
                      const key = `${item.kind}-${item.accountId}-${item.episodeId ?? item.platform ?? idx}`;
                      if (item.kind === "audit_rejected" || item.kind === "audit_limited") {
                        return (
                          <span key={key} className={`mt-todo-group ${item.severity}`}>
                            <button
                              type="button"
                              className="mt-todo-group-main"
                              onClick={() => jumpToTodo(item)}
                            >
                              {item.label} →
                            </button>
                            <button
                              type="button"
                              className="mt-todo-group-dismiss"
                              disabled={busyAction !== null}
                              title="标记这组历史提醒为已知悉，从今日待办收走（作品详情里可随时恢复）"
                              aria-label={`忽略 ${item.label}`}
                              onClick={() => dismissAuditTodo(item)}
                            >
                              忽略
                            </button>
                          </span>
                        );
                      }
                      return (
                        <button
                          key={key}
                          type="button"
                          className={`mt-todo-btn ${item.severity}`}
                          onClick={() => jumpToTodo(item)}
                        >
                          {item.label} →
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
              {matrix.adapter.found && (
                <span className="muted" style={{ fontSize: 11.5 }}>
                  适配器 v{matrix.adapter.version} · {matrix.settings.schedulerEnabled ? "后台调度运行中" : "后台调度已暂停"}
                </span>
              )}
            </div>
          )}

          {/* 5-Card Core KPI Strip with Sparklines */}
          {matrix && (
            <div className="mt-kpi-5">
              <div className="ops-kpi-card">
                <div className="ops-kpi-label">
                  <span>矩阵总粉丝</span>
                  <span className="chip">{matrix.kpi.enabledAccountCount} 套启用</span>
                </div>
                <div className="mt-kpi-row-main">
                  <div className="ops-kpi-value">{fmtNum(matrix.kpi.totalFans)}</div>
                  <SparklineSvg
                    values={matrixFanSpark14d}
                    color="var(--accent)"
                    softColor="var(--accent-soft)"
                    width={76}
                    height={26}
                    label="全矩阵近14日总粉丝曲线"
                  />
                </div>
                <div className="ops-kpi-sub">
                  <span>
                    今日{" "}
                    <b className={matrix.kpi.todayFans === null ? "muted" : matrix.kpi.todayFans >= 0 ? "ops-delta up" : "ops-delta down"}>
                      {fmtSigned(matrix.kpi.todayFans)}
                    </b>
                  </span>
                  <span>在途任务 {matrix.kpi.activeJobCount}</span>
                </div>
              </div>

              <div className="ops-kpi-card">
                <div className="ops-kpi-label"><span>近 7 日净涨粉</span></div>
                <div
                  className="ops-kpi-value"
                  style={{
                    color: matrix.kpi.weekFans === null
                      ? "var(--muted)"
                      : matrix.kpi.weekFans >= 0
                        ? "var(--success-ink)"
                        : "var(--danger-ink)",
                  }}
                >
                  {fmtSigned(matrix.kpi.weekFans)}
                </div>
                <div className="ops-kpi-sub">
                  <span title={matrix.kpi.weekFansCoverageNote || "完整 7 天口径"}>
                    {matrix.kpi.weekFansCoverageNote || "跨三平台完整 7 天口径"}
                  </span>
                </div>
              </div>

              <div className="ops-kpi-card">
                <div className="ops-kpi-label"><span>近 7 日新增播放</span></div>
                <div className="mt-kpi-row-main">
                  <div className="ops-kpi-value">{fmtCompact(matrix.kpi.views7d)}</div>
                  <MiniBarsSvg
                    values={matrix.matrixDaily.slice(-7).map((d) => d.views)}
                    color="var(--pf-channels)"
                    width={72}
                    height={24}
                    label="近7日每日新增播放"
                  />
                </div>
                <div className="ops-kpi-sub">
                  <span>累计总播放 {fmtCompact(matrix.kpi.totalViews)}</span>
                </div>
              </div>

              <div className="ops-kpi-card">
                <div className="ops-kpi-label"><span>近 7 日总互动</span></div>
                <div className="ops-kpi-value">{fmtCompact(matrix.kpi.interactions7d)}</div>
                <div className="ops-kpi-sub">
                  <span>累计互动 {fmtCompact(matrix.kpi.totalInteractions)}（赞评藏转）</span>
                </div>
              </div>

              <div className="ops-kpi-card">
                <div className="ops-kpi-label">
                  <span>综合互动率</span>
                  <span className={`ops-state-pill ${matrix.kpi.warningCount > 0 ? "failed" : "published"}`}>
                    {matrix.kpi.warningCount > 0 ? `${matrix.kpi.warningCount} 预警` : "全部健康"}
                  </span>
                </div>
                <div className="ops-kpi-value">
                  {matrix.kpi.interactionRate != null ? `${matrix.kpi.interactionRate}%` : "—"}
                </div>
                <div className="ops-kpi-sub">
                  <span>互动 ÷ 播放 · 活跃浏览器 {matrix.kpi.runningBrowserCount ?? 0}</span>
                </div>
              </div>
            </div>
          )}

          {/* Dual Matrix Visualization Row */}
          {matrix && matrix.accounts.length > 0 && (
            <div className="mt-matrix-viz-grid">
              <MatrixDailyComboChart
                rows={matrix.matrixDaily}
                accounts={matrix.accounts.map((a) => ({ id: a.account.id, name: a.account.name }))}
              />

              <div className="ops-panel">
                <div className="ops-panel-head">
                  <div>
                    <h3>三平台流量与粉丝分布</h3>
                    <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                      跨账号汇总 · 官方品牌色一眼识别主力阵地
                    </div>
                  </div>
                </div>
                <div className="mt-pf-share-list">
                  {(() => {
                    const pfs = PLATFORM_ORDER.filter(
                      (p) => matrix.platformTotals[p] !== undefined || ["channels", "xhs", "douyin"].includes(p),
                    );
                    const totalViewsAll = Math.max(
                      1,
                      pfs.reduce((s, p) => s + (matrix.platformTotals[p]?.views ?? 0), 0),
                    );
                    const totalFansAll = Math.max(
                      1,
                      pfs.reduce((s, p) => s + (matrix.platformTotals[p]?.fans ?? 0), 0),
                    );
                    return pfs.map((pf) => {
                      const rec = matrix.platformTotals[pf] ?? { views: 0, interactions: 0, fans: 0 };
                      const viewPct = Math.round((rec.views / totalViewsAll) * 100);
                      const fanPct = Math.round((rec.fans / totalFansAll) * 100);
                      return (
                        <div key={pf} className="mt-pf-share-item">
                          <div className="mt-pf-share-top">
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 700 }}>
                              <PlatformLogo platform={pf} size={22} />
                              <span>{PLATFORM_LABEL[pf] || pf}</span>
                            </span>
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                              <span>播放 <b>{fmtCompact(rec.views)}</b> ({viewPct}%)</span>
                              <span className="muted">粉丝 <b>{fmtCompact(rec.fans)}</b> ({fanPct}%)</span>
                            </span>
                          </div>
                          <div className="mt-share-track">
                            <div style={{ width: `${Math.max(rec.views > 0 ? 3 : 0, viewPct)}%`, background: pfColor(pf) }} />
                          </div>
                        </div>
                      );
                    });
                  })()}
                </div>
              </div>
            </div>
          )}

          {matrix && matrix.accounts.length === 0 ? (
            <div className="ops-panel" style={{ alignItems: "center", textAlign: "center", padding: "40px 24px" }}>
              <h3 style={{ margin: 0, fontSize: 17 }}>尚未添加任何运营账号</h3>
              <p className="muted" style={{ maxWidth: 520, margin: "6px 0 14px" }}>
                每个运营账号绑定一个独立的 AliasMode 浏览器环境与视频工程目录，隔离驱动全自动分发、定时登录保活与流量粉丝采集。
              </p>
              <div className="ops-toolbar-group" style={{ justifyContent: "center" }}>
                {matrix.legacyCandidates.length > 0 && (
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => {
                      setImportDirsText(matrix.legacyCandidates.join("\n"));
                      setShowImportModal(true);
                    }}
                  >
                    一键导入本地麦田实例（探测到 {matrix.legacyCandidates.length} 套）
                  </button>
                )}
                <button type="button" className="btn" onClick={openNewAccountModal}>
                  手动新增运营账号
                </button>
              </div>
            </div>
          ) : (
            <div className="ops-matrix-grid">
              {(matrix?.accounts ?? []).map((card: MaitianMatrixAccountCardView) => {
                const prof = card.profile;
                const profNo = prof ? (prof.customNo || (prof.serial != null ? String(prof.serial) : "")) : "";
                const pfTotalViews = Math.max(
                  1,
                  Object.values(card.traffic.platformViews).reduce((s, v) => s + Math.max(0, v), 0),
                );
                return (
                  <div
                    key={card.account.id}
                    className={`ops-account-card${card.account.enabled ? "" : " disabled"}`}
                    onClick={() => {
                      selectAccount(card.account.id);
                    }}
                  >
                    <div className="ops-card-head">
                      <div className="ops-card-title">
                        <h3>
                          <span>{card.account.name}</span>
                          {!card.account.enabled && <span className="chip">已暂停</span>}
                          {(card.auditWarningCount ?? 0) > 0 && (
                            <span className="ops-state-pill audit-rejected">{card.auditWarningCount} 限流/未通过</span>
                          )}
                          {card.failedTaskCount > 0 && (
                            <span className="ops-state-pill failed">{card.failedTaskCount} 异常</span>
                          )}
                        </h3>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          {prof ? (
                            <span className={`ops-profile-chip${prof.running ? " running" : ""}`}>
                              <span>{prof.running ? "● 运行中" : "○ 已关闭"}</span>
                              <span>{profNo ? `#${profNo} ` : ""}{prof.name}</span>
                            </span>
                          ) : (
                            <span className="ops-state-pill failed">环境不存在 ({card.account.profileId})</span>
                          )}
                          <span className="muted" style={{ fontSize: 11 }} title={card.account.rootPath}>
                            已发 {card.publishedCount ?? 0} / 共 {card.episodeCount} 期
                          </span>
                        </div>
                      </div>

                      <div className="ops-toolbar-group" onClick={(e) => e.stopPropagation()}>
                        {prof && (
                          <button
                            type="button"
                            className={`btn xs ${prof.running ? "danger" : ""}`}
                            disabled={busyAction === `browser:${prof.id}`}
                            onClick={(e) => void toggleProfileBrowser(prof.id, prof.running, e)}
                          >
                            {prof.running ? "关闭环境" : "打开环境"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn xs ghost"
                          onClick={() => openEditAccountModal(card.account)}
                        >
                          设置
                        </button>
                      </div>
                    </div>

                    <div className="ops-health-lamps">
                      {card.platformHealth.map((h) => renderHealthLamp(h, card.account.id))}
                    </div>

                    {card.xhsDataPermission === "unopened" && (
                      <div className="ops-state-pill audit-limited" style={{ justifyContent: "space-between", width: "100%", padding: "4px 10px" }}>
                        <span>小红书暂未开通数据权限（缺曝光/CTR）</span>
                        <button
                          type="button"
                          className="btn xs"
                          style={{ height: 20, padding: "0 7px" }}
                          onClick={(e) => {
                            e.stopPropagation();
                            void runAccountOp(card.account.id, { type: "open-xhs-data" }, "正在打开小红书数据看板供申请开通权限");
                          }}
                        >
                          去申请
                        </button>
                      </div>
                    )}

                    {card.warnings.map((warning, index) => <div key={index} className="ops-state-pill failed">{warning}</div>)}

                    {card.activeJob && !card.activeJob.done && (
                      <div className="ops-job-bar">
                        <strong>正在执行：{card.activeJob.label}</strong>
                        {card.activeJob.tail.length > 0 && (
                          <span>{card.activeJob.tail[card.activeJob.tail.length - 1]}</span>
                        )}
                      </div>
                    )}

                    <div className="ops-card-metrics">
                      <div className="ops-mini-stat">
                        <span>账号总粉丝</span>
                        <div className="mt-kpi-row-main">
                          <strong>{card.fans.hasData ? fmtNum(card.fans.total) : "—"}</strong>
                          <SparklineSvg
                            values={(card.fans.spark14d ?? []).map((x) => x.total)}
                            color="var(--accent)"
                            softColor="var(--accent-soft)"
                            width={62}
                            height={22}
                            label={`${card.account.name}近14日粉丝走势`}
                          />
                        </div>
                        <small>
                          今日 {card.fans.hasData ? fmtSigned(card.fans.today) : "—"} · 7日 {card.fans.hasData ? fmtSigned(card.fans.week) : "—"}
                        </small>
                      </div>

                      <div className="ops-mini-stat">
                        <span>近 7 日播放</span>
                        <div className="mt-kpi-row-main">
                          <strong>{fmtCompact(card.traffic.views7d)}</strong>
                          <MiniBarsSvg
                            values={card.traffic.views7dDaily.map((d) => d.views)}
                            color="var(--pf-channels)"
                            width={62}
                            height={22}
                            label={`${card.account.name}近7日每日新增播放`}
                          />
                        </div>
                        <small>
                          累计 {fmtCompact(card.traffic.totalViews)} · 互动率 {card.traffic.interactionRate != null ? `${card.traffic.interactionRate}%` : "—"}
                        </small>
                      </div>

                      <div className="ops-mini-stat">
                        <span>分平台粉丝</span>
                        <div style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5, color: "var(--ink-soft)" }}>
                          {card.account.platforms.map((p) => {
                            const pf = card.fans.platforms[p];
                            return (
                              <div key={p} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                                  <PlatformLogo platform={p} size={15} />
                                  {pf?.name || p}
                                </span>
                                <b>{pf?.total != null ? pf.total.toLocaleString() : "—"}</b>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>

                    {/* 3-Platform Traffic Proportion Bar */}
                    {card.traffic.totalViews > 0 && (
                      <div>
                        <div className="mt-ratio-bar" title="三平台播放占比">
                          {card.account.platforms.map((p) => {
                            const v = Math.max(0, card.traffic.platformViews[p] ?? 0);
                            if (v <= 0) return null;
                            const pct = (v / pfTotalViews) * 100;
                            return (
                              <div
                                key={p}
                                style={{ width: `${pct.toFixed(1)}%`, background: pfColor(p) }}
                                title={`${PLATFORM_LABEL[p] || p}：${fmtCompact(v)} (${Math.round(pct)}%)`}
                              />
                            );
                          })}
                        </div>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "var(--muted)", marginTop: 4 }}>
                          <span>平台播放分布</span>
                          <span>
                            {card.account.platforms
                              .map((p) => `${PLATFORM_LABEL[p] || p} ${Math.round(((card.traffic.platformViews[p] ?? 0) / pfTotalViews) * 100)}%`)
                              .join(" · ")}
                          </span>
                        </div>
                      </div>
                    )}

                    <div className="ops-latest-ep">
                      {card.latestEpisode ? (
                        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                          {card.latestEpisode.coverKey && (
                            <MaitianMediaImage
                              className="mt-ep-thumb"
                              src={maitianMediaUrl(card.account.id, {
                                episodeId: card.latestEpisode.id,
                                kind: "cover",
                                key: card.latestEpisode.coverKey,
                              })}
                              alt={card.latestEpisode.short}
                            />
                          )}
                          <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 5 }}>
                            <div className="ops-latest-ep-row">
                              <span style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                最新已发：{card.latestEpisode.episode != null ? `#${card.latestEpisode.episode} ` : ""}
                                {card.latestEpisode.short}
                              </span>
                              <span style={{ color: "var(--accent-ink)", fontWeight: 600, flexShrink: 0 }}>
                                进入融合看板 →
                              </span>
                            </div>
                            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                              <div className="ops-task-pills">
                                {card.latestEpisode.tasks.map((t) => {
                                  const pill = taskPillMeta(t);
                                  return (
                                    <span key={t.platform} className={`ops-state-pill ${pill.cls}`} title={t.auditReason || t.detail}>
                                      {t.name} · {pill.label}
                                    </span>
                                  );
                                })}
                              </div>
                              <span className="muted" style={{ fontSize: 11.5 }}>
                                播 <b>{fmtCompact(card.latestEpisode.views)}</b> · 互 {fmtCompact(card.latestEpisode.interactions)}
                              </span>
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div className="ops-latest-ep-row">
                          <span className="muted">尚无已发布作品（点击进入扫描或排期发布）</span>
                          <span style={{ color: "var(--accent-ink)", fontWeight: 600 }}>进入融合看板 →</span>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* ====================================================================
          LAYER 2: 单账号麦田看板
          ==================================================================== */}
      {selectedAccountId && (
        <>
          <div className="ops-subhead">
            <div className="ops-toolbar-group">
              <button
                type="button"
                className="btn"
                onClick={() => {
                  selectAccount(null);
                }}
              >
                ← 返回总矩阵
              </button>
              <select
                className="select"
                aria-label="切换运营账号"
                value={selectedAccountId}
                onChange={(e) => {
                  selectAccount(e.target.value);
                }}
              >
                {(matrix?.accounts ?? []).map((item) => (
                  <option key={item.account.id} value={item.account.id}>
                    {item.account.name}（{item.episodeCount} 期）
                  </option>
                ))}
              </select>
              {accountView?.profile && (
                <span className={`ops-profile-chip${accountView.profile.running ? " running" : ""}`}>
                  {accountView.profile.running ? "● 环境运行中" : "○ 环境已关闭"} · {accountView.profile.name}
                </span>
              )}
              {accountView?.profile && (
                <button
                  type="button"
                  className={`btn xs ${accountView.profile.running ? "danger" : "primary"}`}
                  disabled={busyAction === `browser:${accountView.profile.id}`}
                  onClick={() => void toggleProfileBrowser(accountView.profile!.id, accountView.profile!.running)}
                >
                  {accountView.profile.running ? "关闭环境浏览器" : "唤起环境浏览器"}
                </button>
              )}
            </div>

            {accountView && (
              <div className="ops-toolbar-group">
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "plan" })}
                >
                  扫描新工程
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "doctor" })}
                >
                  体检登录
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "keepalive" })}
                >
                  立即保活
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "followers" })}
                >
                  采粉丝
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "metrics" })}
                >
                  采集支持平台流量
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void runAccountOp(accountView.account.id, { type: "open-login" }, "已唤起环境并打开三平台后台标签页")}
                >
                  打开后台扫码
                </button>
                {accountView.profile?.running && (
                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null}
                    title="清理已发布完成残留页、重复页与多余空白页，保留正在编辑的发布页"
                    onClick={() => void runAccountOp(accountView.account.id, { type: "cleanup-tabs" }, "已清理多余与已发布残留标签页")}
                  >
                    清理多余标签
                  </button>
                )}
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => openEditAccountModal(accountView.account)}
                >
                  单账号配置
                </button>
              </div>
            )}
          </div>

          {!accountView ? (
            <div className="ops-panel"><p className="muted">{accountLoadError ? "账号看板加载失败，正在等待下次刷新。" : "正在加载单账号麦田看板…"}</p></div>
          ) : (
            <>
              {accountView.xhsDataPermission === "unopened" && (
                <div className="ops-banner warn">
                  <div style={{ fontSize: 13 }}>
                    <strong>小红书数据看板「暂未开通数据权限」：</strong>
                    当前无法拉取小红书每条笔记的曝光量、封面点击率（CTR）、人均观看时长与单篇涨粉。点击右侧按钮打开小红书创作者后台点一次「去申请」，次日即可解锁。
                  </div>
                  <button
                    type="button"
                    className="btn sm primary"
                    disabled={busyAction !== null}
                    onClick={() => void runAccountOp(accountView.account.id, { type: "open-xhs-data" }, "正在打开小红书数据看板，请点击「去申请」开通数据权限")}
                  >
                    打开小红书申请数据权限
                  </button>
                </div>
              )}
              {accountView.warnings.length > 0 && (
                accountView.warnings.length === 1 ? (
                  <div className="error" role="alert" style={{ margin: 0, display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                    <span>{accountView.warnings[0]}</span>
                    {(accountView.auditWarningCount ?? 0) > 0 && accountView.auditFingerprint && (
                      <button
                        type="button"
                        className="btn xs"
                        disabled={busyAction !== null}
                        onClick={() => void runAccountOp(
                          accountView.account.id,
                          { type: "ack-audit", scope: "account", auditStatus: "all", expectedFingerprint: accountView.auditFingerprint },
                          `「${accountView.account.name}」审核与流量提醒`,
                        )}
                      >
                        审核提醒全部已知悉
                      </button>
                    )}
                  </div>
                ) : (
                  <details className="error" role="alert" style={{ margin: 0, display: "block" }}>
                    <summary style={{ cursor: "pointer", fontWeight: 600 }}>
                      当前有 {accountView.warnings.length} 项运营提醒：{accountView.warnings[0]}（点击展开全部）
                    </summary>
                    <ul style={{ margin: "6px 0 0 18px", padding: 0, display: "flex", flexDirection: "column", gap: 4 }}>
                      {accountView.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
                    </ul>
                    {(accountView.auditWarningCount ?? 0) > 0 && accountView.auditFingerprint && (
                      <div style={{ marginTop: 8 }}>
                        <button
                          type="button"
                          className="btn xs"
                          disabled={busyAction !== null}
                          onClick={() => void runAccountOp(
                            accountView.account.id,
                            { type: "ack-audit", scope: "account", auditStatus: "all", expectedFingerprint: accountView.auditFingerprint },
                            `「${accountView.account.name}」审核与流量提醒`,
                          )}
                        >
                          审核提醒全部已知悉
                        </button>
                      </div>
                    )}
                  </details>
                )
              )}
              {accountView.recentJobs.some((job) => job.error) && <details>
                <summary>历史任务错误记录（当前告警见上方）</summary>
                {accountView.recentJobs.filter((job) => job.error).map((job) => (
                <div key={job.jobId} className="ops-job-bar">
                  <strong>{new Date(job.startedAt).toLocaleString()} · {job.label}：{job.error}</strong>
                  {job.tail.filter((line) => line !== `❌ ${job.error}`).map((line, index) => <div key={index} className="mono" style={{ fontSize: 11.5 }}>{line}</div>)}
                </div>
                ))}
              </details>}
              {accountView.activeJob && !accountView.activeJob.done && (
                <div className="ops-job-bar">
                  <strong>正在执行任务：{accountView.activeJob.label}</strong>
                  {accountView.activeJob.tail.map((line, idx) => (
                    <div key={idx} className="mono" style={{ fontSize: 11.5 }}>{line}</div>
                  ))}
                </div>
              )}

              {/* Row 1: Maitian Signature 3-Column Row (3D Cover Hero + Follower Chart + Auto Insights) */}
              {(() => {
                const safeHeroIdx = heroCandidates.length > 0 ? Math.min(heroIndex, heroCandidates.length - 1) : 0;
                const heroEp = heroCandidates[safeHeroIdx] ?? null;
                const prevEp = heroCandidates[safeHeroIdx + 1] ?? null;
                const heroCoverKey = heroEp
                  ? (heroEp.covers.find((k) => /3x4|hero|vertical/i.test(k)) ?? heroEp.covers[0] ?? "")
                  : "";
                const heroPublishedCnt = heroEp
                  ? heroEp.tasks.filter((t) => t.state === "published").length
                  : 0;
                const heroIr = heroEp && heroEp.views > 0
                  ? Math.round((heroEp.interactions / heroEp.views) * 1000) / 10
                  : null;
                const heroRatio = heroEp && prevEp && prevEp.views > 0
                  ? Math.round((heroEp.views / prevEp.views) * 100)
                  : null;
                const effectiveFans = analytics?.followers ?? accountView.fans;

                return (
                  <div className="mt-r1">
                    {/* Left: 3D Tilted Cover Hero Card */}
                    <div className="ops-panel mt-hero">
                      <div className="mt-hero-amb" />
                      {heroEp ? (
                        <>
                          <div className="mt-hero-left">
                            <div
                              className="mt-hero-cv"
                              role="button"
                              tabIndex={0}
                              title="点击打开单期 72h 起量曲线与完整复盘"
                              onClick={() => void openEpisodeModal(accountView.account.id, heroEp.id, "review")}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  void openEpisodeModal(accountView.account.id, heroEp.id, "review");
                                }
                              }}
                            >
                              {heroCoverKey ? (
                                <MaitianMediaImage
                                  src={maitianMediaUrl(accountView.account.id, {
                                    episodeId: heroEp.id,
                                    kind: "cover",
                                    key: heroCoverKey,
                                  })}
                                  alt={heroEp.short}
                                />
                              ) : (
                                <div className="mt-hero-cv-placeholder">{heroEp.short}</div>
                              )}
                              <span className="mt-hero-tag-a">
                                {safeHeroIdx === 0 ? "最新作品" : heroEp.episode != null ? `#${heroEp.episode}` : "历史期"}
                              </span>
                              <span className="mt-hero-tag-b">
                                <i />
                                {heroPublishedCnt}/{heroEp.tasks.length} 已发
                              </span>
                            </div>
                          </div>

                          <div className="mt-hero-right">
                            {heroCandidates.length > 1 && (
                              <div className="mt-hero-tabs">
                                {heroCandidates.map((ep, idx) => (
                                  <button
                                    key={ep.id}
                                    type="button"
                                    className={`mt-htab${idx === safeHeroIdx ? " on" : ""}${episodeNeedsAttention(ep) ? " warn" : ""}`}
                                    onClick={() => setHeroIndex(idx)}
                                    title={ep.name}
                                  >
                                    <i />
                                    {ep.episode != null ? `#${ep.episode} ` : ""}{ep.nick}
                                  </button>
                                ))}
                              </div>
                            )}

                            <h2 title={heroEp.name}>
                              {heroEp.episode != null ? `#${heroEp.episode} · ` : ""}{heroEp.short}
                            </h2>

                            <div className="mt-hero-plats">
                              {heroEp.tasks.slice(0, 3).map((t) => {
                                const pill = taskPillMeta(t);
                                const viewsText = t.metric?.views != null
                                  ? fmtCompact(t.metric.views)
                                  : pill.label;
                                const viewsTip = t.metric?.views != null
                                  ? `${t.name} 播放 ${fmtNum(t.metric.views)}${t.auditReason ? ` · ${t.auditReason}` : ""}`
                                  : (t.auditReason || t.detail || pill.label);
                                const content = (
                                  <>
                                    <PlatformLogo platform={t.platform} size={19} />
                                    <div className="mt-hpl-tx">
                                      <span>{t.name}</span>
                                      <b title={viewsTip}>{viewsText}</b>
                                    </div>
                                  </>
                                );
                                return t.url ? (
                                  <a key={t.platform} href={t.url} target="_blank" rel="noreferrer" className="mt-hpl" title={viewsTip}>
                                    {content}
                                  </a>
                                ) : (
                                  <div key={t.platform} className="mt-hpl" title={viewsTip}>{content}</div>
                                );
                              })}
                            </div>

                            <div className="mt-hero-nums">
                              <div>
                                <div className="lab">累计播放</div>
                                <div className="val">{fmtCompact(heroEp.views)}</div>
                              </div>
                              <div>
                                <div className="lab">总互动</div>
                                <div className="val">{fmtCompact(heroEp.interactions)}</div>
                              </div>
                              <div>
                                <div className="lab">互动率</div>
                                <div className="val">{heroIr != null ? `${heroIr}%` : "—"}</div>
                              </div>
                              <div style={{ marginLeft: "auto", alignSelf: "flex-end" }}>
                                <button
                                  type="button"
                                  className="btn xs primary"
                                  onClick={() => void openEpisodeModal(accountView.account.id, heroEp.id, "review")}
                                >
                                  看 72h 曲线 →
                                </button>
                              </div>
                            </div>

                            {prevEp && (
                              <div className="mt-hero-cmp">
                                <span>
                                  对比上一期「{prevEp.nick}」({fmtCompact(prevEp.views)} 播)：
                                  <b>{heroRatio != null ? `${heroRatio}%` : "暂无对比基线"}</b>
                                </span>
                                {heroRatio != null && (
                                  <div className="mt-hero-cmp-bar">
                                    <i style={{ width: `${Math.min(100, Math.max(4, heroRatio))}%` }} />
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        </>
                      ) : (
                        <div style={{ padding: 24, display: "flex", flexDirection: "column", justifyContent: "center", gap: 8 }}>
                          <h3 style={{ margin: 0 }}>尚无已发布作品</h3>
                          <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
                            点击上方「扫描新工程」或「+ 手动登记工程目录」开始追踪作品表现。
                          </p>
                        </div>
                      )}
                    </div>

                    {/* Middle: Maitian Follower Growth Chart */}
                    <AccountFollowerChart
                      fans={effectiveFans}
                      publishMarks={analytics?.publishMarks ?? []}
                    />

                    {/* Right: Auto Plain-Chinese Operational Insights + Health Status */}
                    <div className="ops-panel" style={{ justifyContent: "space-between" }}>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div className="ops-panel-head">
                          <h3>自动运营诊断</h3>
                          {analyticsLoading && <span className="muted" style={{ fontSize: 11 }}>分析中…</span>}
                        </div>
                        <div className="mt-ins-list">
                          {(analytics?.insights ?? []).length > 0 ? (
                            analytics!.insights.map((ins, idx) => (
                              <div key={idx} className="mt-ins-item">
                                <span className={`mt-ins-tag ${ins.tone}`}>{ins.tag}</span>
                                <span>{ins.text}</span>
                              </div>
                            ))
                          ) : (
                            <div className="muted" style={{ fontSize: 12, padding: "8px 0" }}>
                              采集流量与粉丝后，将自动给出各平台主力阵地、黑马作品与留存改善建议。
                            </div>
                          )}
                        </div>
                      </div>

                      <div style={{ borderTop: "1px solid var(--line-soft)", paddingTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
                        <div className="muted" style={{ fontSize: 11, fontWeight: 600 }}>三平台登录健康度</div>
                        <div className="ops-health-lamps">
                          {accountView.platformHealth.map((h) => renderHealthLamp(h, accountView.account.id))}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {/* Row 2: Maitian Platform Glow Cards */}
              <div className="mt-pcards">
                {accountView.account.platforms.map((pid) => {
                  const effectiveFans = analytics?.followers ?? accountView.fans;
                  const pf = effectiveFans.platforms[pid];
                  const health = accountView.platformHealth.find((h) => h.platform === pid);
                  const pfSeries = (effectiveFans.series[pid] ?? []).map((x) => x.total);
                  const isCold = (pf?.total ?? 0) < 10 || pfSeries.length < 3;
                  const pfSummary = analytics?.summary.platformTotals[pid];
                  const pfFunnel = funnelByPlatform.get(pid);
                  const funnelHighlight = pid === "xhs"
                    ? (pfFunnel?.medians.ctr != null ? `中位 CTR ${pfFunnel.medians.ctr}%` : pfFunnel?.dataPermission === "unopened" ? "未开数据权限" : "待采漏斗")
                    : pid === "channels"
                      ? (pfFunnel?.medians.completion != null ? `中位完播 ${pfFunnel.medians.completion}%` : "待采漏斗")
                      : (pfFunnel?.medians.bounce2s != null ? `2s跳出 ${pfFunnel.medians.bounce2s}%` : pfFunnel?.medians.completion != null ? `完播 ${pfFunnel.medians.completion}%` : "待采漏斗");
                  return (
                    <div key={pid} className="ops-panel mt-pcard">
                      <div className="mt-pcard-glow" style={{ background: pfColor(pid) }} />
                      <div className="mt-pcard-top">
                        <PlatformLogo platform={pid} size={26} />
                        <strong>{pf?.name || PLATFORM_LABEL[pid] || pid}</strong>
                        {health && renderHealthLamp(health, accountView.account.id, true)}
                        <small>{pf?.day ? pf.day.slice(5) : "未采"}</small>
                      </div>
                      <div className="mt-pcard-val">
                        <strong>{pf?.total != null ? pf.total.toLocaleString() : "—"}</strong>
                        <span className="mt-gpill">
                          今日 <b className={(pf?.today ?? 0) < 0 ? "neg" : ""}>{fmtSigned(pf?.today)}</b>
                        </span>
                        <span className="mt-gpill">
                          7日 <b className={(pf?.week ?? 0) < 0 ? "neg" : ""}>{fmtSigned(pf?.week)}</b>
                        </span>
                      </div>
                      {isCold ? (
                        <ColdStartDotBar
                          values={pfSeries}
                          color={pfColor(pid)}
                          firstDay={pf?.firstDay ?? null}
                          daysCount={pf?.recordDays ?? pfSeries.length}
                        />
                      ) : (
                        <SparklineSvg
                          values={pfSeries.slice(-30)}
                          color={pfColor(pid)}
                          softColor={pfSoft(pid)}
                          width={240}
                          height={36}
                          label={`${pf?.name || pid}近30日粉丝曲线`}
                        />
                      )}
                      <div className="mt-pcard-ft">
                        <div>
                          <span>本平台累计播放</span>
                          <b>{pfSummary ? fmtCompact(pfSummary.views) : "—"}</b>
                        </div>
                        <div>
                          <span>核心质量 / 作品数</span>
                          <b>{funnelHighlight}{pfSummary ? ` · ${pfSummary.works} 期` : ""}</b>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Row 3: 4-View Content Analytics & Operations Area */}
              <div className="ops-panel">
                <div className="ops-panel-head">
                  <div className="ops-toolbar-group">
                    <div className="mt-seg" role="tablist" aria-label="单账号内容视图">
                      <button
                        type="button"
                        className={accountSectionTab === "matrix" ? "active" : ""}
                        onClick={() => setAccountSectionTab("matrix")}
                      >
                        每期 × 平台矩阵 ({accountView.episodes.length})
                      </button>
                      <button
                        type="button"
                        className={accountSectionTab === "traffic" ? "active" : ""}
                        onClick={() => setAccountSectionTab("traffic")}
                      >
                        每日流量与同龄榜
                      </button>
                      <button
                        type="button"
                        className={accountSectionTab === "funnel" ? "active" : ""}
                        onClick={() => setAccountSectionTab("funnel")}
                      >
                        三平台质量漏斗
                      </button>
                      <button
                        type="button"
                        className={accountSectionTab === "calendar" ? "active" : ""}
                        onClick={() => setAccountSectionTab("calendar")}
                      >
                        带封面 28 天日历
                      </button>
                    </div>

                    {accountSectionTab === "matrix" && (
                      <>
                        <div className="mt-seg" role="tablist" aria-label="期数筛选">
                          <button type="button" className={episodeFilter === "all" ? "active" : ""} onClick={() => setEpisodeFilter("all")}>
                            全部 ({episodeFilterCounts.all})
                          </button>
                          <button type="button" className={episodeFilter === "attention" ? "active" : ""} onClick={() => setEpisodeFilter("attention")}>
                            预警 ({episodeFilterCounts.attention})
                          </button>
                          <button type="button" className={episodeFilter === "planned" ? "active" : ""} onClick={() => setEpisodeFilter("planned")}>
                            待发 ({episodeFilterCounts.planned})
                          </button>
                          <button type="button" className={episodeFilter === "published" ? "active" : ""} onClick={() => setEpisodeFilter("published")}>
                            已发 ({episodeFilterCounts.published})
                          </button>
                        </div>
                        <div className="mt-seg" role="tablist" aria-label="同龄口径">
                          <button type="button" className={matrixCohort === "all" ? "active" : ""} onClick={() => setMatrixCohort("all")}>累计</button>
                          <button type="button" className={matrixCohort === "d1" ? "active" : ""} onClick={() => setMatrixCohort("d1")}>第1天</button>
                          <button type="button" className={matrixCohort === "d3" ? "active" : ""} onClick={() => setMatrixCohort("d3")}>第3天</button>
                          <button type="button" className={matrixCohort === "d7" ? "active" : ""} onClick={() => setMatrixCohort("d7")}>第7天</button>
                        </div>
                      </>
                    )}
                  </div>
                  <div className="ops-toolbar-group">
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() => {
                        setPlanDirInput("");
                        setPlanDirModal(true);
                      }}
                    >
                      + 手动登记工程目录
                    </button>
                  </div>
                </div>

                {accountSectionTab === "traffic" ? (
                  <div className="ops-charts-row">
                    <AccountDailyTrafficChart rows={analytics?.trafficDaily ?? []} />
                    <EpisodeRankChart
                      episodes={analytics?.episodeRank ?? []}
                      onSelectEpisode={(epId) => void openEpisodeModal(accountView.account.id, epId, "review")}
                    />
                  </div>
                ) : accountSectionTab === "funnel" ? (
                  <PlatformFunnelPanel
                    funnel={analytics?.funnel ?? []}
                    onOpenXhsPermission={() => void runAccountOp(accountView.account.id, { type: "open-xhs-data" }, "正在打开小红书数据看板供申请权限")}
                  />
                ) : accountSectionTab === "calendar" ? (
                  <div className="ops-calendar-grid">
                    {calendarDays.map((cell) => (
                      <div key={cell.day} className={`ops-cal-day${cell.isToday ? " today" : ""}`}>
                        <div className="ops-cal-date">
                          {cell.day.slice(5)} {cell.isToday ? "· 今天" : ""}
                        </div>
                        {cell.items.map((ep) => {
                          const hasAudit = ep.tasks.some((t) => (t.auditStatus === "rejected" || t.auditStatus === "limited") && !t.auditAcked);
                          return (
                            <button
                              key={ep.id}
                              type="button"
                              className={`mt-cal-card${hasAudit ? " has-audit" : ""}`}
                              title={`${ep.name}（播放 ${fmtNum(ep.views)}）`}
                              onClick={() => void openEpisodeModal(accountView.account.id, ep.id, "review")}
                            >
                              {ep.covers[0] && (
                                <MaitianMediaImage
                                  src={maitianMediaUrl(accountView.account.id, {
                                    episodeId: ep.id,
                                    kind: "cover",
                                    key: ep.covers[0],
                                  })}
                                  alt={ep.nick}
                                />
                              )}
                              <div className="mt-cal-card-tx">
                                <b>{ep.episode != null ? `#${ep.episode} ` : ""}{ep.nick}</b>
                                <span className="muted">{ep.views > 0 ? `${fmtCompact(ep.views)} 播` : ep.schedule ? "已排期" : "计划中"}</span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    ))}
                  </div>
                ) : accountView.episodes.length === 0 ? (
                  <p className="muted" style={{ padding: "16px 0" }}>
                    当前账号暂无期数记录。将做好的单期视频文件夹（含 publish.json）放入「{accountView.account.rootPath}」，点击「扫描新工程」即可自动登记。
                  </p>
                ) : (
                  <div style={{ overflowX: "auto" }}>
                    <table className="ops-ep-table">
                      <thead>
                        <tr>
                          <th style={{ minWidth: 230 }}>作品 / 封面</th>
                          {accountView.account.platforms.map((pid) => (
                            <th key={pid} style={{ minWidth: 112 }}>
                              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                                <PlatformLogo platform={pid} size={16} />
                                {PLATFORM_LABEL[pid] || pid}
                              </span>
                            </th>
                          ))}
                          <th style={{ minWidth: 110 }}>
                            {matrixCohort === "all"
                              ? "合计表现"
                              : matrixCohort === "d1"
                                ? "第 1 天同龄"
                                : matrixCohort === "d3"
                                  ? "第 3 天同龄"
                                  : "第 7 天同龄"}
                          </th>
                          <th style={{ minWidth: 245 }}>单期操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredEpisodes.map((ep) => {
                          const rankInfo = rankById.get(ep.id);
                          const maxPfViews = Math.max(
                            1,
                            ...ep.tasks.map((t) => Math.max(0, t.metric?.views ?? 0)),
                          );
                          const cohortViews = matrixCohort === "d1"
                            ? rankInfo?.day1Views
                            : matrixCohort === "d3"
                              ? rankInfo?.day3Views
                              : matrixCohort === "d7"
                                ? rankInfo?.day7Views
                                : ep.views;
                          const ir = ep.views > 0 ? Math.round((ep.interactions / ep.views) * 1000) / 10 : null;

                          return (
                            <tr key={ep.id}>
                              <td>
                                <div className="mt-epc">
                                  {ep.covers[0] && (
                                    <MaitianMediaImage
                                      className="mt-ep-thumb"
                                      src={maitianMediaUrl(accountView.account.id, {
                                        episodeId: ep.id,
                                        kind: "cover",
                                        key: ep.covers[0],
                                      })}
                                      alt={ep.short}
                                    />
                                  )}
                                  <div className="mt-epc-tx">
                                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                      <span
                                        style={{ fontWeight: 600, color: "var(--ink)", cursor: "pointer" }}
                                        onClick={() => void openEpisodeModal(accountView.account.id, ep.id, "review")}
                                      >
                                        {ep.episode != null ? `#${ep.episode} · ` : ""}{ep.short}
                                      </span>
                                      {rankInfo?.beatCohort && (
                                        <span className="ops-state-pill published">
                                          跑赢同龄{rankInfo.cohortBeatPct && rankInfo.cohortBeatPct > 0 ? ` +${rankInfo.cohortBeatPct}%` : ""}
                                        </span>
                                      )}
                                    </div>
                                    <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                                      {ep.schedule ? `定时：${ep.schedule.slice(0, 16).replace("T", " ")}` : `登记：${ep.createdAt.slice(0, 10)}`}
                                      {!ep.dirExists && " · 本地目录不在此机"}
                                    </div>
                                  </div>
                                </div>
                              </td>

                              {accountView.account.platforms.map((pid) => {
                                const t = ep.tasks.find((x) => x.platform === pid);
                                if (!t) return <td key={pid} className="muted">—</td>;
                                const pill = taskPillMeta(t);
                                const views = t.metric?.views ?? null;
                                const pct = views != null && views > 0 ? Math.max(5, (views / maxPfViews) * 100) : 0;
                                const hasAudit = t.auditStatus === "rejected" || t.auditStatus === "limited" || t.auditStatus === "deleted" || t.auditStatus === "private";
                                const tip = [t.auditReason, t.detail, t.url].filter(Boolean).join(" | ");

                                return (
                                  <td key={pid}>
                                    <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                                      {views != null && !hasAudit ? (
                                        <>
                                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
                                            {t.url ? (
                                              <a href={t.url} target="_blank" rel="noreferrer" style={{ fontWeight: 700, color: "var(--ink)", textDecoration: "none" }} title={tip}>
                                                {fmtCompact(views)} ↗
                                              </a>
                                            ) : (
                                              <b title={tip}>{fmtCompact(views)}</b>
                                            )}
                                            <span className="muted" style={{ fontSize: 10.5 }}>
                                              互 {fmtCompact((t.metric?.likes ?? 0) + (t.metric?.comments ?? 0) + (t.metric?.favorites ?? 0) + (t.metric?.shares ?? 0))}
                                            </span>
                                          </div>
                                          <span className="mt-cellbar">
                                            <i style={{ width: `${pct.toFixed(1)}%`, background: pfColor(pid) }} />
                                          </span>
                                        </>
                                      ) : (
                                        <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
                                          {t.url ? (
                                            <a href={t.url} target="_blank" rel="noreferrer" className={`ops-state-pill ${pill.cls}`} title={tip}>
                                              {pill.label}{views != null ? ` · ${fmtCompact(views)}` : ""} ↗
                                            </a>
                                          ) : (
                                            <span className={`ops-state-pill ${pill.cls}`} title={tip}>
                                              {pill.label}{views != null ? ` · ${fmtCompact(views)}` : ""}
                                            </span>
                                          )}
                                          {(t.state === "filled" || t.state === "awaiting_user") && (
                                            <button
                                              type="button"
                                              className="btn xs"
                                              disabled={busyAction !== null}
                                              title={`对已填好的${t.name}页面执行补提交`}
                                              onClick={() =>
                                                void runAccountOp(
                                                  accountView.account.id,
                                                  { type: "submit", episodeId: ep.id, platform: t.platform },
                                                  `已发起 ${t.name} 单平台补提交`,
                                                )
                                              }
                                            >
                                              补提交
                                            </button>
                                          )}
                                        </div>
                                      )}
                                    </div>
                                  </td>
                                );
                              })}

                              <td>
                                <div style={{ fontWeight: 700 }}>{cohortViews != null ? fmtCompact(cohortViews) : "—"}</div>
                                <div className="muted" style={{ fontSize: 11.5 }}>
                                  {matrixCohort === "all"
                                    ? `互 ${fmtCompact(ep.interactions)}${ir != null ? ` · ${ir}%` : ""}`
                                    : cohortViews != null ? `累计 ${fmtCompact(ep.views)}` : "未满截点"}
                                </div>
                              </td>

                              <td>
                                <div className="ops-toolbar-group">
                                  <button
                                    type="button"
                                    className="btn xs primary"
                                    disabled={!ep.dirExists || busyAction !== null}
                                    title={ep.dirExists ? "唤起该账号环境并全自动填表发布未完成平台" : "本地视频目录不存在，无法上传"}
                                    onClick={() =>
                                      void runAccountOp(
                                        accountView.account.id,
                                        { type: "run", episodeId: ep.id },
                                        `已启动「${ep.short}」全自动发布`,
                                      )
                                    }
                                  >
                                    自动发布
                                  </button>
                                  <button
                                    type="button"
                                    className="btn xs"
                                    disabled={busyAction !== null}
                                    onClick={() =>
                                      void runAccountOp(
                                        accountView.account.id,
                                        { type: "sync", episodeId: ep.id },
                                        `正在同步「${ep.short}」真实状态与作品链接`,
                                      )
                                    }
                                  >
                                    取链
                                  </button>
                                  <button
                                    type="button"
                                    className="btn xs"
                                    disabled={busyAction !== null}
                                    onClick={() =>
                                      void runAccountOp(
                                        accountView.account.id,
                                        { type: "metrics", episodeId: ep.id },
                                        `正在采集「${ep.short}」最新播放与互动`,
                                      )
                                    }
                                  >
                                    采流量
                                  </button>
                                  <button
                                    type="button"
                                    className="btn xs ghost"
                                    disabled={detailLoading}
                                    onClick={() => void openEpisodeModal(accountView.account.id, ep.id, "review")}
                                  >
                                    详情 / 复盘
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Recent Activity Logs */}
              <div className="ops-panel">
                <div className="ops-panel-head">
                  <h3>最近执行动态</h3>
                  <span className="muted" style={{ fontSize: 12 }}>实时记录保活、发布、取链与采数轨迹</span>
                </div>
                {accountView.feed.length === 0 ? (
                  <p className="muted" style={{ fontSize: 12 }}>暂无日志记录。</p>
                ) : (
                  <div className="ops-feed-list">
                    {accountView.feed.map((log) => (
                      <div key={log.id} className="ops-feed-row">
                        <span className="mono muted" style={{ flexShrink: 0 }}>{fmtRelTime(log.ts)}</span>
                        {log.platform && <span className="chip">{log.platform}</span>}
                        {log.episodeId && <span className="mono muted">[{log.episodeId}]</span>}
                        <strong>{log.action}</strong>
                        <span style={{ wordBreak: "break-all" }}>{log.result}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </>
      )}

      {/* ====================================================================
          MODALS: 插件路径配置 / 导入旧麦田目录 / 新增编辑账号 / 单期详情与复盘
          ==================================================================== */}

      {showOpsSettingsModal && matrix && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              全局运营与风控设置
              <button type="button" className="modal-close" onClick={() => setShowOpsSettingsModal(false)}>✕</button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div className="ops-copy-card">
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                  <div>
                    <strong style={{ fontSize: 13 }}>外部发布适配器（maitian-plugin）</strong>
                    <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                      {matrix.adapter.found
                        ? `已就绪 v${matrix.adapter.version} · ${matrix.adapter.dir}`
                        : `未就绪：${matrix.adapter.error || "请指定包含 manifest.json 的目录"}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => {
                      setShowOpsSettingsModal(false);
                      setPluginDirDraft(matrix.settings.pluginDir || matrix.adapter.dir || "");
                      setShowPluginModal(true);
                    }}
                  >
                    配置插件路径
                  </button>
                </div>
              </div>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={matrix.settings.schedulerEnabled}
                  disabled={savingSettings}
                  onChange={(e) => void saveSettings({ schedulerEnabled: e.target.checked })}
                />
                <span>后台持续保活 & 自动采数调度（按各账号设定的保活间隔与 72h 采样周期执行）</span>
              </label>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={matrix.settings.autoCloseBrowser}
                  disabled={savingSettings}
                  onChange={(e) => void saveSettings({ autoCloseBrowser: e.target.checked })}
                />
                <span>后台静默任务完成后恢复关窗（若原本未打开则自动保存 Cookie 并关闭）</span>
              </label>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={matrix.settings.nightPublishGuard !== false}
                  disabled={savingSettings}
                  onChange={(e) => void saveSettings({ nightPublishGuard: e.target.checked })}
                />
                <span>凌晨禁发保护（硬性拦截北京时间 00:00–07:29 自动提交、定时与 Agent 触达，防托管风控）</span>
              </label>

              <div className="fld-row">
                <label className="fld grow">
                  <span>空闲自动关窗时长（分钟，0 表示关闭）</span>
                  <input
                    type="number"
                    min={0}
                    max={480}
                    className="input"
                    disabled={savingSettings}
                    value={idleCloseDraft}
                    onFocus={() => { editingSettingRef.current = "idleClose"; }}
                    onChange={(e) => setIdleCloseDraft(e.target.value)}
                    onBlur={() => {
                      editingSettingRef.current = null;
                      const v = Math.max(0, Math.min(480, Math.round(Number(idleCloseDraft) || 0)));
                      setIdleCloseDraft(String(v));
                      if (v !== matrix.settings.idleCloseBrowserMinutes) void saveSettings({ idleCloseBrowserMinutes: v });
                    }}
                  />
                </label>

                <label className="fld grow">
                  <span>多账号错峰发布最小间隔（分钟，0 表示关闭）</span>
                  <input
                    type="number"
                    min={0}
                    max={180}
                    className="input"
                    disabled={savingSettings}
                    value={staggerDraft}
                    onFocus={() => { editingSettingRef.current = "stagger"; }}
                    onChange={(e) => setStaggerDraft(e.target.value)}
                    onBlur={() => {
                      editingSettingRef.current = null;
                      const v = Math.max(0, Math.min(180, Math.round(Number(staggerDraft) || 0)));
                      setStaggerDraft(String(v));
                      if (v !== matrix.settings.staggerMinutes) void saveSettings({ staggerMinutes: v });
                    }}
                  />
                </label>
              </div>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn primary" onClick={() => setShowOpsSettingsModal(false)}>完成</button>
            </div>
          </div>
        </div>
      )}

      {showPluginModal && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              配置外部 maitian-plugin 适配器目录
              <button type="button" className="modal-close" onClick={() => setShowPluginModal(false)}>✕</button>
            </div>
            <div className="modal-body">
              {errMsg && <div className="error" role="alert">{errMsg}</div>}
              <p className="hint">
                AliasMode 直接在隔离 Worker 中动态加载外部麦田插件（lib/publish.js、lib/cdp.js），不修改外部插件源码，方便随时热更新平台选择器。留空将自动探测默认目录。
              </p>
              <label className="fld">
                <span>插件目录路径（包含 manifest.json 的目录）</span>
                <input
                  className="input mono"
                  placeholder="/path/to/maitian-plugin/0.5.1_0"
                  value={pluginDirDraft}
                  onChange={(e) => setPluginDirDraft(e.target.value)}
                />
              </label>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn ghost" onClick={() => setShowPluginModal(false)}>取消</button>
              <button
                type="button"
                className="btn primary"
                disabled={savingSettings}
                onClick={() => void saveSettings({ pluginDir: pluginDirDraft.trim() })}
              >
                {savingSettings ? "正在保存…" : "保存并校验"}
              </button>
            </div>
          </div>
        </div>
      )}

      {showImportModal && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              导入已有麦田实例目录（无损迁移 hub.db）
              <button type="button" className="modal-close" disabled={importing} onClick={() => setShowImportModal(false)}>✕</button>
            </div>
            <div className="modal-body">
              <p className="hint">
                每行填写一个旧麦田目录路径（包含 config.json 与 data/hub.db 的目录）。系统将读取 config.json 与 data/hub.db，自动绑定对应的 AliasMode 环境，幂等迁移全部历史期数、链接、播放互动、粉丝曲线、登录保活状态与日志，并自动剔除 bilibili 历史无效记录。
              </p>
              {bannerMsg && <div className="notice" role="status">{bannerMsg}</div>}
              {errMsg && <div className="error" role="alert">{errMsg}</div>}
              {importFailures.map((failure) => <div key={failure.dir} className="error" role="alert">{failure.dir}：{failure.error}</div>)}
              <label className="fld">
                <span>麦田目录列表（每行一个路径）</span>
                <textarea
                  rows={4}
                  className="mono"
                  placeholder={"/path/to/legacy-account-a\n/path/to/legacy-account-b"}
                  value={importDirsText}
                  onChange={(e) => setImportDirsText(e.target.value)}
                />
              </label>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn ghost" disabled={importing} onClick={() => setShowImportModal(false)}>取消</button>
              <button type="button" className="btn primary" disabled={importing} onClick={() => void handleImportLegacy()}>
                {importing ? "正在迁移导入…" : "开始无损导入"}
              </button>
            </div>
          </div>
        </div>
      )}

      {accountModal && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              {accountModal.id ? `编辑运营账号 · ${accountModal.name}` : "新增运营账号"}
              <button type="button" className="modal-close" disabled={savingAccount} onClick={() => setAccountModal(null)}>✕</button>
            </div>
            <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="fld-row">
                <label className="fld grow">
                  <span>运营账号名称</span>
                  <input
                    className="input"
                    placeholder="例如：麦田科技主号 / 麦田捕手号"
                    value={accountModal.name}
                    onChange={(e) => setAccountModal({ ...accountModal, name: e.target.value })}
                  />
                </label>
                <label className="fld grow">
                  <span>绑定 AliasMode 浏览器环境（Chromium 内核）</span>
                  <select
                    className="select"
                    value={accountModal.profileId}
                    onChange={(e) => setAccountModal({ ...accountModal, profileId: e.target.value })}
                  >
                    <option value="">请选择环境…</option>
                    {chromiumProfiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.id}){p.group ? ` · ${p.group}` : ""}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="fld">
                <span>视频发布工程根目录（自动扫描该目录下包含 publish.json 的子目录）</span>
                <input
                  className="input mono"
                  placeholder="例如 D:\video\publish-tech"
                  value={accountModal.rootPath}
                  onChange={(e) => setAccountModal({ ...accountModal, rootPath: e.target.value })}
                />
              </label>

              <div className="fld">
                <span>启用分发与采数平台（默认国内三平台，不含 B 站）</span>
                <div className="ops-toolbar-group" style={{ marginTop: 4 }}>
                  {ALL_PLATFORM_OPTIONS.map((p) => {
                    const checked = accountModal.platforms.includes(p.id);
                    return (
                      <label key={p.id} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 13 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = checked
                              ? accountModal.platforms.filter((x) => x !== p.id)
                              : [...accountModal.platforms, p.id];
                            setAccountModal({
                              ...accountModal,
                              platforms: next,
                              autoPlatforms: checked
                                ? accountModal.autoPlatforms.filter((x) => x !== p.id)
                                : p.id === "xhs"
                                  ? accountModal.autoPlatforms
                                  : [...accountModal.autoPlatforms, p.id],
                              manualPlatforms: checked
                                ? accountModal.manualPlatforms.filter((x) => x !== p.id)
                                : p.id === "xhs"
                                  ? [...new Set([...accountModal.manualPlatforms, p.id])]
                                  : accountModal.manualPlatforms,
                              keepAlivePlatforms: checked
                                ? accountModal.keepAlivePlatforms.filter((x) => x !== p.id)
                                : p.id === "channels"
                                  ? [...new Set([...accountModal.keepAlivePlatforms, p.id])]
                                  : accountModal.keepAlivePlatforms,
                            });
                          }}
                        />
                        {p.name}
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="fld">
                <span>发布方式：勾选的平台只填表，未勾选的平台自动发布或定时发布</span>
                <div className="ops-toolbar-group" style={{ marginTop: 4 }}>
                  {ALL_PLATFORM_OPTIONS.filter((p) => accountModal.platforms.includes(p.id)).map((p) => {
                    const isManual = accountModal.manualPlatforms.includes(p.id) || !accountModal.autoPlatforms.includes(p.id);
                    return (
                      <label key={p.id} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 13 }}>
                        <input
                          type="checkbox"
                          checked={isManual}
                          onChange={() => {
                            const next = isManual
                              ? accountModal.manualPlatforms.filter((x) => x !== p.id)
                              : [...accountModal.manualPlatforms, p.id];
                            setAccountModal({
                              ...accountModal,
                              manualPlatforms: next,
                              autoPlatforms: isManual ? [...new Set([...accountModal.autoPlatforms, p.id])] : accountModal.autoPlatforms.filter((x) => x !== p.id),
                            });
                          }}
                        />
                        {p.name}只填不点发布
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="fld">
                <span>需要定时保活的平台</span>
                <div className="ops-toolbar-group" style={{ marginTop: 4 }}>
                  {ALL_PLATFORM_OPTIONS.filter((p) => accountModal.platforms.includes(p.id)).map((p) => (
                    <label key={p.id} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 13 }}>
                      <input
                        type="checkbox"
                        checked={accountModal.keepAlivePlatforms.includes(p.id)}
                        onChange={(e) => setAccountModal({
                          ...accountModal,
                          keepAlivePlatforms: e.target.checked
                            ? [...accountModal.keepAlivePlatforms, p.id]
                            : accountModal.keepAlivePlatforms.filter((id) => id !== p.id),
                        })}
                      />
                      {p.name}
                    </label>
                  ))}
                </div>
              </div>

              <div className="fld-row">
                <label className="fld grow">
                  <span>登录保活轮询间隔（分钟）</span>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    className="input"
                    value={accountModal.keepAliveMinutes}
                    onChange={(e) => setAccountModal({ ...accountModal, keepAliveMinutes: Number(e.target.value) || 60 })}
                  />
                </label>
                <label className="fld grow">
                  <span>新发 72h 加密采样间隔（小时）</span>
                  <input
                    type="number"
                    min={1}
                    max={72}
                    className="input"
                    value={accountModal.sampleHours}
                    onChange={(e) => setAccountModal({ ...accountModal, sampleHours: Number(e.target.value) || 6 })}
                  />
                </label>
              </div>

              {accountModal.platforms.includes("x") && (
                <label className="fld">
                  <span>X 账号用户名（xHandle，不含 @，采粉丝必填）</span>
                  <input
                    className="input mono"
                    placeholder="your_x_handle"
                    value={accountModal.xHandle}
                    onChange={(e) => setAccountModal({ ...accountModal, xHandle: e.target.value })}
                  />
                </label>
              )}

              <label className="fld">
                <span>飞书实时告警（支持 Webhook 或复用本机 `~/.tri-model/feishu.env` 自建应用）</span>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="input mono"
                    style={{ flex: 1, minWidth: 220 }}
                    placeholder="feishu-env:default 或 https://open.feishu.cn/open-apis/bot/v2/hook/..."
                    value={accountModal.feishuWebhook}
                    onChange={(e) => setAccountModal({ ...accountModal, feishuWebhook: e.target.value })}
                  />
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => setAccountModal({ ...accountModal, feishuWebhook: "feishu-env:default" })}
                  >
                    复用本机 Kris 飞书应用
                  </button>
                  {accountModal.id && (
                    <button
                      type="button"
                      className="btn sm"
                      disabled={testingWebhook || !accountModal.feishuWebhook.trim()}
                      onClick={async () => {
                        setTestingWebhook(true);
                        setErrMsg(null);
                        try {
                          await triggerMaitianAccountAction(accountModal.id!, {
                            type: "test-webhook",
                            feishuWebhook: accountModal.feishuWebhook.trim(),
                          });
                          setBannerMsg("飞书测试告警发送成功 ✅，请查收群消息");
                        } catch (error) {
                          setErrMsg(error instanceof Error ? error.message : String(error));
                        } finally {
                          setTestingWebhook(false);
                        }
                      }}
                    >
                      {testingWebhook ? "发送中…" : "测试告警"}
                    </button>
                  )}
                </div>
              </label>

              <div className="ops-toolbar-group" style={{ fontSize: 13 }}>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={accountModal.enabled}
                    onChange={(e) => setAccountModal({ ...accountModal, enabled: e.target.checked })}
                  />
                  启用该账号后台调度
                </label>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={accountModal.autoCollect}
                    onChange={(e) => setAccountModal({ ...accountModal, autoCollect: e.target.checked })}
                  />
                  每日自动采粉丝与作品流量
                </label>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={accountModal.autoCloseBrowser}
                    onChange={(e) => setAccountModal({ ...accountModal, autoCloseBrowser: e.target.checked })}
                  />
                  若环境原本未打开，后台保活/采数完自动关窗
                </label>
              </div>
            </div>
            <div className="modal-foot">
              {accountModal.id && accountView?.account.id === accountModal.id && (
                <button
                  type="button"
                  className="btn danger"
                  style={{ marginRight: "auto" }}
                  onClick={() => void removeCurrentAccount(accountView.account)}
                >
                  移除此运营账号
                </button>
              )}
              <button type="button" className="btn ghost" disabled={savingAccount} onClick={() => setAccountModal(null)}>
                取消
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={savingAccount || !accountModal.name.trim() || !accountModal.profileId || accountModal.platforms.length === 0}
                onClick={() => void submitAccountModal()}
              >
                {savingAccount ? "正在保存…" : "保存账号"}
              </button>
            </div>
          </div>
        </div>
      )}

      {planDirModal && accountView && (
        <div className="modal-backdrop">
          <div className="modal" role="dialog" aria-modal="true">
            <div className="modal-head">
              手动登记单期视频工程目录
              <button type="button" className="modal-close" onClick={() => setPlanDirModal(false)}>✕</button>
            </div>
            <div className="modal-body">
              <label className="fld">
                <span>单期工程文件夹路径（包含 publish.json）</span>
                <input
                  className="input mono"
                  placeholder="例如 D:\video\publish-tech\ep06-xxx"
                  value={planDirInput}
                  onChange={(e) => setPlanDirInput(e.target.value)}
                />
              </label>
            </div>
            <div className="modal-foot">
              <button type="button" className="btn ghost" onClick={() => setPlanDirModal(false)}>取消</button>
              <button
                type="button"
                className="btn primary"
                disabled={!planDirInput.trim()}
                onClick={async () => {
                  const ok = await runAccountOp(accountView.account.id, { type: "plan", dir: planDirInput.trim() });
                  if (ok) setPlanDirModal(false);
                }}
              >
                登记进分发计划
              </button>
            </div>
          </div>
        </div>
      )}

      {detailModal && (() => {
        const ep = detailModal.episode;
        const epIr = ep.views > 0 ? Math.round((ep.interactions / ep.views) * 1000) / 10 : null;
        const earliestPub = ep.tasks
          .map((t) => t.publishedAt)
          .filter((x): x is string => Boolean(x))
          .sort()[0] ?? ep.schedule ?? ep.createdAt;
        const epPlatforms = accountView?.account.platforms
          ?? matrix?.accounts.find((a) => a.account.id === detailModal.accountId)?.account.platforms
          ?? ep.tasks.map((t) => t.platform);
        const epTotalPfViews = Math.max(1, ep.tasks.reduce((s, t) => s + Math.max(0, t.metric?.views ?? 0), 0));

        return (
          <div className="modal-backdrop">
            <div className="modal ops-modal-wide" role="dialog" aria-modal="true">
              <div className="modal-head">
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  期数详情与复盘 · {ep.episode != null ? `#${ep.episode} ` : ""}{ep.name}
                </span>
                <button type="button" className="modal-close" onClick={() => closeDetail()}>✕</button>
              </div>

              <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 14, overflowY: "auto" }}>
                {errMsg && <div className="error" role="alert">{errMsg}</div>}
                {accountLoadError && <div className="error" role="alert">详情刷新失败：{accountLoadError}</div>}

                {/* 3-Tab Switcher */}
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                  <div className="mt-seg" role="tablist" aria-label="单期详情分页">
                    <button type="button" className={detailTab === "review" ? "active" : ""} onClick={() => setDetailTab("review")}>
                      ① 数据复盘
                    </button>
                    <button type="button" className={detailTab === "publish" ? "active" : ""} onClick={() => setDetailTab("publish")}>
                      ② 发布与人工干预
                    </button>
                    <button type="button" className={detailTab === "logs" ? "active" : ""} onClick={() => setDetailTab("logs")}>
                      ③ 执行日志 ({ep.logs?.length ?? 0})
                    </button>
                  </div>
                  <div className="ops-toolbar-group">
                    <button
                      type="button"
                      className="btn xs"
                      disabled={busyAction !== null}
                      onClick={() => void runAccountOp(detailModal.accountId, { type: "sync", episodeId: ep.id })}
                    >
                      重新取链
                    </button>
                    <button
                      type="button"
                      className="btn xs"
                      disabled={busyAction !== null}
                      onClick={() => void runAccountOp(detailModal.accountId, { type: "metrics", episodeId: ep.id })}
                    >
                      采单期流量
                    </button>
                  </div>
                </div>

                {/* TAB 1: 数据复盘 */}
                {detailTab === "review" && (
                  <>
                    <div className="mt-detail-hero">
                      {ep.covers.length > 0 && (
                        <MaitianMediaImage
                          className="ops-cover-img"
                          src={maitianMediaUrl(detailModal.accountId, {
                            episodeId: ep.id,
                            kind: "cover",
                            key: ep.covers[0],
                          })}
                          alt="封面预览"
                        />
                      )}
                      <div style={{ flex: 1, minWidth: 240, display: "flex", flexDirection: "column", gap: 8 }}>
                        <div style={{ fontSize: 15, fontWeight: 700, color: "var(--ink)" }}>{ep.short}</div>
                        <div className="mt-hero-nums" style={{ marginTop: 0, paddingTop: 0 }}>
                          <div>
                            <div className="lab">累计播放</div>
                            <div className="val">{fmtCompact(ep.views)}</div>
                          </div>
                          <div>
                            <div className="lab">总互动</div>
                            <div className="val">{fmtCompact(ep.interactions)}</div>
                          </div>
                          <div>
                            <div className="lab">互动率</div>
                            <div className="val">{epIr != null ? `${epIr}%` : "—"}</div>
                          </div>
                          {ep.durationSec > 0 && (
                            <div>
                              <div className="lab">片长</div>
                              <div className="val">{Math.round(ep.durationSec)}s</div>
                            </div>
                          )}
                        </div>
                        {ep.views > 0 && (
                          <div>
                            <div className="mt-ratio-bar">
                              {ep.tasks.map((t) => {
                                const v = Math.max(0, t.metric?.views ?? 0);
                                if (v <= 0) return null;
                                return (
                                  <div
                                    key={t.platform}
                                    style={{ width: `${(v / epTotalPfViews) * 100}%`, background: pfColor(t.platform) }}
                                    title={`${t.name}：${fmtCompact(v)}`}
                                  />
                                );
                              })}
                            </div>
                            <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>
                              {ep.tasks
                                .filter((t) => (t.metric?.views ?? 0) > 0)
                                .map((t) => `${t.name} ${fmtCompact(t.metric?.views)} (${Math.round(((t.metric?.views ?? 0) / epTotalPfViews) * 100)}%)`)
                                .join(" · ")}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>

                    <Episode72hVelocityChart
                      samples={ep.samplesHistory ?? []}
                      publishedAt={earliestPub}
                      cohort={ep.cohort72h}
                    />

                    {ep.reviews && ep.reviews.length > 0 && (
                      <div>
                        <h4 style={{ margin: "0 0 8px", fontSize: 14 }}>第 1 / 3 / 7 天同龄子弹对比图（竖线为本账号同龄均值）</h4>
                        <EpisodeReviewBulletList reviews={ep.reviews} />
                      </div>
                    )}

                    <div>
                      <h4 style={{ margin: "0 0 8px", fontSize: 14 }}>分平台互动明细与质量漏斗</h4>
                      <div className="ops-copy-grid">
                        {ep.tasks.map((t) => {
                          const pill = taskPillMeta(t);
                          const funnelEntries = formatFunnelEntries(t.metric?.extra);
                          return (
                            <div key={t.platform} className="ops-copy-card">
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 700 }}>
                                  <PlatformLogo platform={t.platform} size={18} />
                                  {t.name}
                                </span>
                                <span className={`ops-state-pill ${pill.cls}`}>{pill.label}</span>
                              </div>
                              {renderTaskAuditBox(detailModal.accountId, ep.id, t)}
                              {t.metric ? (
                                <>
                                  <div style={{ fontSize: 12.5 }}>
                                    播放 <b>{fmtNum(t.metric.views)}</b> · 赞 {fmtNum(t.metric.likes)} · 评 {fmtNum(t.metric.comments)} · 藏 {fmtNum(t.metric.favorites)} · 转 {fmtNum(t.metric.shares)}
                                  </div>
                                  {funnelEntries.length > 0 && (
                                    <div className="ops-funnel-tags">
                                      {funnelEntries.map((item) => (
                                        <span key={item.label} className="ops-funnel-tag">
                                          <span>{item.label}</span>
                                          <b>{item.value}</b>
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </>
                              ) : (
                                <div className="muted" style={{ fontSize: 12 }}>暂无该平台流量快照</div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </>
                )}

                {/* TAB 2: 发布与人工干预 */}
                {detailTab === "publish" && (
                  <>
                    <div style={{ display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center" }}>
                      {ep.covers.length > 0 && (
                        <MaitianMediaImage
                          className="ops-cover-img"
                          src={maitianMediaUrl(detailModal.accountId, {
                            episodeId: ep.id,
                            kind: "cover",
                            key: ep.covers[0],
                          })}
                          alt="封面预览"
                        />
                      )}
                      <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 13 }}>
                        <div><strong>工程目录：</strong><span className="mono">{ep.dir}</span></div>
                        <div><strong>计划时间：</strong>{ep.schedule || "立即发布 / 未设"}</div>
                        <div className="muted">已有指标：{ep.tasks.filter((task) => task.metric !== null).length}/{ep.tasks.length} 个平台。采集支持抖音、小红书、视频号，覆盖已登记的历史作品。</div>
                        <div className="ops-toolbar-group" style={{ marginTop: 4 }}>
                          <button
                            type="button"
                            className="btn sm primary"
                            disabled={!ep.dirExists || busyAction !== null}
                            onClick={() =>
                              void runAccountOp(detailModal.accountId, {
                                type: "run",
                                episodeId: ep.id,
                              }, "已启动未完成平台发布任务")
                            }
                          >
                            发布未完成平台
                          </button>
                          <button
                            type="button"
                            className="btn sm"
                            disabled={!ep.dirExists || busyAction !== null}
                            onClick={() => void runAccountOp(detailModal.accountId, { type: "validate", episodeId: ep.id })}
                          >
                            V3 合规体检
                          </button>
                          <button
                            type="button"
                            className="btn sm"
                            disabled={busyAction !== null}
                            onClick={() => void runAccountOp(detailModal.accountId, { type: "sync", episodeId: ep.id })}
                          >
                            重新取链
                          </button>
                          <button
                            type="button"
                            className="btn sm"
                            disabled={busyAction !== null}
                            onClick={() => void runAccountOp(detailModal.accountId, { type: "metrics", episodeId: ep.id })}
                          >
                            采集单期支持平台流量
                          </button>
                        </div>
                      </div>
                    </div>

                    {validationResult && (
                      <div className={`ops-validation-box ${validationResult.ok ? "ok" : "fail"}`}>
                        <strong>{validationResult.ok ? "✅ V3 发布前合规校验通过（封面尺寸/防黑屏/双平台违禁词/时段）" : `❌ V3 发布前合规校验拦截（${validationResult.errors.length} 项错误）`}</strong>
                        {validationResult.errors.map((e, i) => <div key={`e-${i}`}>• {e}</div>)}
                        {validationResult.warnings.map((w, i) => <div key={`w-${i}`} style={{ opacity: 0.9 }}>⚠ {w}</div>)}
                      </div>
                    )}

                    <div>
                      <h4 style={{ margin: "0 0 8px", fontSize: 14 }}>各平台状态、文案快照与人工干预</h4>
                      <div className="ops-copy-grid">
                        {ep.tasks.map((t) => {
                          const draft = markDrafts[t.platform] ?? { state: t.state, url: t.url, expectedUpdatedAt: t.updatedAt };
                          const stale = draft.expectedUpdatedAt !== t.updatedAt;
                          const pill = taskPillMeta(t);
                          const funnelEntries = formatFunnelEntries(t.metric?.extra);
                          const hasUnconfirmedEvidence = t.state === "submission_unknown"
                            || (t.state === "failed" && /已点击|未重试点击|提交后|提交结果未确认/.test(t.detail));
                          const canUnlockAbsent = hasUnconfirmedEvidence && !t.url && !t.publishedAt;
                          const unlocked = canUnlockAbsent && Boolean(unlockUnknown[t.platform]);
                          const submissionLocked = Boolean(t.url) || Boolean(t.publishedAt) || ["reviewing", "scheduled", "published"].includes(t.state);
                          const markStates = (hasUnconfirmedEvidence && !unlocked) || submissionLocked
                            ? MANUAL_MARK_STATES.filter((option) => option.value === "published" || option.value === "scheduled")
                            : MANUAL_MARK_STATES;
                          const canSubmit = DOMESTIC_PLATFORMS.some((p) => p.id === t.platform)
                            && epPlatforms.includes(t.platform)
                            && !submissionLocked && !hasUnconfirmedEvidence && (t.state === "filled" || t.state === "awaiting_user");
                          return (
                            <div key={t.platform} className="ops-copy-card">
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 700 }}>
                                  <PlatformLogo platform={t.platform} size={18} />
                                  {t.name}
                                </span>
                                <span className={`ops-state-pill ${pill.cls}`}>{pill.label}</span>
                              </div>
                              {renderTaskAuditBox(detailModal.accountId, ep.id, t)}
                              {hasUnconfirmedEvidence && (
                                <div className="notice" role="status">
                                  {t.state === "failed"
                                    ? "回查已自动熔断停止轮询；防重复发布锁仍处于锁定状态。"
                                    : t.platform === "douyin"
                                      ? "系统会先回查抖音作品（连续 3 次未找到将自动熔断停轮询，重发锁保持锁定）。"
                                      : "待确认发布结果。请先取链或核对平台记录。"}
                                  {(t.syncMissCount ?? 0) > 0 && `（已连续未命中 ${t.syncMissCount}/3 次）`}
                                  {canUnlockAbsent && (
                                    <label style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6, cursor: "pointer", fontSize: 12 }}>
                                      <input
                                        type="checkbox"
                                        checked={unlocked}
                                        onChange={(e) => setUnlockUnknown((prev) => ({ ...prev, [t.platform]: e.target.checked }))}
                                      />
                                      <span>已人工核对平台后台无此作品，解锁标记为异常/重置计划</span>
                                    </label>
                                  )}
                                </div>
                              )}
                              {stale && <div className="notice" role="status">任务已更新，草稿保留。请核对最新状态后丢弃旧草稿再编辑。</div>}
                              {markDrafts[t.platform] && <button type="button" className="btn xs" onClick={() => setMarkDrafts((drafts) => {
                                const next = { ...drafts };
                                delete next[t.platform];
                                return next;
                              })}>丢弃草稿，使用最新状态</button>}
                              {t.detail && <div className="muted" style={{ fontSize: 11.5 }}>{t.detail}</div>}
                              {t.metric && (
                                <>
                                  <div style={{ fontSize: 12 }}>
                                    播放 <b>{fmtNum(t.metric.views)}</b> · 赞 {fmtNum(t.metric.likes)} · 评 {fmtNum(t.metric.comments)} · 藏 {fmtNum(t.metric.favorites)} · 转 {fmtNum(t.metric.shares)}
                                  </div>
                                  {funnelEntries.length > 0 && (
                                    <div className="ops-funnel-tags">
                                      {funnelEntries.map((item) => (
                                        <span key={item.label} className="ops-funnel-tag">
                                          <span>{item.label}</span>
                                          <b>{item.value}</b>
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </>
                              )}
                              {t.copy?.title && (
                                <div style={{ fontSize: 12, fontWeight: 600 }}>标题：{t.copy.title}</div>
                              )}
                              {t.copy?.body && <pre>{t.copy.body}</pre>}
                              {t.hasShot && (
                                <MaitianMediaImage
                                  className="ops-shot-img"
                                  src={maitianMediaUrl(detailModal.accountId, {
                                    episodeId: ep.id,
                                    kind: "shot",
                                    platform: t.platform,
                                  })}
                                  alt={`${t.name}发布归档截图`}
                                />
                              )}
                              <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                                <div className="ops-toolbar-group">
                                  <select
                                    className="select"
                                    style={{ height: 28, fontSize: 12 }}
                                    value={draft.state}
                                    onChange={(e) =>
                                      setMarkDrafts((drafts) => ({
                                        ...drafts,
                                        [t.platform]: { ...draft, state: e.target.value },
                                      }))
                                    }
                                  >
                                    {!markStates.some((opt) => opt.value === draft.state) && (
                                      <option value={draft.state} disabled>{draft.state === "submission_unknown" ? "待确认发布结果" : t.stateCn}（当前状态）</option>
                                    )}
                                    {markStates.map((opt) => (
                                      <option key={opt.value} value={opt.value}>{opt.label}</option>
                                    ))}
                                  </select>
                                  <button
                                    type="button"
                                    className="btn xs"
                                    disabled={busyAction !== null || stale || !markStates.some((opt) => opt.value === draft.state)}
                                    onClick={() =>
                                      void runAccountOp(
                                        detailModal.accountId,
                                        {
                                          type: "mark",
                                          episodeId: ep.id,
                                          platform: t.platform,
                                          state: draft.state,
                                          url: draft.url,
                                          expectedUpdatedAt: draft.expectedUpdatedAt,
                                          detail: unlocked ? "人工核对平台后台无作品后解锁标记" : "看板手动标记",
                                          ...(unlocked ? { confirmReconciled: true, confirmNotOnPlatform: true } : {}),
                                        },
                                        `已将 ${t.name} 标记为 ${draft.state}`,
                                      )
                                    }
                                  >
                                    保存状态
                                  </button>
                                  {canSubmit && (
                                    <button
                                      type="button"
                                      className="btn xs primary"
                                      disabled={busyAction !== null}
                                      onClick={() =>
                                        void runAccountOp(detailModal.accountId, {
                                          type: "submit",
                                          episodeId: ep.id,
                                          platform: t.platform,
                                        })
                                      }
                                    >
                                      补提交
                                    </button>
                                  )}
                                </div>
                                <input
                                  className="input mono"
                                  style={{ height: 28, fontSize: 11.5 }}
                                  placeholder="可选：粘贴作品链接 URL"
                                  value={draft.url}
                                  onChange={(e) =>
                                    setMarkDrafts((drafts) => ({
                                      ...drafts,
                                      [t.platform]: { ...draft, url: e.target.value },
                                    }))
                                  }
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </>
                )}

                {/* TAB 3: 执行日志 */}
                {detailTab === "logs" && (
                  <div>
                    <h4 style={{ margin: "0 0 8px", fontSize: 14 }}>单期执行日志（最近 {ep.logs?.length ?? 0} 条）</h4>
                    {ep.logs && ep.logs.length > 0 ? (
                      <div className="ops-feed-list" style={{ maxHeight: 420 }}>
                        {ep.logs.map((l) => (
                          <div key={l.id} className="ops-feed-row">
                            <span className="mono muted">{l.ts.slice(5, 19).replace("T", " ")}</span>
                            <span className="chip">{l.platform || "hub"}</span>
                            <strong>{l.action}</strong>
                            <span>{l.result}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="muted" style={{ fontSize: 12.5 }}>暂无该期执行日志。</p>
                    )}
                  </div>
                )}
              </div>
              <div className="modal-foot">
                <button type="button" className="btn" onClick={() => closeDetail()}>关闭</button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
