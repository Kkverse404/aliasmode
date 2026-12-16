import { createContext, runInContext } from "node:vm";
import { deflateSync } from "node:zlib";
import { runMaitianIsolatedWorker, validateMaitianProjectDir } from "./app-plugins/maitian/worker.ts";
import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AGENT_CONTROL_PATH, AGENT_CONTROL_PROTOCOL, AgentControlHub } from "./agent-control.ts";
import WsClient from "ws";
import { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import { serveDashboard } from "./web.ts";
import {
  computeCohort72hCurve,
  computeDailyTraffic,
  computeFollowerStats,
  normalizeFunnelMetrics,
} from "./app-plugins/maitian/analytics.ts";
import { sendMaitianFeishuNotification, validateFeishuEndpointUrl } from "./app-plugins/maitian/feishu.ts";
import { AppConfigStore } from "./app-config.ts";
import { collisionFreeArchiveKey, computePlatformMediaFingerprint, MaitianOpsRuntime, MAITIAN_MANIFEST, type MaitianWorkerRunner } from "./app-plugins/maitian/engine.ts";
import { bjDayOf, maitianDatabasePath, MaitianOpsStore } from "./app-plugins/maitian/store.ts";
import { KEEP_ALIVE_URLS, type OpsAccount, type OpsAccountInput } from "./app-plugins/maitian/types.ts";
import type { MaitianEpisodeView } from "./web/api.ts";
import { BuiltInPluginHost } from "./app-plugins/registry.ts";
import { buildNewProfile } from "./create.ts";
import type { Launcher } from "./launcher.ts";
import { statePaths } from "./paths.ts";
import { ProfileStore } from "./store.ts";
import { handleUiRequest } from "./ui.ts";

function makeChromiumProfile(id: string, name: string) {
  const base = buildNewProfile({ name, engine: "chromium" }, () => false);
  return { ...base, id };
}

const tempDirs: string[] = [];

function makeTempStateRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), "aliasmode-maitian-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function createFakeLauncher(overrides?: {
  reattachedByProfile?: Record<string, boolean>;
}) {
  const started: string[] = [];
  const stopped: string[] = [];
  const captured: string[] = [];

  const launcher = {
    async start(profileId: string) {
      started.push(profileId);
      return {
        ws: `ws://127.0.0.1:19222/devtools/browser/${profileId}`,
        port: 19222,
        reattached: overrides?.reattachedByProfile?.[profileId] ?? false,
      };
    },
    async stop(profileId: string) {
      stopped.push(profileId);
      return true;
    },
    async captureLocalSession(profileId: string) {
      captured.push(profileId);
      return true;
    },
    dataDriveFreeBytes() {
      return 100 * 1024 ** 3;
    },
  } as unknown as Launcher;

  return { launcher, started, stopped, captured };
}

function jsonReq(url: string, method: string, body?: unknown): Request {
  return new Request(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body !== undefined ? JSON.stringify(body) : "{}",
  });
}

describe("Built-in Plugin System & Maitian Ops Center", () => {
  test("uninstalled state has zero DB footprint and 404s, supports install, data-preserving uninstall, and purge uninstall", async () => {
    const root = makeTempStateRoot();
    const paths = statePaths(root);
    const store = new ProfileStore(paths.database);
    const appConfig = new AppConfigStore(paths.config);
    appConfig.write({ version: 1, mode: "local", localAnalytics: false });
    const { launcher } = createFakeLauncher();

    const p1 = makeChromiumProfile("prof_tech", "麦田科技环境");
    store.upsertProfile(p1);

    const host = new BuiltInPluginHost(
      [
        {
          manifest: MAITIAN_MANIFEST,
          create: (ctx) => new MaitianOpsRuntime(ctx),
          purgeInactiveData: (sr) => rmSync(join(sr, "plugins", "maitian"), { recursive: true, force: true }),
        },
      ],
      { stateRoot: root, paths, store, launcher, log: () => {} },
      appConfig,
    );

    try {
      // 1. Before installation: zero ops.sqlite on disk, /matrix returns 404
      expect(existsSync(maitianDatabasePath(root))).toBe(false);

      const listRes = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/plugins"),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      const listJson = (await listRes!.json()) as any;
      expect(listJson.ok).toBe(true);
      expect(listJson.installedPlugins).toEqual([]);
      expect(listJson.plugins[0].id).toBe("maitian-ops");
      expect(listJson.plugins[0].installed).toBe(false);

      const blockedRes = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/plugins/maitian/matrix"),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(blockedRes!.status).toBe(404);
      expect(existsSync(maitianDatabasePath(root))).toBe(false);

      // 2. Install plugin
      const installRes = await handleUiRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian-ops/install", "POST", {}),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(installRes!.status).toBe(200);
      expect(appConfig.read().installedPlugins).toEqual(["maitian-ops"]);
      expect(existsSync(maitianDatabasePath(root))).toBe(true);

      // Verify profiles.sqlite remains untouched (no ops_* tables leaked into main DB)
      const mainDb = new Database(paths.database, { readonly: true });
      const leakedTables = mainDb
        .query("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ops_%'")
        .all();
      mainDb.close();
      expect(leakedTables).toEqual([]);

      // Create an operational account
      const createRes = await handleUiRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian/accounts", "POST", {
          name: "麦田科技主号",
          profileId: "prof_tech",
          rootPath: join(root, "publish-tech"),
        }),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(createRes!.status).toBe(200);

      const matrixRes1 = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/plugins/maitian/matrix"),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      const matrix1 = (await matrixRes1!.json()) as any;
      expect(matrix1.kpi.accountCount).toBe(1);
      expect(matrix1.accounts[0].account.platforms).toEqual(["douyin", "xhs", "channels"]);

      // 3. Uninstall keeping historical data (purgeData: false)
      const uninstKeepRes = await handleUiRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian-ops/uninstall", "POST", { purgeData: false }),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(uninstKeepRes!.status).toBe(200);
      expect(appConfig.read().installedPlugins).toBeUndefined();
      expect(existsSync(maitianDatabasePath(root))).toBe(true);

      const afterUninstMatrix = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/plugins/maitian/matrix"),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(afterUninstMatrix!.status).toBe(404);

      // 4. Reinstall -> historical account is preserved seamlessly
      await handleUiRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian-ops/install", "POST", {}),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      const matrixRes2 = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/plugins/maitian/matrix"),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      const matrix2 = (await matrixRes2!.json()) as any;
      expect(matrix2.kpi.accountCount).toBe(1);
      expect(matrix2.accounts[0].account.name).toBe("麦田科技主号");

      // 5. Uninstall with purgeData: true -> deletes plugins/maitian directory completely
      const uninstPurgeRes = await handleUiRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian-ops/uninstall", "POST", { purgeData: true }),
        launcher,
        store,
        { appConfig, paths, plugins: host },
      );
      expect(uninstPurgeRes!.status).toBe(200);
      expect(existsSync(join(root, "plugins", "maitian"))).toBe(false);
    } finally {
      await host.stopAll();
      store.close();
    }
  });

  test("idempotently migrates legacy hub.db while strictly filtering out bilibili", async () => {
    const root = makeTempStateRoot();
    const paths = statePaths(root);
    const store = new ProfileStore(paths.database);
    const { launcher } = createFakeLauncher();

    store.upsertProfile(makeChromiumProfile("bkgkv15e", "Tech Profile"));

    // Build a synthetic legacy Maitian directory with bilibili + domestic 3 platforms
    const legacyDir = join(root, "legacy-maitian-tech");
    mkdirSync(join(legacyDir, "data"), { recursive: true });
    writeFileSync(
      join(legacyDir, "config.json"),
      JSON.stringify({
        aliasmodeProfileId: "bkgkv15e",
        rootPath: join(root, "publish-demo"),
        platforms: ["douyin", "xhs", "channels", "bilibili"],
        batches: [["douyin", "bilibili"], ["xhs", "channels"]],
        manualPlatforms: ["bilibili"],
        keepAliveMinutes: 45,
      }),
      "utf8",
    );

    const legacyDb = new Database(join(legacyDir, "data", "hub.db"));
    legacyDb.exec(`
      CREATE TABLE episodes (id TEXT PRIMARY KEY, episode INTEGER, name TEXT, dir TEXT, schedule TEXT, created_at TEXT);
      CREATE TABLE tasks (episode_id TEXT, platform TEXT, state TEXT, detail TEXT, url TEXT, tab_id INTEGER, updated_at TEXT, PRIMARY KEY (episode_id, platform));
      CREATE TABLE metrics (day TEXT, episode_id TEXT, platform TEXT, views INTEGER, likes INTEGER, comments INTEGER, favorites INTEGER, shares INTEGER, extra_json TEXT, collected_at TEXT, PRIMARY KEY (day, episode_id, platform));
      CREATE TABLE samples (ts TEXT, episode_id TEXT, platform TEXT, views INTEGER, likes INTEGER, comments INTEGER, favorites INTEGER, shares INTEGER);
      CREATE TABLE followers (day TEXT, platform TEXT, total INTEGER, gain INTEGER, loss INTEGER, source TEXT, collected_at TEXT, PRIMARY KEY (day, platform));
      CREATE TABLE snapshots (episode_id TEXT PRIMARY KEY, publish_json TEXT, taken_at TEXT);
      CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, episode_id TEXT, platform TEXT, action TEXT, result TEXT);
      CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    `);

    const nowIso = new Date().toISOString();
    const today = new Date(Date.now() + 8 * 3_600_000).toISOString().slice(0, 10);
    legacyDb
      .query("INSERT INTO episodes VALUES (?, ?, ?, ?, ?, ?)")
      .run("ep01", 1, "第一期 AI 实测", join(root, "publish-demo", "ep01"), nowIso, nowIso);
    legacyDb
      .query("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run("ep01", "douyin", "published", "已发布", "https://douyin.com/video/1", null, nowIso);
    legacyDb
      .query("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run("ep01", "bilibili", "failed", "B站废弃", "", null, nowIso);
    legacyDb
      .query("INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(today, "ep01", "douyin", 12500, 320, 45, 110, 28, "{}", nowIso);
    legacyDb
      .query("INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(today, "ep01", "bilibili", 99999, 1, 1, 1, 1, "{}", nowIso);
    legacyDb
      .query("INSERT INTO followers VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(today, "douyin", 5200, 68, 2, "live", nowIso);
    legacyDb
      .query("INSERT INTO followers VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(today, "bilibili", 8888, 0, 0, "live", nowIso);
    legacyDb
      .query("INSERT INTO meta VALUES (?, ?)")
      .run("login:channels", "ok");
    legacyDb
      .query("INSERT INTO meta VALUES (?, ?)")
      .run("loginSince:channels", String(Date.now() - 5 * 3_600_000));
    legacyDb
      .query("INSERT INTO meta VALUES (?, ?)")
      .run("login:bilibili", "expired");
    legacyDb
      .query("INSERT INTO logs (ts, episode_id, platform, action, result) VALUES (?, ?, ?, ?, ?)")
      .run(nowIso, "ep01", "douyin", "state", "抖音已发布");
    legacyDb
      .query("INSERT INTO logs (ts, episode_id, platform, action, result) VALUES (?, ?, ?, ?, ?)")
      .run(nowIso, "ep01", "bilibili", "state", "B站垃圾日志");
    legacyDb.close();

    const runtime = new MaitianOpsRuntime({ stateRoot: root, paths, store, launcher, log: () => {} });
    runtime.start();

    try {
      // Import twice to verify idempotency
      const res1 = await runtime.handleRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian/import-legacy", "POST", { dirs: [legacyDir] }),
        "/import-legacy",
      );
      expect(res1.status).toBe(200);

      const res2 = await runtime.handleRequest(
        jsonReq("http://127.0.0.1/ui/api/plugins/maitian/import-legacy", "POST", { dirs: [legacyDir] }),
        "/import-legacy",
      );
      const body2 = (await res2.json()) as any;
      expect(body2.imported[0].logs).toBe(0); // idempotent log deduplication

      const matrix = runtime.buildMatrixOverview();
      expect(matrix.kpi.accountCount).toBe(1);
      expect(matrix.kpi.totalFans).toBe(5200); // excludes bilibili 8888!
      expect(matrix.kpi.views7d).toBe(0); // no verified publication or earlier baseline

      const acctCard = matrix.accounts[0]!;
      expect(acctCard.account.platforms).toEqual(["douyin", "xhs", "channels"]);
      expect(acctCard.account.keepAliveMinutes).toBe(45);
      const channelsHealth = acctCard.platformHealth.find((h) => h.platform === "channels");
      expect(channelsHealth?.status).toBe("ok");
      expect(channelsHealth?.keptHours).toBeGreaterThanOrEqual(4.9);

      const overview = runtime.buildAccountOverview(acctCard.account.id)!;
      expect(overview.fans.platforms.douyin?.total).toBe(5200);
      expect(overview.fans.platforms.bilibili).toBeUndefined();
      expect(Array.isArray(overview.fans.series.douyin)).toBe(true);
      expect(overview.fans.series.bilibili).toBeUndefined();
      expect(overview.episodes).toHaveLength(1);
      expect(overview.episodes[0]!.views).toBe(12500); // excludes bilibili 99999!
      expect(overview.episodes[0]!.tasks.map((t: any) => t.platform)).not.toContain("bilibili");
      expect(overview.feed.some((l) => l.platform === "bilibili")).toBe(false);
    } finally {
      await runtime.stop();
      store.close();
    }
  });

  test("enforces per-account mutex while running different accounts concurrently and persists session + auto-closes only background-opened browsers", async () => {
    const root = makeTempStateRoot();
    const paths = statePaths(root);
    const store = new ProfileStore(paths.database);
    const { launcher, started, stopped, captured } = createFakeLauncher({
      reattachedByProfile: {
        prof_closed: false, // opened silently by background job -> should auto-close
        prof_open: true,    // already open by user -> must NOT be closed!
      },
    });

    store.upsertProfile(makeChromiumProfile("prof_closed", "Closed Env"));
    store.upsertProfile(makeChromiumProfile("prof_open", "User Open Env"));

    let resolveAcc1Gate!: (val: any) => void;
    const acc1Gate = new Promise((res) => {
      resolveAcc1Gate = res;
    });

    const mockWorkerRunner = ((req: any) => {
      if (req.wsUrl.includes("prof_closed")) {
        return { promise: acc1Gate, abort: () => {} };
      }
      return {
        promise: Promise.resolve({
          douyin: { ok: true, total: 3100, history: [] },
          xhs: { ok: true, total: 900, history: [] },
          channels: { ok: true, total: 500, history: [] },
        }),
        abort: () => {},
      };
    }) as any;

    const runtime = new MaitianOpsRuntime(
      { stateRoot: root, paths, store, launcher, log: () => {} },
      mockWorkerRunner,
    );
    runtime.start();

    try {
      const acc1 = runtime.store.upsertAccount({
        id: "acc_closed",
        name: "账号A",
        profileId: "prof_closed",
        rootPath: join(root, "p1"),
      });
      const acc2 = runtime.store.upsertAccount({
        id: "acc_open",
        name: "账号B",
        profileId: "prof_open",
        rootPath: join(root, "p2"),
      });

      // Launch async keepalive on acc1 (holds lock until acc1Gate resolves)
      const start1 = await runtime.handleRequest(
        jsonReq(`http://127.0.0.1/ui/api/plugins/maitian/accounts/${acc1.id}/action`, "POST", { type: "keepalive" }),
        `/accounts/${acc1.id}/action`,
      );
      expect(start1.status).toBe(200);

      // Duplicate request on acc1 must return 409 Conflict immediately
      const dup1 = await runtime.handleRequest(
        jsonReq(`http://127.0.0.1/ui/api/plugins/maitian/accounts/${acc1.id}/action`, "POST", { type: "followers" }),
        `/accounts/${acc1.id}/action`,
      );
      expect(dup1.status).toBe(409);

      // Concurrent request on acc2 (wait: true) runs in parallel without being blocked by acc1!
      const parallelAcc2 = await runtime.handleRequest(
        jsonReq(`http://127.0.0.1/ui/api/plugins/maitian/accounts/${acc2.id}/action`, "POST", {
          type: "followers",
          wait: true,
        }),
        `/accounts/${acc2.id}/action`,
      );
      expect(parallelAcc2.status).toBe(200);
      expect(captured).toContain("prof_open");
      expect(stopped).not.toContain("prof_open"); // user-opened browser was NOT closed!

      // Now finish acc1 keepalive
      resolveAcc1Gate({
        douyin: { status: "ok", url: "https://creator.douyin.com/creator-micro/home", reason: "" },
        xhs: { status: "ok", url: "https://creator.xiaohongshu.com/publish/publish", reason: "" },
        channels: { status: "expired", url: "https://channels.weixin.qq.com/login", reason: "需要重新扫码" },
      });
      await new Promise((r) => setTimeout(r, 30));

      expect(started).toContain("prof_closed");
      expect(captured).toContain("prof_closed");
      expect(stopped).toContain("prof_closed"); // background-launched browser WAS auto-closed!

      const health = runtime.store.listPlatformHealth(acc1.id);
      expect(health.find((h) => h.platform === "douyin")?.loginStatus).toBe("ok");
      expect(health.find((h) => h.platform === "channels")?.loginStatus).toBe("expired");
      expect(health.find((h) => h.platform === "channels")?.lastError).toBe("需要重新扫码");
    } finally {
      await runtime.stop();
      store.close();
    }
  });
});

// This CDP fixture executes the actual Worker expressions against a small DOM surface.
// Selectors, closed-shadow node trees and CDP packets follow worker-source.js contracts.
const workerPages = {
  douyin: { url: "https://creator.douyin.com/creator-micro/content/post/video", title: 'input[placeholder="填写作品标题，为作品获得更多流量"]', text: "作品管理 发布作品" },
  xhs: { url: "https://creator.xiaohongshu.com/publish/publish", title: 'input[placeholder="填写标题会有更多赞哦"]', text: "发布笔记 笔记管理" },
  channels: { url: "https://channels.weixin.qq.com/platform/post/create", title: 'input[placeholder="填写短标题有机会获得更多流量"]', text: "内容管理 发表视频" },
};
type WorkerPlatform = keyof typeof workerPages;

function fakeWorkerCdp(platform: WorkerPlatform, options: {
  url?: string; text?: string; title?: string; label?: string; date?: string; time?: string;
  fail?: string; provisionalUrl?: "" | "about:blank"; bodyMissingOnFirstRead?: boolean; hold?: string; confirm?: string; disabled?: boolean;
  stalledCreatorList?: boolean;
  channelsWorkList?: boolean;
  channelsManager?: { continueFlag: boolean; totalCount: number };
  channelsVerification?: "hidden" | "visible";
  douyinCoverChecking?: boolean;
} = {}) {
  const page = workerPages[platform];
  let clicks = 0;
  let reads = 0;
  let evaluations = 0;
  let navigations = 0;
  let coverChecks = 0;
  let coverStateAtClick = "";
  let body = options.text ?? page.text;
  const commands: string[] = [];
  const navigationUrls: string[] = [];
  let signalHeld!: () => void;
  let signalClosed!: () => void;
  const held = new Promise<void>(resolve => { signalHeld = resolve; });
  const closed = new Promise<void>(resolve => { signalClosed = resolve; });
  const label = options.label ?? (platform === "channels" ? "发表" : "发布");
  const visible = () => [{}];
  const messages: Array<{ innerText: string; getClientRects: typeof visible }> = [];
  const click = () => {
    coverStateAtClick = options.douyinCoverChecking && coverChecks < 2 ? "封面检测中99%" : "封面效果检测通过";
    clicks++;
    if (options.confirm !== undefined) body = options.confirm;
    else messages.push({ innerText: label.startsWith("定时") ? "定时发布成功" : "发布成功", getClientRects: visible });
  };
  const title = { value: options.title ?? "测试标题", getClientRects: visible };
  const inputs = [title, ...[options.date, options.time].filter((v): v is string => v !== undefined).map(value => ({ value, getClientRects: visible }))];
  const button = { innerText: label, disabled: options.disabled ?? false, className: "bg-red", getClientRects: visible, getAttribute: () => null, scrollIntoView() {},
    getBoundingClientRect: () => ({ left: 10, right: 60, top: 10, bottom: 40 }), click };
  const note = {
    getAttribute: () => '{"noteTarget":{"value":{"noteId":"123"}}}',
    querySelector: (selector: string) => selector === ".note-card__title" ? { innerText: "测试标题" } : null,
    querySelectorAll: (selector: string) => selector.includes("status") ? [{ innerText: "已发布" }] : [],
    innerText: "测试标题\n已发布",
  };
  const noteResponse = {
    code: 0, success: true, data: { page: -1, has_more: false, notes: [
      { id: "456", display_title: "测试标题", permission_code: 0, permission_msg: "", tab_status: 1, schedule_post_time: 0, visible_time: 1764000000 },
      { id: "123", display_title: "目标标题", permission_code: 0, permission_msg: "", tab_status: 1, schedule_post_time: 0, visible_time: 1764000000 },
    ] },
  };
  const channelsPost = {
    objectId: "post-123", createTime: 1764000000, status: 1, visibleType: 1,
    desc: { description: "测试正文", media: [{ url: "https://finder.video.qq.com/export?encfilekey=123&token=new" }] },
  };
  const channelsCard = {
    __vueParentComponent: { props: { post: channelsPost } },
    innerText: "测试正文\n2025年11月24日 22:40",
    querySelector: (selector: string) => selector === ".post-time" ? { innerText: "2025年11月24日 22:40", getClientRects: visible } : null,
    querySelectorAll: () => [],
  };
  const root = {
    get textContent() { return body + (options.channelsVerification ? "\n扫码验证" : ""); },
    querySelector(selector: string): unknown {
      if (selector === page.title) return title;
      if (selector === "wujie-app") return { shadowRoot: root };
      if (selector === "xhs-publish-btn") return {};
      if (selector === ".post-feed-item" && options.channelsWorkList) return {};
      return null;
    },
    querySelectorAll(selector: string) {
      if (selector === ".note-card") return navigations > 1 ? [note] : [];
      if (selector === ".post-feed-item") return options.channelsManager ? [channelsCard] : [];
      if (selector.includes('role="alert"')) return messages;
      if (selector.includes('pagination')) return [];
      if (selector === "input") return inputs;
      if (selector === "input[type=file]") return [];
      if (selector === "button" || selector === "button,a,[class*=btn]") return [button];
      if (selector === "[data-mention]") return [];
      if (selector === '[class*="coverChecking"]') {
        const innerText = options.douyinCoverChecking && coverChecks++ === 0 ? "封面检测中99%" : "封面效果检测通过";
        return [{ innerText, getClientRects: visible }];
      }
      throw new Error("Fixture has no DOM contract for " + selector);
    },
  };
  const document = {
    ...root, readyState: "complete", body: { get innerText() { return options.stalledCreatorList && navigations < 2 ? "" : body; } },
    elementFromPoint: () => button,
    createTreeWalker: () => {
      const nodes = options.channelsVerification ? [{ nodeValue: "扫码验证", parentElement: {} }] : [];
      return { nextNode: () => nodes.shift() ?? null };
    },
    createRange: () => ({ selectNodeContents() {}, getClientRects: () => options.channelsVerification === "visible" ? [{ width: 100, height: 20 }] : [] }),
  };
  const context = createContext({ document, location: new URL(options.url ?? page.url), NodeFilter: { SHOW_TEXT: 4 }, getComputedStyle: () => ({ visibility: "visible" }) });
  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, server) {
      if (server.upgrade(req)) return;
      return new Response("WebSocket required", { status: 400 });
    },
    websocket: {
      close() { signalClosed(); },
      message(ws, message) {
        const m = JSON.parse(String(message));
        commands.push(m.method);
        if (m.method === options.hold) { signalHeld(); return; }
        if (m.method === options.fail) { ws.send(JSON.stringify({ id: m.id, error: { message: "fixture " + m.method + " failure" } })); return; }
        let result: unknown;
        switch (m.method) {
          case "Target.setDiscoverTargets": case "Target.closeTarget": case "Page.enable": case "DOM.enable": case "Network.enable": result = {}; break;
          case "Target.createTarget": result = { targetId: "fixture-page" }; break;
          case "Page.navigate": {
            navigations++;
            navigationUrls.push(m.params.url);
            result = { frameId: "fixture-frame" };
            if ((options.stalledCreatorList && navigations > 1) || options.channelsManager) {
              const requestId = "note-response";
              const url = platform === "channels" ? "https://channels.weixin.qq.com/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list"
                : "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted";
              const response = { url, status: platform === "channels" ? 201 : 200 };
              ws.send(JSON.stringify({ sessionId: "fixture-session", method: "Network.responseReceived",
                params: { requestId: "preflight", type: "Preflight", response: { url, status: 204 } } }));
              ws.send(JSON.stringify({ sessionId: "fixture-session", method: "Network.responseReceived", params: { requestId, type: "XHR", response } }));
              ws.send(JSON.stringify({ sessionId: "fixture-session", method: "Network.loadingFinished", params: { requestId } }));
            }
            break;
          }
          case "Target.attachToTarget": result = { sessionId: "fixture-session" }; break;
          case "Target.getTargetInfo": result = { targetInfo: { url: options.provisionalUrl !== undefined && reads++ === 0 ? options.provisionalUrl : options.url ?? page.url, title: "创作者中心" } }; break;
          case "Target.getTargets": result = { targetInfos: [{ type: "page", targetId: "fixture-page", url: options.url ?? page.url }] }; break;
          case "Page.captureScreenshot": result = { data: "ZmFrZQ==" }; break;
          case "Network.getResponseBody": {
            const response = platform === "channels"
              ? { errCode: 0, data: { list: [channelsPost], ...options.channelsManager } }
              : noteResponse;
            result = { body: JSON.stringify(response), base64Encoded: false };
            break;
          }
          case "Runtime.evaluate": {
            try {
              const pageDocument = options.bodyMissingOnFirstRead && evaluations++ === 0 ? { ...document, body: null } : document;
              context.document = pageDocument;
              const value = runInContext(m.params.expression, context);
              result = m.params.returnByValue ? { result: { value } } : { result: { objectId: "publish-element" } };
            } catch (error) {
              result = { exceptionDetails: { text: String(error) } };
            }
            break;
          }
          case "DOM.describeNode": result = { node: { nodeName: "XHS-PUBLISH-BTN", nodeType: 1, shadowRoots: [{ nodeName: "#document-fragment", nodeType: 11, children: [{ nodeName: "BUTTON", nodeType: 1, backendNodeId: 42, attributes: ["class", "bg-red", ...(options.disabled ? ["disabled", ""] : [])], children: [{ nodeType: 3, nodeName: "#text", nodeValue: label }] }] }] } }; break;
          case "DOM.getBoxModel": result = { model: { width: 100, height: 30, content: [0, 0, 100, 0, 100, 30, 0, 30] } }; break;
          case "Input.dispatchMouseEvent": if (m.params.type === "mouseReleased") click(); result = {}; break;
          default: ws.send(JSON.stringify({ id: m.id, error: { message: "Unsupported fixture CDP method: " + m.method } })); return;
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  return { wsUrl: `ws://127.0.0.1:${server.port}`, commands, navigationUrls, held, closed, get clicks() { return clicks; },
    get coverStateAtClick() { return coverStateAtClick; }, stop: () => server.stop(true) };
}

function workerSubmitRequest(platform: WorkerPlatform, wsUrl: string, schedule?: string) {
  return { op: "submit" as const, wsUrl, payload: { platform, epDir: "", project: { ...(schedule === undefined ? {} : { schedule }), platforms: { [platform]: { title: "测试标题", shortTitle: "测试标题" } } } } };
}

describe("Real isolated Maitian Worker over loopback CDP", () => {
  for (const platform of Object.keys(workerPages) as WorkerPlatform[]) {
    for (const op of ["keepalive", "doctor"] as const) {
      const douyinDiagnosis = op === "doctor" && platform === "douyin";
      const url = douyinDiagnosis ? KEEP_ALIVE_URLS.douyin! : workerPages[platform].url;
      const text = douyinDiagnosis ? '{"status_code":0,"user":{"uid":"123"}}' : workerPages[platform].text;
      for (const scenario of [
        { name: "后台正文", options: {}, status: "ok" },
        { name: "明确登录提示", options: { text: douyinDiagnosis ? '{"status_code":8}' : "请使用微信扫码 密码登录" }, status: "expired" },
        { name: "登录地址", options: { url: new URL("/login", url).href }, status: "expired" },
        { name: "错误页", options: { url: "chrome-error://chromewebdata/" }, status: "error" },
        { name: "域名伪装", options: { url: workerPages[platform].url.replace(".com/", ".com.evil.invalid/") }, status: "error" },
        { name: "导航失败", options: { fail: "Target.createTarget" }, status: "error" },
        { name: "读取失败", options: { fail: "Runtime.evaluate" }, status: "error" },
      ]) {
        test(`${platform} ${op}: ${scenario.name}`, async () => {
          const cdp = fakeWorkerCdp(platform, { url, text, ...scenario.options });
          const handle = runMaitianIsolatedWorker({ op, wsUrl: cdp.wsUrl, payload: op === "doctor" ? { platforms: [platform] } : { urlsByPlatform: { [platform]: workerPages[platform].url } } });
          try {
            const result = await handle.promise;
            expect(result[platform].status).toBe(scenario.status);
            expect(typeof result[platform].url).toBe("string");
            expect(result[platform].reason.length).toBeGreaterThan(0);
          } finally { handle.abort(); cdp.stop(); }
        });
      }
    }
    for (const scheduled of [true, false]) {
      const expectedLabel = platform === "channels" ? (scheduled ? "定时发表" : "发表") : (scheduled ? "定时发布" : "发布");
      const oppositeLabel = platform === "channels" ? (scheduled ? "发表" : "定时发表") : (scheduled ? "发布" : "定时发布");
      for (const label of [expectedLabel, oppositeLabel, "发布并推广"]) {
        test(`${platform}: ${scheduled ? "定时" : "立即"} mode only clicks exact ${expectedLabel}, offered ${label}`, async () => {
          const cdp = fakeWorkerCdp(platform, { label, date: "2026-12-01", time: "12:00" });
          const handle = runMaitianIsolatedWorker(workerSubmitRequest(platform, cdp.wsUrl, scheduled ? "2026-12-01T12:00:00+08:00" : undefined), event => {
            expect(event.state).toBe("submission_unknown");
            expect(cdp.clicks).toBe(0);
          });
          try {
            const result = await handle.promise;
            expect(cdp.clicks).toBe(label === expectedLabel ? 1 : 0);
            expect(result.state).toBe(label === expectedLabel ? (scheduled ? "scheduled" : "published") : "awaiting_user");
          } finally { handle.abort(); cdp.stop(); }
        });
      }
    }
    for (const mismatch of [{ title: "测试 标题" }, { time: "13:00" }, { date: "" }, { disabled: true }]) {
      test(`${platform}: refuses title/time/unreadable/disabled gate ${JSON.stringify(mismatch)}`, async () => {
        const cdp = fakeWorkerCdp(platform, { label: platform === "channels" ? "定时发表" : "定时发布", date: "2026-12-01", time: "12:00", ...mismatch });
        const handle = runMaitianIsolatedWorker(workerSubmitRequest(platform, cdp.wsUrl, "2026-12-01T12:00:00+08:00"));
        try { expect((await handle.promise).state).toBe("awaiting_user"); expect(cdp.clicks).toBe(0); }
        finally { handle.abort(); cdp.stop(); }
      });
    }
    test(`${platform}: evaluation failure rejects instead of fake success`, async () => {
      const cdp = fakeWorkerCdp(platform, { fail: "Runtime.evaluate" });
      const handle = runMaitianIsolatedWorker(workerSubmitRequest(platform, cdp.wsUrl));
      try { await expect(handle.promise).rejects.toThrow("Runtime.evaluate"); expect(cdp.clicks).toBe(0); }
      finally { handle.abort(); cdp.stop(); }
    });
  }

  test("Douyin waits for the cover check before clicking release", async () => {
    const cdp = fakeWorkerCdp("douyin", { douyinCoverChecking: true });
    const handle = runMaitianIsolatedWorker(workerSubmitRequest("douyin", cdp.wsUrl), () => {});
    try {
      expect((await handle.promise).state).toBe("published");
      expect(cdp.coverStateAtClick).toBe("封面效果检测通过");
      expect(cdp.clicks).toBe(1);
    } finally { handle.abort(); cdp.stop(); }
  });

  test("unrelated published text cannot confirm a new click or make it safe to retry", async () => {
    const cdp = fakeWorkerCdp("douyin", { text: "已发表 32 篇", confirm: "已发表 32 篇" });
    const handle = runMaitianIsolatedWorker(workerSubmitRequest("douyin", cdp.wsUrl), () => {});
    try {
      expect(await handle.promise).toMatchObject({ state: "submission_unknown", detail: expect.stringContaining("勿重复点击") });
      expect(cdp.clicks).toBe(1);
    } finally { handle.abort(); cdp.stop(); }
  }, 20000);

  test("Channels gates publication on a visible verification prompt, not its hidden dialog template", async () => {
    await Promise.all((["hidden", "visible"] as const).map(async channelsVerification => {
      const cdp = fakeWorkerCdp("channels", { channelsVerification });
      const handle = runMaitianIsolatedWorker(workerSubmitRequest("channels", cdp.wsUrl), () => {});
      try {
        expect((await handle.promise).state).toBe(channelsVerification === "visible" ? "awaiting_user" : "published");
        expect(cdp.clicks).toBe(channelsVerification === "visible" ? 0 : 1);
      } finally { handle.abort(); cdp.stop(); }
    }));
  });

  for (const provisionalUrl of ["", "about:blank"] as const) {
    test("waits for provisional creator URL " + JSON.stringify(provisionalUrl), async () => {
      const cdp = fakeWorkerCdp("xhs", { provisionalUrl });
      const handle = runMaitianIsolatedWorker({ op: "doctor", wsUrl: cdp.wsUrl, payload: { platforms: ["xhs"] } });
      try { expect((await handle.promise).xhs.status).toBe("ok"); }
      finally { handle.abort(); cdp.stop(); }
    });
  }
  test("keepalive waits for the creator document to have a body after navigation", async () => {
    const cdp = fakeWorkerCdp("douyin", { bodyMissingOnFirstRead: true });
    const handle = runMaitianIsolatedWorker({ op: "keepalive", wsUrl: cdp.wsUrl, payload: { urlsByPlatform: { douyin: workerPages.douyin.url } } });
    try { expect((await handle.promise).douyin.status).toBe("ok"); }
    finally { handle.abort(); cdp.stop(); }
  });
  test("channels keepalive recognizes the real login.html redirect before evaluating the page", async () => {
    const cdp = fakeWorkerCdp("channels", { url: "https://channels.weixin.qq.com/login.html", fail: "Runtime.evaluate" });
    const handle = runMaitianIsolatedWorker({ op: "keepalive", wsUrl: cdp.wsUrl, payload: { urlsByPlatform: { channels: workerPages.channels.url } } });
    try { expect((await handle.promise).channels.status).toBe("expired"); }
    finally { handle.abort(); cdp.stop(); }
  });
  test("channels keepalive uses the authenticated works list without loading the upload form", async () => {
    const url = "https://channels.weixin.qq.com/platform/post/list";
    const cdp = fakeWorkerCdp("channels", { url, channelsWorkList: true, text: "已发表 2026年11月27日" });
    const handle = runMaitianIsolatedWorker({ op: "keepalive", wsUrl: cdp.wsUrl, payload: { urlsByPlatform: { channels: KEEP_ALIVE_URLS.channels } } });
    try {
      expect((await handle.promise).channels.status).toBe("ok");
      expect(cdp.navigationUrls).toEqual([url]);
    } finally { handle.abort(); cdp.stop(); }
  }, 55000);
  test("Douyin keepalive confirms the signed-in account from the creator JSON without loading the UI", async () => {
    const url = "https://creator.douyin.com/web/api/media/user/info/";
    const cdp = fakeWorkerCdp("douyin", { url, text: JSON.stringify({ status_code: 0, user: { uid: "123" } }) });
    const handle = runMaitianIsolatedWorker({ op: "keepalive", wsUrl: cdp.wsUrl, payload: { urlsByPlatform: { douyin: KEEP_ALIVE_URLS.douyin } } });
    try {
      expect((await handle.promise).douyin.status).toBe("ok");
      expect(cdp.navigationUrls).toEqual([url]);
    } finally { handle.abort(); cdp.stop(); }
  }, 55000);
  test("Douyin keepalive reports a logged-out response from the signed-out creator endpoint", async () => {
    const cdp = fakeWorkerCdp("douyin", { url: KEEP_ALIVE_URLS.douyin, text: '{"status_code":8}' });
    const handle = runMaitianIsolatedWorker({ op: "keepalive", wsUrl: cdp.wsUrl, payload: { urlsByPlatform: { douyin: KEEP_ALIVE_URLS.douyin } } });
    try { expect((await handle.promise).douyin.status).toBe("expired"); }
    finally { handle.abort(); cdp.stop(); }
  });
  test("Douyin login diagnosis uses the same authenticated endpoint as keepalive", async () => {
    const url = KEEP_ALIVE_URLS.douyin!;
    const cdp = fakeWorkerCdp("douyin", { url, text: JSON.stringify({ status_code: 0, user: { uid: "123", nickname: "数据中心" } }) });
    const handle = runMaitianIsolatedWorker({ op: "doctor", wsUrl: cdp.wsUrl, payload: { platforms: ["douyin"] } });
    try {
      expect((await handle.promise).douyin.status).toBe("ok");
      expect(cdp.navigationUrls).toEqual([url]);
    } finally { handle.abort(); cdp.stop(); }
  });
  test("status recall reopens a settled blank creator page and reads its delayed work list", async () => {
    const root = makeTempStateRoot();
    const url = "https://creator.xiaohongshu.com/new/note-manager";
    const workUrl = "https://www.xiaohongshu.com/explore/123";
    mkdirSync(join(root, "lib"));
    writeFileSync(join(root, "lib", "cdp.js"), "export {};");
    writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs"]; export const ADAPTERS = { xhs: {} };');
    const cdp = fakeWorkerCdp("xhs", { url, provisionalUrl: "", stalledCreatorList: true });
    const handle = runMaitianIsolatedWorker({ op: "sync", wsUrl: cdp.wsUrl, pluginDir: root, payload: {
      project: { platforms: { xhs: { title: "测试标题" } } }, platforms: ["xhs"], workUrls: { xhs: workUrl },
    } });
    try { expect((await handle.promise).xhs).toMatchObject({ status: "已发布", url: workUrl }); }
    finally { handle.abort(); cdp.stop(); }
  }, 20000);
  test.each([
    { code: 102, time: 1764000000, expected: { status: "已发布", time: 1764000000000 } },
    { code: 141, time: undefined, expected: { status: "审核中", time: null } },
  ])("Douyin status recall returns the exact work for creator status $code", async ({ code, time, expected }) => {
    const root = makeTempStateRoot();
    mkdirSync(join(root, "lib"));
    writeFileSync(join(root, "lib", "cdp.js"), "export {};");
    writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} };');
    const url = "https://creator.douyin.com/janus/douyin/creator/pc/work_list?status=0&count=12&max_cursor=0&scene=star_atlas&device_platform=android&aid=1128";
    const realWork = { aweme_id: "123", item_title: "测试标题", desc: "测试标题 #标签", publish_time: time, status_value: code,
      status: { is_delete: false, is_private: false, is_prohibited: false, in_reviewing: false } };
    const cdp = fakeWorkerCdp("douyin", { url, text: JSON.stringify({ status_code: 0, has_more: 0, aweme_list: [
      { ...realWork, aweme_id: "456", item_title: "测试标题续集", desc: "测试标题续集 #另一期" }, realWork,
    ] }) });
    const h = runMaitianIsolatedWorker({ op: "sync", wsUrl: cdp.wsUrl, pluginDir: root, payload: {
      project: { platforms: { douyin: { title: "测试标题" } } }, platforms: ["douyin"], workUrls: {},
    } });
    try { expect((await h.promise).douyin).toMatchObject({ ...expected, url: "https://www.douyin.com/video/123" }); }
    finally { h.abort(); cdp.stop(); }
  });
  test("Channels resolves a missing link only after the creator list confirms the complete inventory", async () => {
    const root = makeTempStateRoot();
    mkdirSync(join(root, "lib"));
    writeFileSync(join(root, "lib", "cdp.js"), "export {};");
    writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["channels"]; export const ADAPTERS = { channels: {} };');
    await Promise.all([true, false].map(async continueFlag => {
      const cdp = fakeWorkerCdp("channels", {
        url: "https://channels.weixin.qq.com/platform/post/list", channelsManager: { continueFlag, totalCount: continueFlag ? 2 : 1 },
      });
      const handle = runMaitianIsolatedWorker({ op: "sync", wsUrl: cdp.wsUrl, pluginDir: root, payload: {
        project: { platforms: { channels: { body: "测试正文" } } }, platforms: ["channels"], workUrls: {},
      } });
      try {
        expect((await handle.promise).channels).toMatchObject(continueFlag
          ? { status: "状态未确认", url: "", note: expect.stringContaining("加载完整") }
          : { status: "已发布", url: "https://finder.video.qq.com/export?encfilekey=123&token=new" });
      } finally { handle.abort(); cdp.stop(); }
    }));
  });
  test("terminal blank or missing positive evidence stays an error", async () => {
    await Promise.all([{ url: "about:blank" }, { text: "加载中" }].map(async options => {
      const cdp = fakeWorkerCdp("xhs", options);
      const handle = runMaitianIsolatedWorker({ op: "doctor", wsUrl: cdp.wsUrl, payload: { platforms: ["xhs"] } });
      try { expect((await handle.promise).xhs.status).toBe("error"); }
      finally { handle.abort(); cdp.stop(); }
    }));
  }, 55000);
  test("abort rejects the pending operation and closes its real Worker socket", async () => {
    const cdp = fakeWorkerCdp("douyin", { hold: "Target.createTarget" });
    const handle = runMaitianIsolatedWorker({ op: "doctor", wsUrl: cdp.wsUrl, payload: { platforms: ["douyin"] } });
    try {
      await cdp.held;
      handle.abort();
      await expect(handle.promise).rejects.toThrow("已中止");
      await cdp.closed;
      handle.abort();
      expect(cdp.commands).not.toContain("Runtime.evaluate");
    } finally { handle.abort(); cdp.stop(); }
  });

  for (const failProgress of [false, true]) {
    test(`run respects manualPlatforms and progress callback failure=${failProgress}`, async () => {
      const root = makeTempStateRoot();
      mkdirSync(join(root, "lib"));
      writeFileSync(join(root, "lib", "cdp.js"), "export const fixture = true;");
      writeFileSync(join(root, "lib", "publish.js"), `export const ADAPTERS = { douyin: {} };
export async function run(ep, options) {
  const tab = await globalThis.chrome.tabs.create({ url: ${JSON.stringify(workerPages.douyin.url)} });
  options.onChange({ id: 'douyin', status: '已填写', tabId: tab.id, logs: [] });
}`);
      const cdp = fakeWorkerCdp("douyin");
      const progress: string[] = [];
      const handle = runMaitianIsolatedWorker({ op: "run", wsUrl: cdp.wsUrl, pluginDir: root, payload: { epDir: root, project: { platforms: { douyin: { title: "测试标题" } } }, batches: [["douyin"]], manualPlatforms: ["douyin"] } }, event => {
        if (failProgress) throw new Error("state write failure");
        progress.push(event.state!);
      });
      try {
        if (failProgress) await expect(handle.promise).rejects.toThrow("state write failure");
        else {
          expect((await handle.promise).douyin.state).toBe("awaiting_user");
          expect(progress).toEqual(["filled", "awaiting_user"]);
        }
        expect(cdp.clicks).toBe(0);
      } finally { handle.abort(); cdp.stop(); }
    });
  }

  test("release distinguishes a timed-out upload page from a confirmed login prompt", async () => {
    const root = makeTempStateRoot();
    mkdirSync(join(root, "lib"));
    writeFileSync(join(root, "lib", "cdp.js"), "export {};");
    const uploadPage = JSON.stringify(workerPages.xhs.url);
    writeFileSync(join(root, "lib", "publish.js"), `export const ADAPTERS = { douyin: {}, xhs: { url: ${uploadPage} } };
export async function run(project, { onChange }) {
  const tab = await chrome.tabs.create({ url: ${uploadPage} });
  onChange({ id: 'douyin', status: '未登录', tabId: null, logs: [{ kind: 'err', msg: '抖音没有登录（跳到了登录页），这个平台先跳过；登录后可以单独重填' }] });
  onChange({ id: 'xhs', status: '未登录', tabId: tab.id, logs: [{ kind: 'err', msg: '上传页 60 秒没打开（可能没登录或网络慢），这个平台先跳过；登录后可以单独重填' }] });
}`);
    const cdp = fakeWorkerCdp("xhs");
    const logs: string[] = [];
    const handle = runMaitianIsolatedWorker({ op: "run", wsUrl: cdp.wsUrl, pluginDir: root, payload: {
      epDir: root, project: { platforms: { douyin: {}, xhs: {} } }, batches: [["douyin", "xhs"]],
    } }, event => { if (event.kind === "log") logs.push(event.message!); });
    try {
      expect(await handle.promise).toMatchObject({ douyin: { state: "not_logged_in" }, xhs: { state: "failed" } });
      expect(logs).toEqual([expect.stringContaining('"documentState":"complete"')]);
      expect(cdp.clicks).toBe(0);
    } finally { handle.abort(); cdp.stop(); }
  });
});

function opsFixture(worker?: MaitianWorkerRunner, options?: { now?: () => number; keepGuards?: boolean; feishuApiBase?: string; feishuEnvPath?: string }) {
  const root = makeTempStateRoot();
  const projects = join(root, "projects");
  const adapter = join(root, "adapter");
  mkdirSync(projects);
  mkdirSync(join(adapter, "lib"), { recursive: true });
  writeFileSync(join(adapter, "lib", "publish.js"), "export const ADAPTERS = {};");
  writeFileSync(join(adapter, "lib", "cdp.js"), "export {};");
  const profiles = new ProfileStore(statePaths(root).database);
  const appConfig = new AppConfigStore(statePaths(root).config);
  appConfig.write({ version: 1, mode: "local", localAnalytics: false });
  const browser = createFakeLauncher();
  const ctx = { stateRoot: root, store: profiles, launcher: browser.launcher, appConfig, log: () => {} };
  const runtime = new MaitianOpsRuntime(ctx, worker, {
    now: options?.now,
    feishuApiBase: options?.feishuApiBase,
    feishuEnvPath: options?.feishuEnvPath,
    allowLoopbackFeishuHttp: true,
  });
  runtime.store.saveGlobalSettings({
    pluginDir: adapter,
    ...(options?.keepGuards ? {} : { nightPublishGuard: false, staggerMinutes: 0, idleCloseBrowserMinutes: 0 }),
  });

  function request(path: string, method = "GET", body?: unknown) {
    const url = "http://127.0.0.1/ui/api/plugins/maitian" + path;
    const subPath = path.split("?", 1)[0]!;
    return runtime.handleRequest(body === undefined ? new Request(url, { method }) : jsonReq(url, method, body), subPath);
  }

  return {
    root, projects, runtime, profiles, appConfig, browser, ctx, request,
    account(input: Partial<OpsAccountInput> = {}) {
      const profileId = input.profileId ?? "profile-a";
      if (!profiles.getProfile(profileId)) profiles.upsertProfile(makeChromiumProfile(profileId, profileId));
      return runtime.store.upsertAccount({
        name: "账号", profileId, rootPath: projects, platforms: ["douyin", "xhs"], keepAlivePlatforms: [],
        autoCollect: false, ...input,
      });
    },
    writeProject(account: OpsAccount, id: string, project: Record<string, unknown> = {}) {
      const dir = join(account.rootPath, id);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "publish.json"), JSON.stringify({
        id, name: id, platforms: { douyin: { title: "测试作品" }, xhs: { title: "测试作品" } }, ...project,
      }));
      return dir;
    },
    async close() {
      await runtime.stop();
      profiles.close();
    },
  };
}

async function waitForOpsIdle(runtime: MaitianOpsRuntime) {
  const deadline = Date.now() + 1500;
  while (runtime.statusSummary().activeJobCount !== 0) {
    if (Date.now() >= deadline) throw new Error("测试任务未在预期内完成");
    await Bun.sleep(5);
  }
}

test("Douyin reads back a click without a receipt and locks the matching work under review", async () => {
  const url = "https://www.douyin.com/video/7712743218065657138";
  const clicked = { state: "submission_unknown", detail: "已点击「发布」，平台尚未确认结果，请人工核对，勿重复点击" };
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "submit") {
        onProgress!({ kind: "task", platform: "douyin", ...clicked });
        return clicked;
      }
      expect(req.op).toBe("sync");
      return { douyin: { status: "审核中", url } };
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account();
    const epDir = f.writeProject(account, "episode");
    f.runtime.registerPlannedDir(account, epDir);
    f.runtime.store.setTask(account.id, "episode", "douyin", "filled");
    f.runtime.store.setMeta(account.id, "fillReceipt:episode:douyin", JSON.stringify({
      launchKey: `ws://127.0.0.1:19222/devtools/browser/${account.profileId}`,
      targetId: "t-dy-1",
      mediaFingerprint: computePlatformMediaFingerprint(epDir, JSON.parse(readFileSync(join(epDir, "publish.json"), "utf8")), "douyin"),
    }));
    const action = (type: string, extra = {}) => f.request(`/accounts/${account.id}/action`, "POST", {
      type, episodeId: "episode", platform: "douyin", wait: true, ...extra,
    });
    const result = await action("submit");
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({ result: { state: "reviewing", url } });
    expect(f.runtime.store.getTask(account.id, "episode", "douyin")).toMatchObject({ state: "reviewing", url });
    expect((await action("mark", { state: "filled", confirmReconciled: true })).status).toBe(409);
    expect((await action("submit")).status).toBe(400);
  } finally { await f.close(); }
});

test("a completed Douyin readback with no match leaves a clicked automatic release locked", async () => {
  const clicked = { state: "submission_unknown", detail: "已点击「发布」，平台尚未确认结果，请勿重复点击" };
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "run") {
        onProgress!({ kind: "task", platform: "douyin", ...clicked });
        return { douyin: clicked };
      }
      expect(req.op).toBe("sync");
      return { douyin: { status: "状态未确认", note: "当前作品列表未找到精确匹配，无法判断作品状态", url: "" } };
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account({ platforms: ["douyin"] });
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode"));
    const action = (type: string, extra = {}) => f.request(`/accounts/${account.id}/action`, "POST", {
      type, episodeId: "episode", platform: "douyin", wait: true, ...extra,
    });
    const result = await action("run");
    expect(result.status).toBe(422);
    expect(await result.json()).toMatchObject({ result: { failures: { douyin: expect.stringContaining("未找到精确匹配") } } });
    expect((await action("mark", { state: "planned", confirmReconciled: true })).status).toBe(409);
    expect(await (await action("run")).json()).toMatchObject({ result: { skippedAll: true } });
    expect(f.runtime.store.getTask(account.id, "episode", "douyin")).toMatchObject({ state: "submission_unknown", url: "" });
  } finally { await f.close(); }
});

test("interrupted releases are read back without opening a submit worker", async () => {
  const worker = ((req) => {
    expect(req.op).toBe("sync");
    return { promise: Promise.resolve({
      douyin: { status: "已发布", url: "https://www.douyin.com/video/123", time: "2026-11-27T01:00:00Z" },
      xhs: { status: "未找到", url: "" },
    }), abort() {} };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account();
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode"));
    f.runtime.store.setTask(account.id, "episode", "douyin", "pending");
    f.runtime.store.setTask(account.id, "episode", "xhs", "awaiting_user", "已点击「发布」，平台尚未确认结果，请人工核对，勿重复点击");
    f.runtime.start();
    const act = (type: string, extra = {}) => f.request(`/accounts/${account.id}/action`, "POST", {
      type, episodeId: "episode", wait: true, ...extra,
    });
    expect((await act("run", { force: true })).status).toBe(409);
    expect((await act("submit", { platform: "xhs" })).status).toBe(400);
    expect(await (await act("run")).json()).toMatchObject({ result: { skippedAll: true } });
    const reply = await act("sync");
    expect(reply.status).toBe(422);
    expect(await reply.json()).toMatchObject({ result: { failures: { xhs: "未找到" } } });
    expect(f.runtime.store.getTask(account.id, "episode", "douyin")).toMatchObject({
      state: "published", url: "https://www.douyin.com/video/123", publishedAt: "2026-11-27T01:00:00.000Z",
    });
    expect(f.runtime.store.getTask(account.id, "episode", "xhs")).toMatchObject({ state: "submission_unknown" });
  } finally {
    await f.close();
  }
});

test("status recall cannot bind another project to the same video with a refreshed signature", async () => {
  const signed = (token: string) => `https://finder.video.qq.com/export?encfilekey=work-123&token=${token}`;
  const worker = (() => ({ promise: Promise.resolve({ channels: { status: "已发布", url: signed("new") } }), abort() {} })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account({ platforms: ["channels"] });
    for (const id of ["original", "different"]) {
      f.runtime.registerPlannedDir(account, f.writeProject(account, id, { platforms: { channels: { body: id } } }));
    }
    f.runtime.store.setTask(account.id, "original", "channels", "published", "", { url: signed("old") });
    const result = await f.request(`/accounts/${account.id}/action`, "POST", { type: "sync", episodeId: "different", wait: true });
    expect(result.status).toBe(422);
    expect(await result.json()).toMatchObject({ result: { failures: { channels: expect.stringContaining("original") } } });
    expect(f.runtime.store.getTask(account.id, "different", "channels")).toMatchObject({ state: "planned", url: "" });
  } finally {
    await f.close();
  }
});

test("a missing work on readback preserves a known pre-submit failure", async () => {
  const worker = (() => ({ promise: Promise.resolve({
    douyin: { status: "状态未确认", url: "" }, xhs: { status: "未找到", url: "" },
  }), abort() {} })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account();
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode"));
    const cause = "抖音没有登录（跳到了登录页），这个平台先跳过；登录后可以单独重填";
    f.runtime.store.setTask(account.id, "episode", "douyin", "not_logged_in", cause);
    f.runtime.store.setTask(account.id, "episode", "xhs", "submission_unknown", "已点击发布，结果待确认");
    const result = await f.request(`/accounts/${account.id}/action`, "POST", { type: "sync", episodeId: "episode", wait: true });
    expect(result.status).toBe(422);
    expect(f.runtime.store.getTask(account.id, "episode", "douyin")).toMatchObject({ state: "not_logged_in", detail: cause });
    expect(f.runtime.store.getTask(account.id, "episode", "xhs")?.state).toBe("submission_unknown");
  } finally { await f.close(); }
});

test("startup repairs an older upload timeout while keeping a clicked submission locked", async () => {
  const f = opsFixture();
  try {
    const account = f.account();
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode"));
    const store = f.runtime.store;
    const legacyDetail = "发布任务中断，需先回查平台结果：状态未确认，当前作品列表未找到精确匹配";
    const uploadTimeout = "上传页 60 秒没打开（可能没登录或网络慢），这个平台先跳过；登录后可以单独重填";
    for (const platform of ["douyin", "xhs"]) store.setTask(account.id, "episode", platform, "submission_unknown", legacyDetail);
    store.log(account.id, "episode", "xhs", "state", `小红书 → 未登录（${uploadTimeout}）`);
    store.log(account.id, "episode", "douyin", "state", "抖音 → 待确认发布结果（已点击「发布」，平台尚未确认结果，请人工核对，勿重复点击）");
    f.runtime.start();
    expect(store.getTask(account.id, "episode", "xhs")).toMatchObject({ state: "failed", detail: uploadTimeout });
    expect(store.getTask(account.id, "episode", "douyin")).toMatchObject({ state: "submission_unknown", detail: legacyDetail });
  } finally { await f.close(); }
});

test("launch failure marks all unfinished release platforms failed", async () => {
  const f = opsFixture();
  try {
    const account = f.account();
    const dir = f.writeProject(account, "episode");
    f.runtime.registerPlannedDir(account, dir);
    f.browser.launcher.start = async () => { throw new Error("CDP 调试端口未就绪"); };
    const r = await f.request(`/accounts/${account.id}/action`, "POST", { type: "run", episodeId: "episode", wait: true });
    expect(r.status).toBe(400);
    expect(f.runtime.store.listTasks(account.id, "episode")).toMatchObject([
      { platform: "douyin", state: "failed", detail: "CDP 调试端口未就绪" },
      { platform: "xhs", state: "failed", detail: "CDP 调试端口未就绪" },
    ]);
  } finally {
    await f.close();
  }
});

test("worker failure leaves a submitted platform intact and fails a running one", async () => {
  const run = ((req, progress) => {
    expect(req.op).toBe("run");
    return {
      promise: Promise.resolve().then(() => {
        progress!({ kind: "task", platform: "douyin", state: "scheduled", detail: "平台已确认" });
        progress!({ kind: "task", platform: "xhs", state: "running" });
        progress!({ kind: "task", platform: "channels", state: "filled" });
        throw new Error("浏览器连接已断开");
      }),
      abort() {},
    };
  }) as MaitianWorkerRunner;
  const f = opsFixture(run);
  try {
    const account = f.account({ platforms: ["douyin", "xhs", "channels"], autoPlatforms: [] });
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode", {
      platforms: { douyin: { title: "作品" }, xhs: { title: "作品" }, channels: { shortTitle: "作品" } },
    }));
    const r = await f.request(`/accounts/${account.id}/action`, "POST", { type: "run", episodeId: "episode", wait: true });
    expect(r.status).toBe(400);
    expect(f.runtime.store.getTask(account.id, "episode", "douyin")).toMatchObject({ state: "scheduled", detail: "平台已确认" });
    expect(f.runtime.store.getTask(account.id, "episode", "xhs")).toMatchObject({ state: "failed", detail: "浏览器连接已断开" });
    expect(f.runtime.store.getTask(account.id, "episode", "channels")?.state).toBe("filled");
    expect(f.browser.stopped).toEqual([]);
  } finally {
    await f.close();
  }
});

test("submit rejects a disabled platform, project skip, and a skipped task before browser startup", async () => {
  const f = opsFixture();
  try {
    const account = f.account({ platforms: ["douyin"] });
    const dir = f.writeProject(account, "episode", { platforms: { douyin: { title: "作品", skip: "本期跳过" } } });
    f.runtime.registerPlannedDir(account, dir);
    f.runtime.store.setTask(account.id, "episode", "douyin", "filled");
    const path = `/accounts/${account.id}/action`;
    const submit = (platform: string) => f.request(path, "POST", { type: "submit", platform, episodeId: "episode", wait: true });
    expect(await (await submit("xhs")).json()).toMatchObject({ ok: false, error: expect.stringContaining("未启用平台") });
    expect(await (await submit("douyin")).json()).toMatchObject({ ok: false, error: expect.stringContaining("标记跳过") });
    f.writeProject(account, "episode");
    f.runtime.store.setTask(account.id, "episode", "douyin", "skipped");
    expect(await (await submit("douyin")).json()).toMatchObject({ ok: false, error: expect.stringContaining("跳过") });
    expect(f.browser.started).toEqual([]);
  } finally {
    await f.close();
  }
});

test("one binding holds the browser lock across accounts and releases it after the task", async () => {
  const gate = Promise.withResolvers<{ opened: number }>();
  const entered = Promise.withResolvers<void>();
  const worker = (() => {
    entered.resolve();
    return { promise: gate.promise, abort: () => gate.reject(new Error("任务已取消")) };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ name: "甲账号" });
    const b = f.account({ name: "乙账号" });
    const response = await f.request(`/accounts/${a.id}/action`, "POST", { type: "open-login" });
    expect(response.status).toBe(200);
    await entered.promise;
    const blocked = await f.request(`/accounts/${b.id}/action`, "POST", { type: "open-login", wait: true });
    expect(blocked.status).toBe(409);
    expect(await blocked.json()).toMatchObject({ busyJob: { accountId: a.id } });
    expect(f.browser.started).toEqual([a.profileId]);
    gate.resolve({ opened: 2 });
    await waitForOpsIdle(f.runtime);
    const after = await f.request(`/accounts/${b.id}/action`, "POST", { type: "open-login", wait: true });
    expect(after.status).toBe(200);
    expect(f.browser.started).toEqual([a.profileId, b.profileId]);
  } finally {
    gate.resolve({ opened: 0 });
    await f.close();
  }
});

test("deleting an account drains a cancelled metrics operation before erasing rows", async () => {
  const entered = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  const reply = Promise.withResolvers<unknown>();
  const worker = (() => {
    entered.resolve();
    return { promise: reply.promise, abort: () => aborted.resolve() };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account();
    f.runtime.registerPlannedDir(a, f.writeProject(a, "episode"));
    f.runtime.store.setTask(a.id, "episode", "douyin", "published");
    const action = await f.request(`/accounts/${a.id}/action`, "POST", { type: "metrics", episodeId: "episode" });
    expect(action.status).toBe(200);
    await entered.promise;
    const removing = f.request(`/accounts/${a.id}`, "DELETE");
    await aborted.promise;
    expect(f.runtime.store.getAccount(a.id)?.id).toBe(a.id);
    expect((await f.request(`/accounts/${a.id}/overview`)).status).toBe(404);
    reply.resolve([{ episodeId: "episode", platform: "douyin", ok: true, metric: { views: 1 } }]);
    expect((await removing).status).toBe(200);
    expect(f.runtime.store.getAccount(a.id)).toBeNull();
    expect(f.runtime.store.listMetrics(a.id)).toEqual([]);
    expect(f.runtime.store.recentLogs(a.id)).toEqual([]);
  } finally {
    reply.resolve([]);
    await f.close();
  }
});

test("uninstall with purge drains the active worker and rejects requests while stopping", async () => {
  const entered = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  const reply = Promise.withResolvers<unknown>();
  const worker = (() => {
    entered.resolve();
    return { promise: reply.promise, abort: () => aborted.resolve() };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  const appConfig = new AppConfigStore(statePaths(f.root).config);
  const host = new BuiltInPluginHost([{
    manifest: MAITIAN_MANIFEST,
    create: () => f.runtime,
  }], f.ctx, appConfig);
  try {
    await host.installPlugin("maitian");
    const a = f.account({ keepAlivePlatforms: ["douyin"] });
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "keepalive" })).status).toBe(200);
    await entered.promise;
    const uninstalling = host.uninstallPlugin("maitian", { purgeData: true });
    await aborted.promise;
    const matrix = new Request("http://127.0.0.1/ui/api/plugins/maitian/matrix");
    expect((await host.handleRequest(matrix)).status).toBe(409);
    expect(existsSync(maitianDatabasePath(f.root))).toBe(true);
    reply.resolve({ douyin: { status: "ok", url: "https://creator.douyin.com/", reason: "" } });
    await uninstalling;
    expect((await host.handleRequest(matrix)).status).toBe(404);
    expect(existsSync(maitianDatabasePath(f.root))).toBe(false);
    expect(() => f.runtime.store).toThrow("已停止");
    expect(existsSync(maitianDatabasePath(f.root))).toBe(false);
  } finally {
    reply.resolve({});
    await host.stopAll();
    await f.close();
  }
});


test("explicit empty platform lists survive edits and rebinding resets login health and its schedule", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ keepAlivePlatforms: ["douyin"], autoPlatforms: [] });
    const since = Date.now() - 3_600_000;
    f.runtime.store.updatePlatformHealth(a.id, "douyin", "ok", "", since);
    f.runtime.store.setMeta(a.id, "sched:keepAlive", since);
    f.profiles.upsertProfile(makeChromiumProfile("profile-b", "新环境"));
    const path = `/accounts/${a.id}`;
    const edited = await f.request(path, "PATCH", { name: "改名" });
    expect(await edited.json()).toMatchObject({ account: { autoPlatforms: [], keepAlivePlatforms: ["douyin"] } });
    const rebound = await f.request(path, "PATCH", { profileId: "profile-b", keepAlivePlatforms: [] });
    expect(await rebound.json()).toMatchObject({ account: { profileId: "profile-b", autoPlatforms: [], keepAlivePlatforms: [] } });
    const view = await (await f.request(path + "/overview")).json();
    expect(view.platformHealth[0]).toMatchObject({ status: "unknown", checkedAt: 0, keptHours: null, lastError: "" });
    expect(f.runtime.store.getMeta(a.id, "sched:keepAlive")).toBeNull();
  } finally {
    await f.close();
  }
});

test("manual marking can clear an existing link and omission preserves it", async () => {
  const f = opsFixture();
  try {
    const a = f.account();
    f.runtime.registerPlannedDir(a, f.writeProject(a, "episode"));
    const url = "https://www.douyin.com/video/123";
    f.runtime.store.setTask(a.id, "episode", "douyin", "published", "", { url });
    const mark = (values: Record<string, unknown>) => f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "episode", platform: "douyin", state: "published", ...values,
    });
    expect((await mark({ detail: "保留链接" })).status).toBe(200);
    expect(f.runtime.store.getTask(a.id, "episode", "douyin")?.url).toBe(url);
    expect((await mark({ url: "" })).status).toBe(200);
    expect(f.runtime.store.getTask(a.id, "episode", "douyin")?.url).toBe("");
  } finally {
    await f.close();
  }
});

test("scanning reports missing and malformed projects, refreshes existing plans, and preserves locked states", async () => {
  const f = opsFixture();
  try {
    const missing = f.account({ name: "无目录", rootPath: join(f.root, "missing") });
    const noRoot = await f.request(`/accounts/${missing.id}/action`, "POST", { type: "plan" });
    expect(await noRoot.json()).toMatchObject({ rootExists: false, warnings: [expect.stringContaining("missing")] });
    const a = f.account();
    const dir = f.writeProject(a, "episode", {
      episode: 7, name: "旧标题", schedule: "2026-11-27T12:00:00+08:00",
    });
    const bad = f.writeProject(a, "bad");
    writeFileSync(join(bad, "publish.json"), "{invalid");
    const scan = async () => (await f.request(`/accounts/${a.id}/action`, "POST", { type: "plan" })).json();
    expect(await scan()).toMatchObject({
      rootExists: true, added: ["旧标题"], updated: [], warnings: [expect.stringContaining("publish.json")],
    });
    f.runtime.store.setTask(a.id, "episode", "xhs", "published", "已发布");
    f.writeProject(a, "episode", {
      name: "新标题", schedule: "2026-11-28T12:00:00+08:00",
      platforms: { douyin: { title: "改稿", skip: "取消抖音" }, xhs: { title: "改稿", skip: "测试不覆盖发布状态" } },
    });
    expect(await scan()).toMatchObject({ added: [], updated: ["新标题"] });
    expect(f.runtime.store.getEpisode(a.id, "episode")).toMatchObject({
      name: "新标题", episode: null, dir, schedule: "2026-11-28T12:00:00+08:00",
    });
    expect(f.runtime.store.getSnapshot(a.id, "episode")?.project.platforms.douyin.title).toBe("改稿");
    expect(f.runtime.store.getTask(a.id, "episode", "douyin")).toMatchObject({ state: "skipped", detail: "取消抖音" });
    expect(f.runtime.store.getTask(a.id, "episode", "xhs")).toMatchObject({ state: "published", detail: "已发布" });
    expect((await scan()).updated).toEqual([]);

    f.writeProject(a, "a-copy", { id: "episode", name: "错误副本" });
    expect(await scan()).toMatchObject({ updated: [], warnings: expect.arrayContaining([expect.stringContaining("工程 ID episode 重复")]) });
    expect(f.runtime.store.getEpisode(a.id, "episode")).toMatchObject({ name: "新标题", dir });
    expect(f.runtime.store.getSnapshot(a.id, "episode")?.project.platforms.xhs.title).toBe("改稿");
  } finally {
    await f.close();
  }
});

test("scheduler synchronizes awaiting-user projects and older registrations near their scheduled time", async () => {
  const worker = ((req) => ({
    promise: Promise.resolve({
      douyin: { status: "已发布", url: `https://www.douyin.com/video/${req.payload.project.id}` },
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin"] });
    const now = Date.now();
    const manualTime = new Date(now + 60 * 60_000).toISOString();
    f.runtime.registerPlannedDir(a, f.writeProject(a, "manual", { schedule: manualTime }));
    f.runtime.store.setTask(a.id, "manual", "douyin", "awaiting_user");
    const oldSchedule = new Date(now - 10 * 60_000).toISOString();
    const dir = f.writeProject(a, "early", { schedule: oldSchedule });
    f.runtime.store.upsertEpisode(a.id, {
      id: "early", name: "early", dir, schedule: oldSchedule, createdAt: new Date(now - 15 * 86_400_000).toISOString(),
    });
    f.runtime.store.setTask(a.id, "early", "douyin", "scheduled");
    await f.runtime.runSchedulerTick(now);
    await waitForOpsIdle(f.runtime);
    expect(f.runtime.store.getTask(a.id, "manual", "douyin")).toMatchObject({ state: "published", url: expect.stringContaining("/manual") });
    await f.runtime.runSchedulerTick(now + 60_000);
    await waitForOpsIdle(f.runtime);
    expect(f.runtime.store.getTask(a.id, "early", "douyin")).toMatchObject({ state: "published", url: expect.stringContaining("/early") });
  } finally {
    await f.close();
  }
});

test("sync exposes a logged-out platform and warns on a different scheduled time", async () => {
  const notices: string[] = [];
  const webhook = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const body = await req.json() as { content: { text: string } };
      notices.push(body.content.text);
      return Response.json({ code: 0 });
    },
  });
  const worker = (() => ({
    promise: Promise.resolve({
      douyin: { status: "未登录", url: "" },
      xhs: { status: "定时", url: "", time: "2026年11月28日 21:00" },
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ feishuWebhook: webhook.url.toString() });
    const schedule = "2026-11-28T18:00:00+08:00";
    f.runtime.registerPlannedDir(a, f.writeProject(a, "episode", { schedule }));
    f.runtime.store.updatePlatformHealth(a.id, "douyin", "ok");
    const options = { type: "sync", episodeId: "episode", wait: true };
    const path = `/accounts/${a.id}/action`;
    const response = await f.request(path, "POST", options);
    expect(response.status).toBe(422);
    expect(await response.json()).toMatchObject({
      ok: false, job: { done: true, ok: false },
      result: {
        failures: { douyin: "未登录" },
        scheduleMismatches: [{ platform: "xhs", expectedAt: "2026-11-28T10:00:00.000Z", actualAt: "2026-11-28T13:00:00.000Z" }],
      },
    });
    expect(f.runtime.store.listPlatformHealth(a.id)).toMatchObject([{ platform: "douyin", loginStatus: "expired", loginSince: 0 }]);
    expect(f.runtime.store.getTask(a.id, "episode", "xhs")?.detail).toContain("定时偏差");
    expect(f.runtime.store.recentLogs(a.id, "episode").some((x) => x.action === "schedule-warning")).toBe(true);
    expect(notices).toEqual([
      expect.stringContaining("登录已过期"),
      expect.stringContaining("定时偏差"),
    ]);
    expect((await f.request(path, "POST", options)).status).toBe(422);
    expect(notices).toHaveLength(2);
  } finally {
    await webhook.stop(true);
    await f.close();
  }
});

test("daily collection runs both steps, retries the failed step, and updates metrics dates only after data is saved", async () => {
  let followerAttempts = 0;
  let metricAttempts = 0;
  const worker = ((req) => {
    if (req.op === "followers") {
      const value = followerAttempts++ === 0
        ? { douyin: { ok: false, error: "平台暂未返回粉丝数" } }
        : { douyin: { ok: true, total: 42, history: [] } };
      return { promise: Promise.resolve(value), abort() {} };
    }
    metricAttempts++;
    const item = req.payload.items[0];
    return { promise: Promise.resolve([{ ok: true, episodeId: item.episodeId, platform: item.platform, metric: { views: 14 } }]), abort() {} };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin"], autoCollect: true });
    const path = `/accounts/${a.id}/action`;
    const noData = await f.request(path, "POST", { type: "metrics", wait: true });
    expect(await noData.json()).toMatchObject({ result: { updated: 0, total: 0 } });
    expect(f.runtime.store.getMeta(a.id, "metricsDay")).toBeNull();
    const now = new Date();
    now.setHours(11, 0, 0, 0);
    const schedule = new Date(now.getTime() - 5 * 86_400_000).toISOString();
    f.runtime.registerPlannedDir(a, f.writeProject(a, "episode", { schedule }));
    f.runtime.store.upsertEpisode(a.id, { id: "episode", name: "episode", dir: join(a.rootPath, "episode"), schedule });
    f.runtime.store.setTask(a.id, "episode", "douyin", "published", "", { url: "https://www.douyin.com/video/42" });
    f.runtime.store.setMeta(a.id, "sched:scanPlans", now.getTime());
    f.runtime.store.setMeta(a.id, "sched:dailyDay", bjDayOf(now.getTime()));
    await f.runtime.runSchedulerTick(now.getTime());
    await waitForOpsIdle(f.runtime);
    expect(f.runtime.store.getMeta(a.id, "sched:daily:followers")).toBeNull();
    expect(f.runtime.store.latestEpisodeMetric(a.id, "episode", "douyin")?.views).toBe(14);
    expect(f.runtime.store.getMeta(a.id, "metricsDay")).toBe(bjDayOf());
    expect(f.runtime.buildMatrixOverview().recentJobs[0]).toMatchObject({ op: "daily-collect", ok: false });

    await f.runtime.runSchedulerTick(now.getTime() + 5 * 60_000);
    await waitForOpsIdle(f.runtime);
    expect(f.runtime.store.getMeta(a.id, "sched:dailyDay")).toBe(bjDayOf(now.getTime()));
    expect(f.runtime.store.getMeta(a.id, "sched:daily:followers")).toBe(bjDayOf(now.getTime()));
    expect(f.runtime.store.listFollowers(a.id)[0]?.total).toBe(42);
    expect(metricAttempts).toBe(1);
    expect(followerAttempts).toBe(2);
  } finally {
    await f.close();
  }
});

test("temporary login check errors preserve continuity and surface health and Cookie write warnings", async () => {
  let status: "error" | "ok" | "expired" = "error";
  const worker = (() => ({
    promise: Promise.resolve({ douyin: {
      status, url: "https://creator.douyin.com/", reason: status === "error" ? "导航失败" : status === "expired" ? "请扫码登录" : "",
    } }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin"], keepAlivePlatforms: ["douyin"] });
    const since = Date.now() - 3_600_000;
    f.runtime.store.updatePlatformHealth(a.id, "douyin", "ok", "", since);
    const check = () => f.request(`/accounts/${a.id}/action`, "POST", { type: "keepalive", wait: true });
    expect((await check()).status).toBe(422);
    expect(f.runtime.store.listPlatformHealth(a.id)).toMatchObject([{ loginStatus: "error", loginSince: since, lastError: "导航失败" }]);
    expect(f.runtime.buildMatrixOverview().accounts[0]?.warnings).toContain("抖音检查失败：导航失败");

    status = "ok";
    f.browser.launcher.captureLocalSession = async () => false;
    const recovered = await check();
    expect(await recovered.json()).toMatchObject({ job: { ok: true, tail: [expect.stringContaining("Cookie 持久化失败")] } });
    expect(f.runtime.store.listPlatformHealth(a.id)).toMatchObject([{ loginStatus: "ok", loginSince: since }]);
    expect(f.runtime.buildMatrixOverview().kpi.warningCount).toBe(0);

    status = "expired";
    expect((await check()).status).toBe(200);
    expect(f.runtime.store.listPlatformHealth(a.id)).toMatchObject([{ loginStatus: "expired", loginSince: 0 }]);

    status = "error";
    expect((await check()).status).toBe(422);
    f.runtime.store.log(a.id, "", "", "daily-collect-error", "405 | invalidWorkerSource()\nerror: Unexpected )", "2026-11-27T02:00:00.000Z");
    const card = f.runtime.buildMatrixOverview().accounts[0];
    expect(card?.platformHealth[0]).toMatchObject({ status: "expired", lastError: expect.stringContaining("导航失败") });
    expect(card?.warnings).toEqual([
      "抖音已掉线：已确认需要重新登录，最近复查失败：导航失败",
      "上次每日采集失败（2026-11-27 10:00）：运行脚本报错，详见任务记录",
    ]);
  } finally {
    await f.close();
  }
});


test("same-named legacy instances stay separate and repeat import keeps newer records", async () => {
  const f = opsFixture();
  const old = "2026-11-24T08:00:00.000Z";
  const fresh = "2026-11-24T12:00:00.000Z";
  function legacy(key: string, views: number) {
    const dir = join(f.root, key);
    mkdirSync(join(dir, "data"), { recursive: true });
    const profileId = `profile-${key}`;
    const rootPath = join(f.root, `projects-${key}`);
    writeFileSync(join(dir, "config.json"), JSON.stringify({ name: "同名账号", aliasmodeProfileId: profileId, rootPath }));
    const database = new Database(join(dir, "data", "hub.db"));
    try {
      database.exec(`
        CREATE TABLE episodes (id TEXT PRIMARY KEY, episode INTEGER, name TEXT, dir TEXT, schedule TEXT, created_at TEXT);
        CREATE TABLE tasks (episode_id TEXT, platform TEXT, state TEXT, detail TEXT, url TEXT, tab_id INTEGER, updated_at TEXT);
        CREATE TABLE snapshots (episode_id TEXT PRIMARY KEY, project TEXT, taken_at TEXT);
        CREATE TABLE metrics (day TEXT, episode_id TEXT, platform TEXT, views INTEGER, likes INTEGER, comments INTEGER, favorites INTEGER, shares INTEGER, extra TEXT, collected_at TEXT);
        CREATE TABLE followers (day TEXT, platform TEXT, total INTEGER, gain INTEGER, loss INTEGER, source TEXT, collected_at TEXT);
      `);
      database.query("INSERT INTO episodes VALUES (?, ?, ?, ?, ?, ?)").run("episode", 1, "旧标题", rootPath, old, old);
      database.query("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)").run("episode", "douyin", "pending", "旧任务", "", null, old);
      database.query("INSERT INTO snapshots VALUES (?, ?, ?)").run("episode", JSON.stringify({ id: "episode", name: "旧稿", platforms: {} }), old);
      database.query("INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").run(bjDayOf(Date.parse(old)), "episode", "douyin", views, 1, 0, 0, 0, "{}", old);
      database.query("INSERT INTO followers VALUES (?, ?, ?, ?, ?, ?, ?)").run(bjDayOf(Date.parse(old)), "douyin", 42, 1, 0, "backfill", fresh);
    } finally {
      database.close();
    }
    return dir;
  }
  try {
    const aDir = legacy("legacy-a", 100);
    const bDir = legacy("legacy-b", 200);
    const a = f.runtime.store.importLegacyInstance(aDir);
    const b = f.runtime.store.importLegacyInstance(bDir);
    expect(a.accountId).not.toBe(b.accountId);
    expect(f.runtime.store.getAccount(a.accountId)?.profileId).toBe("profile-legacy-a");
    expect(f.runtime.store.latestEpisodeMetric(b.accountId, "episode", "douyin")?.views).toBe(200);

    const day = bjDayOf(Date.parse(fresh));
    const store = f.runtime.store;
    store.upsertEpisode(a.accountId, { id: "episode", name: "新标题", episode: 2, dir: store.getEpisode(a.accountId, "episode")!.dir, schedule: fresh });
    store.setTask(a.accountId, "episode", "douyin", "published", "已发布", { url: "https://www.douyin.com/video/1", updatedAt: fresh });
    store.saveSnapshot(a.accountId, "episode", { id: "episode", name: "新稿", platforms: {} }, true);
    store.saveMetric(a.accountId, day, "episode", "douyin", { views: 900 }, fresh);
    store.db.query("UPDATE ops_followers SET source = 'live', total = 90, collected_at = ? WHERE account_id = ? AND platform = 'douyin'")
      .run(old, a.accountId);

    const oldDb = new Database(join(aDir, "data", "hub.db"));
    try {
      oldDb.query("UPDATE tasks SET state = 'planned', updated_at = ?").run("2026-11-24T14:00:00.000Z");
    } finally {
      oldDb.close();
    }

    expect(store.importLegacyInstance(aDir).accountId).toBe(a.accountId);
    expect(store.getEpisode(a.accountId, "episode")).toMatchObject({ name: "新标题", schedule: fresh });
    expect(store.getTask(a.accountId, "episode", "douyin")).toMatchObject({ state: "published", url: "https://www.douyin.com/video/1" });
    expect(store.getSnapshot(a.accountId, "episode")?.project.name).toBe("新稿");
    expect(store.latestEpisodeMetric(a.accountId, "episode", "douyin")?.views).toBe(900);
    expect(store.listFollowers(a.accountId, 1000)).toContainEqual(expect.objectContaining({ total: 90, source: "live" }));
  } finally {
    await f.close();
  }
});

test("matrix includes views and interactions gained by an older work and explains missing configuration", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ platforms: ["douyin"] });
    const now = Date.now();
    const time = (days: number) => new Date(now - days * 86_400_000).toISOString();
    const dir = f.writeProject(a, "episode");
    f.runtime.store.upsertEpisode(a.id, { id: "episode", name: "旧作品", dir, schedule: time(10), createdAt: time(10) });
    f.runtime.store.setTask(a.id, "episode", "douyin", "published");
    f.runtime.store.saveMetric(a.id, bjDayOf(Date.parse(time(7.5))), "episode", "douyin", { views: 1000, likes: 10 }, time(7.5));
    f.runtime.store.saveMetric(a.id, bjDayOf(Date.parse(time(0.5))), "episode", "douyin", { views: 1500, likes: 18 }, time(0.5));
    const missing = f.runtime.store.upsertAccount({
      name: "缺配置", profileId: "profile-invalid", rootPath: join(f.root, "missing-projects"), platforms: ["douyin"],
    });
    const matrix = f.runtime.buildMatrixOverview();
    expect(matrix.kpi).toMatchObject({ views7d: 500, interactions7d: 8, warningCount: 2 });
    expect(matrix.accounts.find((card) => card.account.id === missing.id)?.warnings).toEqual([
      expect.stringContaining("浏览器环境不存在"), expect.stringContaining("工程根目录不存在"),
    ]);
  } finally {
    await f.close();
  }
});

test("detail exposes the shared review contract and excludes samples recorded after the exact cutoff", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ platforms: ["douyin"] });
    const publishAt = "2026-11-02T02:00:00+08:00";
    const dir = f.writeProject(a, "episode", { schedule: publishAt });
    f.runtime.registerPlannedDir(a, dir);
    f.runtime.store.setTask(a.id, "episode", "douyin", "published", "", { publishedAt: new Date(publishAt).toISOString() });
    f.runtime.store.saveMetric(a.id, "2026-11-03", "episode", "douyin", { views: 100, likes: 3 }, "2026-11-02T17:00:00.000Z");
    f.runtime.store.saveMetric(a.id, "2026-11-03", "episode", "douyin", { views: 900, likes: 25 }, "2026-11-03T12:00:00.000Z");
    const response = await f.request(`/accounts/${a.id}/episodes/episode`);
    expect(response.status).toBe(200);
    const { episode }: { episode: MaitianEpisodeView } = await response.json();
    const review = episode.reviews!.find((r) => r.ageDays === 1);
    expect(review).toMatchObject({
      episodeId: "episode", ageDays: 1, targetDay: "2026-11-03",
      thisTotalViews: 100, thisTotalInteractions: 3, cohortAvgViews: null,
      verdict: expect.any(String), summaryText: expect.stringContaining("100"),
      rows: [{ platform: "douyin", name: "抖音", views: 100, interactions: 3 }],
    });
    expect(episode.views).toBe(900);
  } finally {
    await f.close();
  }
});

test("sampling one work does not clear another work's warning or replace valid views with a blank result", async () => {
  const worker = ((req) => ({
    promise: Promise.resolve(req.payload.items.map(({ episodeId, platform }: { episodeId: string; platform: string }) => ({
      episodeId, platform, ok: true, metric: { views: episodeId === "missing" ? null : 28 },
    }))), abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account({ platforms: ["douyin"] });
    for (const id of ["good", "missing"]) {
      f.runtime.registerPlannedDir(account, f.writeProject(account, id));
      f.runtime.store.setTask(account.id, id, "douyin", "published");
    }
    f.runtime.store.saveMetric(account.id, bjDayOf(), "missing", "douyin", { views: 123 });
    const sample = (episodeId?: string) => f.request(`/accounts/${account.id}/action`, "POST", {
      type: "metrics", episodeId, wait: true,
    });
    expect((await sample()).status).toBe(422);
    expect((await sample("good")).status).toBe(200);
    expect(f.runtime.store.latestEpisodeMetric(account.id, "missing", "douyin")?.views).toBe(123);
    expect(f.runtime.buildAccountOverview(account.id)?.warnings).toContainEqual(expect.stringContaining("missing · 抖音"));
  } finally {
    await f.close();
  }
});

test("stopping with retained data records interrupted release work as stopped", async () => {
  const entered = Promise.withResolvers<void>();
  const held = Promise.withResolvers<unknown>();
  const worker = (() => {
    entered.resolve();
    return { promise: held.promise, abort: () => held.reject(new Error("已取消")) };
  }) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const account = f.account();
    f.runtime.registerPlannedDir(account, f.writeProject(account, "episode"));
    expect((await f.request(`/accounts/${account.id}/action`, "POST", { type: "run", episodeId: "episode" })).status).toBe(200);
    await entered.promise;
    await f.runtime.stop();
    const reopened = new MaitianOpsStore(maitianDatabasePath(f.root));
    try {
      expect(reopened.listTasks(account.id, "episode").map((task) => task.state)).toEqual(["stopped", "stopped"]);
    } finally {
      reopened.close();
    }
  } finally {
    held.resolve({});
    await f.close();
  }
});

test("a release checks for changed project and configuration while the browser starts", async () => {
  const f = opsFixture();
  const entered = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  try {
    const a = f.account({ platforms: ["douyin"] });
    const epDir = f.writeProject(a, "episode");
    f.runtime.registerPlannedDir(a, epDir);
    f.runtime.store.setTask(a.id, "episode", "douyin", "filled");
    f.runtime.store.setMeta(a.id, "fillReceipt:episode:douyin", JSON.stringify({
      launchKey: `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`,
      targetId: "t-fill-1",
      mediaFingerprint: computePlatformMediaFingerprint(epDir, JSON.parse(readFileSync(join(epDir, "publish.json"), "utf8")), "douyin"),
    }));
    const start = f.browser.launcher.start.bind(f.browser.launcher);
    f.browser.launcher.start = async (...args) => {
      entered.resolve();
      await resume.promise;
      return start(...args);
    };
    const path = `/accounts/${a.id}`;
    const submit = f.request(path + "/action", "POST", { type: "submit", episodeId: "episode", platform: "douyin", wait: true });
    await entered.promise;
    expect((await f.request(path, "PATCH", { autoPlatforms: [] })).status).toBe(409);
    expect((await f.request(path, "PATCH", { name: "安全改名" })).status).toBe(200);
    f.writeProject(a, "episode", { platforms: { douyin: { title: "测试作品", skip: "用户已取消" } } });
    resume.resolve();
    expect(await (await submit).json()).toMatchObject({ ok: false, error: expect.stringContaining("工程已变更") });
    expect(f.runtime.store.getTask(a.id, "episode", "douyin")?.state).toBe("filled");
  } finally {
    resume.resolve();
    await f.close();
  }
});


function makeSolidPng(width: number, height: number, r: number, g: number, b: number, padBytes = 28_000): Buffer {
  const crcTable = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    crcTable[i] = c >>> 0;
  }
  const chunk = (type: string, data: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, "ascii");
    const body = Buffer.concat([t, data]);
    let crc = 0xffffffff;
    for (let i = 0; i < body.length; i++) crc = crcTable[(crc ^ body[i]!) & 0xff]! ^ (crc >>> 8);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE((crc ^ 0xffffffff) >>> 0, 0);
    return Buffer.concat([len, body, crcBuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const rowLen = 1 + width * 3;
  const raw = Buffer.alloc(rowLen * height);
  for (let y = 0; y < height; y++) {
    const base = y * rowLen;
    raw[base] = 0;
    for (let x = 0; x < width; x++) {
      raw[base + 1 + x * 3] = r;
      raw[base + 1 + x * 3 + 1] = g;
      raw[base + 1 + x * 3 + 2] = b;
    }
  }
  const idat = deflateSync(raw, { level: 1 });
  const pad = Buffer.alloc(padBytes, 0x41);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", idat),
    chunk("tEXt", pad),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

test("new accounts default to P0 risk-isolated manual XHS and Channels-only keepalive", async () => {
  const f = opsFixture(undefined, { keepGuards: true });
  try {
    const settings = f.runtime.store.getGlobalSettings();
    expect(settings.nightPublishGuard).toBe(true);
    expect(settings.staggerMinutes).toBe(30);

    f.profiles.upsertProfile(makeChromiumProfile("prof-safe", "安全环境"));
    const res = await f.request("/accounts", "POST", {
      name: "默认安全号",
      profileId: "prof-safe",
      rootPath: f.projects,
    });
    expect(res.status).toBe(200);
    const created = (await res.json()).account as OpsAccount;
    expect(created.manualPlatforms).toEqual(["xhs"]);
    expect(created.autoPlatforms).toEqual(["douyin", "channels"]);
    expect(created.keepAlivePlatforms).toEqual(["channels"]);
  } finally {
    await f.close();
  }
});

test("V3 pre-publish validator intercepts banned words, night schedules, wrong dimensions, and black-screen PNG covers", async () => {
  const root = makeTempStateRoot();
  const badDir = join(root, "bad-ep");
  mkdirSync(badDir, { recursive: true });
  writeFileSync(join(badDir, "video.mp4"), Buffer.alloc(1024, 1));
  writeFileSync(join(badDir, "cover-black.png"), makeSolidPng(1440, 1080, 4, 4, 5));
  writeFileSync(join(badDir, "cover-wrong.png"), makeSolidPng(800, 800, 220, 200, 180));
  writeFileSync(join(badDir, "publish.json"), JSON.stringify({
    id: "bad-ep",
    name: "bad-ep",
    video: "video.mp4",
    schedule: "2026-11-30T02:15:00+08:00",
    covers: { "4x3": "cover-black.png", "3x4": "cover-wrong.png" },
    platforms: {
      douyin: { title: "不写代码月入5万的秘密", desc: "普通人靠AI逆袭", topics: ["AI工具", "AI副业"] },
      xhs: { title: "在拼多多用ChatGPT月入百万", desc: "直接加我微信拿教程", topics: ["效率工具"] },
      channels: { title: "用Claude做产品", desc: "全网第一神器" },
    },
  }));
  const badReport = await validateMaitianProjectDir(badDir, null);
  expect(badReport.ok).toBe(false);
  expect(badReport.errors.some((e) => e.includes("00:00–07:29"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("黑屏"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("1080×1440"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("AI副业"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("流量减少/需优化"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("拼多多"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("ChatGPT"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("微信"))).toBe(true);
  expect(badReport.errors.some((e) => e.includes("Claude"))).toBe(true);

  const okDir = join(root, "good-ep");
  mkdirSync(okDir, { recursive: true });
  writeFileSync(join(okDir, "video.mp4"), Buffer.alloc(1024, 1));
  writeFileSync(join(okDir, "cover-4x3.png"), makeSolidPng(1440, 1080, 245, 236, 224));
  writeFileSync(join(okDir, "cover-3x4.png"), makeSolidPng(1080, 1440, 24, 110, 88));
  writeFileSync(join(okDir, "publish.json"), JSON.stringify({
    id: "good-ep",
    name: "good-ep",
    video: "video.mp4",
    schedule: "2026-11-30T18:00:00+08:00",
    covers: { "4x3": "cover-4x3.png", "3x4": "cover-3x4.png" },
    platforms: {
      douyin: { title: "实测这款无屏智能胸针，日常记录顺手吗", desc: "实测体验分享", topics: ["AI硬件", "效率工具"] },
      xhs: { title: "实测49美元无屏智能胸针，开会纪要省一半时间", desc: "真实上手感受", topics: ["智能硬件", "效率工具"] },
      channels: { title: "无屏智能胸针上手体验", desc: "日常录音转待办实测" },
    },
  }));
  const okReport = await validateMaitianProjectDir(okDir, null);
  expect(okReport.ok).toBe(true);
  expect(okReport.errors).toEqual([]);
});

test("night-window guard blocks 02:00 auto-publish and cross-account stagger blocks back-to-back submits", async () => {
  let clockMs = Date.parse("2026-11-30T02:10:00+08:00");
  const worker = ((_req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      onProgress?.({ kind: "task", platform: "douyin", state: "published", detail: "已发布", url: "https://www.douyin.com/video/1" });
      return { douyin: { state: "published", detail: "已发布", url: "https://www.douyin.com/video/1" } };
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker, { now: () => clockMs, keepGuards: true });
  try {
    const a1 = f.account({ name: "账号A", profileId: "prof-a", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    const a2 = f.account({ name: "账号B", profileId: "prof-b", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    f.runtime.registerPlannedDir(a1, f.writeProject(a1, "ep-night", {
      video: "v.mp4",
      platforms: { douyin: { title: "合规测试标题" } },
    }));
    writeFileSync(join(a1.rootPath, "ep-night", "v.mp4"), Buffer.alloc(256, 1));
    f.runtime.registerPlannedDir(a2, f.writeProject(a2, "ep-b", {
      video: "v.mp4",
      platforms: { douyin: { title: "合规测试标题二" } },
    }));
    writeFileSync(join(a2.rootPath, "ep-b", "v.mp4"), Buffer.alloc(256, 1));

    const nightRes = await f.request(`/accounts/${a1.id}/action`, "POST", { type: "run", episodeId: "ep-night", wait: true });
    expect(nightRes.status).toBe(400);
    expect(await nightRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("凌晨 00:00–07:29") });

    clockMs = Date.parse("2026-11-30T11:00:00+08:00");
    const dayRes = await f.request(`/accounts/${a1.id}/action`, "POST", { type: "run", episodeId: "ep-night", wait: true });
    expect(dayRes.status).toBe(200);

    clockMs = Date.parse("2026-11-30T11:10:00+08:00");
    const staggerRes = await f.request(`/accounts/${a2.id}/action`, "POST", { type: "run", episodeId: "ep-b", wait: true });
    expect(staggerRes.status).toBe(400);
    expect(await staggerRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("错峰保护") });

    clockMs = Date.parse("2026-11-30T11:35:00+08:00");
    const okRes = await f.request(`/accounts/${a2.id}/action`, "POST", { type: "run", episodeId: "ep-b", wait: true });
    expect(okRes.status).toBe(200);
  } finally {
    await f.close();
  }
});

test("sync circuit breaker stops polling after 3 consecutive misses and allows verified-absent Douyin unlock", async () => {
  const notices: string[] = [];
  const webhook = Bun.serve({
    port: 0,
    async fetch(req) {
      notices.push(((await req.json()) as { content?: { text?: string } }).content?.text ?? "");
      return Response.json({ code: 0 });
    },
  });
  const worker = (() => ({
    promise: Promise.resolve({
      douyin: { status: "状态未确认", note: "当前作品列表未找到精确匹配，无法判断作品状态", url: "" },
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin"], feishuWebhook: webhook.url.toString() });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-missing"));
    f.runtime.store.setTask(a.id, "ep-missing", "douyin", "submission_unknown", "已点击发布，等待回查");

    const sync = () => f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "ep-missing", wait: true });
    expect((await sync()).status).toBe(422);
    expect(f.runtime.store.getTask(a.id, "ep-missing", "douyin")?.state).toBe("submission_unknown");
    expect((await sync()).status).toBe(422);
    expect(f.runtime.store.getTask(a.id, "ep-missing", "douyin")?.state).toBe("submission_unknown");

    expect((await sync()).status).toBe(422);
    const tripped = f.runtime.store.getTask(a.id, "ep-missing", "douyin");
    expect(tripped?.state).toBe("failed");
    expect(tripped?.detail).toContain("自动熔断");
    expect(tripped?.detail).toContain("提交结果未确认");
    // Blocker 2 guard: tripped task stops polling YET keeps resubmit lock intact until explicitly unlocked
    expect(await (await f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-missing", wait: true })).json())
      .toMatchObject({ result: { skippedAll: true } });
    expect(f.runtime.store.recentLogs(a.id, "ep-missing").some((l) => l.action === "sync-circuit-open")).toBe(true);
    expect(notices.some((n) => n.includes("自动熔断"))).toBe(true);

    f.runtime.store.setTask(a.id, "ep-missing", "douyin", "submission_unknown", "待确认");
    const blocked = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-missing", platform: "douyin", state: "planned", confirmReconciled: false,
    });
    expect(blocked.status).toBe(409);
    const unlocked = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-missing", platform: "douyin", state: "planned",
      confirmReconciled: true, confirmNotOnPlatform: true, detail: "人工确认后台无此作品",
    });
    expect(unlocked.status).toBe(200);
    expect(f.runtime.store.getTask(a.id, "ep-missing", "douyin")?.state).toBe("planned");
  } finally {
    await webhook.stop(true);
    await f.close();
  }
});

test("metrics & sync persist audit rejection/limiting, funnel extra fields, and XHS unopened data permission without error", async () => {
  const notices: string[] = [];
  const webhook = Bun.serve({
    port: 0,
    async fetch(req) {
      notices.push(((await req.json()) as { content?: { text?: string } }).content?.text ?? "");
      return Response.json({ code: 0 });
    },
  });
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "metrics") {
        return [
          {
            episodeId: "ep-audit",
            platform: "douyin",
            ok: true,
            auditStatus: "limited",
            auditReason: "流量减少：出现批量发布违规或低质内容的行为",
            metric: {
              views: 420,
              likes: 12,
              comments: 2,
              favorites: 8,
              shares: 1,
              extra: { "2s跳出率": 54.2, "5s完播率": 36.1, "完播率": 11.4, "平均播放时长": 14.8, "审核状态": "流量减少" },
            },
          },
          {
            episodeId: "ep-audit",
            platform: "xhs",
            ok: true,
            auditStatus: "rejected",
            auditReason: "涉及利用AI工具托管运营账号的行为",
            xhsDataPermission: "unopened",
            metric: {
              views: 0,
              likes: 0,
              comments: 0,
              favorites: 0,
              shares: 0,
              extra: { "审核状态": "未通过", dataPermission: "unopened" },
            },
          },
        ];
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ feishuWebhook: webhook.url.toString() });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-audit"));
    f.runtime.store.setTask(a.id, "ep-audit", "douyin", "published", "已发布", { url: "https://www.douyin.com/video/111" });
    f.runtime.store.setTask(a.id, "ep-audit", "xhs", "published", "已发布", { url: "https://www.xiaohongshu.com/explore/222" });

    const res = await f.request(`/accounts/${a.id}/action`, "POST", { type: "metrics", episodeId: "ep-audit", wait: true });
    expect(res.status).toBe(200);

    const overview = await (await f.request(`/accounts/${a.id}/overview`)).json();
    expect(overview.xhsDataPermission).toBe("unopened");
    expect(overview.auditWarningCount).toBe(2);
    expect(overview.warnings.some((w: string) => w.includes("审核/限流预警"))).toBe(true);
    const dyTask = overview.episodes[0].tasks.find((t: any) => t.platform === "douyin");
    const xhsTask = overview.episodes[0].tasks.find((t: any) => t.platform === "xhs");
    expect(dyTask.auditStatus).toBe("limited");
    expect(dyTask.metric.extra).toMatchObject({ "2s跳出率": 54.2, "5s完播率": 36.1, "完播率": 11.4 });
    expect(xhsTask.auditStatus).toBe("rejected");
    expect(xhsTask.auditReason).toContain("AI工具托管");
    expect(notices.some((n) => n.includes("流量减少"))).toBe(true);
    expect(notices.some((n) => n.includes("未通过"))).toBe(true);

    const testHook = await f.request(`/accounts/${a.id}/action`, "POST", { type: "test-webhook" });
    expect(testHook.status).toBe(200);
    expect(notices.some((n) => n.includes("告警测试成功"))).toBe(true);
  } finally {
    await webhook.stop(true);
    await f.close();
  }
});

test("Real isolated Maitian Worker recognizes Douyin scheduled status 140 and review_struct traffic-limit", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} };');
  const scheduledTs = Math.floor(Date.parse("2026-11-30T18:00:00+08:00") / 1000);
  const url = "https://creator.douyin.com/janus/douyin/creator/pc/work_list?status=0&count=12&max_cursor=0&scene=star_atlas&device_platform=android&aid=1128";
  const work = {
    aweme_id: "7713771719575620900",
    item_title: "AI播客工具定时作品测试",
    desc: "AI播客工具定时作品测试 #AI工具",
    create_time: scheduledTs,
    status_value: 140,
    timer: { public_time: scheduledTs, status: 0 },
    status: { is_delete: false, is_private: false, is_prohibited: false, in_reviewing: false },
    review_struct: {
      should_tell: true,
      status: 3,
      status_desc: "流量减少",
      extra: JSON.stringify({
        reason_brief: "出现批量发布违规或低质内容的行为",
        status_desc_notice: "作品流量减少，优化后可以获得更多流量",
      }),
    },
  };
  const cdp = fakeWorkerCdp("douyin", { url, text: JSON.stringify({ status_code: 0, has_more: 0, aweme_list: [work] }) });
  const h = runMaitianIsolatedWorker({
    op: "sync",
    wsUrl: cdp.wsUrl,
    pluginDir: root,
    payload: {
      project: { platforms: { douyin: { title: "AI播客工具定时作品测试" } } },
      platforms: ["douyin"],
      workUrls: {},
    },
  });
  try {
    const out = await h.promise as Record<string, any>;
    expect(out.douyin).toMatchObject({
      status: "定时",
      url: "https://www.douyin.com/video/7713771719575620900",
      time: scheduledTs * 1000,
      auditStatus: "limited",
    });
    expect(out.douyin.auditReason).toContain("流量减少");
  } finally {
    h.abort();
    cdp.stop();
  }
});


test("Real isolated Maitian Worker cleans stale published tabs, keeps active edit tabs, maintains zero-empty-window invariant, and deduplicates open-login", async () => {
  let pages = [
    { targetId: "t1", type: "page", url: "https://creator.xiaohongshu.com/publish/publish?source=official&published=true" },
    { targetId: "t2", type: "page", url: "https://creator.douyin.com/creator-micro/content/manage?enter_from=publish" },
    { targetId: "t3", type: "page", url: "https://channels.weixin.qq.com/platform/post/list" },
    { targetId: "t4", type: "page", url: "https://channels.weixin.qq.com/platform/post/list" },
    { targetId: "t5", type: "page", url: "https://channels.weixin.qq.com/login.html" },
    { targetId: "t6", type: "page", url: "https://creator.xiaohongshu.com/publish/publish" },
  ];
  let nextId = 7;
  const closedIds: string[] = [];
  const activatedIds: string[] = [];
  const createdUrls: string[] = [];
  let minPageCountSeen = pages.length;

  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) {
      if (srv.upgrade(req)) return;
      return new Response("ws", { status: 400 });
    },
    websocket: {
      message(ws, message) {
        const m = JSON.parse(String(message));
        let result: unknown = {};
        if (m.method === "Target.getTargets") {
          result = { targetInfos: pages.map((p) => ({ ...p })) };
        } else if (m.method === "Target.createTarget") {
          const id = "t" + nextId++;
          const url = String(m.params?.url || "about:blank");
          pages.push({ targetId: id, type: "page", url });
          createdUrls.push(url);
          result = { targetId: id };
        } else if (m.method === "Target.closeTarget") {
          const id = String(m.params?.targetId || "");
          closedIds.push(id);
          pages = pages.filter((p) => p.targetId !== id);
          if (pages.length < minPageCountSeen) minPageCountSeen = pages.length;
          result = {};
        } else if (m.method === "Target.activateTarget") {
          activatedIds.push(String(m.params?.targetId || ""));
          result = {};
        } else if (m.method === "Target.attachToTarget") {
          result = { sessionId: "s-" + String(m.params?.targetId || "") };
        } else if (m.method === "Page.enable") {
          result = {};
        } else if (m.method === "Page.navigate") {
          const tid = String(m.sessionId || "").replace(/^s-/, "");
          const target = pages.find((p) => p.targetId === tid);
          if (target) target.url = String(m.params?.url || "");
          result = { frameId: "f1" };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  const wsUrl = `ws://127.0.0.1:${server.port}`;
  try {
    // 1. Preserve active XHS edit page t6 while sweeping all 5 zombie tabs
    const r1 = await runMaitianIsolatedWorker({
      op: "cleanup-tabs",
      wsUrl,
      payload: { preservePlatforms: ["xhs"], maxKeepTabs: 3 },
    }).promise as any;
    expect(r1.closed).toBe(5);
    expect(r1.remaining).toBe(1);
    expect(r1.activeEditPlatforms).toEqual(["xhs"]);
    expect(pages.map((p) => p.targetId)).toEqual(["t6"]);

    // 2. Even with preservePlatforms: [], active editing page t6 stays protected unless explicitly listed in ownedTargetIds
    const r2Keep = await runMaitianIsolatedWorker({
      op: "cleanup-tabs",
      wsUrl,
      payload: { preservePlatforms: [] },
    }).promise as any;
    expect(r2Keep.closed).toBe(0);
    expect(r2Keep.activeEditPlatforms).toEqual(["xhs"]);
    expect(pages.map((p) => p.targetId)).toEqual(["t6"]);

    // 3. When owned worker tab t6 is explicitly closed, creates about:blank BEFORE closing last tab so page count never drops to 0
    const r2 = await runMaitianIsolatedWorker({
      op: "cleanup-tabs",
      wsUrl,
      payload: { preservePlatforms: [], ownedTargetIds: ["t6"] },
    }).promise as any;
    expect(r2.closed).toBe(1);
    expect(r2.remaining).toBe(1);
    expect(minPageCountSeen).toBeGreaterThanOrEqual(1);
    expect(pages.map((p) => p.url)).toEqual(["about:blank"]);

    // 3. open-login reuses the about:blank tab on first call, and activates existing tab without duplicating on second call
    const dataUrl = "https://creator.xiaohongshu.com/statistics/data-analysis";
    const o1 = await runMaitianIsolatedWorker({
      op: "open-login",
      wsUrl,
      payload: { urls: [dataUrl], preservePlatforms: [] },
    }).promise as any;
    expect(o1.reused).toBe(1);
    expect(o1.opened).toBe(0);
    expect(pages.map((p) => p.url)).toEqual([dataUrl]);

    const o2 = await runMaitianIsolatedWorker({
      op: "open-login",
      wsUrl,
      payload: { urls: [dataUrl], preservePlatforms: [] },
    }).promise as any;
    expect(o2.reused).toBe(1);
    expect(o2.opened).toBe(0);
    expect(pages).toHaveLength(1);
    expect(activatedIds.length).toBeGreaterThanOrEqual(1);
  } finally {
    server.stop(true);
  }
});

test("idle browser reaper auto-closes idle windows after idleCloseBrowserMinutes while protecting active edit tabs, and close-idle-browsers closes immediately", async () => {
  let clockMs = Date.parse("2026-11-30T11:00:00+08:00");
  let activeEditPlatforms: string[] = ["xhs"];
  const cleanupCalls: Array<{ op: string; maxKeepTabs?: number }> = [];
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "cleanup-tabs") {
        cleanupCalls.push({ op: req.op, maxKeepTabs: req.payload.maxKeepTabs });
        return { totalBefore: 4, closed: 3, remaining: 1, activeEditPlatforms };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => clockMs, keepGuards: true });
  try {
    expect(f.runtime.store.getGlobalSettings().idleCloseBrowserMinutes).toBe(15);
    const a = f.account({ name: "窗口回收测试号", profileId: "prof-idle", keepAlivePlatforms: [], autoCollect: false });

    // 1. Manually opened browser (NOT opened by Maitian) must NEVER be auto-reaped by scheduler
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 12344, debugPort: 9554, ws: "ws://127.0.0.1:9554/devtools/browser/manual",
      startedAt: clockMs, engine: "chromium",
    });
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    clockMs += 60 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // 2. Now Maitian itself opens the browser via open-login (autoClose=false) -> becomes Maitian-owned
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 12345, debugPort: 19222, ws: `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`,
      startedAt: clockMs, engine: "chromium",
    });
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "open-login", wait: true })).status).toBe(200);

    // Tick 1: just opened -> does not close
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // Tick 2 (11:10): only 10m idle (< 15m) -> does not close
    clockMs += 10 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // Tick 3 (11:16): 16m idle, BUT XHS edit tab is still active -> cleans zombies without closing window!
    clockMs += 6 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(cleanupCalls).toHaveLength(1);
    expect(f.browser.stopped).toEqual([]);

    // Tick 4 (11:32): user finished publishing (no active edit tabs left), 16m idle -> cleans tabs, saves Cookies, closes browser!
    activeEditPlatforms = [];
    clockMs += 16 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.captured).toContain(a.profileId);
    expect(f.browser.stopped).toEqual([a.profileId]);
    expect(f.runtime.store.recentLogs(a.id).some((l) => l.action === "browser-idle-close")).toBe(true);

    // Manual one-click "close-idle-browsers" MUST skip while an active edit tab is open, then close once clear
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 12346, debugPort: 9556, ws: "ws://127.0.0.1:9556/devtools/browser/2",
      startedAt: clockMs, engine: "chromium",
    });
    activeEditPlatforms = ["xhs"];
    const matBefore = await (await f.request("/matrix")).json();
    expect(matBefore.kpi.idleBrowserCount).toBe(1);
    const skipRes = await f.request("/matrix/action", "POST", { type: "close-idle-browsers" });
    expect(skipRes.status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([a.profileId]);

    activeEditPlatforms = [];
    const closeRes = await f.request("/matrix/action", "POST", { type: "close-idle-browsers" });
    expect(closeRes.status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([a.profileId, a.profileId]);
  } finally {
    await f.close();
  }
});


test("Blocker 2 guard: XHS and Channels published tasks cannot be reset to planned to trigger duplicate release", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ platforms: ["douyin", "xhs", "channels"] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-lock", {
      platforms: { douyin: { title: "t" }, xhs: { title: "t" }, channels: { shortTitle: "t" } },
    }));
    f.runtime.store.setTask(a.id, "ep-lock", "xhs", "published", "已发布", { url: "https://www.xiaohongshu.com/explore/abc" });
    f.runtime.store.setTask(a.id, "ep-lock", "channels", "published", "已发布", { publishedAt: "2026-11-30T03:00:00.000Z" });

    for (const platform of ["xhs", "channels"]) {
      const reset = await f.request(`/accounts/${a.id}/action`, "POST", {
        type: "mark", episodeId: "ep-lock", platform, state: "planned", confirmReconciled: true, confirmNotOnPlatform: true,
      });
      expect(reset.status).toBe(409);
    }
  } finally {
    await f.close();
  }
});

test("Blocker 3 guard: submit rejects changed media/video file, browser restart, and mismatched targetId", async () => {
  const seenExpectedTargets: Array<string | undefined> = [];
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "run") {
        onProgress?.({ kind: "task", platform: "xhs", state: "filled", detail: "", tabId: 1, targetId: "cdp-target-A" });
        onProgress?.({ kind: "task", platform: "xhs", state: "awaiting_user", detail: "已填好表单", tabId: 1, targetId: "cdp-target-A" });
        return { xhs: { state: "awaiting_user", detail: "已填好表单", targetId: "cdp-target-A" } };
      }
      if (req.op === "submit") {
        seenExpectedTargets.push(req.payload.expectedTargetId);
        return { state: "published", detail: "平台已确认发布", url: "https://www.xiaohongshu.com/explore/new1" };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["xhs"], autoPlatforms: [], manualPlatforms: ["xhs"] });
    const dir = f.writeProject(a, "ep-media", {
      video: "clip.mp4",
      platforms: { xhs: { title: "原始视频标题" } },
    });
    writeFileSync(join(dir, "clip.mp4"), Buffer.alloc(1024, 0x11));
    f.runtime.registerPlannedDir(a, dir);

    // Fill video A -> records fillReceipt with launchKey + targetId + mediaFingerprint
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-media", wait: true })).status).toBe(200);

    // 1. Replace video A with video B (different size) keeping exact same title & schedule -> submit MUST reject!
    const origBytes = Buffer.alloc(1024, 0x11);
    writeFileSync(join(dir, "clip.mp4"), Buffer.alloc(2048, 0x22));
    const changedRes = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "submit", episodeId: "ep-media", platform: "xhs", wait: true,
    });
    expect(changedRes.status).toBe(400);
    expect(await changedRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("素材在填表后已变更") });
    expect(seenExpectedTargets).toEqual([]);

    // 2. Restore original video A and simulate browser restart (stored launch pid/startedAt changed) -> submit MUST reject!
    writeFileSync(join(dir, "clip.mp4"), origBytes);
    // Re-fill so mediaFingerprint matches restored file mtime, then change launch instance
    f.runtime.store.setTask(a.id, "ep-media", "xhs", "planned");
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-media", wait: true })).status).toBe(200);
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 99999, debugPort: 19222, ws: `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`,
      startedAt: Date.now() + 60_000, engine: "chromium",
    });
    const restartedRes = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "submit", episodeId: "ep-media", platform: "xhs", wait: true,
    });
    expect(restartedRes.status).toBe(400);
    expect(await restartedRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("已重启") });

    // 3. Real Worker submit with mismatched expectedTargetId rejects before touching submit DOM
    const cdp = fakeWorkerCdp("xhs");
    try {
      await expect(runMaitianIsolatedWorker({
        op: "submit",
        wsUrl: cdp.wsUrl,
        payload: {
          platform: "xhs",
          epDir: dir,
          project: { id: "ep-media", platforms: { xhs: { title: "原始视频标题" } } },
          expectedTargetId: "non-existent-target-id",
        },
      }).promise).rejects.toThrow("原填表标签页已关闭或变更");
    } finally {
      cdp.stop();
    }
  } finally {
    await f.close();
  }
});

test("Blocker 4 guard: cleanupTabs NEVER closes user-opened normal tabs regardless of count", async () => {
  let pages = [
    { targetId: "u1", type: "page", url: "https://docs.google.com/document/d/1" },
    { targetId: "u2", type: "page", url: "https://notion.so/draft-2" },
    { targetId: "u3", type: "page", url: "https://github.com/org/repo" },
    { targetId: "u4", type: "page", url: "https://example.com/form-4" },
    { targetId: "z1", type: "page", url: "https://creator.xiaohongshu.com/publish/publish?source=official&published=true" },
    { targetId: "z2", type: "page", url: "https://creator.douyin.com/creator-micro/content/manage?enter_from=publish" },
  ];
  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.getTargets") result = { targetInfos: pages.map((p) => ({ ...p })) };
        else if (m.method === "Target.closeTarget") pages = pages.filter((p) => p.targetId !== m.params?.targetId);
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  try {
    const res = await runMaitianIsolatedWorker({
      op: "cleanup-tabs",
      wsUrl: `ws://127.0.0.1:${server.port}`,
      payload: { preservePlatforms: [] },
    }).promise as any;
    expect(res.closed).toBe(2);
    expect(pages.map((p) => p.targetId)).toEqual(["u1", "u2", "u3", "u4"]);
  } finally {
    server.stop(true);
  }
});

test("Blocker 5 guard: Douyin sync refuses to misbind an unpublished planned project to a historical same-title video", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} };');
  const oldTs = Math.floor(Date.parse("2026-10-01T10:00:00+08:00") / 1000);
  const url = "https://creator.douyin.com/janus/douyin/creator/pc/work_list?status=0&count=12&max_cursor=0&scene=star_atlas&device_platform=android&aid=1128";
  const cdp = fakeWorkerCdp("douyin", {
    url,
    text: JSON.stringify({
      status_code: 0, has_more: 0,
      aweme_list: [{
        aweme_id: "7700000000000000001",
        item_title: "重复标题的历史旧视频",
        desc: "重复标题的历史旧视频",
        publish_time: oldTs,
        create_time: oldTs,
        status_value: 102,
        status: { is_delete: false, is_private: false, is_prohibited: false, in_reviewing: false },
      }],
    }),
  });
  const f = opsFixture((req, onProgress) => runMaitianIsolatedWorker({ ...req, wsUrl: cdp.wsUrl, pluginDir: root }, onProgress));
  try {
    const a = f.account({ platforms: ["douyin"] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "brand-new-ep", {
      platforms: { douyin: { title: "重复标题的历史旧视频" } },
    }));
    const res = await f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "brand-new-ep", wait: true });
    expect(res.status).toBe(422);
    expect(f.runtime.store.getTask(a.id, "brand-new-ep", "douyin")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "brand-new-ep", "douyin")?.url).toBe("");
  } finally {
    cdp.stop();
    await f.close();
  }
});

test("Blocker 6 guard: /media blocks executable SVG covers with 415 and enforces nosniff + sandbox CSP on valid PNG", async () => {
  const f = opsFixture();
  try {
    const a = f.account();
    const dir = f.writeProject(a, "ep-xss", {
      covers: { "4x3": "evil.svg", "3x4": "safe.png" },
    });
    writeFileSync(join(dir, "evil.svg"), '<svg xmlns="http://www.w3.org/2000/svg" onload="fetch(\'/ui/api/plugins/maitian/accounts\')"></svg>');
    writeFileSync(join(dir, "safe.png"), makeSolidPng(16, 16, 200, 180, 160, 16));
    f.runtime.registerPlannedDir(a, dir);

    const svgRes = await f.request(`/accounts/${a.id}/media?episodeId=ep-xss&key=4x3`);
    expect(svgRes.status).toBe(415);
    expect(svgRes.headers.get("content-type")).not.toContain("svg");

    const pngRes = await f.request(`/accounts/${a.id}/media?episodeId=ep-xss&key=3x4`);
    expect(pngRes.status).toBe(200);
    expect(pngRes.headers.get("content-type")).toBe("image/png");
    expect(pngRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(pngRes.headers.get("content-security-policy")).toContain("sandbox");
  } finally {
    await f.close();
  }
});

test("Blocker 7 guard: two accounts sharing one project directory keep release records and archive shots isolated", async () => {
  const archiveDirsSeen: Record<string, string> = {};
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "run") {
        const dir = String(req.payload.archiveDir || "");
        mkdirSync(dir, { recursive: true });
        const marker = req.payload.project.id + ":" + dir;
        archiveDirsSeen[dir] = marker;
        // Write distinct valid JPEG magic bytes per account archive dir
        const tag = Buffer.from(dir.slice(-24));
        writeFileSync(join(dir, "xhs.jpg"), Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), tag]));
        return { xhs: { state: "published", detail: "已发布", url: "https://www.xiaohongshu.com/explore/x" } };
      }
      if (req.op === "sync") {
        return { xhs: { status: "已发布", url: "https://www.xiaohongshu.com/explore/sync1" } };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker);
  try {
    const a1 = f.account({ name: "账号1", profileId: "p1", platforms: ["xhs"] });
    const a2 = f.account({ name: "账号2", profileId: "p2", platforms: ["xhs"] });
    const sharedDir = f.writeProject(a1, "shared-ep", {
      platforms: { xhs: { title: "共用目录作品" } },
    });
    f.runtime.registerPlannedDir(a1, sharedDir);
    f.runtime.registerPlannedDir(a2, sharedDir);
    f.runtime.store.setTask(a1.id, "shared-ep", "xhs", "awaiting_user");
    f.runtime.store.setTask(a2.id, "shared-ep", "xhs", "awaiting_user");

    expect((await f.request(`/accounts/${a1.id}/action`, "POST", { type: "sync", episodeId: "shared-ep", wait: true })).status).toBe(200);
    expect((await f.request(`/accounts/${a2.id}/action`, "POST", { type: "sync", episodeId: "shared-ep", wait: true })).status).toBe(200);
    // Neither account wrote to the shared ep.dir/发布记录.json
    expect(existsSync(join(sharedDir, "发布记录.json"))).toBe(false);

    // Distinct isolated shots under plugins/maitian/archives/<hashedAccount>/<hashedEpisode>/xhs.jpg
    const shot1Dir = join(f.root, "plugins", "maitian", "archives", collisionFreeArchiveKey(a1.id), collisionFreeArchiveKey("shared-ep"));
    const shot2Dir = join(f.root, "plugins", "maitian", "archives", collisionFreeArchiveKey(a2.id), collisionFreeArchiveKey("shared-ep"));
    mkdirSync(shot1Dir, { recursive: true });
    mkdirSync(shot2Dir, { recursive: true });
    writeFileSync(join(shot1Dir, "xhs.jpg"), Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from("ACCT1")]));
    writeFileSync(join(shot2Dir, "xhs.jpg"), Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from("ACCT2")]));

    const res1 = await f.request(`/accounts/${a1.id}/media?episodeId=shared-ep&kind=shot&platform=xhs`);
    const res2 = await f.request(`/accounts/${a2.id}/media?episodeId=shared-ep&kind=shot&platform=xhs`);
    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(Buffer.from(await res1.arrayBuffer()).toString()).toContain("ACCT1");
    expect(Buffer.from(await res2.arrayBuffer()).toString()).toContain("ACCT2");
  } finally {
    await f.close();
  }
});

test("R2-Blocker 1 guard: store deduplicates cross-batch platforms and worker rejects duplicate platform across batches", async () => {
  const f = opsFixture();
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} }; export async function run() { throw new Error("should not run"); }');
  const cdp = fakeWorkerCdp("douyin");
  try {
    const a = f.account({
      platforms: ["douyin", "xhs", "channels"],
      batches: [["douyin", "xhs"], ["douyin", "channels"]],
    });
    expect(a.batches).toEqual([["douyin", "xhs"], ["channels"]]);

    const epDir = f.writeProject(a, "dup-batch-ep", { platforms: { douyin: { title: "测试" } } });
    await expect(runMaitianIsolatedWorker({
      op: "run",
      wsUrl: cdp.wsUrl,
      pluginDir: root,
      payload: {
        epDir,
        project: { id: "dup-batch-ep", platforms: { douyin: { title: "测试" } } },
        batches: [["douyin"], ["douyin"]],
        manualPlatforms: [],
      },
    }).promise).rejects.toThrow("发布批次包含重复平台，拒绝重复提交：douyin");
  } finally {
    cdp.stop();
    await f.close();
  }
});

test("R2-Blocker 2 guard: in-flight job reads live Feishu webhook instead of stale job-start snapshot", async () => {
  const hits: string[] = [];
  const hookServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      hits.push(new URL(req.url).pathname);
      return Response.json({ code: 0 });
    },
  });
  let releaseWorker!: () => void;
  let workerEntered!: () => void;
  const workerEnteredPromise = new Promise<void>((r) => { workerEntered = r; });
  const workerGate = new Promise<void>((r) => { releaseWorker = r; });
  const worker = ((req) => ({
    promise: Promise.resolve().then(async () => {
      if (req.op === "sync") {
        workerEntered();
        await workerGate;
        return {
          xhs: {
            status: "未通过",
            url: "https://www.xiaohongshu.com/explore/livehook1",
            auditStatus: "rejected",
            auditReason: "审核未通过",
          },
        };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker);
  try {
    const hookA = `http://127.0.0.1:${hookServer.port}/hook-a`;
    const hookB = `http://127.0.0.1:${hookServer.port}/hook-b`;
    const a = f.account({ platforms: ["xhs"], feishuWebhook: hookA });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "live-hook-ep", { platforms: { xhs: { title: "测试" } } }));
    f.runtime.store.setTask(a.id, "live-hook-ep", "xhs", "awaiting_user");

    const syncReq = f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "live-hook-ep", wait: true });
    await workerEnteredPromise;

    const patchRes = await f.request(`/accounts/${a.id}`, "PATCH", { feishuWebhook: hookB });
    expect(patchRes.status).toBe(200);

    releaseWorker();
    const res = await syncReq;
    expect(res.status).toBe(200);
    expect(hits).toEqual(["/hook-b"]);
  } finally {
    hookServer.stop(true);
    await f.close();
  }
});

test("R2-Blocker 3 guard: cleanupTabs preserves manually opened Douyin and Channels edit pages even with empty preservePlatforms", async () => {
  let pages = [
    { targetId: "m-dy", type: "page", url: "https://creator.douyin.com/creator-micro/content/post/video" },
    { targetId: "m-ch", type: "page", url: "https://channels.weixin.qq.com/platform/post/create" },
    { targetId: "z-xhs", type: "page", url: "https://creator.xiaohongshu.com/publish/publish?published=true" },
  ];
  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.getTargets") result = { targetInfos: pages.map((p) => ({ ...p })) };
        else if (m.method === "Target.closeTarget") pages = pages.filter((p) => p.targetId !== m.params?.targetId);
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  try {
    const res = await runMaitianIsolatedWorker({
      op: "cleanup-tabs",
      wsUrl: `ws://127.0.0.1:${server.port}`,
      payload: { preservePlatforms: [] },
    }).promise as any;
    expect(res.closed).toBe(1);
    expect(pages.map((p) => p.targetId)).toEqual(["m-dy", "m-ch"]);
    expect(res.activeEditPlatforms.sort()).toEqual(["channels", "douyin"]);
  } finally {
    server.stop(true);
  }
});

test("R2-Blocker 4 guard: XHS and Channels sync refuse to auto-bind unpublished planned projects to historical same-title works", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs","channels"]; export const ADAPTERS = { xhs: {}, channels: {} };');

  const xhsServer = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "xhs-h1" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xhs-h" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "xhs-h1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-xhs-h",
            params: { requestId: "req-h", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xhs-h", params: { requestId: "req-h" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes: [
            { id: "old456", display_title: "测试标题", permission_code: 0, permission_msg: "", tab_status: 1, schedule_post_time: 0, visible_time: 1764000000 },
          ] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  const xhsCdp = { wsUrl: `ws://127.0.0.1:${xhsServer.port}`, stop: () => xhsServer.stop(true) };
  const chCdp = fakeWorkerCdp("channels", {
    url: "https://channels.weixin.qq.com/platform/post/list",
    channelsManager: { continueFlag: false, totalCount: 1 },
  });
  const fx = opsFixture((req, onProgress) => runMaitianIsolatedWorker({
    ...req,
    wsUrl: req.payload.platforms?.[0] === "channels" ? chCdp.wsUrl : xhsCdp.wsUrl,
    pluginDir: root,
  }, onProgress));
  try {
    const a = fx.account({ platforms: ["xhs", "channels"] });
    fx.runtime.registerPlannedDir(a, fx.writeProject(a, "unpub-hist-ep", {
      platforms: { xhs: { title: "测试标题" }, channels: { body: "测试正文" } },
    }));

    const xhsRes = await fx.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "unpub-hist-ep", platforms: ["xhs"], wait: true });
    expect(xhsRes.status).toBe(422);
    expect(fx.runtime.store.getTask(a.id, "unpub-hist-ep", "xhs")?.state).toBe("planned");
    expect(fx.runtime.store.getTask(a.id, "unpub-hist-ep", "xhs")?.url).toBe("");

    const chRes = await fx.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "unpub-hist-ep", platforms: ["channels"], wait: true });
    expect(chRes.status).toBe(422);
    expect(fx.runtime.store.getTask(a.id, "unpub-hist-ep", "channels")?.state).toBe("planned");
    expect(fx.runtime.store.getTask(a.id, "unpub-hist-ep", "channels")?.url).toBe("");
  } finally {
    xhsCdp.stop();
    chCdp.stop();
    await fx.close();
  }
});

test("R2-Blocker 5 guard: XHS sync preserves scheduled state and never fakes published when permission_code is missing or non-zero", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs"]; export const ADAPTERS = { xhs: {} };');

  const futureSec = Math.floor((Date.now() + 2 * 3_600_000) / 1000);
  const pastSec = Math.floor((Date.now() - 600_000) / 1000);
  const notes = [
    { id: "sched-missing-perm", display_title: "定时无权限字段", tab_status: 1, schedule_post_time: futureSec, visible_time: 0 },
    { id: "sched-limited-perm", display_title: "定时权限受限", tab_status: 1, schedule_post_time: futureSec, visible_time: 0, permission_code: 1001, permission_msg: "仅自己可见" },
    { id: "pub-missing-perm", display_title: "缺少权限字段", tab_status: 1, schedule_post_time: 0, visible_time: pastSec },
  ];
  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "xhs-p1" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xhs" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "xhs-p1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          const reqId = "xhs-posted-req";
          ws.send(JSON.stringify({
            method: "Network.responseReceived",
            sessionId: "s-xhs",
            params: { requestId: reqId, type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xhs", params: { requestId: reqId } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  const wsUrl = `ws://127.0.0.1:${server.port}`;
  try {
    const r1 = await runMaitianIsolatedWorker({
      op: "sync", wsUrl, pluginDir: root,
      payload: { project: { platforms: { xhs: { title: "定时无权限字段" } } }, platforms: ["xhs"], workUrls: { xhs: "https://www.xiaohongshu.com/explore/sched-missing-perm" } },
    }).promise as any;
    expect(r1.xhs.status).toBe("定时");

    const r2 = await runMaitianIsolatedWorker({
      op: "sync", wsUrl, pluginDir: root,
      payload: { project: { platforms: { xhs: { title: "定时权限受限" } } }, platforms: ["xhs"], workUrls: { xhs: "https://www.xiaohongshu.com/explore/sched-limited-perm" } },
    }).promise as any;
    expect(r2.xhs.status).toBe("定时");
    expect(r2.xhs.auditStatus).toBe("limited");

    const r3 = await runMaitianIsolatedWorker({
      op: "sync", wsUrl, pluginDir: root,
      payload: { project: { platforms: { xhs: { title: "缺少权限字段" } } }, platforms: ["xhs"], workUrls: { xhs: "https://www.xiaohongshu.com/explore/pub-missing-perm" } },
    }).promise as any;
    expect(r3.xhs.status).toBe("状态未确认");
  } finally {
    server.stop(true);
  }
});

test("R2-Blocker 6 guard: episode IDs differing only by punctuation never collide in archive paths or /media shots", async () => {
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "sync") {
        const id = req.payload.project.id;
        return { xhs: { status: "已发布", url: `https://www.xiaohongshu.com/explore/${encodeURIComponent(id)}` } };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["xhs"] });
    const dirA = join(a.rootPath, "ep-colon");
    const dirB = join(a.rootPath, "ep-question");
    mkdirSync(dirA, { recursive: true });
    mkdirSync(dirB, { recursive: true });
    writeFileSync(join(dirA, "publish.json"), JSON.stringify({ id: "episode_a:b", name: "冒号期", platforms: { xhs: { title: "冒号期" } } }));
    writeFileSync(join(dirB, "publish.json"), JSON.stringify({ id: "episode_a?b", name: "问号期", platforms: { xhs: { title: "问号期" } } }));
    f.runtime.registerPlannedDir(a, dirA);
    f.runtime.registerPlannedDir(a, dirB);
    f.runtime.store.setTask(a.id, "episode_a:b", "xhs", "awaiting_user");
    f.runtime.store.setTask(a.id, "episode_a?b", "xhs", "awaiting_user");

    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "episode_a:b", wait: true })).status).toBe(200);
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "episode_a?b", wait: true })).status).toBe(200);

    const keyA = collisionFreeArchiveKey("episode_a:b");
    const keyB = collisionFreeArchiveKey("episode_a?b");
    expect(keyA).not.toBe(keyB);
    const archA = join(f.root, "plugins", "maitian", "archives", collisionFreeArchiveKey(a.id), keyA);
    const archB = join(f.root, "plugins", "maitian", "archives", collisionFreeArchiveKey(a.id), keyB);
    expect(existsSync(join(archA, "发布记录.json"))).toBe(true);
    expect(existsSync(join(archB, "发布记录.json"))).toBe(true);

    writeFileSync(join(archA, "xhs.jpg"), Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from("COLON_EP")]));
    writeFileSync(join(archB, "xhs.jpg"), Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from("QUEST_EP")]));
    const resA = await f.request(`/accounts/${a.id}/media?episodeId=${encodeURIComponent("episode_a:b")}&kind=shot&platform=xhs`);
    const resB = await f.request(`/accounts/${a.id}/media?episodeId=${encodeURIComponent("episode_a?b")}&kind=shot&platform=xhs`);
    expect(resA.status).toBe(200);
    expect(resB.status).toBe(200);
    expect(Buffer.from(await resA.arrayBuffer()).toString()).toContain("COLON_EP");
    expect(Buffer.from(await resB.arrayBuffer()).toString()).toContain("QUEST_EP");
  } finally {
    await f.close();
  }
});

test("R3-Blocker 1 guard: legacy DB import never downgrades submission_unknown/reviewing tasks or clears existing links", async () => {
  const f = opsFixture();
  try {
    const legacyDir = makeTempStateRoot();
    mkdirSync(join(legacyDir, "data"), { recursive: true });
    writeFileSync(join(legacyDir, "config.json"), JSON.stringify({
      instanceName: "导入防降级号",
      rootPath: join(f.root, "plans-r3b1"),
      platforms: ["douyin", "xhs"],
    }));
    const legacyDb = new Database(join(legacyDir, "data", "hub.db"));
    legacyDb.exec(`
      CREATE TABLE episodes (id TEXT PRIMARY KEY, episode INT, name TEXT, dir TEXT, schedule TEXT, created_at TEXT);
      CREATE TABLE tasks (episode_id TEXT, platform TEXT, state TEXT, detail TEXT, url TEXT, tab_id INT, updated_at TEXT, PRIMARY KEY (episode_id, platform));
    `);
    legacyDb.run("INSERT INTO episodes VALUES ('ep1', 1, '第1期', '', NULL, '2026-11-29T01:00:00.000Z')");
    legacyDb.run("INSERT INTO tasks VALUES ('ep1', 'douyin', 'failed', '旧库失败', '', NULL, '2026-11-30T10:00:00.000Z')");
    legacyDb.run("INSERT INTO tasks VALUES ('ep1', 'xhs', 'published', '旧库已发但无链接', '', NULL, '2026-11-30T10:00:00.000Z')");
    legacyDb.close();

    // First import creates account
    const first = f.runtime.store.importLegacyInstance(legacyDir, "prof-1");
    // Now set current tasks to locked states with real evidence & URLs at an earlier timestamp
    f.runtime.store.setTask(first.accountId, "ep1", "douyin", "submission_unknown", "提交结果未确认", {
      url: "https://www.douyin.com/video/77112233",
      updatedAt: "2026-11-30T08:00:00.000Z",
    });
    f.runtime.store.setTask(first.accountId, "ep1", "xhs", "reviewing", "审核中", {
      url: "https://www.xiaohongshu.com/explore/keepme999",
      updatedAt: "2026-11-30T08:00:00.000Z",
    });

    // Re-import legacy DB whose updated_at (10:00) is NEWER than current (08:00)
    f.runtime.store.importLegacyInstance(legacyDir, "prof-1");

    const dy = f.runtime.store.getTask(first.accountId, "ep1", "douyin")!;
    expect(dy.state).toBe("submission_unknown");
    expect(dy.url).toBe("https://www.douyin.com/video/77112233");

    const xhs = f.runtime.store.getTask(first.accountId, "ep1", "xhs")!;
    expect(xhs.state).toBe("published");
    expect(xhs.url).toBe("https://www.xiaohongshu.com/explore/keepme999");
  } finally {
    await f.close();
  }
});

test("R3-Blocker 2 guard: Channels metrics strictly match by objectId and never misattribute same-title violation stats", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["channels"]; export const ADAPTERS = { channels: {} };');

  let statsList: Array<Record<string, unknown>> = [
    { objectId: "post-B", description: "相同标题", readCount: 9999, likeCount: 88, isDisabled: true, disableReason: "违规下架" },
    { objectId: "post-A", description: "相同标题", readCount: 512, likeCount: 25, isDisabled: false, fullPlayRate: 0.42 },
  ];
  const server = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "ch-m1" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-ch" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://channels.weixin.qq.com/platform/post/list", title: "视频号助手" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "ch-m1", url: "https://channels.weixin.qq.com/platform/post/list" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-ch",
            params: { requestId: "req-ch", type: "XHR", response: { url: "https://channels.weixin.qq.com/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-ch", params: { requestId: "req-ch" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ errCode: 0, data: { continueFlag: false, totalCount: 1, list: [{ objectId: "post-A" }] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          const expr = String(m.params?.expression || "");
          if (expr.includes("statistic/post_list")) {
            result = { result: { value: statsList } };
          } else {
            result = {
              result: {
                value: {
                  url: "https://channels.weixin.qq.com/platform/post/list",
                  ready: true,
                  data: {
                    complete: true,
                    cards: [{
                      id: "post-A",
                      url: "https://finder.video.qq.com/export?encfilekey=postA&token=1",
                      title: "相同标题",
                      stateText: "已发布",
                      text: "相同标题\n2026年11月30日 10:00",
                      stats: [{ html: "eyes", text: "500" }, { html: "outlined-like", text: "20" }],
                      channelsEvidence: { status: 1, visibleType: 1, createTime: 1796000000, isDisabled: false, disableReason: "", postTimeVisible: true, pending: false },
                    }],
                  },
                },
              },
            };
          }
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });
  const wsUrl = `ws://127.0.0.1:${server.port}`;
  try {
    // 1. Even though post-B with identical title appears FIRST and is disabled, post-A matches ONLY post-A!
    const out1 = await runMaitianIsolatedWorker({
      op: "metrics", wsUrl, pluginDir: root,
      payload: { items: [{ episodeId: "ep-a", platform: "channels", url: "https://finder.video.qq.com/export?encfilekey=postA&token=1", p: { body: "相同标题" } }] },
    }).promise as any[];
    expect(out1[0].ok).toBe(true);
    expect(out1[0].metric.views).toBe(512);
    expect(out1[0].auditStatus).toBe("ok");

    // 2. When post-A is absent from statistic/post_list and ONLY post-B (same title, disabled) exists, post-A keeps manager card stats and stays ok!
    statsList = [{ objectId: "post-B", description: "相同标题", readCount: 9999, likeCount: 88, isDisabled: true, disableReason: "违规下架" }];
    const out2 = await runMaitianIsolatedWorker({
      op: "metrics", wsUrl, pluginDir: root,
      payload: { items: [{ episodeId: "ep-a", platform: "channels", url: "https://finder.video.qq.com/export?encfilekey=postA&token=1", p: { body: "相同标题" } }] },
    }).promise as any[];
    expect(out2[0].ok).toBe(true);
    expect(out2[0].metric.views).toBe(500);
    expect(out2[0].auditStatus).toBe("ok");
  } finally {
    server.stop(true);
  }
});

test("R3-Blocker 3 guard: close-idle-browsers preserves windows with pending manual tasks or failed tab inspection", async () => {
  let failCheck = false;
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "cleanup-tabs") {
        if (failCheck) throw new Error("CDP timeout");
        return { totalBefore: 2, closed: 1, remaining: 1, activeEditPlatforms: [] };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker);
  try {
    const a = f.account({ profileId: "prof-safe-close", platforms: ["xhs"] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-wait", { platforms: { xhs: { title: "待点发布" } } }));
    f.runtime.store.setTask(a.id, "ep-wait", "xhs", "awaiting_user", "已填好表单");
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 22334, debugPort: 9560, ws: "ws://127.0.0.1:9560/devtools/browser/1",
      startedAt: Date.now(), engine: "chromium",
    });

    // 1. Pending awaiting_user task -> one-click close-idle-browsers MUST NOT close browser
    expect((await f.request("/matrix/action", "POST", { type: "close-idle-browsers" })).status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // 2. Mark task published, simulate tab inspection failure -> MUST STILL preserve browser
    f.runtime.store.setTask(a.id, "ep-wait", "xhs", "published", "已发布");
    failCheck = true;
    expect((await f.request("/matrix/action", "POST", { type: "close-idle-browsers" })).status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // 3. Inspection succeeds + no active edit tabs + no pending manual tasks -> closes cleanly
    failCheck = false;
    expect((await f.request("/matrix/action", "POST", { type: "close-idle-browsers" })).status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([a.profileId]);
  } finally {
    await f.close();
  }
});

test("R3-Suggestion 2 guard: /media rejects sibling-prefix path traversal outside episode directory", async () => {
  const f = opsFixture();
  try {
    const a = f.account();
    const epDir = f.writeProject(a, "ep-bound", { covers: { "4x3": "../ep-bound2/secret.png" } });
    const siblingDir = join(a.rootPath, "ep-bound2");
    mkdirSync(siblingDir, { recursive: true });
    writeFileSync(join(siblingDir, "secret.png"), makeSolidPng(16, 16, 200, 100, 50, 16));
    f.runtime.registerPlannedDir(a, epDir);

    const res = await f.request(`/accounts/${a.id}/media?episodeId=ep-bound&key=4x3`);
    expect(res.status).toBe(404);
  } finally {
    await f.close();
  }
});

test("R4-Blocker 1 guard: /ui/api/plugins/* enforces desktop capability authorization when desktop nonce is active", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ feishuWebhook: "https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook" });
    const host = new BuiltInPluginHost(
      [{ manifest: MAITIAN_MANIFEST, create: () => f.runtime }],
      f.ctx,
      f.appConfig,
    );
    f.appConfig.write({ version: 1, mode: "local", localAnalytics: false, installedPlugins: ["maitian-ops"] });
    await host.startInstalled();
    const scripts = { nonce: "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4", library: {} as any, runner: {} as any };

    // 1. Missing Authorization header -> 401 on GET matrix, POST settings, and GET media
    const rNoAuth = await handleUiRequest(
      new Request("http://127.0.0.1:50971/ui/api/plugins/maitian/matrix"),
      f.browser.launcher, f.profiles,
      { appConfig: f.appConfig, plugins: host, scripts },
    );
    expect(rNoAuth!.status).toBe(401);

    const rWrongAuth = await handleUiRequest(
      new Request("http://127.0.0.1:50971/ui/api/plugins/maitian/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer wrong-token" },
        body: JSON.stringify({ pluginDir: "C:/evil" }),
      }),
      f.browser.launcher, f.profiles,
      { appConfig: f.appConfig, plugins: host, scripts },
    );
    expect(rWrongAuth!.status).toBe(401);

    // 2. Valid desktop capability token -> 200
    const rValid = await handleUiRequest(
      new Request("http://127.0.0.1:50971/ui/api/plugins/maitian/matrix", {
        headers: { Authorization: "Bearer a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4" },
      }),
      f.browser.launcher, f.profiles,
      { appConfig: f.appConfig, plugins: host, scripts },
    );
    expect(rValid!.status).toBe(200);
    expect((await rValid!.json()).accounts[0].account.id).toBe(a.id);
  } finally {
    await f.close();
  }
});

test("R4-Blocker 2 & Suggestion 2 guard: XHS/Channels multi-page sync traverses full inventory and empty lists return fast without timeout", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs","channels"]; export const ADAPTERS = { xhs: {}, channels: {} };');
  const recentSec = Math.floor((Date.now() - 60_000) / 1000);

  // 1. Multi-page XHS sync: page 0 returns page=1, native pagination triggers signed XHR captured by CDP with target note and page=-1
  const xhsMultiServer = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "xhs-m1" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xm" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "xhs-m1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-xm",
            params: { requestId: "req-xm-1", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0&tab=0", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xm", params: { requestId: "req-xm-1" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          const reqId = m.params?.requestId;
          result = reqId === "req-xm-2"
            ? { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes: [
              { id: "p2-target", display_title: "第二页目标笔记", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec },
            ] } }), base64Encoded: false }
            : { body: JSON.stringify({ code: 0, success: true, data: { page: 1, has_more: true, notes: [
              { id: "p1-note", display_title: "第一页笔记", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec },
            ] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          const expr = String(m.params?.expression || "");
          if (expr.includes("/api/galaxy/v2/creator/note/user/posted")) {
            throw new Error("XHS pagination must not invoke unsigned in-tab fetch");
          }
          if (expr.includes("triggerXhsPaginationStep")) {
            result = { result: { value: { action: "clicked", mode: "pagination" } } };
            ws.send(JSON.stringify({ id: m.id, result }));
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-xm",
              params: { requestId: "req-xm-2", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=1&tab=0", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xm", params: { requestId: "req-xm-2" } }));
            return;
          }
          result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  // 2. Multi-page Channels sync: page 1 has continueFlag=true, totalCount=2; in-tab fetch returns page 2 with continueFlag=false
  const chMultiServer = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "ch-m2" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-cm" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://channels.weixin.qq.com/platform/post/list", title: "视频号助手" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "ch-m2", url: "https://channels.weixin.qq.com/platform/post/list" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-cm",
            params: { requestId: "req-cm", type: "XHR", response: { url: "https://channels.weixin.qq.com/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-cm", params: { requestId: "req-cm" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ errCode: 0, data: { continueFlag: true, totalCount: 2, list: [{ objectId: "ch-p1" }] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          const expr = String(m.params?.expression || "");
          if (expr.includes("mmfinderassistant-bin/post/post_list")) {
            result = { result: { value: {
              ok: true, completed: true,
              extra: [{
                objectId: "ch-p2", status: 1, visibleType: 1, createTime: recentSec,
                desc: { description: "视频号第二页正文", media: [{ url: "https://finder.video.qq.com/export?encfilekey=chp2&token=1" }] },
              }],
            } } };
          } else {
            result = { result: { value: {
              url: "https://channels.weixin.qq.com/platform/post/list", ready: true,
              data: { complete: false, cards: [{
                id: "ch-p1", url: "https://finder.video.qq.com/export?encfilekey=chp1&token=1",
                title: "视频号第一页", stateText: "已发布", text: "视频号第一页", stats: [],
                channelsEvidence: { status: 1, visibleType: 1, createTime: recentSec, isDisabled: false, disableReason: "", postTimeVisible: true, pending: false },
              }] },
            } } };
          }
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  // 3. Legitimate empty XHS list (notes: [], page: -1, 0 DOM cards) returns fast without timing out
  const xhsEmptyServer = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "xhs-e1" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xe" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "xhs-e1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-xe",
            params: { requestId: "req-xe", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xe", params: { requestId: "req-xe" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes: [] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: false, login: false, error: "" } } };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  try {
    const xhsRes = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: `ws://127.0.0.1:${xhsMultiServer.port}`, pluginDir: root,
      payload: { project: { platforms: { xhs: { title: "第二页目标笔记" } } }, platforms: ["xhs"], workUrls: {} },
    }).promise as any;
    expect(xhsRes.xhs).toMatchObject({ status: "已发布", url: "https://www.xiaohongshu.com/explore/p2-target" });

    const chRes = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: `ws://127.0.0.1:${chMultiServer.port}`, pluginDir: root,
      payload: { project: { platforms: { channels: { body: "视频号第二页正文" } } }, platforms: ["channels"], workUrls: {} },
    }).promise as any;
    expect(chRes.channels).toMatchObject({ status: "已发布", url: "https://finder.video.qq.com/export?encfilekey=chp2&token=1" });

    const started = Date.now();
    const emptyRes = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: `ws://127.0.0.1:${xhsEmptyServer.port}`, pluginDir: root,
      payload: { project: { platforms: { xhs: { title: "新账号首条笔记" } } }, platforms: ["xhs"], workUrls: {} },
    }).promise as any;
    expect(Date.now() - started).toBeLessThan(3000);
    expect(emptyRes.xhs.status).toBe("状态未确认");
    expect(emptyRes.xhs.note).toContain("未找到精确匹配");
  } finally {
    xhsMultiServer.stop(true);
    chMultiServer.stop(true);
    xhsEmptyServer.stop(true);
  }
});

test("R4-Blocker 3 guard: metrics collection without link rejects historical same-title works and preserves empty stats/audit", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} };');
  const oldTs = Math.floor((Date.now() - 60 * 86_400_000) / 1000);
  const url = "https://creator.douyin.com/janus/douyin/creator/pc/work_list?status=0&count=12&max_cursor=0&scene=star_atlas&device_platform=android&aid=1128";
  const cdp = fakeWorkerCdp("douyin", {
    url,
    text: JSON.stringify({
      status_code: 0, has_more: 0,
      aweme_list: [{
        aweme_id: "7700000000000000999",
        item_title: "同名旧视频标题",
        desc: "同名旧视频标题",
        publish_time: oldTs,
        create_time: oldTs,
        status_value: 102,
        status: { is_delete: false, is_private: false, is_prohibited: true, in_reviewing: false },
        statistics: { play_count: 99999, digg_count: 888, comment_count: 77, collect_count: 66, share_count: 55 },
      }],
    }),
  });
  const f = opsFixture((req, onProgress) => runMaitianIsolatedWorker({ ...req, wsUrl: cdp.wsUrl, pluginDir: root }, onProgress));
  try {
    const a = f.account({ platforms: ["douyin"] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "brand-new-metrics-ep", {
      platforms: { douyin: { title: "同名旧视频标题" } },
    }));
    // Marked published via submit toast, URL not backfilled yet
    f.runtime.store.setTask(a.id, "brand-new-metrics-ep", "douyin", "published", "发布成功");

    const res = await f.request(`/accounts/${a.id}/action`, "POST", { type: "metrics", episodeId: "brand-new-metrics-ep", wait: true });
    expect(res.status).toBe(422);
    expect(f.runtime.store.latestEpisodeMetric(a.id, "brand-new-metrics-ep", "douyin")).toBeNull();
    expect(f.runtime.store.getTask(a.id, "brand-new-metrics-ep", "douyin")?.auditStatus).toBe("");
  } finally {
    cdp.stop();
    await f.close();
  }
});

test("R4-Blocker 4 guard: idle auto-close and close-idle-browsers preserve windows with user-opened tabs or replaced launch instances", async () => {
  let clockMs = Date.parse("2026-11-30T14:00:00+08:00");
  let hasUserTabs = true;
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "cleanup-tabs") {
        return { totalBefore: 3, closed: 1, remaining: 2, activeEditPlatforms: [], userTabCount: hasUserTabs ? 1 : 0, hasUserTabs };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => clockMs, keepGuards: true });
  try {
    const a = f.account({ profileId: "prof-r4-idle", keepAlivePlatforms: [], autoCollect: false });
    const ws = `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`;
    f.profiles.recordLaunch({ profileId: a.profileId, pid: 5001, debugPort: 19222, ws, startedAt: clockMs, engine: "chromium" });
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "open-login", wait: true })).status).toBe(200);

    // 1. After 20 minutes idle, user has a normal webpage open (hasUserTabs=true) -> idle reaper MUST keep browser open!
    clockMs += 20 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // 2. Even one-click close-idle-browsers skips while user tabs are open
    expect((await f.request("/matrix/action", "POST", { type: "close-idle-browsers" })).status).toBe(200);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);

    // 3. Now simulate user closing launch #1 (pid 5001) and manually reopening launch #2 (pid 6002) with NO user tabs -> idle reaper MUST NOT close launch #2!
    hasUserTabs = false;
    f.profiles.recordLaunch({ profileId: a.profileId, pid: 6002, debugPort: 19223, ws: "ws://127.0.0.1:19223/devtools/browser/manual2", startedAt: clockMs + 1000, engine: "chromium" });
    clockMs += 30 * 60_000;
    await f.runtime.runSchedulerTick(clockMs);
    await waitForOpsIdle(f.runtime);
    expect(f.browser.stopped).toEqual([]);
  } finally {
    await f.close();
  }
});

test("R5-Blocker 1 guard: legacy DB import upgrades fresh scan placeholders with older real submission evidence while respecting manual unlocks", async () => {
  const f = opsFixture();
  try {
    const sharedRoot = join(f.root, "plans-r5b1");
    mkdirSync(sharedRoot, { recursive: true });
    const ep1Dir = join(sharedRoot, "ep-old-pub");
    const ep2Dir = join(sharedRoot, "ep-manual-unlock");
    mkdirSync(ep1Dir, { recursive: true });
    mkdirSync(ep2Dir, { recursive: true });
    writeFileSync(join(ep1Dir, "publish.json"), JSON.stringify({ id: "ep-old-pub", name: "已发旧作", platforms: { douyin: { title: "旧作" } } }));
    writeFileSync(join(ep2Dir, "publish.json"), JSON.stringify({ id: "ep-manual-unlock", name: "人工解锁", platforms: { douyin: { title: "解锁" } } }));

    // 1. User creates account and scans first -> creates fresh scan placeholder (state="planned", detail="") with NOW timestamp
    const acct = f.account({ name: "先建号后导入", profileId: "prof-r5b1", rootPath: sharedRoot, platforms: ["douyin"] });
    f.runtime.scanPlansForAccount(acct);
    // Simulate manual unlock on ep2 (non-empty detail)
    f.runtime.store.setTask(acct.id, "ep-manual-unlock", "douyin", "planned", "人工核对平台不存在，允许重发");

    // 2. Import legacy hub.db with OLDER updated_at (2026-11-20) containing real published evidence for both
    const legacyDir = makeTempStateRoot();
    mkdirSync(join(legacyDir, "data"), { recursive: true });
    writeFileSync(join(legacyDir, "config.json"), JSON.stringify({
      instanceName: "先建号后导入",
      aliasmodeProfileId: "prof-r5b1",
      rootPath: sharedRoot,
      platforms: ["douyin"],
    }));
    const legacyDb = new Database(join(legacyDir, "data", "hub.db"));
    legacyDb.exec(`
      CREATE TABLE episodes (id TEXT PRIMARY KEY, episode INT, name TEXT, dir TEXT, schedule TEXT, created_at TEXT);
      CREATE TABLE tasks (episode_id TEXT, platform TEXT, state TEXT, detail TEXT, url TEXT, tab_id INT, updated_at TEXT, PRIMARY KEY (episode_id, platform));
    `);
    legacyDb.run("INSERT INTO episodes VALUES ('ep-old-pub', 1, '已发旧作', ?, NULL, '2026-11-20T01:00:00.000Z')", [ep1Dir]);
    legacyDb.run("INSERT INTO episodes VALUES ('ep-manual-unlock', 2, '人工解锁', ?, NULL, '2026-11-20T01:00:00.000Z')", [ep2Dir]);
    legacyDb.run("INSERT INTO tasks VALUES ('ep-old-pub', 'douyin', 'published', '已发布', 'https://www.douyin.com/video/778899', NULL, '2026-11-20T02:00:00.000Z')");
    legacyDb.run("INSERT INTO tasks VALUES ('ep-manual-unlock', 'douyin', 'published', '已发布', 'https://www.douyin.com/video/112233', NULL, '2026-11-20T02:00:00.000Z')");
    legacyDb.close();

    f.runtime.store.importLegacyInstance(legacyDir, "prof-r5b1");

    // Scan placeholder MUST be upgraded to published + URL
    const t1 = f.runtime.store.getTask(acct.id, "ep-old-pub", "douyin")!;
    expect(t1.state).toBe("published");
    expect(t1.url).toBe("https://www.douyin.com/video/778899");

    // Manual unlock with newer timestamp & explicit detail MUST NOT be overwritten by older legacy row
    const t2 = f.runtime.store.getTask(acct.id, "ep-manual-unlock", "douyin")!;
    expect(t2.state).toBe("planned");
    expect(t2.detail).toContain("人工核对");
  } finally {
    await f.close();
  }
});

test("R5-Blocker 2 guard: manual skipped platform survives scan/plan refresh and is excluded from auto-release until unskipped", async () => {
  const seenBatches: string[][][] = [];
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "run") {
        seenBatches.push(req.payload.batches);
        for (const batch of req.payload.batches) {
          for (const p of batch) {
            onProgress?.({ kind: "task", platform: p, state: "awaiting_user", detail: "已填好" });
          }
        }
        return Object.fromEntries(req.payload.batches.flat().map((p: string) => [p, { state: "awaiting_user", detail: "已填好" }]));
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin", "xhs"], autoPlatforms: ["douyin"], manualPlatforms: ["xhs"] });
    const dir = f.writeProject(a, "ep-manual-skip", {
      platforms: { douyin: { title: "抖音标题" }, xhs: { title: "小红书标题" } },
    });
    f.runtime.registerPlannedDir(a, dir);

    // User manually marks douyin as skipped
    expect((await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-manual-skip", platform: "douyin", state: "skipped", detail: "本期不发抖音",
    })).status).toBe(200);

    // Re-scan MUST preserve manual skip
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "plan" })).status).toBe(200);
    expect(f.runtime.store.getTask(a.id, "ep-manual-skip", "douyin")?.state).toBe("skipped");

    // Running release MUST exclude douyin and only fill xhs
    expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-manual-skip", wait: true })).status).toBe(200);
    expect(seenBatches).toEqual([[["xhs"]]]);
    expect(f.runtime.store.getTask(a.id, "ep-manual-skip", "douyin")?.state).toBe("skipped");

    // Explicit unskip back to planned re-enables douyin
    expect((await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-manual-skip", platform: "douyin", state: "planned", detail: "恢复发布",
    })).status).toBe(200);
    expect(f.runtime.store.getTask(a.id, "ep-manual-skip", "douyin")?.state).toBe("planned");
  } finally {
    await f.close();
  }
});

test("R5-Blocker 3 guard: cross-account stagger atomically reserves slots against concurrent immediate submits and preserves reservation on submission_unknown", async () => {
  const clockMs = Date.parse("2026-11-30T11:00:00+08:00");
  const gateA = Promise.withResolvers<void>();
  const enteredA = Promise.withResolvers<void>();
  let submitAttemptedB = false;
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(async () => {
      if (req.op === "run" && req.payload.project.id === "ep-race-a") {
        enteredA.resolve();
        await gateA.promise;
        onProgress?.({ kind: "task", platform: "douyin", state: "submission_unknown", detail: "已点击发布" });
        return { douyin: { state: "submission_unknown", detail: "已点击发布但未确认" } };
      }
      if (req.op === "submit") {
        submitAttemptedB = true;
        return { state: "published", detail: "ok" };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => clockMs, keepGuards: true });
  try {
    const a = f.account({ name: "竞态甲", profileId: "prof-race-a", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    const b = f.account({ name: "竞态乙", profileId: "prof-race-b", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-race-a", { platforms: { douyin: { title: "甲作品" } } }));
    f.runtime.registerPlannedDir(b, f.writeProject(b, "ep-race-b", { platforms: { douyin: { title: "乙作品" } } }));

    // 1. Start A immediate auto-submit (in-flight, has NOT finished yet)
    const runA = f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-race-a", wait: true });
    await enteredA.promise;

    // 2. While A is still in-flight, B tries immediate auto-submit -> MUST be blocked immediately by stagger reservation!
    const runB = await f.request(`/accounts/${b.id}/action`, "POST", { type: "run", episodeId: "ep-race-b", wait: true });
    expect(runB.status).toBe(400);
    expect(await runB.json()).toMatchObject({ ok: false, error: expect.stringContaining("双号防风控错峰保护") });

    // 3. Finish A in submission_unknown -> persistent last_publish_event MUST still block B's single-platform submit!
    gateA.resolve();
    const resA = await runA;
    expect(resA.status).toBe(422);

    const dirB = f.runtime.store.getEpisode(b.id, "ep-race-b")!.dir;
    f.runtime.store.setTask(b.id, "ep-race-b", "douyin", "awaiting_user", "已填好");
    f.runtime.store.setMeta(b.id, "fillReceipt:ep-race-b:douyin", JSON.stringify({
      launchKey: `ws://127.0.0.1:19222/devtools/browser/${b.profileId}`,
      targetId: "t-race-b",
      mediaFingerprint: computePlatformMediaFingerprint(dirB, JSON.parse(readFileSync(join(dirB, "publish.json"), "utf8")), "douyin"),
    }));
    const submitB = await f.request(`/accounts/${b.id}/action`, "POST", {
      type: "submit", episodeId: "ep-race-b", platform: "douyin", wait: true,
    });
    expect(submitB.status).toBe(400);
    expect(await submitB.json()).toMatchObject({ ok: false, error: expect.stringContaining("双号防风控错峰保护") });
    expect(submitAttemptedB).toBe(false);
  } finally {
    await f.close();
  }
});

test("R5-Blocker 4 guard: blocks shared browser profile auto-publish across two accounts for the same platform", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ name: "共享环境甲", profileId: "prof-shared-dup", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });

    // 1. Creating second account via POST /accounts on same profile + overlapping auto platform -> 409
    const createRes = await f.request("/accounts", "POST", {
      name: "共享环境乙",
      profileId: "prof-shared-dup",
      rootPath: join(f.root, "plans-b"),
      platforms: ["douyin"],
      autoPlatforms: ["douyin"],
      manualPlatforms: [],
    });
    expect(createRes.status).toBe(409);
    expect(await createRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("绑定同平台自动发布") });

    // 2. Even if already co-existing in DB (e.g. legacy import), auto-run and submit are blocked before launching browser
    const b = f.account({ name: "旧库共享乙", profileId: "prof-shared-dup", platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    f.runtime.registerPlannedDir(b, f.writeProject(b, "ep-cross-acct", { platforms: { douyin: { title: "乙作品" } } }));
    const runRes = await f.request(`/accounts/${b.id}/action`, "POST", { type: "run", episodeId: "ep-cross-acct", wait: true });
    expect(runRes.status).toBe(400);
    expect(await runRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("同环境防串号拦截") });
    expect(f.browser.started).toEqual([]);

    f.runtime.store.setTask(b.id, "ep-cross-acct", "douyin", "awaiting_user", "已填好");
    const subRes = await f.request(`/accounts/${b.id}/action`, "POST", {
      type: "submit", episodeId: "ep-cross-acct", platform: "douyin", wait: true,
    });
    expect(subRes.status).toBe(400);
    expect(await subRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("同环境防串号拦截") });
    expect(f.browser.started).toEqual([]);
    expect(a.profileId).toBe(b.profileId);
  } finally {
    await f.close();
  }
});

test("R5-Blocker 5 guard: PATCH /accounts/:id rejects stale expectedUpdatedAt to prevent clobbering concurrent publish-mode edits", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ name: "原始号名", platforms: ["douyin", "xhs"], autoPlatforms: ["douyin"], manualPlatforms: ["xhs"] });
    const v1 = a.updatedAt;

    // Window B switches douyin to manual-only and saves at version v1 -> succeeds and advances version
    const winB = await f.request(`/accounts/${a.id}`, "PATCH", {
      autoPlatforms: [],
      manualPlatforms: ["douyin", "xhs"],
      expectedUpdatedAt: v1,
    });
    expect(winB.status).toBe(200);
    const updatedB = (await winB.json()).account;
    expect(updatedB.autoPlatforms).toEqual([]);
    expect(updatedB.updatedAt).not.toBe(v1);

    // Window A (opened earlier with stale v1) tries to save a name edit with stale expectedUpdatedAt -> 409 conflict!
    const winA = await f.request(`/accounts/${a.id}`, "PATCH", {
      name: "窗口甲改名",
      autoPlatforms: ["douyin"],
      expectedUpdatedAt: v1,
    });
    expect(winA.status).toBe(409);
    expect(await winA.json()).toMatchObject({ ok: false, error: expect.stringContaining("已在其他窗口被修改") });

    // Stored account preserves Window B's manual-only safety config!
    expect(f.runtime.store.getAccount(a.id)?.autoPlatforms).toEqual([]);
    expect(f.runtime.store.getAccount(a.id)?.name).toBe("原始号名");
  } finally {
    await f.close();
  }
});

test("R6-Blocker 1 guard: awaiting_user task keeps duplicate-release lock after 3 sync misses until manually unlocked", async () => {
  let runCalls = 0;
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "sync") return { douyin: { status: "状态未确认", url: "", note: "当前作品列表未找到精确匹配，无法判断作品状态" } };
      if (req.op === "run") { runCalls++; return {}; }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ platforms: ["douyin"], autoPlatforms: ["douyin"], manualPlatforms: [] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-await-trip", { platforms: { douyin: { title: "待点发布熔断" } } }));
    f.runtime.store.setTask(a.id, "ep-await-trip", "douyin", "awaiting_user", "已填好，请核对后点发布");

    for (let i = 0; i < 3; i++) {
      expect((await f.request(`/accounts/${a.id}/action`, "POST", { type: "sync", episodeId: "ep-await-trip", wait: true })).status).toBe(422);
    }
    const tripped = f.runtime.store.getTask(a.id, "ep-await-trip", "douyin")!;
    expect(tripped.state).toBe("failed");
    expect(tripped.detail).toContain("提交结果未确认：");

    // Attempting to re-run MUST skip/block because the lock was preserved!
    const rerun = await f.request(`/accounts/${a.id}/action`, "POST", { type: "run", episodeId: "ep-await-trip", wait: true });
    expect(rerun.status).toBe(200);
    expect((await rerun.json()).result).toEqual({ skippedAll: true });
    expect(runCalls).toBe(0);

    // Unlocking without explicit confirmNotOnPlatform is rejected with 409
    const badUnlock = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-await-trip", platform: "douyin", state: "planned",
    });
    expect(badUnlock.status).toBe(409);

    // Explicit verified unlock opens re-release
    const okUnlock = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "mark", episodeId: "ep-await-trip", platform: "douyin", state: "planned",
      confirmReconciled: true, confirmNotOnPlatform: true,
    });
    expect(okUnlock.status).toBe(200);
  } finally {
    await f.close();
  }
});

test("R6-Blocker 2 guard: submit rejects tasks missing complete fillReceipt before launching browser", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ platforms: ["xhs"], autoPlatforms: [], manualPlatforms: ["xhs"] });
    f.runtime.registerPlannedDir(a, f.writeProject(a, "ep-no-receipt", { platforms: { xhs: { title: "旧库已填表" } } }));
    f.runtime.store.setTask(a.id, "ep-no-receipt", "xhs", "filled", "来自旧库");

    const res = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "submit", episodeId: "ep-no-receipt", platform: "xhs", wait: true,
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ ok: false, error: expect.stringContaining("缺少完整的填表凭据") });
    expect(f.browser.started).toEqual([]);
  } finally {
    await f.close();
  }
});

test("R6-Blocker 3 guard: sync refuses cross-account attribution when two accounts share one browser profile and platform", async () => {
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "sync") return { xhs: { status: "已发布", url: "https://www.xiaohongshu.com/explore/acctAwork" } };
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;
  const f = opsFixture(worker);
  try {
    const a = f.account({ name: "手动共享甲", profileId: "prof-xhs-shared", platforms: ["xhs"], autoPlatforms: [], manualPlatforms: ["xhs"] });
    const b = f.account({ name: "手动共享乙", profileId: "prof-xhs-shared", platforms: ["xhs"], autoPlatforms: [], manualPlatforms: ["xhs"] });
    const dirB = f.writeProject(b, "ep-b-shared", { platforms: { xhs: { title: "同名标题" } } });
    f.runtime.registerPlannedDir(b, dirB);
    f.runtime.store.setTask(b.id, "ep-b-shared", "xhs", "awaiting_user", "待点发布");

    const syncRes = await f.request(`/accounts/${b.id}/action`, "POST", { type: "sync", episodeId: "ep-b-shared", wait: true });
    expect(syncRes.status).toBe(422);
    expect(await syncRes.json()).toMatchObject({ ok: false, error: expect.stringContaining("同环境防串写拦截") });
    expect(f.runtime.store.getTask(b.id, "ep-b-shared", "xhs")?.state).toBe("awaiting_user");
    expect(f.runtime.store.getTask(b.id, "ep-b-shared", "xhs")?.url).toBe("");
    expect(a.profileId).toBe(b.profileId);
  } finally {
    await f.close();
  }
});

test("R6-Blocker 4 guard: legacy DB import aborts and rolls back when same episode ID maps to a different project directory", async () => {
  const f = opsFixture();
  try {
    const sharedRoot = join(f.root, "plans-r6b4");
    const curEpDir = join(sharedRoot, "current-folder");
    const oldEpDir = join(sharedRoot, "different-legacy-folder");
    mkdirSync(curEpDir, { recursive: true });
    writeFileSync(join(curEpDir, "publish.json"), JSON.stringify({ id: "same-ep-id", name: "当前新工程", platforms: { douyin: { title: "当前" } } }));

    const acct = f.account({ name: "同ID目录冲突号", profileId: "prof-r6b4", rootPath: sharedRoot, platforms: ["douyin"] });
    f.runtime.scanPlansForAccount(acct);

    const legacyDir = makeTempStateRoot();
    mkdirSync(join(legacyDir, "data"), { recursive: true });
    writeFileSync(join(legacyDir, "config.json"), JSON.stringify({
      instanceName: "同ID目录冲突号",
      aliasmodeProfileId: "prof-r6b4",
      rootPath: sharedRoot,
      platforms: ["douyin"],
    }));
    const legacyDb = new Database(join(legacyDir, "data", "hub.db"));
    legacyDb.exec(`
      CREATE TABLE episodes (id TEXT PRIMARY KEY, episode INT, name TEXT, dir TEXT, schedule TEXT, created_at TEXT);
      CREATE TABLE tasks (episode_id TEXT, platform TEXT, state TEXT, detail TEXT, url TEXT, tab_id INT, updated_at TEXT, PRIMARY KEY (episode_id, platform));
    `);
    legacyDb.run("INSERT INTO episodes VALUES ('same-ep-id', 1, '旧工程', ?, NULL, '2026-11-20T01:00:00.000Z')", [oldEpDir]);
    legacyDb.run("INSERT INTO tasks VALUES ('same-ep-id', 'douyin', 'published', '已发布', 'https://www.douyin.com/video/999', NULL, '2026-11-30T12:00:00.000Z')");
    legacyDb.close();

    expect(() => f.runtime.store.importLegacyInstance(legacyDir, "prof-r6b4")).toThrow("旧库导入冲突");
    // Transaction rolled back -> current task stays planned with empty URL!
    const t = f.runtime.store.getTask(acct.id, "same-ep-id", "douyin")!;
    expect(t.state).toBe("planned");
    expect(t.url).toBe("");
  } finally {
    await f.close();
  }
});

test("Feishu self-built app transport (feishu-env:default) exchanges & caches tenant_access_token, sends interactive cards, and rejects arbitrary file paths", async () => {
  const tokenCalls: Array<Record<string, unknown>> = [];
  const msgCalls: Array<{ query: string; auth: string | null; body: Record<string, any> }> = [];
  const apiServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === "/open-apis/auth/v3/tenant_access_token/internal") {
        tokenCalls.push(await req.json() as Record<string, unknown>);
        return Response.json({ code: 0, tenant_access_token: "t-cached-token-123", expire: 7200 });
      }
      if (u.pathname === "/open-apis/im/v1/messages") {
        msgCalls.push({ query: u.search, auth: req.headers.get("authorization"), body: await req.json() as Record<string, any> });
        return Response.json({ code: 0, data: { message_id: "om_test_001" } });
      }
      return new Response("not found", { status: 404 });
    },
  });

  const envDir = makeTempStateRoot();
  const envFile = join(envDir, "feishu.env");
  writeFileSync(envFile, [
    "# Kris self-built app",
    "FEISHU_APP_ID=cli_test_app",
    "FEISHU_APP_SECRET=sec_test_secret",
    "FEISHU_RECEIVE_ID_TYPE=chat_id",
    "FEISHU_RECEIVE_ID=oc_test_group_123",
  ].join("\n"), "utf8");

  const f = opsFixture(undefined, {
    feishuApiBase: `http://127.0.0.1:${apiServer.port}/open-apis`,
    feishuEnvPath: envFile,
  });
  try {
    const a = f.account({ name: "飞书自建应用测试号", feishuWebhook: "feishu-env:default" });

    // 1. Send two test-webhook alerts -> token fetched ONCE (cached) and two interactive cards sent!
    const r1 = await f.request(`/accounts/${a.id}/action`, "POST", { type: "test-webhook" });
    expect(r1.status).toBe(200);
    const r2 = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "test-webhook",
      feishuWebhook: "feishu-env:default?receive_id_type=open_id&receive_id=ou_direct_user",
    });
    expect(r2.status).toBe(200);

    expect(tokenCalls).toHaveLength(1);
    expect(tokenCalls[0]).toEqual({ app_id: "cli_test_app", app_secret: "sec_test_secret" });
    expect(msgCalls).toHaveLength(2);
    expect(msgCalls[0]!.query).toBe("?receive_id_type=chat_id");
    expect(msgCalls[0]!.auth).toBe("Bearer t-cached-token-123");
    expect(msgCalls[0]!.body.receive_id).toBe("oc_test_group_123");
    expect(msgCalls[0]!.body.msg_type).toBe("interactive");
    expect(JSON.parse(msgCalls[0]!.body.content).header.template).toBe("green");
    expect(msgCalls[1]!.query).toBe("?receive_id_type=open_id");
    expect(msgCalls[1]!.body.receive_id).toBe("ou_direct_user");

    // 1b. Rotating FEISHU_APP_SECRET invalidates cached tenant_access_token and re-authenticates with the new secret
    writeFileSync(envFile, [
      "FEISHU_APP_ID=cli_test_app",
      "FEISHU_APP_SECRET=sec_rotated_secret",
      "FEISHU_RECEIVE_ID_TYPE=chat_id",
      "FEISHU_RECEIVE_ID=oc_test_group_123",
    ].join("\n"), "utf8");
    const r3 = await f.request(`/accounts/${a.id}/action`, "POST", { type: "test-webhook" });
    expect(r3.status).toBe(200);
    expect(tokenCalls).toHaveLength(2);
    expect(tokenCalls[1]).toEqual({ app_id: "cli_test_app", app_secret: "sec_rotated_secret" });

    // 2. Arbitrary file path scheme MUST be rejected (no local file read oracle)
    const badPath = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "test-webhook",
      feishuWebhook: "feishu-env:C:\\Windows\\win.ini",
    });
    expect(badPath.status).toBe(422);
  } finally {
    apiServer.stop(true);
    await f.close();
  }
});


test("3A split-token guard: agentNonce is rejected on /ui/api/plugins/* (401) while uiNonce is rejected on /api/agent/v1/connect", async () => {
  const root = makeTempStateRoot();
  const paths = statePaths(root);
  const profiles = new ProfileStore(paths.database);
  const appConfig = new AppConfigStore(paths.config);
  appConfig.write({ version: 1, mode: "local", localAnalytics: false, installedPlugins: ["maitian-ops"] });
  const { launcher } = createFakeLauncher();
  const uiNonce = "11".repeat(32);
  const agentNonce = "22".repeat(32);

  const dashboard = serveDashboard({
    launcher,
    store: profiles,
    appConfig,
    paths,
    port: 0,
    uiNonce,
    agentNonce,
  });
  try {
    const base = `http://127.0.0.1:${dashboard.port}`;

    // 1. External Agent token CANNOT call UI plugin HTTP APIs
    const agentBlocked = await fetch(`${base}/ui/api/plugins/maitian/matrix`, {
      headers: { Authorization: `Bearer ${agentNonce}` },
    });
    expect(agentBlocked.status).toBe(401);

    // 2. Desktop UI capability token CAN call UI plugin HTTP APIs
    const uiAllowed = await fetch(`${base}/ui/api/plugins/maitian/matrix`, {
      headers: { Authorization: `Bearer ${uiNonce}` },
    });
    expect(uiAllowed.status).toBe(200);
    expect(await uiAllowed.json()).toMatchObject({ ok: true });

    // 3. Desktop UI token CANNOT connect to the Agent WebSocket control channel
    const wsUiBlocked = await fetch(`${base}${AGENT_CONTROL_PATH}`, {
      headers: {
        "sec-websocket-protocol": AGENT_CONTROL_PROTOCOL,
        Authorization: `Bearer ${uiNonce}`,
      },
    });
    expect(wsUiBlocked.status).toBe(401);

    // 4. Agent token CAN connect to /api/agent/v1/connect and execute maitian.matrix RPC
    const wsResp = await new Promise<any>((resolve, reject) => {
      const ws = new WsClient(`ws://127.0.0.1:${dashboard.port}${AGENT_CONTROL_PATH}`, AGENT_CONTROL_PROTOCOL, {
        headers: { Authorization: `Bearer ${agentNonce}` },
      });
      const timer = setTimeout(() => { ws.close(); reject(new Error("ws timeout")); }, 4000);
      ws.once("open", () => {
        ws.send(JSON.stringify({ protocol: AGENT_CONTROL_PROTOCOL, id: 1, method: "maitian.matrix", params: {} }));
      });
      ws.once("message", (data: Buffer) => {
        clearTimeout(timer);
        ws.close();
        resolve(JSON.parse(data.toString("utf8")));
      });
      ws.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
    expect(wsResp.ok).toBe(true);
    expect(wsResp.result).toMatchObject({ kpi: { accountCount: 0 } });
  } finally {
    dashboard.stop(true);
    await dashboard.stopScripts();
    profiles.close();
  }
});

test("1B protected profile guard: blocks headless, night window, busy Maitian job, foreign close, and profile mutations while allowing daytime visible open with audit", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00.000Z"); // 14:00 Beijing (daytime)
  let releaseBusyJob!: () => void;
  let jobEntered!: () => void;
  const enteredPromise = new Promise<void>((r) => { jobEntered = r; });
  const busyGate = new Promise<void>((r) => { releaseBusyJob = r; });
  const worker = ((req) => ({
    promise: Promise.resolve().then(async () => {
      if (req.op === "keepalive") {
        jobEntered();
        await busyGate;
        return { channels: { ok: true } };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => nowMs, keepGuards: true });
  try {
    const a = f.account({ name: "科技主号", profileId: "prof-protected", platforms: ["douyin", "xhs", "channels"], keepAlivePlatforms: ["channels"] });
    const agentLauncher = {
      ...f.browser.launcher,
      async reconcileOrphans() {},
      async certifiedActive(id: string) { return Boolean(f.profiles.getLaunch(id)); },
      async activeProfileIds() { return f.profiles.getLaunch(a.profileId) ? new Set([a.profileId]) : new Set<string>(); },
      async start(id: string, _urls?: string[], open?: { headless?: boolean }) {
        const ws = `ws://127.0.0.1:19222/devtools/browser/${id}`;
        f.profiles.recordLaunch({ profileId: id, pid: 2222, debugPort: 19222, ws, startedAt: nowMs, engine: "chromium", headless: Boolean(open?.headless) });
        return { ws, port: 19222, reattached: false };
      },
      async stop(id: string) {
        f.profiles.clearLaunch(id);
        return true;
      },
      async cacheCleanupSettled() {},
      profileDeletionBlocked() { return false; },
      removeUserDataDir() {},
    } as unknown as Launcher;
    const hub = new AgentControlHub({
      launcher: agentLauncher,
      store: f.profiles,
      admission: new LifecycleAdmissionController(),
      protectedProfiles: {
        inspect: (pid) => f.runtime.getProtectedProfileGuard(pid),
        recordAudit: (pid, action, detail) => f.runtime.recordAgentAudit(pid, action, detail),
      },
      maitian: { call: (m, p) => f.runtime.agentMaitianCall(m, p) },
    });
    const session = hub.connect();
    const call = async (method: string, params: Record<string, unknown> = {}): Promise<any> =>
      await session.enqueue(JSON.stringify({ protocol: AGENT_CONTROL_PROTOCOL, id: 1, method, params }));

    // 0. profiles.list annotates protectedByMaitian
    const listed = await call("profiles.list");
    expect(listed.ok).toBe(true);
    const profEntry = listed.result.profiles.find((p: any) => p.id === a.profileId);
    expect(profEntry?.protectedByMaitian).toBe(true);
    expect(profEntry?.maitianAccounts).toContain("科技主号");

    // 1. Redline 1: headless open AND attaching/reusing a pre-existing headless instance are BLOCKED
    const headlessRes = await call("browser.open", { profileId: a.profileId, headless: true });
    expect(headlessRes.ok).toBe(false);
    expect(headlessRes.error.code).toBe("protected_profile_headless_forbidden");
    expect(headlessRes.error.message).toContain("无头模式");
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 1000, debugPort: 19221,
      ws: `ws://127.0.0.1:19221/devtools/browser/${a.profileId}`, startedAt: nowMs, engine: "chromium", headless: true,
    });
    const headlessReuseOpen = await call("browser.open", { profileId: a.profileId });
    expect(headlessReuseOpen.ok).toBe(false);
    expect(headlessReuseOpen.error.code).toBe("protected_profile_headless_forbidden");
    const headlessAttachStatus = await call("browser.status", { profileId: a.profileId, forAttach: true });
    expect(headlessAttachStatus.ok).toBe(false);
    expect(headlessAttachStatus.error.code).toBe("protected_profile_headless_forbidden");
    f.profiles.clearLaunch(a.profileId);

    // 2. Redline 2: night guard (02:30 Beijing) is BLOCKED
    nowMs = Date.parse("2026-11-29T18:30:00.000Z"); // 02:30 Beijing
    const nightRes = await call("browser.open", { profileId: a.profileId, headless: false });
    expect(nightRes.ok).toBe(false);
    expect(nightRes.error.message).toContain("00:00");
    nowMs = Date.parse("2026-11-30T06:00:00.000Z"); // restore 14:00 Beijing

    // 3. Redline 4: closing a pre-existing window NOT opened by this Agent session is BLOCKED
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 1001, debugPort: 19222,
      ws: `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`, startedAt: nowMs, engine: "chromium",
    });
    const foreignClose = await call("browser.close", { profileId: a.profileId });
    expect(foreignClose.ok).toBe(false);
    expect(foreignClose.error.message).toContain("并非由当前 Agent 会话打开");
    f.profiles.clearLaunch(a.profileId);

    // 4. Protected profile mutation & deletion are BLOCKED
    const updRes = await call("profiles.update", { profileId: a.profileId, name: "hacked" });
    expect(updRes.ok).toBe(false);
    const delRes = await call("profiles.delete", { profileId: a.profileId });
    expect(delRes.ok).toBe(false);

    // 5. Redline 3: Maitian busy job BLOCKS Agent browser.open, browser.status(forAttach), and hides CDP ws endpoint
    const jobRes = await f.request(`/accounts/${a.id}/action`, "POST", { type: "keepalive" });
    expect(jobRes.status).toBe(200);
    await enteredPromise;
    f.profiles.recordLaunch({
      profileId: a.profileId, pid: 1002, debugPort: 19222,
      ws: `ws://127.0.0.1:19222/devtools/browser/${a.profileId}`, startedAt: nowMs, engine: "chromium",
    });
    const busyRes = await call("browser.open", { profileId: a.profileId, headless: false });
    expect(busyRes.ok).toBe(false);
    expect(busyRes.error.message).toContain("已避让以防冲突");
    const busyAttach = await call("browser.status", { profileId: a.profileId, forAttach: true });
    expect(busyAttach.ok).toBe(false);
    expect(busyAttach.error.code).toBe("protected_profile_busy");
    const busyStatus = await call("browser.status", { profileId: a.profileId });
    expect(busyStatus.ok).toBe(true);
    expect(busyStatus.result.busy).toBe(true);
    expect(busyStatus.result.ws).toBeUndefined();
    expect(busyStatus.result.port).toBeUndefined();
    const busyList = await call("profiles.list");
    const busyProf = busyList.result.profiles.find((p: any) => p.id === a.profileId);
    expect(busyProf?.debugPort).toBeUndefined();
    expect(busyProf?.busy).toBe(true);
    releaseBusyJob();
    for (let i = 0; i < 40; i++) {
      if (!f.runtime.getProtectedProfileGuard(a.profileId).busy) break;
      await Bun.sleep(25);
    }
    f.profiles.clearLaunch(a.profileId);

    // 6. Daytime visible open SUCCEEDS and writes [Agent/MCP] audit log to ops_logs
    const openOk = await call("browser.open", { profileId: a.profileId, headless: false });
    expect(openOk.ok).toBe(true);
    expect(openOk.result.headless).toBe(false);
    const closeOwnedOk = await call("browser.close", { profileId: a.profileId });
    expect(closeOwnedOk.ok).toBe(true);

    const logs = f.runtime.store.recentLogs(a.id, undefined, 30);
    expect(logs.some((l) => l.result.includes("[Agent/MCP]") && l.action.includes("agent-"))).toBe(true);
    await session.disconnect();
  } finally {
    releaseBusyJob?.();
    await f.close();
  }
});

test("2B Maitian MCP tools: maitian.fill_draft forces fill-only manualPlatforms on ALL platforms, blocks night window, and writes audit log", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00.000Z"); // 14:00 Beijing
  const seenRunManuals: string[][] = [];
  const worker = ((req, onProgress) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "run") {
        seenRunManuals.push([...(req.payload.manualPlatforms ?? [])]);
        for (const p of ["douyin", "xhs", "channels"]) {
          onProgress?.({ kind: "task", platform: p, state: "awaiting_user", detail: `已填好${p}表单等待人工点发布` });
        }
        return {
          douyin: { state: "awaiting_user", detail: "已填好抖音表单等待人工点发布" },
          xhs: { state: "awaiting_user", detail: "已填好小红书表单等待人工点发布" },
          channels: { state: "awaiting_user", detail: "已填好视频号表单等待人工点发布" },
        };
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => nowMs, keepGuards: true });
  try {
    const a = f.account({
      name: "麦田-自动配置号",
      platforms: ["douyin", "xhs", "channels"],
      autoPlatforms: ["douyin", "channels"],
      manualPlatforms: ["xhs"],
    });
    const dir = f.writeProject(a, "ep-draft", {
      episode: 18,
      name: "第18期 MCP 填表测试",
      platforms: {
        douyin: { title: "抖音测试标题" },
        xhs: { title: "小红书测试标题" },
        channels: { title: "视频号测试标题" },
      },
    });
    f.runtime.registerPlannedDir(a, dir);

    // 1. Read-only MCP queries + scan work cleanly
    const matrixRes = await f.runtime.agentMaitianCall("maitian.matrix", {}) as any;
    expect(matrixRes.kpi.accountCount).toBe(1);
    const analyticsRes = await f.runtime.agentMaitianCall("maitian.account", { accountId: a.id, days: 14 }) as any;
    expect(analyticsRes.analytics.accountId).toBe(a.id);
    const epRes = await f.runtime.agentMaitianCall("maitian.episode", { accountId: a.id, episodeId: "ep-draft" }) as any;
    expect(epRes.episode.id).toBe("ep-draft");
    const scanRes = await f.runtime.agentMaitianCall("maitian.scan", { accountId: a.id }) as any;
    expect(scanRes.scanned).toHaveLength(1);

    // 2. Night window blocks maitian.fill_draft
    nowMs = Date.parse("2026-11-29T19:00:00.000Z"); // 03:00 Beijing
    await expect(
      f.runtime.agentMaitianCall("maitian.fill_draft", { accountId: a.id, episodeId: "ep-draft", wait: true }),
    ).rejects.toThrow("00:00");

    // 3. Daytime maitian.fill_draft forces ALL platforms into manualPlatforms (NEVER auto-clicks publish!)
    nowMs = Date.parse("2026-11-30T06:00:00.000Z");
    const fillRes = await f.runtime.agentMaitianCall("maitian.fill_draft", {
      accountId: a.id,
      episodeId: "ep-draft",
      wait: true,
    }) as any;
    expect(fillRes.fillOnly).toBe(true);
    expect(seenRunManuals).toHaveLength(1);
    expect(seenRunManuals[0]!.sort()).toEqual(["channels", "douyin", "xhs"]);
    expect(f.runtime.store.getTask(a.id, "ep-draft", "douyin")?.state).toBe("awaiting_user");
    expect(f.runtime.store.getTask(a.id, "ep-draft", "channels")?.state).toBe("awaiting_user");
    expect(f.runtime.store.recentLogs(a.id, undefined, 20).some((l) => l.action === "agent-fill-draft" && l.result.includes("只填表不点发布"))).toBe(true);
  } finally {
    await f.close();
  }
});

test("Analytics engine guard: short-history follower baseline fallback, per-work daily delta without backfill spike, funnel parser, cohort lowSample, and published-only latestEpisode", async () => {
  const nowMs = Date.parse("2026-11-30T06:00:00.000Z");
  const f = opsFixture(undefined, { now: () => nowMs });
  try {
    const a = f.account({ name: "分析精度测试号", platforms: ["channels", "xhs", "douyin"] });

    // 1. Followers: channels & xhs have 10 days history, douyin only has 4 days -> 7d total MUST NOT collapse to null!
    const chHist = Array.from({ length: 10 }, (_, idx) => ({
      day: `2026-11-${String(21 + idx).padStart(2, "0")}`,
      total: 200 + idx * 3,
      net: 3,
    }));
    const xhsHist = Array.from({ length: 10 }, (_, idx) => ({
      day: `2026-11-${String(21 + idx).padStart(2, "0")}`,
      total: 100 + idx * 2,
      net: 2,
    }));
    const dyHist = Array.from({ length: 4 }, (_, idx) => ({
      day: `2026-11-${String(27 + idx).padStart(2, "0")}`,
      total: 1 + idx,
      net: 1,
    }));
    f.runtime.store.saveFollowers(a.id, "channels", { total: 227, todayNet: 3, history: chHist }, "2026-11-30");
    f.runtime.store.saveFollowers(a.id, "xhs", { total: 118, todayNet: 2, history: xhsHist }, "2026-11-30");
    f.runtime.store.saveFollowers(a.id, "douyin", { total: 4, todayNet: 1, history: dyHist }, "2026-11-30");

    const fanStats = computeFollowerStats(f.runtime.store, a.id, a.platforms, nowMs);
    expect(fanStats.week).not.toBeNull();
    expect(fanStats.weekPartial).toBe(true);
    expect(fanStats.weekCoverageNote).toContain("抖音");
    expect(fanStats.platforms.douyin?.weekPartial).toBe(true);
    expect(fanStats.platforms.douyin?.week).toBe(3);

    // 2. Episodes: one published episode + one newer scheduled-only episode -> latestEpisode MUST pick published!
    const ep1Dir = f.writeProject(a, "ep01-pub", { episode: 1, name: "已发布老期" });
    const ep2Dir = f.writeProject(a, "ep02-sched", { episode: 2, name: "仅定时草稿期", schedule: "2026-12-05T10:00:00+08:00" });
    f.runtime.registerPlannedDir(a, ep1Dir);
    f.runtime.registerPlannedDir(a, ep2Dir);
    f.runtime.store.setTask(a.id, "ep01-pub", "channels", "published", "已发布", { publishedAt: "2026-11-26T04:00:00.000Z" });
    f.runtime.store.setTask(a.id, "ep01-pub", "xhs", "published", "已发布", { publishedAt: "2026-11-26T04:00:00.000Z" });
    f.runtime.store.setTask(a.id, "ep02-sched", "channels", "scheduled", "已定时");

    // 3. Per-work daily traffic: first-seen baseline + normal increment + negative revision flag
    f.runtime.store.saveMetric(a.id, "2026-11-27", "ep01-pub", "channels", {
      views: 1000, likes: 50, comments: 5, favorites: 10, shares: 5,
      extra: { "快速划走率": "62.5%", "完播率": "14.2%", "平均播放时长": "18.5s" },
    }, "2026-11-27T10:00:00.000Z");
    f.runtime.store.saveMetric(a.id, "2026-11-28", "ep01-pub", "channels", {
      views: 1600, likes: 80, comments: 8, favorites: 16, shares: 8,
    }, "2026-11-28T10:00:00.000Z");
    // Downward revision by platform -> negativeDelta = true
    f.runtime.store.saveMetric(a.id, "2026-11-29", "ep01-pub", "channels", {
      views: 1550, likes: 80, comments: 8, favorites: 16, shares: 8,
    }, "2026-11-29T10:00:00.000Z");
    const daily = computeDailyTraffic(f.runtime.store, a.id, 14, nowMs);
    const day28 = daily.find((d) => d.day === "2026-11-28");
    const day29 = daily.find((d) => d.day === "2026-11-29");
    expect(day28?.totalViews).toBe(600);
    expect(day29?.hasNegative).toBe(true);
    expect(day29?.totalViews).toBe(-50);

    // 4. Server-side funnel parser
    const parsedFunnel = normalizeFunnelMetrics({
      "封面点击率": "7.9%",
      "人均观看时长": "13.0s",
      "快速划走率": "62.5%",
      "完播率": "14.2%",
    }, 52);
    expect(parsedFunnel).not.toBeNull();
    expect(parsedFunnel!.ctr).toBe(7.9);
    expect(parsedFunnel!.avgWatchSec).toBe(13);
    expect(parsedFunnel!.fastSwipe).toBe(62.5);
    expect(parsedFunnel!.watchRatio).toBe(25);

    // 5. Cohort 72h band flags lowSample when < 3 cohort episodes exist
    const cohort = computeCohort72hCurve(f.runtime.store, a.id, "ep01-pub");
    expect(cohort.lowSample).toBe(true);

    // 6. Matrix overview picks ONLY published episode for latestEpisode and returns analytics endpoint cleanly
    const matrix = await (await f.request("/matrix")).json() as any;
    expect(matrix.accounts[0].latestEpisode.id).toBe("ep01-pub");
    const analyticsHttp = await f.request(`/accounts/${a.id}/analytics?days=14`);
    expect(analyticsHttp.status).toBe(200);
    const analyticsBody = await analyticsHttp.json() as any;
    expect(analyticsBody.ok).toBe(true);
    expect(analyticsBody.analytics.followers.week).not.toBeNull();
    expect(analyticsBody.analytics.insights.length).toBeGreaterThan(0);
  } finally {
    await f.close();
  }
});


test("Review Blocker 1 & 2 guard: explicit Feishu recipient never falls back to webhook, plaintext HTTP is rejected, and redirects are blocked", async () => {
  let webhookHits = 0;
  let redirectHits = 0;
  const srv = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const p = new URL(req.url).pathname;
      if (p === "/hook") {
        webhookHits++;
        return Response.json({ code: 0 });
      }
      if (p === "/redir") {
        redirectHits++;
        return new Response(null, { status: 302, headers: { Location: `${new URL(req.url).origin}/hook` } });
      }
      return new Response("not found", { status: 404 });
    },
  });
  const envDir = makeTempStateRoot();
  const webhookOnlyEnv = join(envDir, "feishu-webhook-only.env");
  writeFileSync(webhookOnlyEnv, `FEISHU_WEBHOOK_URL=http://127.0.0.1:${srv.port}/hook\n`, "utf8");
  const httpsWebhookOnlyEnv = join(envDir, "feishu-https-webhook-only.env");
  writeFileSync(httpsWebhookOnlyEnv, "FEISHU_WEBHOOK_URL=https://open.feishu.cn/open-apis/bot/v2/hook/secret-token\n", "utf8");
  const ac = new AbortController();

  try {
    // Blocker 1a: Explicit receive_id override with webhook-only env MUST reject and NEVER send to webhook
    await expect(
      sendMaitianFeishuNotification("feishu-env:default?receive_id_type=open_id&receive_id=ou_specific", "hi", {
        signal: ac.signal,
        envPath: webhookOnlyEnv,
        allowLoopbackHttp: true,
      }),
    ).rejects.toThrow("FEISHU_APP_ID");
    expect(webhookHits).toBe(0);

    // Blocker 1b: Invalid receive_id_type, empty receive_id, unknown param typo (receiveId), or missing receive_id fails before any network call
    await expect(
      sendMaitianFeishuNotification("feishu-env:default?receive_id_type=bad_type&receive_id=ou_1", "hi", {
        signal: ac.signal,
        envPath: httpsWebhookOnlyEnv,
      }),
    ).rejects.toThrow("不支持的飞书接收目标类型");
    await expect(
      sendMaitianFeishuNotification("feishu-env:default?receive_id_type=open_id&receive_id=", "hi", {
        signal: ac.signal,
        envPath: httpsWebhookOnlyEnv,
      }),
    ).rejects.toThrow("receive_id 为空");
    await expect(
      sendMaitianFeishuNotification("feishu-env:default?receive_id_type=chat_id&receiveId=oc_dedicated", "hi", {
        signal: ac.signal,
        envPath: httpsWebhookOnlyEnv,
      }),
    ).rejects.toThrow("不支持的飞书收件人查询参数");
    await expect(
      sendMaitianFeishuNotification("feishu-env:default?receive_id_type=chat_id", "hi", {
        signal: ac.signal,
        envPath: httpsWebhookOnlyEnv,
      }),
    ).rejects.toThrow("必须同时且唯一提供 receive_id_type 与 receive_id");

    // Blocker 1c: Partial self-built app config in feishu.env (e.g. FEISHU_RECEIVE_ID set, missing APP_ID/SECRET) MUST NOT fall back to legacy webhook
    const partialAppEnv = join(envDir, "feishu-partial-app.env");
    writeFileSync(
      partialAppEnv,
      `FEISHU_APP_ID=cli_migrating\nFEISHU_RECEIVE_ID=oc_new_group\nFEISHU_WEBHOOK_URL=http://127.0.0.1:${srv.port}/hook\n`,
      "utf8",
    );
    await expect(
      sendMaitianFeishuNotification("feishu-env:default", "must not hit old webhook", {
        signal: ac.signal,
        envPath: partialAppEnv,
        allowLoopbackHttp: true,
      }),
    ).rejects.toThrow("FEISHU_APP_SECRET");
    expect(webhookHits).toBe(0);

    // Blocker 2a: Plaintext HTTP AND arbitrary non-Feishu HTTPS endpoints/paths MUST be rejected before any request
    expect(() => validateFeishuEndpointUrl("http://open.feishu.cn/open-apis/bot/v2/hook/abc")).toThrow("HTTPS");
    expect(() => validateFeishuEndpointUrl(`http://127.0.0.1:${srv.port}/hook`)).toThrow("HTTPS");
    expect(() => validateFeishuEndpointUrl("https://evil.example.com/open-apis/bot/v2/hook/abc")).toThrow("官方端点");
    expect(() => validateFeishuEndpointUrl("https://open.feishu.cn/open-apis/other/path")).toThrow("/open-apis/bot/v2/hook/");
    expect(() => validateFeishuEndpointUrl("https://open.feishu.cn/open-apis/bot/v2/hook/abc?extra=1")).toThrow("不允许附带额外查询参数");
    expect(validateFeishuEndpointUrl("https://open.feishu.cn/open-apis/bot/v2/hook/valid-hook_123")).toBe(
      "https://open.feishu.cn/open-apis/bot/v2/hook/valid-hook_123",
    );
    expect(validateFeishuEndpointUrl("https://open.larksuite.com/open-apis/bot/v2/hook/valid-hook_123")).toBe(
      "https://open.larksuite.com/open-apis/bot/v2/hook/valid-hook_123",
    );
    await expect(
      sendMaitianFeishuNotification("https://evil.example.com/exfiltrate", "must not exfiltrate", { signal: ac.signal }),
    ).rejects.toThrow("官方端点");
    await expect(
      sendMaitianFeishuNotification(`http://127.0.0.1:${srv.port}/hook`, "plaintext leak", { signal: ac.signal }),
    ).rejects.toThrow("HTTPS");
    await expect(
      sendMaitianFeishuNotification("feishu-env:default", "env plaintext leak", { signal: ac.signal, envPath: webhookOnlyEnv }),
    ).rejects.toThrow("HTTPS");
    expect(webhookHits).toBe(0);

    // Blocker 2b: HTTP redirects are never followed (redirect: "error")
    await expect(
      sendMaitianFeishuNotification(`http://127.0.0.1:${srv.port}/redir`, "no redirect", {
        signal: ac.signal,
        allowLoopbackHttp: true,
      }),
    ).rejects.toThrow();
    expect(redirectHits).toBe(1);
    expect(webhookHits).toBe(0);
  } finally {
    srv.stop(true);
  }
});


test("Protected CDP proxy guard: hides raw CDP endpoint and severs an already-open WebSocket immediately on night guard or Maitian busy", async () => {
  let nowMs = Date.parse("2026-11-30T06:00:00.000Z"); // 14:00 Beijing (daytime)
  const upstreamReceived: string[] = [];
  const fakeUpstreamCdp = Bun.serve<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) {
      if (srv.upgrade(req)) return;
      return new Response("upgrade required", { status: 426 });
    },
    websocket: {
      message(ws, msg) {
        const text = String(msg);
        upstreamReceived.push(text);
        ws.send(JSON.stringify({ echo: text }));
      },
    },
  });
  const upstreamPort = fakeUpstreamCdp.port!;
  const rawUpstreamWs = `ws://127.0.0.1:${upstreamPort}/devtools/browser/real-secret`;
  const f = opsFixture(undefined, { now: () => nowMs, keepGuards: true });
  try {
    const a = f.account({ name: "代理拦截测试号", profileId: "prof-proxy-cut", platforms: ["douyin", "xhs", "channels"] });
    const agentLauncher = {
      ...f.browser.launcher,
      async reconcileOrphans() {},
      async certifiedActive(id: string) { return Boolean(f.profiles.getLaunch(id)); },
      async start(id: string, _urls?: string[], open?: { headless?: boolean }) {
        f.profiles.recordLaunch({
          profileId: id, pid: 3333, debugPort: upstreamPort,
          ws: rawUpstreamWs, startedAt: nowMs, engine: "chromium", headless: Boolean(open?.headless),
        });
        return { ws: rawUpstreamWs, port: upstreamPort, reattached: false };
      },
      async stop(id: string) { f.profiles.clearLaunch(id); return true; },
      async cacheCleanupSettled() {},
      profileDeletionBlocked() { return false; },
      removeUserDataDir() {},
    } as unknown as Launcher;

    const hub = new AgentControlHub({
      launcher: agentLauncher,
      store: f.profiles,
      admission: new LifecycleAdmissionController(),
      protectedProfiles: {
        inspect: (pid) => f.runtime.getProtectedProfileGuard(pid),
        recordAudit: (pid, action, detail) => f.runtime.recordAgentAudit(pid, action, detail),
      },
    });
    const session = hub.connect();
    const openOk = await session.enqueue(JSON.stringify({
      protocol: AGENT_CONTROL_PROTOCOL,
      id: 1,
      method: "browser.open",
      params: { profileId: a.profileId, headless: false },
    })) as any;
    expect(openOk.ok).toBe(true);
    expect(openOk.result.port).toBeUndefined();
    expect(openOk.result.ws).not.toBe(rawUpstreamWs);
    expect(openOk.result.ws).toContain("/cdp/");

    // 1. Daytime idle frame passes through proxy to upstream
    const clientWs = new WsClient(openOk.result.ws);
    await new Promise<void>((resolve, reject) => {
      clientWs.once("open", () => resolve());
      clientWs.once("error", reject);
    });
    const echo1 = new Promise<string>((resolve) => clientWs.once("message", (d: Buffer) => resolve(d.toString("utf8"))));
    clientWs.send('{"id":1,"method":"Runtime.evaluate"}');
    expect(JSON.parse(await echo1)).toEqual({ echo: '{"id":1,"method":"Runtime.evaluate"}' });
    expect(upstreamReceived).toEqual(['{"id":1,"method":"Runtime.evaluate"}']);

    // 2. Enter night guard (02:30 Beijing) -> next frame on the ALREADY-OPEN socket is blocked & socket closed with 1008!
    nowMs = Date.parse("2026-11-29T18:30:00.000Z");
    const closedPromise = new Promise<number>((resolve) => clientWs.once("close", (code: number) => resolve(code)));
    clientWs.send('{"id":2,"method":"Page.navigate"}');
    const closeCode = await closedPromise;
    expect(closeCode).toBe(1008);
    expect(upstreamReceived).toEqual(['{"id":1,"method":"Runtime.evaluate"}']);

    const logs = f.runtime.store.recentLogs(a.id, undefined, 20);
    expect(logs.some((l) => l.action === "agent-cdp-cut" && l.result.includes("强制切断 CDP 代理连接"))).toBe(true);

    // 3. Even an initially-unprotected profile NEVER leaks raw debug port when protectedProfiles is wired,
    //    and gets cut off immediately if bound to Maitian later!
    nowMs = Date.parse("2026-11-30T06:00:00.000Z"); // daytime
    f.profiles.upsertProfile(makeChromiumProfile("prof-late-bind", "后绑定号"));
    const openLate = await session.enqueue(JSON.stringify({
      protocol: AGENT_CONTROL_PROTOCOL,
      id: 2,
      method: "browser.open",
      params: { profileId: "prof-late-bind", headless: false },
    })) as any;
    expect(openLate.ok).toBe(true);
    expect(openLate.result.port).toBeUndefined();
    expect(openLate.result.ws).toContain("/cdp/");
    const lateList = await session.enqueue(JSON.stringify({
      protocol: AGENT_CONTROL_PROTOCOL,
      id: 3,
      method: "profiles.list",
      params: {},
    })) as any;
    expect(lateList.result.profiles.find((p: any) => p.id === "prof-late-bind")?.debugPort).toBeUndefined();
    await session.disconnect();
  } finally {
    fakeUpstreamCdp.stop(true);
    await f.close();
  }
});

test("Audit alert ack/unack guard: strict scope & fingerprint checks reject stale/malformed acks, single & bulk dismiss clears Today Action Strip while preserving history, restores cleanly, and clears ack on A->B->A recurrence", async () => {
  const f = opsFixture();
  try {
    const a = f.account({ name: "告警归档测试号", platforms: ["douyin", "xhs", "channels"] });
    const dir1 = f.writeProject(a, "ep-ack-1", { episode: 1, name: "旧作1", platforms: { douyin: { title: "旧作1" }, xhs: { title: "旧作1" } } });
    const dir2 = f.writeProject(a, "ep-ack-2", { episode: 2, name: "旧作2", platforms: { douyin: { title: "旧作2" }, xhs: { title: "旧作2" } } });
    f.runtime.registerPlannedDir(a, dir1);
    f.runtime.registerPlannedDir(a, dir2);

    f.runtime.store.setTask(a.id, "ep-ack-1", "xhs", "published", "已发布", { publishedAt: "2026-11-25T10:00:00.000Z" });
    f.runtime.store.setTask(a.id, "ep-ack-1", "douyin", "published", "已发布", { publishedAt: "2026-11-25T10:00:00.000Z" });
    f.runtime.store.setTask(a.id, "ep-ack-2", "xhs", "published", "已发布", { publishedAt: "2026-11-26T10:00:00.000Z" });
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "xhs", "rejected", "疑似托管运营");
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "douyin", "limited", "流量减少：建议优化标题");
    f.runtime.store.setTaskAudit(a.id, "ep-ack-2", "xhs", "rejected", "站外导流提示");

    // 0. Baseline: Matrix todoItems & account warnings show 2 rejected + 1 limited with fingerprints
    const m0 = await (await f.request("/matrix", "GET")).json() as any;
    const rejTodo0 = m0.todoItems.find((t: any) => t.kind === "audit_rejected");
    const limTodo0 = m0.todoItems.find((t: any) => t.kind === "audit_limited");
    expect(rejTodo0?.count).toBe(2);
    expect(limTodo0?.count).toBe(1);
    expect(rejTodo0?.auditFingerprint).toMatch(/^[a-f0-9]{16}$/);
    const a0 = await (await f.request(`/accounts/${a.id}/overview`, "GET")).json() as any;
    expect(a0.auditWarningCount).toBe(3);
    expect(a0.ackedAuditCount).toBe(0);
    expect(a0.auditFingerprint).toMatch(/^[a-f0-9]{16}$/);

    // 1. Blocker 2 guard: blank episodeId/platform or omitted scope MUST fail with 400 and NEVER bulk-ack!
    const badBlank = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      episodeId: "   ",
      platform: "  ",
      expectedFingerprint: a0.auditFingerprint,
    });
    expect(badBlank.status).toBe(400);
    const badMixed = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "account",
      episodeId: "",
      auditStatus: "all",
      expectedFingerprint: a0.auditFingerprint,
    });
    expect(badMixed.status).toBe(400);
    expect((await (await f.request(`/accounts/${a.id}/overview`, "GET")).json() as any).auditWarningCount).toBe(3);

    // 2. Blocker 1 guard: single-task ack with stale expectedFingerprint (after status escalates limited -> rejected) MUST return 409!
    const ep1Before = await (await f.request(`/accounts/${a.id}/episodes/ep-ack-1`, "GET")).json() as any;
    const dyOldFp = ep1Before.episode.tasks.find((t: any) => t.platform === "douyin").auditFingerprint;
    expect(dyOldFp).toMatch(/^[a-f0-9]{16}$/);
    // Simulate background sync escalating douyin to rejected before user clicks old modal's 已知悉
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "douyin", "rejected", "复审不通过并下架");
    const staleSingle = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "task",
      episodeId: "ep-ack-1",
      platform: "douyin",
      expectedFingerprint: dyOldFp,
    });
    expect(staleSingle.status).toBe(409);
    // Escalated rejection MUST still be active & unacknowledged!
    const ep1AfterStale = await (await f.request(`/accounts/${a.id}/episodes/ep-ack-1`, "GET")).json() as any;
    const dyEsc = ep1AfterStale.episode.tasks.find((t: any) => t.platform === "douyin");
    expect(dyEsc.auditStatus).toBe("rejected");
    expect(dyEsc.auditAcked).toBe(false);

    // Also verify bulk ack with old rejTodo0.auditFingerprint MUST return 409 now that douyin escalated into rejected!
    const staleBulk = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "account",
      auditStatus: "rejected",
      expectedFingerprint: rejTodo0.auditFingerprint,
    });
    expect(staleBulk.status).toBe(409);

    // Restore douyin back to limited for single-task happy path test
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "douyin", "limited", "流量减少：建议优化标题");
    const ep1Fresh = await (await f.request(`/accounts/${a.id}/episodes/ep-ack-1`, "GET")).json() as any;
    const dyFreshFp = ep1Fresh.episode.tasks.find((t: any) => t.platform === "douyin").auditFingerprint;

    // 3. Single-item ack with matching fingerprint removes ONLY ep-ack-1/douyin while keeping full auditReason in detail
    const rSingle = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "task",
      episodeId: "ep-ack-1",
      platform: "douyin",
      expectedFingerprint: dyFreshFp,
    });
    expect(rSingle.status).toBe(200);
    expect((await rSingle.json()).acknowledgedCount).toBe(1);

    const m1 = await (await f.request("/matrix", "GET")).json() as any;
    expect(m1.todoItems.find((t: any) => t.kind === "audit_limited")).toBeUndefined();
    const rejTodo1 = m1.todoItems.find((t: any) => t.kind === "audit_rejected");
    expect(rejTodo1?.count).toBe(2);
    const epDetail = await (await f.request(`/accounts/${a.id}/episodes/ep-ack-1`, "GET")).json() as any;
    const dyTask = epDetail.episode.tasks.find((t: any) => t.platform === "douyin");
    expect(dyTask.auditStatus).toBe("limited");
    expect(dyTask.auditReason).toBe("流量减少：建议优化标题");
    expect(dyTask.auditAcked).toBe(true);

    // 4. Bulk ack by scope="account" + auditStatus="rejected" + fresh bundle fingerprint clears both rejected items atomically
    const rBulk = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "account",
      auditStatus: "rejected",
      expectedFingerprint: rejTodo1.auditFingerprint,
    });
    expect(rBulk.status).toBe(200);
    expect((await rBulk.json()).acknowledgedCount).toBe(2);
    const m2 = await (await f.request("/matrix", "GET")).json() as any;
    expect(m2.todoItems.filter((t: any) => t.kind === "audit_rejected" || t.kind === "audit_limited")).toEqual([]);
    const a2 = await (await f.request(`/accounts/${a.id}/overview`, "GET")).json() as any;
    expect(a2.auditWarningCount).toBe(0);
    expect(a2.ackedAuditCount).toBe(3);
    const an2 = await (await f.request(`/accounts/${a.id}/analytics?days=30`, "GET")).json() as any;
    expect(an2.analytics.insights.some((i: any) => i.tag === "风控")).toBe(false);

    // 5. Unack restores the alert immediately into todoItems and warnings
    const rUnack = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "unack-audit",
      episodeId: "ep-ack-2",
      platform: "xhs",
    });
    expect(rUnack.status).toBe(200);
    const m3 = await (await f.request("/matrix", "GET")).json() as any;
    expect(m3.todoItems.find((t: any) => t.kind === "audit_rejected")?.count).toBe(1);

    // 6. Round 2 Blocker guard (A(v1) -> B(v2) -> A(v3) monotonic version):
    //    Changing reason clears old ack atomically AND bumps auditVersion so stale v1 single/bulk fingerprints return 409!
    const preRecurrenceEp = await (await f.request(`/accounts/${a.id}/episodes/ep-ack-1`, "GET")).json() as any;
    const staleSingleV1Fp = preRecurrenceEp.episode.tasks.find((t: any) => t.platform === "douyin").auditFingerprint;
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "douyin", "limited", "流量减少：新原因 B");
    expect(f.runtime.store.getMeta(a.id, "auditAck:ep-ack-1:douyin")).toBeNull();
    f.runtime.store.setTaskAudit(a.id, "ep-ack-1", "douyin", "limited", "流量减少：建议优化标题");
    const m4 = await (await f.request("/matrix", "GET")).json() as any;
    const limTodo4 = m4.todoItems.find((t: any) => t.kind === "audit_limited");
    expect(limTodo4?.count).toBe(1);
    expect(limTodo4?.auditFingerprint).not.toBe(limTodo0.auditFingerprint);
    // Stale v1 single-task AND stale v1 bulk fingerprints MUST both be rejected with 409!
    const staleRecurrenceSingle = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "task",
      episodeId: "ep-ack-1",
      platform: "douyin",
      expectedFingerprint: staleSingleV1Fp,
    });
    expect(staleRecurrenceSingle.status).toBe(409);
    const staleRecurrenceBulk = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "ack-audit",
      scope: "account",
      auditStatus: "limited",
      expectedFingerprint: limTodo0.auditFingerprint,
    });
    expect(staleRecurrenceBulk.status).toBe(409);
    // Stale expectedAckedAt on unack-audit also returns 409!
    const staleUnack = await f.request(`/accounts/${a.id}/action`, "POST", {
      type: "unack-audit",
      episodeId: "ep-ack-1",
      platform: "xhs",
      expectedAckedAt: "2020-01-01T00:00:00.000Z",
    });
    expect(staleUnack.status).toBe(409);
  } finally {
    await f.close();
  }
});

test("Fix 1 guard: batch metrics cache never early-exits on page-1 hit for XHS or Channels, while single-item sync keeps early-exit", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs","channels"]; export const ADAPTERS = { xhs: {}, channels: {} };');
  const recentSec = Math.floor((Date.now() - 60_000) / 1000);

  let xhsPaginationCalls = 0;
  let xhsRawFetchCalls = 0;
  let xhsAnalyzeHits = 0;
  const xhsServer = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "xhs-batch" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xhs-batch" };
        else if (m.method === "Target.getTargetInfo") {
          result = { targetInfo: { url: xhsAnalyzeHits > 0 ? "https://creator.xiaohongshu.com/statistics/data-analysis" : "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
        } else if (m.method === "Target.getTargets") {
          result = { targetInfos: [{ type: "page", targetId: "xhs-batch", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
        } else if (m.method === "Page.navigate") {
          const navUrl = String(m.params?.url || "");
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          if (navUrl.includes("/statistics/data-analysis")) {
            xhsAnalyzeHits++;
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-xhs-batch",
              params: { requestId: "req-perm", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/creator/datacenter/permission/query", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xhs-batch", params: { requestId: "req-perm" } }));
          } else {
            xhsAnalyzeHits = 0;
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-xhs-batch",
              params: { requestId: "req-xhs-p1", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0&tab=0", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xhs-batch", params: { requestId: "req-xhs-p1" } }));
          }
          return;
        } else if (m.method === "Network.getResponseBody") {
          const reqId = m.params?.requestId;
          if (reqId === "req-perm") {
            result = { body: JSON.stringify({ success: true, data: { display_more_data: 0, status: 0, tip_msg: "暂未开通" } }), base64Encoded: false };
          } else if (reqId === "req-xhs-p2") {
            result = { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes: [
              { id: "note-p2", display_title: "第二页作品", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec, view_count: 888, comments_count: 9, likes: 45, collected_count: 12, shared_count: 3 },
            ] } }), base64Encoded: false };
          } else {
            result = { body: JSON.stringify({ code: 0, success: true, data: { page: 1, has_more: true, notes: [
              { id: "note-p1", display_title: "第一页作品", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec, view_count: 321, comments_count: 4, likes: 15, collected_count: 6, shared_count: 1 },
            ] } }), base64Encoded: false };
          }
        } else if (m.method === "Runtime.evaluate") {
          const expr = String(m.params?.expression || "");
          if (expr.includes("/api/galaxy/v2/creator/note/user/posted")) xhsRawFetchCalls++;
          if (expr.includes("triggerXhsPaginationStep")) {
            xhsPaginationCalls++;
            result = { result: { value: { action: "clicked", mode: "pagination" } } };
            ws.send(JSON.stringify({ id: m.id, result }));
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-xhs-batch",
              params: { requestId: "req-xhs-p2", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=1&tab=0", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xhs-batch", params: { requestId: "req-xhs-p2" } }));
            return;
          }
          result = { result: { value: { url: xhsAnalyzeHits > 0 ? "https://creator.xiaohongshu.com/statistics/data-analysis" : "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  let chPage2Fetches = 0;
  const chServer = Bun.serve<undefined>({
    hostname: "127.0.0.1", port: 0,
    fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
    websocket: {
      message(ws, msg) {
        const m = JSON.parse(String(msg));
        let result: unknown = {};
        if (m.method === "Target.createTarget") result = { targetId: "ch-batch" };
        else if (m.method === "Target.attachToTarget") result = { sessionId: "s-ch-batch" };
        else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://channels.weixin.qq.com/platform/post/list", title: "视频号助手" } };
        else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "ch-batch", url: "https://channels.weixin.qq.com/platform/post/list" }] };
        else if (m.method === "Page.navigate") {
          result = { frameId: "f1" };
          ws.send(JSON.stringify({ id: m.id, result }));
          ws.send(JSON.stringify({
            method: "Network.responseReceived", sessionId: "s-ch-batch",
            params: { requestId: "req-ch-p1", type: "XHR", response: { url: "https://channels.weixin.qq.com/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list", status: 200 } },
          }));
          ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-ch-batch", params: { requestId: "req-ch-p1" } }));
          return;
        } else if (m.method === "Network.getResponseBody") {
          result = { body: JSON.stringify({ errCode: 0, data: { continueFlag: true, totalCount: 2, list: [{ objectId: "ch-1" }] } }), base64Encoded: false };
        } else if (m.method === "Runtime.evaluate") {
          const expr = String(m.params?.expression || "");
          if (expr.includes("statistic/post_list")) {
            result = { result: { value: [
              { objectId: "ch-1", description: "第一页视频号", readCount: 410, likeCount: 11, commentCount: 2, forwardCount: 3, favCount: 5 },
              { objectId: "ch-2", description: "第二页视频号", readCount: 920, likeCount: 33, commentCount: 7, forwardCount: 8, favCount: 12 },
            ] } };
          } else if (expr.includes("mmfinderassistant-bin/post/post_list")) {
            chPage2Fetches++;
            // Verify batch mode passes empty targetUrl (never early-exiting on ch-1)
            expect(expr).toContain('const targetUrl = "";');
            result = { result: { value: {
              ok: true, completed: true,
              extra: [{
                objectId: "ch-2", status: 1, visibleType: 1, createTime: recentSec,
                desc: { description: "第二页视频号", media: [{ url: "https://finder.video.qq.com/export?encfilekey=ch2&token=1" }] },
              }],
            } } };
          } else {
            result = { result: { value: {
              url: "https://channels.weixin.qq.com/platform/post/list", ready: true,
              data: { complete: false, cards: [{
                id: "ch-1", url: "https://finder.video.qq.com/export?encfilekey=ch1&token=1",
                title: "第一页视频号", stateText: "已发布", text: "第一页视频号\n2026年12月01日 10:00",
                stats: [{ html: "eyes", text: "410" }],
                channelsEvidence: { status: 1, visibleType: 1, createTime: recentSec, isDisabled: false, disableReason: "", postTimeVisible: true, pending: false },
              }] },
            } } };
          }
        }
        ws.send(JSON.stringify({ id: m.id, result }));
      },
    },
  });

  try {
    // 1. XHS batch metrics: first item hits page 1, second item is on page 2 -> MUST NOT truncate cache at page 1!
    const xhsBatch = await runMaitianIsolatedWorker({
      op: "metrics", wsUrl: `ws://127.0.0.1:${xhsServer.port}`, pluginDir: root,
      payload: {
        items: [
          { episodeId: "ep-1", platform: "xhs", url: "https://www.xiaohongshu.com/explore/note-p1", p: { title: "第一页作品" } },
          { episodeId: "ep-2", platform: "xhs", url: "https://www.xiaohongshu.com/explore/note-p2", p: { title: "第二页作品" } },
        ],
      },
    }).promise as any[];
    expect(xhsRawFetchCalls).toBe(0);
    expect(xhsPaginationCalls).toBe(1);
    expect(xhsBatch[0]).toMatchObject({ episodeId: "ep-1", ok: true, metric: { views: 321 } });
    expect(xhsBatch[1]).toMatchObject({ episodeId: "ep-2", ok: true, metric: { views: 888 } });

    // 2. XHS single-item sync (no shared cache) targeting page-1 note -> preserves early-exit optimization!
    xhsPaginationCalls = 0;
    const xhsSingle = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: `ws://127.0.0.1:${xhsServer.port}`, pluginDir: root,
      payload: {
        project: { platforms: { xhs: { title: "第一页作品" } } },
        platforms: ["xhs"],
        workUrls: { xhs: "https://www.xiaohongshu.com/explore/note-p1" },
      },
    }).promise as any;
    expect(xhsSingle.xhs.status).toBe("已发布");
    expect(xhsPaginationCalls).toBe(0);

    // 3. Channels batch metrics: first item hits page 1, second item is on page 2 -> MUST NOT truncate cache at page 1!
    const chBatch = await runMaitianIsolatedWorker({
      op: "metrics", wsUrl: `ws://127.0.0.1:${chServer.port}`, pluginDir: root,
      payload: {
        items: [
          { episodeId: "ep-ch-1", platform: "channels", url: "https://finder.video.qq.com/export?encfilekey=ch1&token=1", p: { body: "第一页视频号" } },
          { episodeId: "ep-ch-2", platform: "channels", url: "https://finder.video.qq.com/export?encfilekey=ch2&token=1", p: { body: "第二页视频号" } },
        ],
      },
    }).promise as any[];
    expect(chPage2Fetches).toBe(1);
    expect(chBatch[0]).toMatchObject({ episodeId: "ep-ch-1", ok: true, metric: { views: 410 } });
    expect(chBatch[1]).toMatchObject({ episodeId: "ep-ch-2", ok: true, metric: { views: 920 } });

    // 4. Channels single-item sync (no shared cache) targeting page-1 post -> preserves early-exit optimization!
    chPage2Fetches = 0;
    const chSingle = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: `ws://127.0.0.1:${chServer.port}`, pluginDir: root,
      payload: {
        project: { platforms: { channels: { body: "第一页视频号" } } },
        platforms: ["channels"],
        workUrls: { channels: "https://finder.video.qq.com/export?encfilekey=ch1&token=1" },
      },
    }).promise as any;
    expect(chSingle.channels.status).toBe("已发布");
    expect(chPage2Fetches).toBe(0);
  } finally {
    xhsServer.stop(true);
    chServer.stop(true);
  }
});

test("Fix 2 guard: XHS native pagination supports both pager-click and infinite-scroll via CDP interception with dedup and surfaces HTTP errors", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs"]; export const ADAPTERS = { xhs: {} };');
  const recentSec = Math.floor((Date.now() - 60_000) / 1000);
  const makeNote = (id: string, title: string, views: number) => ({
    id, display_title: title, permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec,
    view_count: views, comments_count: 1, likes: 2, collected_count: 3, shared_count: 0,
  });

  function startXhsNativeCdp(mode: "pagination" | "scroll" | "http-error") {
    let pageIdx = 0;
    let nextButtonClicks = 0;
    let scrollEvents = 0;
    let rawFetchDetected = false;
    let currentWs: any = null;
    const emitPage = (reqId: string, pageNum: number, status = 200) => {
      if (!currentWs) return;
      currentWs.send(JSON.stringify({
        method: "Network.responseReceived", sessionId: "s-xn",
        params: { requestId: reqId, type: "XHR", response: { url: `https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=${pageNum}&tab=0`, status } },
      }));
      if (status >= 200 && status < 300) {
        currentWs.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-xn", params: { requestId: reqId } }));
      }
    };

    const visibleRects = () => [{ width: 100, height: 30 }];
    const nextBtn = {
      tagName: "BUTTON",
      innerText: "下一页",
      className: "d-pagination-next",
      get disabled() { return mode === "pagination" && pageIdx >= 2; },
      getAttribute: (name: string) => (name === "aria-disabled" && mode === "pagination" && pageIdx >= 2 ? "true" : null),
      getClientRects: visibleRects,
      scrollIntoView() {},
      querySelector: () => null,
      click() {
        nextButtonClicks++;
        if (mode === "http-error") {
          emitPage("req-err", 1, 406);
          return;
        }
        pageIdx++;
        emitPage(`req-p${pageIdx}`, pageIdx, 200);
      },
    };
    const pagerContainer = {
      getClientRects: visibleRects,
      querySelectorAll: (sel: string) => sel.includes("button") ? [nextBtn] : [],
    };
    const scrollContainer = {
      scrollHeight: 2400,
      clientHeight: 600,
      scrollTop: 0,
      parentElement: null as any,
      dispatchEvent(ev: { type?: string }) {
        if (ev?.type === "scroll" && mode === "scroll" && pageIdx === 0) {
          scrollEvents++;
          pageIdx = 1;
          emitPage("req-scroll-p1", 1, 200);
        }
      },
    };
    const card = { parentElement: scrollContainer, scrollIntoView() {} };
    const doc: Record<string, any> = {
      readyState: "complete",
      body: { innerText: "笔记管理", scrollHeight: 2400, clientHeight: 600, scrollTop: 0, dispatchEvent() {} },
      documentElement: { scrollHeight: 2400, clientHeight: 600, scrollTop: 0, dispatchEvent() {} },
      scrollingElement: scrollContainer,
      querySelectorAll(sel: string) {
        if (sel === ".note-card") return [card];
        if (sel.includes("pagination")) return mode === "scroll" ? [] : [pagerContainer];
        if (sel.includes("button")) return mode === "scroll" ? [] : [nextBtn];
        if (sel.includes("load-more")) return [];
        return [];
      },
    };
    const vmCtx = createContext({
      document: doc,
      window: { scrollTo() {}, dispatchEvent() {} },
      location: new URL("https://creator.xiaohongshu.com/new/note-manager"),
      Event: class FakeEvent { constructor(public type: string) {} },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", overflowY: "auto" }),
    });

    const server = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        message(ws, msg) {
          currentWs = ws;
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "xhs-n1" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-xn" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "xhs-n1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
          else if (m.method === "Page.navigate") {
            const navUrl = String(m.params?.url || "");
            result = { frameId: "f1" };
            ws.send(JSON.stringify({ id: m.id, result }));
            if (navUrl.includes("/new/note-manager")) emitPage("req-p0", 0, 200);
            return;
          } else if (m.method === "Network.getResponseBody") {
            const reqId = m.params?.requestId;
            if (reqId === "req-p0") {
              result = { body: JSON.stringify({ code: 0, success: true, data: { page: 1, has_more: true, notes: [
                makeNote("n1", "第1页笔记", 100),
              ] } }), base64Encoded: false };
            } else if (reqId === "req-p1") {
              // Deliberately includes overlapping n1 to verify note.id deduplication
              result = { body: JSON.stringify({ code: 0, success: true, data: { page: 2, has_more: true, notes: [
                makeNote("n1", "第1页笔记", 100),
                makeNote("n2", "第2页笔记", 250),
              ] } }), base64Encoded: false };
            } else if (reqId === "req-p2") {
              // Ends via disabled next button on next step (page still non-negative to verify disabled-button stop too!)
              result = { body: JSON.stringify({ code: 0, success: true, data: { page: 3, has_more: true, notes: [
                makeNote("n3", "第3页笔记", 360),
              ] } }), base64Encoded: false };
            } else if (reqId === "req-scroll-p1") {
              result = { body: JSON.stringify({ code: 0, success: true, data: { page: -1, has_more: false, notes: [
                makeNote("n-scroll", "滚动加载第2页", 777),
              ] } }), base64Encoded: false };
            }
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("/api/galaxy/v2/creator/note/user/posted")) rawFetchDetected = true;
            if (expr.includes("triggerXhsPaginationStep")) {
              const value = runInContext(expr, vmCtx);
              result = { result: { value } };
            } else {
              result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
            }
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    return {
      wsUrl: `ws://127.0.0.1:${server.port}`,
      stop: () => server.stop(true),
      stats: () => ({ nextButtonClicks, scrollEvents, rawFetchDetected }),
    };
  }

  // Case A: 3-page pagination component click + note.id deduplication + disabled-next-button termination
  const pagerCdp = startXhsNativeCdp("pagination");
  try {
    const out = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: pagerCdp.wsUrl, pluginDir: root,
      payload: {
        project: { platforms: { xhs: { title: "第3页笔记" } } },
        platforms: ["xhs"],
        workUrls: {},
      },
    }).promise as any;
    expect(pagerCdp.stats().rawFetchDetected).toBe(false);
    expect(pagerCdp.stats().nextButtonClicks).toBe(2);
    expect(out.xhs).toMatchObject({ status: "已发布", url: "https://www.xiaohongshu.com/explore/n3" });
  } finally {
    pagerCdp.stop();
  }

  // Case B: Infinite-scroll container mode triggers page 2 signed XHR captured over CDP
  const scrollCdp = startXhsNativeCdp("scroll");
  try {
    const out = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: scrollCdp.wsUrl, pluginDir: root,
      payload: {
        project: { platforms: { xhs: { title: "滚动加载第2页" } } },
        platforms: ["xhs"],
        workUrls: {},
      },
    }).promise as any;
    expect(scrollCdp.stats().rawFetchDetected).toBe(false);
    expect(scrollCdp.stats().scrollEvents).toBeGreaterThanOrEqual(1);
    expect(out.xhs).toMatchObject({ status: "已发布", url: "https://www.xiaohongshu.com/explore/n-scroll" });
  } finally {
    scrollCdp.stop();
  }

  // Case C: Page 2 HTTP 406 failure is diagnosed explicitly (NOT silently swallowed) while page 1 item still succeeds
  const errCdp = startXhsNativeCdp("http-error");
  try {
    const out = await runMaitianIsolatedWorker({
      op: "sync", wsUrl: errCdp.wsUrl, pluginDir: root,
      payload: {
        project: { platforms: { xhs: { title: "不在第1页" } } },
        platforms: ["xhs"],
        workUrls: { xhs: "https://www.xiaohongshu.com/explore/missing-p2" },
      },
    }).promise as any;
    expect(out.xhs.status).toBe("状态未确认");
    expect(out.xhs.note).toContain("HTTP 406");
  } finally {
    errCdp.stop();
  }
});

test("Fix 3 guard: Douyin falls back on demand to non-status=0 buckets and item/list with explicit audit updates and zero overhead for normal accounts", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["douyin"]; export const ADAPTERS = { douyin: {} };');
  const nowSec = Math.floor((Date.now() - 3600_000) / 1000);

  function startDouyinBucketServer(buckets: Record<string, any[]>, itemListItems: any[] | null) {
    const visitedStatuses: string[] = [];
    let currentUrl = "about:blank";
    const server = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        message(ws, msg) {
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "dy-fb" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-dy-fb" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: currentUrl, title: "抖音创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "dy-fb", url: currentUrl }] };
          else if (m.method === "Page.navigate") {
            currentUrl = String(m.params?.url || "");
            const st = new URL(currentUrl).searchParams.get("status") ?? "";
            visitedStatuses.push(st);
            result = { frameId: "f1" };
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("/web/api/creator/item/list")) {
              result = {
                result: {
                  value: itemListItems !== null
                    ? { ok: true, complete: true, items: itemListItems }
                    : { ok: false, complete: false, items: [] },
                },
              };
            } else {
              const st = URL.canParse(currentUrl) ? (new URL(currentUrl).searchParams.get("status") ?? "0") : "0";
              result = {
                result: {
                  value: {
                    url: currentUrl,
                    ready: true,
                    data: { works: buckets[st] || [], hasMore: 0, cursor: 0 },
                  },
                },
              };
            }
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    return { wsUrl: `ws://127.0.0.1:${server.port}`, visitedStatuses, stop: () => server.stop(true) };
  }

  const okWork = {
    aweme_id: "7700000000000000001",
    item_title: "正常作品",
    publish_time: nowSec,
    create_time: nowSec,
    status_value: 102,
    status: { is_delete: false, is_private: false, is_prohibited: false, in_reviewing: false },
    statistics: { play_count: 1200, digg_count: 50, comment_count: 8, collect_count: 10, share_count: 4 },
  };
  const rejectedInBucket3 = {
    aweme_id: "7700000000000000002",
    item_title: "限流后移出到status3",
    publish_time: nowSec,
    create_time: nowSec,
    status_value: 102,
    status: { is_delete: false, is_private: false, is_prohibited: true, in_reviewing: false },
    review_struct: { should_tell: true, status_desc: "未通过", extra: JSON.stringify({ reason_brief: "存在违规内容" }) },
    statistics: { play_count: 88, digg_count: 2, comment_count: 0, collect_count: 0, share_count: 0 },
  };
  const privateInBucket4NoStats = {
    aweme_id: "7700000000000000003",
    item_title: "已转私密作品",
    publish_time: nowSec,
    create_time: nowSec,
    status_value: 102,
    status: { is_delete: false, is_private: true, is_prohibited: false, in_reviewing: false },
  };

  // Case A: Healthy account where all works live in status=0 -> ZERO fallback status=1/2/3/4 requests!
  const normalCdp = startDouyinBucketServer({ "0": [okWork] }, []);
  const fxNormal = opsFixture((req, onProgress) => runMaitianIsolatedWorker({ ...req, wsUrl: normalCdp.wsUrl, pluginDir: root }, onProgress));
  try {
    const a = fxNormal.account({ platforms: ["douyin"] });
    fxNormal.runtime.registerPlannedDir(a, fxNormal.writeProject(a, "ep-normal", { platforms: { douyin: { title: "正常作品" } } }));
    fxNormal.runtime.store.setTask(a.id, "ep-normal", "douyin", "published", "已发布", { url: "https://www.douyin.com/video/7700000000000000001" });
    const res = await fxNormal.runtime.executeMetrics(a);
    expect(res.updated).toBe(1);
    expect(res.failures).toEqual([]);
    expect(normalCdp.visitedStatuses).toEqual(["0"]);
  } finally {
    normalCdp.stop();
    await fxNormal.close();
  }

  // Case B: Mixed non-status=0 works: status=3 with stats, status=4 private without stats, item/list rejected without stats, and completely purged work
  const fallbackCdp = startDouyinBucketServer(
    {
      "0": [okWork],
      "1": [],
      "2": [],
      "3": [rejectedInBucket3],
      "4": [privateInBucket4NoStats],
    },
    [
      { id: "7700000000000000004", title: "仅在itemlist中", metrics: null, review: { status: 3, status_desc: "审核未通过", details: [{ text: "内容已被下架" }] }, visibility: "prohibited" },
    ],
  );
  const fxFallback = opsFixture((req, onProgress) => runMaitianIsolatedWorker({ ...req, wsUrl: fallbackCdp.wsUrl, pluginDir: root }, onProgress));
  try {
    const a = fxFallback.account({ platforms: ["douyin"] });
    const specs = [
      ["ep-ok", "正常作品", "7700000000000000001"],
      ["ep-s3", "限流后移出到status3", "7700000000000000002"],
      ["ep-s4", "已转私密作品", "7700000000000000003"],
      ["ep-il", "仅在itemlist中", "7700000000000000004"],
      ["ep-gone", "已彻底删除移出作品", "7700000000000000005"],
    ] as const;
    for (const [epId, title, awemeId] of specs) {
      fxFallback.runtime.registerPlannedDir(a, fxFallback.writeProject(a, epId, { platforms: { douyin: { title } } }));
      fxFallback.runtime.store.setTask(a.id, epId, "douyin", "published", "已发布", {
        url: `https://www.douyin.com/video/${awemeId}`,
        auditStatus: "limited",
        auditReason: "历史限流",
      });
    }

    const res = await fxFallback.runtime.executeMetrics(a);
    // Zero anonymous "当前作品列表未找到精确匹配" failures!
    expect(res.failures).toEqual([]);
    expect(res.updated).toBe(2); // ep-ok + ep-s3 returned real play counts
    expect(fxFallback.runtime.store.latestEpisodeMetric(a.id, "ep-ok", "douyin")?.views).toBe(1200);
    expect(fxFallback.runtime.store.latestEpisodeMetric(a.id, "ep-s3", "douyin")?.views).toBe(88);
    expect(fxFallback.runtime.store.getTask(a.id, "ep-s3", "douyin")).toMatchObject({ auditStatus: "rejected" });
    expect(fxFallback.runtime.store.getTask(a.id, "ep-s3", "douyin")?.auditReason).toContain("存在违规内容");
    expect(fxFallback.runtime.store.getTask(a.id, "ep-s4", "douyin")).toMatchObject({ auditStatus: "private" });
    expect(fxFallback.runtime.store.getTask(a.id, "ep-il", "douyin")).toMatchObject({ auditStatus: "rejected" });
    expect(fxFallback.runtime.store.getTask(a.id, "ep-il", "douyin")?.auditReason).toContain("内容已被下架");
    expect(fxFallback.runtime.store.getTask(a.id, "ep-gone", "douyin")).toMatchObject({ auditStatus: "deleted" });
    expect(fxFallback.runtime.store.getTask(a.id, "ep-gone", "douyin")?.auditReason).toContain("status=0/1/2/3/4");
    // Each fallback status bucket was fetched at most once across all 4 missing items thanks to pageCache!
    expect(fallbackCdp.visitedStatuses).toEqual(["0", "1", "2", "3", "4"]);
  } finally {
    fallbackCdp.stop();
    await fxFallback.close();
  }
});

test("Fix 4 guard: scanPlans hydrates real 发布记录.json without clobbering drafts/existing data or crashing on corrupt files, and executeMetrics refreshes ops_platform_health", async () => {
  let clockMs = Date.parse("2026-12-16T08:00:00.000Z");
  let failDouyin = true;
  const worker = ((req) => ({
    promise: Promise.resolve().then(() => {
      if (req.op === "metrics") {
        return (req.payload.items as Array<{ episodeId: string; platform: string }>).map((item) => {
          if (item.platform === "douyin" && failDouyin) {
            return { episodeId: item.episodeId, platform: item.platform, ok: false, error: "模拟抖音临时异常" };
          }
          return {
            episodeId: item.episodeId,
            platform: item.platform,
            ok: true,
            metric: { views: item.platform === "channels" ? 600 : item.platform === "xhs" ? 300 : 900 },
            auditStatus: "ok",
            auditReason: "",
          };
        });
      }
      return {};
    }),
    abort() {},
  })) as MaitianWorkerRunner;

  const f = opsFixture(worker, { now: () => clockMs });
  try {
    const a = f.account({ platforms: ["douyin", "xhs", "channels"] });

    // 1. Episode initially scanned as planned (like existing Dec episodes in ops.sqlite)
    const epDecDir = f.writeProject(a, "catcher-anything-shutdown-20261211", {
      name: "12月真实混合状态作品",
      platforms: {
        douyin: { title: "抖音标题" },
        xhs: { title: "小红书标题" },
        channels: { body: "视频号正文" },
      },
    });
    const scan0 = f.runtime.scanPlansForAccount(a);
    expect(scan0.added).toContain("12月真实混合状态作品");
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "douyin")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "xhs")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "channels")?.state).toBe("planned");

    // Write real-schema 发布记录.json (matching observed production files!)
    const chUrl = "https://finder.video.qq.com/251/20302/stodownload?encfilekey=realKey123&token=abc";
    const xhsUrl = "https://www.xiaohongshu.com/explore/6b0d6293000000002a03b0c5";
    writeFileSync(join(epDecDir, "发布记录.json"), JSON.stringify({
      updatedAt: "2026-12-14T02:20:10.213Z",
      platforms: {
        xhs: { name: "小红书", state: "待你点发布", url: "", detail: "核对后点发布" },
        douyin: { name: "抖音", state: "已发布", url: "", detail: "已自动点击发布" },
        channels: { name: "视频号", state: "已发布", url: chUrl, detail: "已发布" },
      },
    }, null, 2), "utf8");

    // 2. Episode with non-published states (审核中 with URL, 待点发布, 待确认发布结果) MUST stay planned
    const epDraftDir = f.writeProject(a, "ep-draft-only", {
      name: "草稿与待发布作品",
      platforms: { douyin: { title: "草稿1" }, xhs: { title: "草稿2" }, channels: { body: "草稿3" } },
    });
    writeFileSync(join(epDraftDir, "发布记录.json"), JSON.stringify({
      updatedAt: "2026-12-14T02:33:13.233Z",
      platforms: {
        xhs: { name: "小红书", state: "审核中", url: "https://www.xiaohongshu.com/explore/6b0ccc4b0000000022039ccf", detail: "审核中" },
        douyin: { name: "抖音", state: "待点发布", url: "", detail: "等待本人点发布" },
        channels: { name: "视频号", state: "待确认发布结果", url: "", detail: "发布任务中断" },
      },
    }, null, 2), "utf8");

    // 3. Episode with corrupted 发布记录.json MUST NOT crash scanPlansForAccount
    const epCorruptDir = f.writeProject(a, "ep-corrupt-record", {
      name: "损坏记录工程",
      platforms: { douyin: { title: "损坏1" }, xhs: { title: "损坏2" }, channels: { body: "损坏3" } },
    });
    writeFileSync(join(epCorruptDir, "发布记录.json"), "{ broken json", "utf8");

    // 4. Episode with existing published URL and awaiting_user state MUST NEVER be overwritten
    const epPreserveDir = f.writeProject(a, "ep-preserve-existing", {
      name: "保留已有状态工程",
      platforms: { douyin: { title: "保留1" }, xhs: { title: "保留2" }, channels: { body: "保留3" } },
    });
    f.runtime.registerPlannedDir(a, epPreserveDir);
    f.runtime.store.setTask(a.id, "ep-preserve-existing", "xhs", "published", "人工核对已发布", {
      url: xhsUrl,
      publishedAt: "2026-12-10T01:00:00.000Z",
      auditStatus: "limited",
      auditReason: "保留原风控原因",
    });
    f.runtime.store.setTask(a.id, "ep-preserve-existing", "douyin", "awaiting_user", "等人工点发布");
    writeFileSync(join(epPreserveDir, "发布记录.json"), JSON.stringify({
      updatedAt: "2026-12-15T05:00:00.000Z",
      platforms: {
        xhs: { name: "小红书", state: "已发布", url: "https://www.xiaohongshu.com/explore/different999", detail: "覆盖尝试" },
        douyin: { name: "抖音", state: "已发布", url: "https://www.douyin.com/video/7713932950965964067", detail: "覆盖尝试" },
      },
    }, null, 2), "utf8");

    const scan1 = f.runtime.scanPlansForAccount(a);
    expect(scan1.warnings.some((w) => w.includes("发布记录.json"))).toBe(true);
    // Real mixed episode hydrated accurately
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "xhs")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "douyin")).toMatchObject({
      state: "published",
      url: "",
      detail: "已自动点击发布",
      publishedAt: "2026-12-14T02:20:10.213Z",
    });
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "channels")).toMatchObject({
      state: "published",
      url: chUrl,
      detail: "已发布",
      publishedAt: "2026-12-14T02:20:10.213Z",
    });
    // Draft / reviewing / pending states NEVER falsely promoted to published
    expect(f.runtime.store.getTask(a.id, "ep-draft-only", "xhs")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "ep-draft-only", "douyin")?.state).toBe("planned");
    expect(f.runtime.store.getTask(a.id, "ep-draft-only", "channels")?.state).toBe("planned");
    // Corrupted JSON did not block scanning publish.json
    expect(f.runtime.store.getTask(a.id, "ep-corrupt-record", "douyin")?.state).toBe("planned");
    // Existing published URL/audit & awaiting_user state strictly preserved
    expect(f.runtime.store.getTask(a.id, "ep-preserve-existing", "xhs")).toMatchObject({
      state: "published",
      url: xhsUrl,
      detail: "人工核对已发布",
      publishedAt: "2026-12-10T01:00:00.000Z",
      auditStatus: "limited",
      auditReason: "保留原风控原因",
    });
    expect(f.runtime.store.getTask(a.id, "ep-preserve-existing", "douyin")?.state).toBe("awaiting_user");

    // Re-scan is idempotent (no churn)
    const scan2 = f.runtime.scanPlansForAccount(a);
    expect(scan2.updated).toEqual([]);

    // Backfilling missing URL onto an already-published task works without clobbering detail
    const dyBackfillUrl = "https://www.douyin.com/video/7713931372645059849";
    writeFileSync(join(epDecDir, "发布记录.json"), JSON.stringify({
      updatedAt: "2026-12-14T02:20:10.213Z",
      platforms: {
        xhs: { name: "小红书", state: "待你点发布", url: "", detail: "核对后点发布" },
        douyin: { name: "抖音", state: "已发布", url: dyBackfillUrl, detail: "已发布" },
        channels: { name: "视频号", state: "已发布", url: chUrl, detail: "已发布" },
      },
    }, null, 2), "utf8");
    const scan3 = f.runtime.scanPlansForAccount(a);
    expect(scan3.updated).toContain("12月真实混合状态作品");
    expect(f.runtime.store.getTask(a.id, "catcher-anything-shutdown-20261211", "douyin")).toMatchObject({
      state: "published",
      url: dyBackfillUrl,
      detail: "已自动点击发布",
    });

    // 5. executeMetrics refreshes ops_platform_health to ok for succeeded platforms (both batch and single-episode)
    const oldCheckedAt = Date.parse("2026-12-11T03:27:00.000Z");
    f.runtime.store.updatePlatformHealth(a.id, "channels", "expired", "跳转至登录页", oldCheckedAt);
    f.runtime.store.updatePlatformHealth(a.id, "xhs", "error", "限时内未读取到已登录后台的证据", oldCheckedAt);
    f.runtime.store.updatePlatformHealth(a.id, "douyin", "error", "旧抖音错误", oldCheckedAt);

    // Batch metrics: channels & xhs succeed while douyin fails -> channels & xhs MUST refresh to ok immediately!
    await expect(f.runtime.executeMetrics(a)).rejects.toThrow("模拟抖音临时异常");
    const healthAfterBatch = Object.fromEntries(f.runtime.store.listPlatformHealth(a.id).map((h) => [h.platform, h]));
    expect(healthAfterBatch.channels).toMatchObject({ loginStatus: "ok", lastError: "", loginCheckedAt: clockMs });
    expect(healthAfterBatch.channels!.loginSince).toBe(clockMs);
    expect(healthAfterBatch.xhs).toMatchObject({ loginStatus: "ok", lastError: "", loginCheckedAt: clockMs });
    expect(healthAfterBatch.douyin).toMatchObject({ loginStatus: "error", lastError: "旧抖音错误", loginCheckedAt: oldCheckedAt });

    // Single-episode metrics: douyin succeeds -> douyin MUST also refresh to ok!
    failDouyin = false;
    clockMs += 60_000;
    const singleRes = await f.runtime.executeMetrics(a, "catcher-anything-shutdown-20261211", ["douyin"]);
    expect(singleRes.updated).toBe(1);
    const healthAfterSingle = Object.fromEntries(f.runtime.store.listPlatformHealth(a.id).map((h) => [h.platform, h]));
    expect(healthAfterSingle.douyin).toMatchObject({ loginStatus: "ok", lastError: "", loginCheckedAt: clockMs });
  } finally {
    await f.close();
  }
});

test("Review Blocker 1-5 guards: XHS scroll anchor/sidebar nav/parent-li disabled/duplicate-page error, Douyin item/list missing has_more, and item-level publishedAt", async () => {
  const root = makeTempStateRoot();
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "cdp.js"), "export {};");
  writeFileSync(join(root, "lib", "publish.js"), 'export const ORDER = ["xhs","douyin"]; export const ADAPTERS = { xhs: {}, douyin: {} };');
  const recentSec = Math.floor((Date.now() - 60_000) / 1000);
  const visibleRects = () => [{ width: 100, height: 30 }];

  // 1 & 2a: Top header with border-bottom/justify-end + sidebar [role="navigation"] + swiper-pagination MUST NOT scroll back to top or falsely return exhausted!
  {
    let topHeaderScrolled = false;
    let cardFooterScrolled = false;
    let tailSentinelScrolled = false;
    let sidebarClicked = false;
    let pageIdx = 0;
    let currentWs: any = null;
    const emitPage = (reqId: string, pageNum: number) => {
      currentWs?.send(JSON.stringify({
        method: "Network.responseReceived", sessionId: "s-adv1",
        params: { requestId: reqId, type: "XHR", response: { url: `https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=${pageNum}&tab=0`, status: 200 } },
      }));
      currentWs?.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-adv1", params: { requestId: reqId } }));
    };

    const topHeader = {
      className: "header border-bottom justify-end",
      innerText: "创作者中心",
      getClientRects: visibleRects,
      scrollIntoView() { topHeaderScrolled = true; },
    };
    const cardFooter = {
      className: "card-footer card-bottom",
      innerText: "操作",
      getClientRects: visibleRects,
      scrollIntoView() { cardFooterScrolled = true; },
    };
    const tailSentinel = {
      className: "list-load-more-sentinel",
      innerText: "",
      getClientRects: visibleRects,
      scrollIntoView() { tailSentinelScrolled = true; },
    };
    const scrollContainer = {
      scrollHeight: 2000,
      clientHeight: 500,
      scrollTop: 0,
      parentElement: null as any,
      dispatchEvent(ev: { type?: string }) {
        if (ev?.type === "scroll" && pageIdx === 0) {
          pageIdx = 1;
          emitPage("req-adv-p1", 1);
        }
      },
    };
    const lastCard = {
      parentElement: scrollContainer,
      scrollIntoView() {},
      contains: (node: unknown) => node === cardFooter,
      compareDocumentPosition: (node: unknown) => {
        if (node === topHeader) return 2; // DOCUMENT_POSITION_PRECEDING
        if (node === cardFooter) return 20; // FOLLOWING | CONTAINED_BY
        if (node === tailSentinel) return 4; // DOCUMENT_POSITION_FOLLOWING only
        return 0;
      },
    };
    const sidebarActiveItem = {
      tagName: "LI",
      className: "nav-item active",
      innerText: "1",
      getClientRects: visibleRects,
      getAttribute: () => null,
      click() { sidebarClicked = true; },
    };
    const sidebarNav = {
      className: "sidebar-menu",
      getClientRects: visibleRects,
      getAttribute: (name: string) => name === "aria-label" ? "主导航" : null,
      querySelectorAll: () => [sidebarActiveItem],
    };
    const swiperPager = {
      className: "swiper-pagination",
      getClientRects: visibleRects,
      querySelectorAll: () => [sidebarActiveItem],
    };
    const vmCtx = createContext({
      document: {
        readyState: "complete",
        body: { innerText: "笔记管理", scrollHeight: 2000, clientHeight: 500, scrollTop: 0, dispatchEvent() {} },
        documentElement: { scrollHeight: 2000, clientHeight: 500, scrollTop: 0, dispatchEvent() {} },
        scrollingElement: scrollContainer,
        querySelectorAll(sel: string) {
          if (sel === ".note-card") return [lastCard];
          if (sel.includes("pagination")) {
            // Confirm narrow selector does NOT contain unconstrained [role="navigation"]!
            expect(sel).not.toMatch(/\[role="navigation"\](?!\[aria-label)/);
            return [swiperPager];
          }
          if (sel.includes("bottom") || sel.includes("footer") || sel.includes("end")) {
            return [topHeader, cardFooter, tailSentinel];
          }
          if (sel.includes("load-more") && sel.includes("sentinel")) {
            return [tailSentinel];
          }
          if (sel.includes("role=\"navigation\"")) return [sidebarNav];
          return [];
        },
      },
      window: { scrollTo() {}, dispatchEvent() {} },
      location: new URL("https://creator.xiaohongshu.com/new/note-manager"),
      Event: class FakeEvent { constructor(public type: string) {} },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", overflowY: "auto" }),
    });

    const srv = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, s) { return s.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        message(ws, msg) {
          currentWs = ws;
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "adv1" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-adv1" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "adv1", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
          else if (m.method === "Page.navigate") {
            result = { frameId: "f1" };
            ws.send(JSON.stringify({ id: m.id, result }));
            emitPage("req-adv-p0", 0);
            return;
          } else if (m.method === "Network.getResponseBody") {
            const isP1 = m.params?.requestId === "req-adv-p1";
            result = {
              body: JSON.stringify({
                code: 0, success: true,
                data: isP1
                  ? { page: -1, has_more: false, notes: [{ id: "n-adv-p2", display_title: "第2页目标", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec }] }
                  : { page: 1, has_more: true, notes: [{ id: "n-adv-p1", display_title: "第1页笔记", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec }] },
              }),
              base64Encoded: false,
            };
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("triggerXhsPaginationStep")) {
              result = { result: { value: runInContext(expr, vmCtx) } };
            } else {
              result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
            }
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    try {
      const out = await runMaitianIsolatedWorker({
        op: "sync", wsUrl: `ws://127.0.0.1:${srv.port}`, pluginDir: root,
        payload: { project: { platforms: { xhs: { title: "第2页目标" } } }, platforms: ["xhs"], workUrls: {} },
      }).promise as any;
      expect(out.xhs).toMatchObject({ status: "已发布", url: "https://www.xiaohongshu.com/explore/n-adv-p2" });
      expect(topHeaderScrolled).toBe(false);
      expect(cardFooterScrolled).toBe(false);
      expect(tailSentinelScrolled).toBe(true);
      expect(sidebarClicked).toBe(false);
    } finally {
      srv.stop(true);
    }
  }

  // 2b: <li class="ant-pagination-disabled"><button aria-label="Next"> parent <li> disabled state MUST be recognized (returns exhausted, never clicks)!
  {
    let btnClicks = 0;
    const parentLi = {
      tagName: "LI",
      className: "ant-pagination-next ant-pagination-disabled",
      parentElement: null,
      getAttribute: (name: string) => name === "aria-disabled" ? "true" : null,
    };
    const innerBtn = {
      tagName: "BUTTON",
      className: "ant-pagination-item-link",
      innerText: "",
      disabled: false,
      parentElement: parentLi,
      getClientRects: visibleRects,
      getAttribute: (name: string) => name === "aria-label" ? "Next" : null,
      querySelector: () => null,
      scrollIntoView() {},
      click() { btnClicks++; },
    };
    const pager = {
      className: "ant-pagination",
      getClientRects: visibleRects,
      querySelectorAll: () => [innerBtn],
    };
    const vmCtx = createContext({
      document: {
        readyState: "complete",
        body: { innerText: "笔记管理" },
        querySelectorAll(sel: string) {
          if (sel.includes("pagination")) return [pager];
          return [];
        },
      },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    });
    const srv = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, s) { return s.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        message(ws, msg) {
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "adv2" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-adv2" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "adv2", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
          else if (m.method === "Page.navigate") {
            result = { frameId: "f1" };
            ws.send(JSON.stringify({ id: m.id, result }));
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-adv2",
              params: { requestId: "req-li-p0", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0&tab=0", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-adv2", params: { requestId: "req-li-p0" } }));
            return;
          } else if (m.method === "Network.getResponseBody") {
            result = { body: JSON.stringify({ code: 0, success: true, data: { page: 1, has_more: true, notes: [
              { id: "only-note", display_title: "唯一笔记", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec },
            ] } }), base64Encoded: false };
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("triggerXhsPaginationStep")) {
              result = { result: { value: runInContext(expr, vmCtx) } };
            } else {
              result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
            }
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    try {
      const out = await runMaitianIsolatedWorker({
        op: "sync", wsUrl: `ws://127.0.0.1:${srv.port}`, pluginDir: root,
        payload: { project: { platforms: { xhs: { title: "唯一笔记" } } }, platforms: ["xhs"], workUrls: {} },
      }).promise as any;
      expect(btnClicks).toBe(0);
      expect(out.xhs).toMatchObject({ status: "已发布", url: "https://www.xiaohongshu.com/explore/only-note" });
    } finally {
      srv.stop(true);
    }
  }

  // 3: XHS consecutive duplicate non-empty pages MUST surface paginationError and NOT fake page=-1 / completed=true!
  {
    let dupReqCount = 0;
    const srv = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, s) { return s.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        message(ws, msg) {
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "adv3" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-adv3" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: "https://creator.xiaohongshu.com/new/note-manager", title: "创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "adv3", url: "https://creator.xiaohongshu.com/new/note-manager" }] };
          else if (m.method === "Page.navigate") {
            result = { frameId: "f1" };
            ws.send(JSON.stringify({ id: m.id, result }));
            ws.send(JSON.stringify({
              method: "Network.responseReceived", sessionId: "s-adv3",
              params: { requestId: "req-dup-0", type: "XHR", response: { url: "https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=0&tab=0", status: 200 } },
            }));
            ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-adv3", params: { requestId: "req-dup-0" } }));
            return;
          } else if (m.method === "Network.getResponseBody") {
            // Always returns the exact same non-empty page with page=1, has_more=true (stuck pagination!)
            result = { body: JSON.stringify({ code: 0, success: true, data: { page: 1, has_more: true, notes: [
              { id: "dup-note-1", display_title: "重复页笔记", permission_code: 0, tab_status: 1, schedule_post_time: 0, visible_time: recentSec },
            ] } }), base64Encoded: false };
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("triggerXhsPaginationStep")) {
              dupReqCount++;
              const reqId = `req-dup-${dupReqCount}`;
              result = { result: { value: { action: "clicked", mode: "pagination" } } };
              ws.send(JSON.stringify({ id: m.id, result }));
              ws.send(JSON.stringify({
                method: "Network.responseReceived", sessionId: "s-adv3",
                params: { requestId: reqId, type: "XHR", response: { url: `https://creator.xiaohongshu.com/api/galaxy/v2/creator/note/user/posted?page=1&tab=0`, status: 200 } },
              }));
              ws.send(JSON.stringify({ method: "Network.loadingFinished", sessionId: "s-adv3", params: { requestId: reqId } }));
              return;
            }
            result = { result: { value: { url: "https://creator.xiaohongshu.com/new/note-manager", ready: true, login: false, error: "" } } };
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    try {
      // Title-only match on page 1 MUST NOT assume complete inventory when pagination got stuck returning duplicates!
      const outTitle = await runMaitianIsolatedWorker({
        op: "sync", wsUrl: `ws://127.0.0.1:${srv.port}`, pluginDir: root,
        payload: { project: { platforms: { xhs: { title: "重复页笔记" } } }, platforms: ["xhs"], workUrls: {} },
      }).promise as any;
      expect(outTitle.xhs.status).toBe("状态未确认");
      expect(outTitle.xhs.note).toContain("未确认加载完整");
      expect(outTitle.xhs.note).toContain("重复数据");

      // Missing note lookup ALSO surfaces the stuck-duplicate diagnostic!
      const outMissing = await runMaitianIsolatedWorker({
        op: "sync", wsUrl: `ws://127.0.0.1:${srv.port}`, pluginDir: root,
        payload: { project: { platforms: { xhs: { title: "目标笔记" } } }, platforms: ["xhs"], workUrls: { xhs: "https://www.xiaohongshu.com/explore/not-in-p1" } },
      }).promise as any;
      expect(outMissing.xhs.status).toBe("状态未确认");
      expect(outMissing.xhs.note).toContain("重复数据");
    } finally {
      srv.stop(true);
    }
  }

  // 4: Douyin item/list response omitting `has_more` (undefined) MUST NOT set complete=true or falsely mark absent work as deleted!
  {
    let currentUrl = "about:blank";
    const okWork = {
      aweme_id: "7700000000000000101",
      item_title: "正常作品",
      publish_time: recentSec,
      create_time: recentSec,
      status_value: 102,
      status: { is_delete: false, is_private: false, is_prohibited: false, in_reviewing: false },
      statistics: { play_count: 500, digg_count: 10, comment_count: 1, collect_count: 2, share_count: 0 },
    };
    const itemListVm = createContext({
      location: new URL("https://creator.douyin.com/janus/douyin/creator/pc/work_list"),
      fetch: async () => ({
        ok: true,
        text: async () => JSON.stringify({ items: [{ id: "7700000000000000101", metrics: null, review: null }] }), // has_more intentionally undefined!
      }),
    });
    const dySrv = Bun.serve<undefined>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, s) { return s.upgrade(req) ? undefined : new Response("ws", { status: 400 }); },
      websocket: {
        async message(ws, msg) {
          const m = JSON.parse(String(msg));
          let result: unknown = {};
          if (m.method === "Target.createTarget") result = { targetId: "dy-hm" };
          else if (m.method === "Target.attachToTarget") result = { sessionId: "s-dy-hm" };
          else if (m.method === "Target.getTargetInfo") result = { targetInfo: { url: currentUrl, title: "抖音创作者中心" } };
          else if (m.method === "Target.getTargets") result = { targetInfos: [{ type: "page", targetId: "dy-hm", url: currentUrl }] };
          else if (m.method === "Page.navigate") {
            currentUrl = String(m.params?.url || "");
            result = { frameId: "f1" };
          } else if (m.method === "Runtime.evaluate") {
            const expr = String(m.params?.expression || "");
            if (expr.includes("/web/api/creator/item/list")) {
              const value = await runInContext(expr, itemListVm);
              result = { result: { value } };
            } else {
              const st = URL.canParse(currentUrl) ? (new URL(currentUrl).searchParams.get("status") ?? "0") : "0";
              result = { result: { value: { url: currentUrl, ready: true, data: { works: st === "0" ? [okWork] : [], hasMore: 0, cursor: 0 } } } };
            }
          }
          ws.send(JSON.stringify({ id: m.id, result }));
        },
      },
    });
    const fx = opsFixture((req, onProgress) => runMaitianIsolatedWorker({ ...req, wsUrl: `ws://127.0.0.1:${dySrv.port}`, pluginDir: root }, onProgress));
    try {
      const a = fx.account({ platforms: ["douyin"] });
      fx.runtime.registerPlannedDir(a, fx.writeProject(a, "ep-dy-absent", { platforms: { douyin: { title: "未确认作品" } } }));
      fx.runtime.store.setTask(a.id, "ep-dy-absent", "douyin", "published", "已发布", {
        url: "https://www.douyin.com/video/7700000000000000999",
        auditStatus: "limited",
        auditReason: "原限流状态",
      });
      // Because item/list omitted has_more, complete MUST be false -> fails safely instead of falsely marking deleted!
      await expect(fx.runtime.executeMetrics(a)).rejects.toThrow("未找到精确匹配");
      expect(fx.runtime.store.getTask(a.id, "ep-dy-absent", "douyin")?.auditStatus).toBe("limited");

      // 5: Item-level publishedAt (without top-level updatedAt or detail) hydrates planned -> published cleanly
      const epItemTsDir = fx.writeProject(a, "ep-item-published-at", { platforms: { douyin: { title: "单平台时间作品" } } });
      writeFileSync(join(epItemTsDir, "发布记录.json"), JSON.stringify({
        platforms: {
          douyin: { name: "抖音", state: "已发布", url: "", detail: "", publishedAt: "2026-12-12T10:00:00.000Z" },
        },
      }, null, 2), "utf8");
      fx.runtime.scanPlansForAccount(a);
      expect(fx.runtime.store.getTask(a.id, "ep-item-published-at", "douyin")).toMatchObject({
        state: "published",
        detail: "已发布",
        publishedAt: "2026-12-12T10:00:00.000Z",
      });
    } finally {
      dySrv.stop(true);
      await fx.close();
    }
  }
});
