import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const firstLine = (t) => String(t || "").split("\n")[0].trim();

function parseNum(s) {
  if (s == null) return null;
  s = String(s).replace(/,/g, "").trim();
  const m = s.match(/^([\d.]+)\s*(万|亿|K|M|w)?/i);
  if (!m) return null;
  const mult = { "万": 1e4, "w": 1e4, "亿": 1e8, "k": 1e3, "m": 1e6 }[(m[2] || "").toLowerCase()] || 1;
  return Math.round(parseFloat(m[1]) * mult);
}

const dayOf = (d) => {
  const x = new Date(d);
  return x.getFullYear() + "-" + String(x.getMonth() + 1).padStart(2, "0") + "-" + String(x.getDate()).padStart(2, "0");
};

function createCdpChrome(wsUrl) {
  let ws = null;
  let seq = 0;
  let connecting = null;
  let closing = null;
  let stopped = false;
  const waiting = new Map();
  const dialogs = new Set();
  const listeners = new Set();
  const tabs = new Map();
  const byTarget = new Map();
  let nextTab = 1000;

  async function doConnect() {
    const sock = new WebSocket(wsUrl);
    ws = sock;
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error("CDP WebSocket 连接超时")), 15000);
      sock.onopen = () => { clearTimeout(t); res(); };
      sock.onerror = () => { clearTimeout(t); rej(new Error("无法连接环境浏览器的 CDP 调试端口")); };
      sock.addEventListener("close", () => { clearTimeout(t); rej(new Error("浏览器连接已断开")); }, { once: true });
    });
    if (stopped) throw new Error("Maitian Worker 已中止");
    ws.onmessage = (ev) => {
      const m = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
      if (m.id && waiting.has(m.id)) {
        const w = waiting.get(m.id);
        waiting.delete(m.id);
        clearTimeout(w.timer);
        m.error ? w.reject(new Error(m.error.message)) : w.resolve(m.result);
        return;
      }
      for (const listener of listeners) listener(m);
      if (m.method === "Page.javascriptDialogOpening" && m.sessionId) {
        dialogs.add(m.sessionId);
        for (const [id, request] of waiting) {
          if (request.sessionId !== m.sessionId) continue;
          clearTimeout(request.timer);
          waiting.delete(id);
          request.reject(new Error("页面出现 JavaScript 对话框，已停止操作"));
        }
      }
      if (m.method === "Page.javascriptDialogClosed" && m.sessionId) {
        dialogs.delete(m.sessionId);
      }
      if (m.method === "Target.targetDestroyed" && m.params?.targetId) {
        const tid = byTarget.get(m.params.targetId);
        if (tid) {
          tabs.delete(tid);
          byTarget.delete(m.params.targetId);
        }
      }
    };
    ws.onclose = () => {
      ws = null;
      for (const w of waiting.values()) { clearTimeout(w.timer); w.reject(new Error("浏览器连接已断开")); }
      waiting.clear();
      dialogs.clear();
      tabs.clear();
      byTarget.clear();
    };
    await raw("Target.setDiscoverTargets", { discover: true });
  }

  function connect() {
    if (stopped) throw new Error("Maitian Worker 已中止");
    if (connecting) return connecting;
    if (ws && ws.readyState === 1) return Promise.resolve();
    return (connecting ||= doConnect().finally(() => { connecting = null; }));
  }

  function raw(method, params = {}, sessionId, timeoutMs = method.startsWith("Target.") || method === "Page.enable" || method === "Network.enable" || method === "Network.getResponseBody" ? 15000 : 180000) {
    if (stopped || !ws || ws.readyState !== WebSocket.OPEN) throw new Error("浏览器连接已断开");
    if (sessionId && dialogs.has(sessionId)) throw new Error("页面出现 JavaScript 对话框，已停止操作");
    return new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => {
        if (waiting.has(id)) {
          waiting.delete(id);
          reject(new Error(method + " 超时"));
        }
      }, timeoutMs);
      waiting.set(id, { resolve, reject, timer, sessionId });
      ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  function tabOf(id) {
    const t = tabs.get(id);
    if (!t) throw new Error("No tab with id: " + id);
    return t;
  }

  async function session(id) {
    const t = tabOf(id);
    if (!t.sessionId) {
      t.sessionId = (await raw("Target.attachToTarget", { targetId: t.targetId, flatten: true })).sessionId;
      await raw("Page.enable", {}, t.sessionId);
    }
    return t.sessionId;
  }

  const chrome = {
    runtime: { id: "maitian-ops-worker" },
    scripting: { executeScript: async () => { throw new Error("CDP 模式不使用 scripting"); } },
    tabs: {
      async create({ url, active = false }) {
        await connect();
        const { targetId } = await raw("Target.createTarget", { url: url || "about:blank", background: !active });
        const id = nextTab++;
        tabs.set(id, { targetId });
        byTarget.set(targetId, id);
        return { id, url, windowId: 1 };
      },
      async get(id, timeoutMs) {
        await connect();
        const { targetInfo } = await raw("Target.getTargetInfo", { targetId: tabOf(id).targetId }, undefined, timeoutMs);
        return { id, url: targetInfo.url, title: targetInfo.title, windowId: 1 };
      },
      async query() { return []; },
      async update(id, { active } = {}) {
        await connect();
        if (active) await raw("Target.activateTarget", { targetId: tabOf(id).targetId });
        return { id };
      },
      async remove(ids) {
        await connect();
        for (const id of [].concat(ids)) {
          const t = tabs.get(id);
          if (!t) continue;
          tabs.delete(id);
          byTarget.delete(t.targetId);
          await raw("Target.closeTarget", { targetId: t.targetId }).catch(() => {});
        }
      },
    },
    debugger: {
      onDetach: { addListener() {} },
      async attach({ tabId }) { await connect(); await session(tabId); },
      async detach() {},
      async sendCommand({ tabId }, method, params = {}) {
        await connect();
        return raw(method, params, await session(tabId));
      },
    },
  };

  async function cdpSend(tabId, method, params = {}, timeoutMs) {
    await connect();
    return raw(method, params, await session(tabId), timeoutMs);
  }

  async function evaluate(tabId, expression, timeoutMs) {
    const r = await cdpSend(tabId, "Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    }, timeoutMs);
    if (r?.exceptionDetails) {
      throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || "Runtime.evaluate 异常");
    }
    return r?.result?.value;
  }

  function onTabEvent(tabId, callback) {
    const listener = (message) => {
      if (message.sessionId && message.sessionId === tabs.get(tabId)?.sessionId) callback(message);
    };
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  async function realClick(tabId, expr, cdpMod) {
    if (cdpMod?.click) return cdpMod.click(tabId, expr);
    return evaluate(tabId, "(() => { const e = " + expr + "; if (!e) return false; e.scrollIntoView({ block: 'center' }); e.click(); return true; })()");
  }

  async function withTab(url, fn, { wait = 8000 } = {}) {
    const t = await chrome.tabs.create({ url, active: false });
    try {
      await sleep(wait);
      return await fn(t.id);
    } finally {
      await chrome.tabs.remove(t.id).catch(() => {});
    }
  }

  async function rawCommand(method, params = {}, timeoutMs) {
    await connect();
    return raw(method, params, undefined, timeoutMs);
  }

  function getTargetId(id) {
    return tabs.get(id)?.targetId || null;
  }

  function adoptTargetId(targetId) {
    let id = byTarget.get(targetId);
    if (id == null) {
      id = nextTab++;
      tabs.set(id, { targetId });
      byTarget.set(targetId, id);
    }
    return id;
  }

  async function adoptTargets(re) {
    await connect();
    const { targetInfos } = await raw("Target.getTargets");
    return targetInfos
      .filter((t) => t.type === "page" && re.test(t.url || ""))
      .map((t) => {
        let id = byTarget.get(t.targetId);
        if (id == null) {
          id = nextTab++;
          tabs.set(id, { targetId: t.targetId });
          byTarget.set(t.targetId, id);
        }
        return id;
      });
  }

  function close() {
    if (closing) return closing;
    stopped = true;
    for (const request of waiting.values()) {
      clearTimeout(request.timer);
      request.reject(new Error("浏览器连接已关闭"));
    }
    waiting.clear();
    const sock = ws;
    ws = null;
    if (!sock || sock.readyState === WebSocket.CLOSED) return Promise.resolve();
    closing = new Promise((resolve, reject) => {
      const deadline = setTimeout(() => reject(new Error("CDP WebSocket 未确认关闭")), 1000);
      sock.addEventListener("close", () => { clearTimeout(deadline); resolve(); }, { once: true });
      sock.close();
    });
    return closing;
  }

  return { chrome, cdpSend, evaluate, realClick, withTab, adoptTargets, adoptTargetId, onTabEvent, rawCommand, getTargetId, close };
}

async function loadExternalPlugin(pluginDir) {
  if (!pluginDir || !fs.existsSync(path.join(pluginDir, "lib", "publish.js"))) {
    throw new Error("未找到可用的 maitian-plugin 目录（缺少 lib/publish.js），请先在运营中心设置插件路径");
  }
  const pub = await import(pathToFileURL(path.join(pluginDir, "lib", "publish.js")).href);
  const cdp = await import(pathToFileURL(path.join(pluginDir, "lib", "cdp.js")).href);
  return { pub, cdp };
}

// Browser functions are serialized directly; selectors and regexes have one escaping layer.
const DOUYIN_USER_URL = "https://creator.douyin.com/web/api/media/user/info/";
const CREATOR_PAGES = {
  douyin: DOUYIN_USER_URL,
  xhs: "https://creator.xiaohongshu.com/publish/publish",
  channels: "https://channels.weixin.qq.com/platform/post/create",
  youtube: "https://studio.youtube.com/",
  x: "https://x.com/home",
  instagram: "https://www.instagram.com/",
};
const expression = (fn, ...args) => "(" + fn.toString() + ")(" + args.map(x => JSON.stringify(x)).join(",") + ")";
const CREATOR_PAGE_READY_MS = 45000;
const EMPTY_CREATOR_PAGE_REOPEN_MS = 10000;
const DOUYIN_WORKS_URL = "https://creator.douyin.com/janus/douyin/creator/pc/work_list?status=0&count=12&max_cursor=0&scene=star_atlas&device_platform=android&aid=1128";

function creatorPageIssue(platform, url, host) {
  const current = new URL(url);
  if (current.protocol === "https:" && platform === "youtube" && current.hostname === "accounts.google.com"
    && /^\/(?:ServiceLogin|v3\/signin|signin)(?:\/|$)/.test(current.pathname)) {
    return { status: "expired", reason: "跳转至 Google 登录页" };
  }
  if (current.protocol !== "https:" || current.hostname !== host) {
    return { status: "error", reason: "页面离开已知创作者域名或进入浏览器错误页" };
  }
  if (/\/(?:login|signin|passport)(?:\/|$)/i.test(current.pathname)
    || (platform === "channels" && current.pathname === "/login.html")) {
    return { status: "expired", reason: "跳转至登录页" };
  }
  return null;
}

function inspectCreatorPage(platform, checkAuth) {
  if (!document.body) return null;
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  const text = document.body.innerText + "\n" + (root === document ? "" : root?.textContent || "");
  const login = /扫码登录|请使用微信扫码|微信扫码登录|密码登录|验证码登录|登录微信视频号|Sign in to continue/.test(text);
  const error = /无法访问此网站|网页无法打开|ERR_[A-Z_]+|This site can.t be reached|安全验证|滑块验证|人机验证/.test(text);
  const page = { url: location.href, login, error, empty: document.readyState === "complete" && !text.trim() };
  if (!checkAuth) return page;
  const markers = {
    douyin: /作品管理|发布作品|数据中心/,
    xhs: /发布笔记|笔记管理|创作服务/,
    channels: /发表视频|发表动态|内容管理|视频管理/,
    youtube: /频道信息中心|频道内容|Channel dashboard|Channel content/,
    x: /主页|Home/,
    instagram: /你的动态|Your activity|创建|Create/,
  };
  const account = platform === "x" ? !!document.querySelector('[data-testid="SideNav_AccountSwitcher_Button"]')
    : platform === "instagram" ? !!document.querySelector('a[href="/direct/inbox/"]') : true;
  const uploadReady = platform === "channels"
    ? !!root?.querySelector('input[type=file][accept^=video]')
    : (platform === "xhs" || platform === "douyin") && !!document.querySelector('input[type=file]');
  const worksReady = platform === "channels" && location.pathname === "/platform/post/list"
    && !!root?.querySelector(".post-feed-item");
  return { ...page, ready: !!root && (markers[platform].test(text) || uploadReady || worksReady) && account };
}

function creatorDomProbe(platform, listReady) {
  const inspect = expression(inspectCreatorPage, platform, listReady === undefined);
  return listReady === undefined ? inspect
    : "(() => { const page = " + inspect + "; return page && { ...page, ready: !page.login && !page.error && !!(" + listReady + ") }; })()";
}

function inspectDouyinJson(pathname, title) {
  if (location.pathname !== pathname || document.readyState !== "complete" || !document.body) return null;
  const page = { url: location.href };
  const text = document.body.innerText.trim();
  if (!text) return { ...page, empty: true };
  if (!text.startsWith("{")) return { ...page, error: "抖音接口没有返回 JSON" };
  const response = JSON.parse(text);
  if (response.status_code === 8) return { ...page, login: true };
  if (response.status_code !== 0) return { ...page, error: "抖音接口未返回成功状态" };
  if (title === null) {
    const uid = response.user?.uid;
    const secUid = response.user?.sec_uid;
    const ready = (typeof uid === "string" && uid.length > 0) || (typeof uid === "number" && uid > 0)
      || (typeof secUid === "string" && secUid.length > 0);
    return ready ? { ...page, ready, data: { followerCount: response.user?.follower_count } } : { ...page, error: "抖音未返回已登录账号信息" };
  }
  if (!Array.isArray(response.aweme_list)) return { ...page, error: "抖音未返回作品列表" };
  return { ...page, ready: true, data: { works: response.aweme_list, hasMore: response.has_more, cursor: response.max_cursor } };
}

function workId(platform, url) {
  if (!url) return "";
  const parsed = new URL(url);
  const match = platform === "douyin" && /(^|\.)douyin\.com$/.test(parsed.hostname) ? parsed.pathname.match(/^\/video\/(\d+)\/?$/)
    : platform === "xhs" && /(^|\.)xiaohongshu\.com$/.test(parsed.hostname) ? parsed.pathname.match(/^\/(?:explore|discovery\/item)\/([\w-]+)\/?$/)
      : null;
  if (!match || parsed.protocol !== "https:") throw new Error("作品链接不是有效的平台作品链接");
  return match[1];
}

function channelsMediaIdentity(url) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:") throw new Error("视频号作品链接必须使用 HTTPS");
  const keys = parsed.searchParams.getAll("encfilekey");
  if (keys.length > 1 || (keys.length === 1 && !keys[0])) throw new Error("视频号作品链接的 encfilekey 无效");
  return keys.length ? { host: parsed.hostname, key: keys[0] } : null;
}

function parseDouyinReviewStruct(work) {
  const details = work?.status;
  if (details?.is_delete === true) return { auditStatus: "deleted", auditReason: "抖音作品已删除" };
  const rs = work?.review_struct;
  let extra = {};
  if (rs && typeof rs.extra === "string" && rs.extra.trim().startsWith("{")) {
    try { extra = JSON.parse(rs.extra); } catch {}
  } else if (rs && typeof rs.extra === "object" && rs.extra) {
    extra = rs.extra;
  }
  const label = String(rs?.status_desc || extra.status_desc_label || "").trim();
  const brief = String(extra.reason_brief || "").trim();
  const notice = String(extra.status_desc_notice || "").trim();
  const reason = [...new Set([label, brief, notice].filter(Boolean))].join("：");
  if (details?.is_prohibited === true) {
    return { auditStatus: "rejected", auditReason: reason || "抖音作品未通过审核/不适宜公开" };
  }
  if (details?.is_private === true) {
    return { auditStatus: "private", auditReason: reason || "抖音作品仅自己可见" };
  }
  if (rs && (rs.should_tell === true || label || brief)) {
    const isRejected = /未通过|不通过|下架|违规|禁|不适宜/.test(label);
    return { auditStatus: isRejected ? "rejected" : "limited", auditReason: reason || label || "抖音作品流量异常/需优化" };
  }
  return { auditStatus: "", auditReason: "" };
}

const DOUYIN_FALLBACK_STATUSES = [1, 2, 3, 4];

function parseDouyinCreatorItemFallback(item, id) {
  const rev = item.review || null;
  const vis = item.visibility;
  const st = item.status && typeof item.status === "object" ? item.status : null;
  const revDetails = Array.isArray(rev?.details)
    ? rev.details.map((d) => String(d?.text || d?.reason || d?.msg || "").trim()).filter(Boolean)
    : [];
  const revText = [...new Set([
    String(rev?.status_desc || "").trim(),
    String(rev?.reason || "").trim(),
    ...revDetails,
  ].filter(Boolean))].join("：");
  const visText = typeof vis === "string"
    ? vis.trim()
    : vis && typeof vis === "object"
      ? [...new Set([vis.label, vis.desc, vis.text, vis.type, vis.status].map((x) => String(x ?? "").trim()).filter(Boolean))].join("：")
      : "";

  let status = "未公开";
  let auditStatus = "";
  let auditReason = "";

  if (st?.is_delete === true || vis === "deleted" || vis?.is_delete === true || /已删除|删除/.test(visText) || /已删除/.test(revText)) {
    status = "已删除";
    auditStatus = "deleted";
    auditReason = revText || visText || "抖音作品已删除";
  } else if (st?.is_prohibited === true || vis === "prohibited" || vis?.is_prohibited === true
    || rev?.status === 3 || rev?.status === 4 || /未通过|不通过|下架|违规|禁|不适宜|封禁/.test(revText) || /不适宜|下架|违规/.test(visText)) {
    status = "未公开";
    auditStatus = "rejected";
    auditReason = revText || visText || "抖音作品未通过审核/已下架";
  } else if (st?.is_private === true || vis === "private" || vis === "self" || vis === "only_self" || vis === 2
    || vis?.is_private === true || /仅自己可见|私密/.test(visText)) {
    status = "未公开";
    auditStatus = "private";
    auditReason = revText || visText || "抖音作品仅自己可见";
  } else if (rev?.status === 5 || /流量减少|限流|减少推荐|需优化/.test(revText)) {
    status = "已发布";
    auditStatus = "limited";
    auditReason = revText || "作品流量减少，需优化";
  } else if (st?.in_reviewing === true || /审核中/.test(revText)) {
    status = "审核中";
    auditStatus = "";
    auditReason = revText;
  } else {
    status = "未公开";
    auditStatus = "limited";
    auditReason = revText || visText || "抖音作品已不在公开列表（已从创作者作品目录回查）";
  }

  const m = item.metrics || null;
  const rawPlay = m?.play_count ?? m?.play ?? m?.views;
  const statistics = rawPlay !== undefined && rawPlay !== null
    ? {
        play_count: rawPlay,
        digg_count: m?.digg_count ?? m?.like_count ?? m?.likes ?? null,
        comment_count: m?.comment_count ?? m?.comments ?? null,
        collect_count: m?.collect_count ?? m?.favorite_count ?? m?.favorites ?? null,
        share_count: m?.share_count ?? m?.shares ?? null,
      }
    : undefined;

  return {
    status,
    time: null,
    createTime: null,
    matchedBy: "id",
    url: "https://www.douyin.com/video/" + id,
    awemeId: id,
    ...(statistics ? { statistics } : {}),
    auditStatus,
    auditReason,
    note: auditReason,
  };
}

async function collectDouyinWorks(drv, tabId, title, id, pageCache, overallDeadline = Infinity, matchPolicy = undefined, getItemCatalog = undefined) {
  if (typeof title !== "string" || !title.trim()) throw new Error("抖音作品标题缺失");
  const candidates = [];
  const MAX_DOUYIN_PAGES = 200;
  const MAX_FALLBACK_PAGES = 50;

  const scanBucket = async (statusBucket, maxPages) => {
    let cursor = "0";
    const seen = new Set();
    let scannedCount = 0;
    for (let pageNumber = 0; pageNumber < maxPages; pageNumber++) {
      if (Date.now() >= overallDeadline) {
        if (statusBucket === 0) throw new Error("抖音作品分页核对超时");
        return { ok: false, complete: false, scannedCount };
      }
      if (seen.has(cursor)) {
        if (statusBucket === 0) throw new Error("抖音分页游标重复，未完成作品核对");
        return { ok: false, complete: false, scannedCount };
      }
      seen.add(cursor);
      const url = new URL(DOUYIN_WORKS_URL);
      url.searchParams.set("status", String(statusBucket));
      url.searchParams.set("max_cursor", cursor);
      const cacheKey = `${statusBucket}:${cursor}`;
      let pageRequest = pageCache?.get(cacheKey);
      if (!pageRequest) {
        pageRequest = waitForCreatorPage(drv, tabId, "douyin", url.href, expression(inspectDouyinJson, url.pathname, title), "限时内未读取到作品列表", overallDeadline);
        if (pageCache) pageCache.set(cacheKey, pageRequest);
      }
      const page = await pageRequest;
      if (page.status === "expired") return { ok: false, expired: true, reason: page.reason, complete: false, scannedCount };
      if (page.status !== "ok") return { ok: false, reason: page.reason, complete: false, scannedCount };
      scannedCount += page.data.works.length;
      for (const work of page.data.works) {
        if (id ? work.aweme_id === id : work.item_title === title) candidates.push(work);
      }
      if (id && candidates.length === 1) return { ok: true, complete: false, scannedCount };
      if (!id && candidates.length > 1) return { ok: true, complete: false, scannedCount };
      const more = page.data.hasMore;
      if (more === false || more === 0) return { ok: true, complete: true, scannedCount };
      if (more !== true && more !== 1) {
        if (statusBucket === 0) throw new Error("抖音分页状态无法确认");
        return { ok: false, complete: false, scannedCount };
      }
      if (page.data.cursor === undefined || page.data.cursor === null) {
        if (statusBucket === 0) throw new Error("抖音分页缺少游标");
        return { ok: false, complete: false, scannedCount };
      }
      cursor = String(page.data.cursor);
      if (pageNumber === maxPages - 1) {
        if (statusBucket === 0) throw new Error("抖音作品分页超过核对上限");
        return { ok: true, complete: false, scannedCount };
      }
    }
    return { ok: true, complete: false, scannedCount };
  };

  let matchedBucket = 0;
  const primary = await scanBucket(0, MAX_DOUYIN_PAGES);
  if (primary.expired) return { status: "未登录", url: "", note: primary.reason };
  if (!primary.ok) return { status: "出错", url: "", note: primary.reason };

  // Only probe non-status=0 buckets and /web/api/creator/item/list on demand when status=0 missed;
  // normal accounts with all works in status=0 incur zero extra requests.
  if (!candidates.length && (id || matchPolicy?.allowTitleBind !== false)) {
    let allFallbackBucketsComplete = primary.complete;
    for (const bucket of DOUYIN_FALLBACK_STATUSES) {
      if (Date.now() >= overallDeadline) {
        allFallbackBucketsComplete = false;
        break;
      }
      const rb = await scanBucket(bucket, MAX_FALLBACK_PAGES);
      if (rb.expired) return { status: "未登录", url: "", note: rb.reason };
      if (!rb.ok || !rb.complete) allFallbackBucketsComplete = false;
      if (candidates.length > 0) {
        matchedBucket = bucket;
        break;
      }
    }
    if (!candidates.length && id && typeof getItemCatalog === "function") {
      const catalog = await getItemCatalog();
      const item = catalog?.map?.get(id);
      if (item) {
        return parseDouyinCreatorItemFallback(item, id);
      }
      if (primary.complete && primary.scannedCount > 0 && allFallbackBucketsComplete && catalog?.ok && catalog?.complete) {
        const missingReason = "抖音作品已不在创作者中心全部作品列表（status=0/1/2/3/4 及 item/list），确认已删除或被平台下架移出";
        return {
          status: "已删除",
          time: null,
          createTime: null,
          matchedBy: "id",
          url: "https://www.douyin.com/video/" + id,
          awemeId: id,
          auditStatus: "deleted",
          auditReason: missingReason,
          note: missingReason,
        };
      }
    }
  }

  if (!candidates.length) return { status: "状态未确认", url: "", note: "当前作品列表未找到精确匹配，无法判断作品状态" };
  if (candidates.length !== 1) return { status: "出错", url: "", note: "作品匹配不唯一" };
  const work = candidates[0];
  const rawSeconds = Number.isFinite(work.publish_time) && work.publish_time > 0
    ? work.publish_time
    : Number.isFinite(work.timer?.public_time) && work.timer.public_time > 0
      ? work.timer.public_time
      : Number.isFinite(work.create_time) && work.create_time > 0
        ? work.create_time
        : null;
  if (typeof work.aweme_id !== "string" || !/^\d+$/.test(work.aweme_id)) throw new Error("抖音作品缺少有效 ID");
  const time = rawSeconds !== null ? rawSeconds * 1000 : null;
  const createTime = Number.isFinite(work.create_time) && work.create_time > 0 ? work.create_time * 1000 : null;
  const matchedBy = id ? "id" : "title";
  const candidateUrl = "https://www.douyin.com/video/" + work.aweme_id;
  if (!id && matchPolicy) {
    const earliestMs = createTime !== null && time !== null ? Math.min(createTime, time) : (createTime ?? time);
    const predatesProject = typeof matchPolicy.minCreatedAtMs === "number" && matchPolicy.minCreatedAtMs > 0
      && earliestMs !== null && earliestMs < matchPolicy.minCreatedAtMs;
    if (matchPolicy.allowTitleBind === false || predatesProject) {
      return {
        status: "状态未确认",
        url: "",
        matchedBy,
        candidateUrl,
        note: `抖音发现同名历史作品（${candidateUrl}），因未绑定作品 ID 且${matchPolicy.allowTitleBind === false ? "本期尚未发起发布" : "发布时间早于本期登记时间"}，已保留待确认，请核对链接后手动标记`,
      };
    }
  }
  const details = work.status;
  const isScheduled = work.status_value === 140 || work.timer?.status === 0 || (time !== null && time > Date.now());
  let status = details?.is_delete === true ? "已删除"
    : details?.is_prohibited === true || details?.is_private === true ? "未公开"
      : details?.is_delete !== false || details.is_private !== false || details.is_prohibited !== false ? "状态未确认"
        : isScheduled ? "定时"
          // The creator list returned 141 while the matching card displayed 审核中; 140 indicates scheduled.
          : details.in_reviewing === true || work.status_value === 141 ? "审核中"
            : work.status_value === 102 && details.in_reviewing === false ? "已发布" : "状态未确认";
  const parsedAudit = parseDouyinReviewStruct(work);
  let auditStatus = parsedAudit.auditStatus || (status === "已发布" ? "ok" : "");
  let auditReason = parsedAudit.auditReason;
  if (!auditStatus && status === "状态未确认" && matchedBucket === 3) {
    status = "未公开";
    auditStatus = "rejected";
    auditReason = "抖音作品位于未通过/下架状态列表（status=3）";
  } else if (!auditStatus && status === "状态未确认" && matchedBucket === 4) {
    status = "未公开";
    auditStatus = "private";
    auditReason = "抖音作品位于非公开/私密状态列表（status=4）";
  }
  const note = status === "状态未确认"
    ? "作品已精确匹配，平台未提供完整的删除、私密、禁用、审核与发布状态证据"
    : auditReason;
  return {
    status,
    time,
    createTime,
    matchedBy,
    url: candidateUrl,
    awemeId: work.aweme_id,
    statistics: work.statistics,
    auditStatus,
    auditReason,
    ...(note ? { note } : {}),
  };
}

async function waitForCreatorPage(drv, tabId, platform, url, probe, timeoutReason, overallDeadline = Infinity) {
  const host = new URL(url).hostname;
  const deadline = Math.min(Date.now() + CREATOR_PAGE_READY_MS, overallDeadline);
  const navigate = async () => {
    if (Date.now() >= deadline) throw new Error(timeoutReason);
    const { errorText } = await drv.cdpSend(tabId, "Page.navigate", { url }, deadline - Date.now());
    if (errorText) throw new Error("页面导航失败：" + errorText);
  };
  let currentUrl = url;
  let emptySince = 0;
  let reopened = false;
  await navigate();
  while (Date.now() < deadline) {
    currentUrl = (await drv.chrome.tabs.get(tabId, Math.max(1, deadline - Date.now()))).url;
    if (currentUrl !== "" && currentUrl !== "about:blank") {
      const issue = creatorPageIssue(platform, currentUrl, host);
      if (issue) return { ...issue, url: currentUrl };
      const info = await drv.evaluate(tabId, probe, deadline - Date.now());
      if (info?.url === currentUrl) {
        if (info.error) return { status: "error", url: currentUrl, reason: info.error === true ? "创作者页面显示加载错误" : info.error };
        if (info.login) return { status: "expired", url: currentUrl, reason: "页面明确要求重新登录" };
        if (info.ready) return { status: "ok", url: currentUrl, reason: "已确认创作者后台登录", data: info.data };
      }
      if (!reopened && info?.url === currentUrl && info.empty) {
        emptySince ||= Date.now();
        // Chromium can finish navigation and leave the creator app's document empty.
        if (Date.now() - emptySince >= EMPTY_CREATOR_PAGE_REOPEN_MS && Date.now() < deadline) {
          reopened = true;
          await navigate();
        }
      } else {
        emptySince = 0;
      }
    }
    await sleep(1000);
  }
  return { status: "error", url: currentUrl, reason: timeoutReason };
}

async function checkHealth(drv, platform, url) {
  try {
    const known = CREATOR_PAGES[platform];
    if (!known) throw new Error("不支持体检的平台：" + platform);
    if (typeof url !== "string") throw new Error("保活地址必须是字符串");
    if (new URL(url).origin !== new URL(known).origin) throw new Error("保活地址不是已知创作者域名");
    const probe = url === DOUYIN_USER_URL ? expression(inspectDouyinJson, new URL(url).pathname, null) : creatorDomProbe(platform);
    const { status, url: checkedUrl, reason } = await drv.withTab("about:blank", tabId =>
      waitForCreatorPage(drv, tabId, platform, url, probe, "限时内未读取到已登录后台的证据"), { wait: 0 });
    return { status, url: checkedUrl, reason };
  } catch (err) {
    return { status: "error", url, reason: err.message };
  }
}

function inspectManagerList(platform) {
  if (!document.body) return null;
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  if (!root) return null;
  const text = document.body.innerText + "\n" + (root === document ? "" : root.textContent);
  if (/扫码登录|请使用微信扫码|微信扫码登录|密码登录|验证码登录/.test(text)) return { url: location.href, login: true };
  if (/安全验证|滑块验证|人机验证|无法访问此网站|ERR_[A-Z_]+/.test(text)) return { url: location.href, error: "平台要求验证或页面加载失败" };
  const selector = platform === "xhs" ? ".note-card" : ".post-feed-item";
  const cards = [...root.querySelectorAll(selector)];
  if (!cards.length) return { url: location.href, ready: false, empty: document.readyState === "complete" && !text.trim() };
  const data = cards.map((card) => {
    let id = "", url = "", title = "", channelsEvidence;
    if (platform === "xhs") {
      const raw = card.getAttribute("data-impression");
      if (raw) id = JSON.parse(raw).noteTarget.value.noteId;
      title = card.querySelector(".note-card__title")?.innerText.trim() || "";
    } else {
      const post = card.__vue__?.$props?.post || card.__vue__?.post || card.__vueParentComponent?.props?.post;
      if (post) {
        title = typeof post.desc?.description === "string" ? post.desc.description.split("\n")[0].trim() : "";
        url = post.desc?.media?.[0]?.url || "";
        id = typeof post.objectId === "string" ? post.objectId : Number.isSafeInteger(post.objectId) && post.objectId > 0 ? String(post.objectId) : "";
        const postTime = card.querySelector(".post-time");
        const postTimeText = postTime ? postTime.innerText.trim() : "";
        channelsEvidence = {
          status: post.status, visibleType: post.visibleType, createTime: post.createTime,
          isDisabled: !!post.disableInfo?.isDisabled,
          disableReason: String(post.disableInfo?.reason || post.disableInfo?.msg || ""),
          postTimeVisible: !!postTime && postTime.getClientRects().length > 0 && !!postTimeText,
          pending: /将于|定时|待发布|审核|私密|删除|不可见|未公开/.test(postTimeText),
        };
      }
    }
    const stateText = [...card.querySelectorAll('[class*="status"], [class*="state"]')].map((node) => node.innerText.trim()).join("\n");
    const stats = platform === "xhs" ? [...card.querySelectorAll(".note-card__stat")].map((node) => node.innerText.trim()) :
      [...card.querySelectorAll(".data-item")].map((node) => ({ html: node.innerHTML, text: node.innerText.trim() }));
    return { id, url, title, stateText, text: card.innerText, stats, channelsEvidence };
  });
  const complete = [...root.querySelectorAll('[class*="load-more"], [class*="loadmore"], [class*="no-more"], [class*="noMore"], [class*="pagination"]')]
    .some((node) => typeof node.innerText === "string" && /^(没有更多(?:了|内容)?|暂无更多(?:内容)?|已加载全部)$/.test(node.innerText.trim()));
  return { url: location.href, ready: true, data: { cards: data, complete } };
}

function managerCardResult(platform, cards, config, url, complete, matchPolicy) {
  const id = platform === "xhs" ? workId(platform, url) : "";
  const media = platform === "channels" && url ? channelsMediaIdentity(url) : null;
  const title = platform === "xhs" ? config.title : firstLine(config.body);
  if (!url && (typeof title !== "string" || !title.trim())) throw new Error("作品缺少可精确匹配的标题或正文首行");
  const hits = cards.filter((card) => {
    if (!url) return card.title === title.trim();
    if (platform === "xhs") return card.id === id;
    if (!card.url) return false;
    if (!media) return card.url === url;
    const candidate = channelsMediaIdentity(card.url);
    return candidate !== null && candidate.host === media.host && candidate.key === media.key;
  });
  if (!hits.length) return { status: "状态未确认", url: "", note: url
    ? platform === "channels" ? "当前列表未找到与已登记媒体身份一致的作品" : "当前列表未找到已登记作品 ID"
    : "当前作品列表未找到精确匹配，无法判断作品状态" };
  if (hits.length !== 1) return { status: "出错", url: "", note: "作品匹配不唯一" };
  if (!url && !complete) return { status: "状态未确认", url: "", note: "列表未确认加载完整，无法判断标题是否唯一" };
  const card = hits[0];
  if (platform === "xhs" && (typeof card.id !== "string" || !/^[\w-]+$/.test(card.id))) throw new Error("小红书作品缺少有效 ID");
  if (platform === "channels" && !url && !card.id) throw new Error("视频号作品缺少可核对的 objectId");
  if (platform === "channels" && card.url && new URL(card.url).protocol !== "https:") throw new Error("视频号作品返回了无效链接");
  const rawTime = card.channelsEvidence?.createTime;
  const createTimeMs = typeof rawTime === "number" && Number.isFinite(rawTime) && rawTime > 0
    ? (rawTime < 100_000_000_000 ? rawTime * 1000 : rawTime) : null;
  const resultUrl = platform === "xhs" && card.id ? "https://www.xiaohongshu.com/explore/" + card.id : card.url;
  const matchedBy = url ? "id" : "title";
  if (!url && matchPolicy) {
    const predatesProject = typeof matchPolicy.minCreatedAtMs === "number" && matchPolicy.minCreatedAtMs > 0
      && createTimeMs !== null && createTimeMs < matchPolicy.minCreatedAtMs;
    if (matchPolicy.allowTitleBind === false || predatesProject) {
      return {
        status: "状态未确认",
        url: "",
        matchedBy,
        candidateUrl: resultUrl,
        createTime: createTimeMs,
        note: `${platform === "channels" ? "视频号" : "小红书"}发现同名历史作品，因未绑定作品链接且${matchPolicy.allowTitleBind === false ? "本期尚未发起发布" : "发布时间早于本期登记时间"}，已保留待确认，请核对后手动标记`,
      };
    }
  }
  const lines = card.stateText.split(/\n/).map((line) => line.trim());
  let status = lines.includes("已删除") ? "已删除" : lines.includes("审核不通过") ? "审核不通过"
    : lines.includes("未公开") || lines.includes("私密") ? "未公开"
      : lines.includes("草稿") ? "草稿"
        : lines.includes("审核中") ? "审核中"
          : lines.includes("定时发布") || lines.includes("已定时") ? "定时"
            : lines.includes("已发布") || lines.includes("已上线") ? "已发布" : "状态未确认";
  if (platform === "channels" && status === "状态未确认" && card.id && card.channelsEvidence) {
    const evidence = card.channelsEvidence;
    if (evidence.status === 1 && evidence.visibleType === 1 && evidence.postTimeVisible && evidence.pending === false
        && createTimeMs !== null && createTimeMs <= Date.now()) status = "已发布";
  }
  const time = (card.text.match(/\d{4}[-年]\d{2}[-月]\d{2}日?\s+\d{2}:\d{2}/) || [""])[0];
  const auditStatus = status === "审核不通过" || card.channelsEvidence?.isDisabled ? "rejected"
    : status === "已删除" ? "deleted"
      : status === "未公开" ? "private"
        : status === "已发布" ? "ok" : "";
  const auditReason = card.channelsEvidence?.isDisabled
    ? (card.channelsEvidence.disableReason || "视频号作品已被限制/禁用")
    : status === "审核不通过" ? "平台显示审核不通过" : "";
  if (status === "定时" && !time) return { status: "状态未确认", url: resultUrl, matchedBy, createTime: createTimeMs, note: "平台未返回可核对的定时时间", card };
  if (status === "状态未确认") return { status, url: resultUrl, matchedBy, createTime: createTimeMs, note: "作品已精确匹配，管理页状态节点未提供可确认的发布状态", card };
  return { status, url: resultUrl, time, createTime: createTimeMs, matchedBy, auditStatus, auditReason, card };
}

function channelsPostToCard(post) {
  const id = typeof post?.objectId === "string"
    ? post.objectId
    : Number.isSafeInteger(post?.objectId) && post.objectId > 0
      ? String(post.objectId)
      : "";
  const desc = typeof post?.desc?.description === "string" ? post.desc.description : "";
  const title = desc.split("\n")[0].trim();
  const url = post?.desc?.media?.[0]?.url || "";
  const isDisabled = !!post?.disableInfo?.isDisabled;
  const disableReason = String(post?.disableInfo?.reason || post?.disableInfo?.msg || "");
  const createTime = post?.createTime;
  const apiStats = [];
  if (post?.readCount != null) apiStats.push({ html: "eyes", text: String(post.readCount) });
  if (post?.likeCount != null) apiStats.push({ html: "outlined-like", text: String(post.likeCount) });
  if (post?.commentCount != null) apiStats.push({ html: "comment", text: String(post.commentCount) });
  if (post?.forwardCount != null) apiStats.push({ html: "icon-share", text: String(post.forwardCount) });
  if (post?.favCount != null) apiStats.push({ html: "thumb", text: String(post.favCount) });
  return {
    id,
    url,
    title,
    stateText: isDisabled ? "审核不通过" : (post?.status === 1 && post?.visibleType === 1 ? "已发布" : ""),
    text: desc,
    stats: apiStats,
    channelsEvidence: {
      status: post?.status,
      visibleType: post?.visibleType,
      createTime,
      isDisabled,
      disableReason,
      postTimeVisible: Number.isFinite(createTime) && createTime > 0,
      pending: false,
    },
  };
}

function triggerXhsPaginationStep(nudge) {
  const bodyText = String(document.body?.innerText || "");
  if (/扫码登录|请使用微信扫码|微信扫码登录|密码登录|验证码登录/.test(bodyText)) {
    return { action: "expired", reason: "小红书翻页时页面提示重新登录" };
  }
  if (/安全验证|滑块验证|人机验证/.test(bodyText)) {
    return { action: "error", reason: "小红书翻页时触发安全验证" };
  }
  const isVisible = (el) => {
    if (!el) return false;
    if (typeof el.getClientRects === "function" && !el.getClientRects().length) return false;
    if (typeof getComputedStyle === "function") {
      try {
        const style = getComputedStyle(el);
        if (style && (style.display === "none" || style.visibility === "hidden" || style.opacity === "0")) return false;
      } catch {}
    }
    return true;
  };
  const isDisabled = (el) => {
    let cur = el;
    for (let depth = 0; cur && depth < 4; depth++, cur = cur.parentElement) {
      if (cur.disabled === true) return true;
      if (typeof cur.getAttribute === "function") {
        if (cur.getAttribute("disabled") !== null) return true;
        if (cur.getAttribute("aria-disabled") === "true") return true;
      }
      const cls = typeof cur.className === "string" ? cur.className : "";
      if (/(?:^|[\s_-])disabled(?:$|[\s_-])|is-disabled|pagination-disabled/i.test(cls)) return true;
      const tag = cur.tagName;
      if (tag === "LI" || tag === "UL" || tag === "NAV") break;
    }
    return false;
  };

  // 1. Pagination component mode (click "下一页" / next button / next page number)
  const pagerContainers = [
    ...document.querySelectorAll('[class*="pagination"], [class*="pager"], nav[aria-label*="page" i], nav[aria-label*="分页"], [role="navigation"][aria-label*="page" i], [role="navigation"][aria-label*="分页"]'),
  ].filter((el) => {
    const cls = typeof el.className === "string" ? el.className : "";
    return !/(?:swiper|carousel|banner|slider)/i.test(cls);
  });
  let disabledNextFound = false;
  for (const container of pagerContainers) {
    if (!isVisible(container)) continue;
    const candidates = [...container.querySelectorAll('button, a, li, [role="button"], span')].filter(isVisible);
    const nextCandidate = candidates.find((el) => {
      const text = String(el.innerText || el.textContent || "").trim();
      const aria = String(el.getAttribute?.("aria-label") || el.getAttribute?.("title") || "").trim();
      const cls = typeof el.className === "string" ? el.className : "";
      return text === "下一页" || /^next$/i.test(text) || /下一页|next/i.test(aria)
        || /(?:^|[\s_-])next(?:$|[\s_-])|btn-next|pagination-next/i.test(cls);
    });
    if (nextCandidate) {
      const clickTarget = nextCandidate.querySelector?.("button, a") || nextCandidate;
      if (isDisabled(nextCandidate) || isDisabled(clickTarget)) {
        disabledNextFound = true;
        continue;
      }
      if (typeof clickTarget.scrollIntoView === "function") clickTarget.scrollIntoView({ block: "center" });
      clickTarget.click();
      return { action: "clicked", mode: "pagination" };
    }
    const activeItem = candidates.find((el) => {
      const cls = typeof el.className === "string" ? el.className : "";
      const text = String(el.innerText || el.textContent || "").trim();
      return /^\d+$/.test(text) && (el.getAttribute?.("aria-current") === "page" || /(?:^|[\s_-])active(?:$|[\s_-])|is-active|current/i.test(cls));
    });
    if (activeItem) {
      const activeNum = Number(String(activeItem.innerText || activeItem.textContent || "").trim());
      const nextNumItem = candidates.find((el) => {
        const text = String(el.innerText || el.textContent || "").trim();
        return text === String(activeNum + 1) && !isDisabled(el);
      });
      if (nextNumItem) {
        const clickTarget = nextNumItem.querySelector?.("button, a") || nextNumItem;
        if (typeof clickTarget.scrollIntoView === "function") clickTarget.scrollIntoView({ block: "center" });
        clickTarget.click();
        return { action: "clicked", mode: "pagination-number", targetPage: activeNum + 1 };
      }
      disabledNextFound = true;
    }
  }
  if (disabledNextFound) {
    return { action: "exhausted", mode: "pagination", reason: "分页器已到达最后一页" };
  }

  // 2. Standalone "下一页" / "加载更多" button
  const actionButtons = [...document.querySelectorAll('button, a, [role="button"]')].filter(isVisible);
  const explicitNext = actionButtons.find((el) => {
    const text = String(el.innerText || el.textContent || "").trim();
    return /^(?:下一页|加载更多|查看更多|点击加载更多)$/.test(text);
  });
  if (explicitNext) {
    if (isDisabled(explicitNext)) {
      return { action: "exhausted", mode: "pagination", reason: "翻页按钮已禁用" };
    }
    if (typeof explicitNext.scrollIntoView === "function") explicitNext.scrollIntoView({ block: "center" });
    explicitNext.click();
    return { action: "clicked", mode: "load-more" };
  }

  // 3. Infinite-scroll mode: scroll `.note-card` list container(s) & window to trigger frontend signed XHR
  const cards = [...document.querySelectorAll(".note-card")];
  const lastCard = cards[cards.length - 1] || null;
  if (lastCard && typeof lastCard.scrollIntoView === "function") {
    lastCard.scrollIntoView({ block: "end" });
  }
  const scrollTargets = new Set();
  let cur = lastCard?.parentElement || null;
  while (cur && cur !== document.body && cur !== document.documentElement) {
    const overflowY = typeof getComputedStyle === "function" ? getComputedStyle(cur)?.overflowY : "";
    if (cur.scrollHeight > cur.clientHeight + 4 && (!overflowY || /(auto|scroll|overlay)/i.test(overflowY))) {
      scrollTargets.add(cur);
    }
    cur = cur.parentElement;
  }
  if (document.scrollingElement) scrollTargets.add(document.scrollingElement);
  if (document.documentElement) scrollTargets.add(document.documentElement);
  if (document.body) scrollTargets.add(document.body);

  let moved = false;
  let maxScrollHeight = 0;
  for (const el of scrollTargets) {
    const sh = Number(el.scrollHeight) || 0;
    const ch = Number(el.clientHeight) || 0;
    if (sh > maxScrollHeight) maxScrollHeight = sh;
    const before = Number(el.scrollTop) || 0;
    if (nudge && sh > ch) {
      el.scrollTop = Math.max(0, sh - ch - 160);
      if (typeof Event === "function") el.dispatchEvent(new Event("scroll", { bubbles: true }));
    }
    el.scrollTop = sh;
    if ((Number(el.scrollTop) || 0) !== before) moved = true;
    if (typeof Event === "function") el.dispatchEvent(new Event("scroll", { bubbles: true }));
    if (typeof WheelEvent === "function") {
      el.dispatchEvent(new WheelEvent("wheel", { deltaY: 600, bubbles: true, cancelable: true }));
    }
  }
  if (typeof window !== "undefined") {
    if (typeof window.scrollTo === "function") {
      if (nudge && maxScrollHeight > 200) window.scrollTo(0, Math.max(0, maxScrollHeight - 200));
      window.scrollTo(0, maxScrollHeight || 999999);
    }
    if (typeof Event === "function") window.dispatchEvent(new Event("scroll"));
  }
  const noMoreNodes = [...document.querySelectorAll('[class*="load-more"], [class*="loadmore"], [class*="no-more"], [class*="noMore"], [class*="sentinel"], [class*="bottom"], [class*="footer"], [class*="end"]')];
  const hasNoMoreText = noMoreNodes.some((node) => {
    if (!isVisible(node)) return false;
    const t = String(node.innerText || node.textContent || "").trim();
    return /^(?:没有更多(?:了|内容|笔记)?|暂无更多(?:内容|笔记)?|已加载全部|已经到底了|到底了)$/.test(t);
  });
  // Only scroll genuine load-more/sentinel anchors strictly following lastCard (never top headers or card footers).
  const loadSentinels = [...document.querySelectorAll('[class*="load-more"], [class*="loadmore"], [class*="sentinel"]')].filter((node) => {
    if (!isVisible(node) || typeof node.scrollIntoView !== "function") return false;
    if (!lastCard) return true;
    if (typeof lastCard.contains === "function" && lastCard.contains(node)) return false;
    if (typeof lastCard.compareDocumentPosition === "function") {
      const pos = lastCard.compareDocumentPosition(node);
      return (pos & 4) !== 0 && (pos & 16) === 0;
    }
    return false;
  });
  const tailSentinel = loadSentinels[loadSentinels.length - 1];
  if (tailSentinel) {
    tailSentinel.scrollIntoView({ block: "end" });
  }
  return { action: "scrolled", mode: "scroll", cardCount: cards.length, moved, hasNoMoreText };
}

async function fetchChannelsRemainingPostsInTab(drv, tabId, firstPostData, firstList, targetUrl, overallDeadline) {
  const timeout = Math.max(5000, Math.min(45000, overallDeadline - Date.now()));
  try {
    const paged = await drv.evaluate(tabId, `(async () => {
      if (typeof fetch !== "function") return { ok: false };
      let baseBody = { pageSize: 20, currentPage: 1 };
      try {
        const parsed = ${JSON.stringify(firstPostData || "")} ? JSON.parse(${JSON.stringify(firstPostData || "")}) : null;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) baseBody = parsed;
      } catch {}
      let pageNum = Number(baseBody.currentPage || 1) + 1;
      let lastBuff = ${JSON.stringify(firstList.lastBuff || "")};
      const targetUrl = ${JSON.stringify(targetUrl || "")};
      const extra = [];
      let completed = false;
      for (let i = 0; i < 200; i++) {
        const body = { ...baseBody, currentPage: pageNum, ...(lastBuff ? { lastBuff } : {}) };
        const resp = await fetch("/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list", {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!resp.ok) break;
        const json = await resp.json();
        if (json?.errCode !== 0 || !json.data || !Array.isArray(json.data.list) || typeof json.data.continueFlag !== "boolean") break;
        extra.push(...json.data.list);
        if (targetUrl && json.data.list.some((it) => it?.desc?.media?.[0]?.url === targetUrl)) {
          if (json.data.continueFlag === false) completed = true;
          break;
        }
        if (json.data.continueFlag === false) { completed = true; break; }
        if (json.data.list.length === 0) break;
        if (json.data.lastBuff) lastBuff = json.data.lastBuff;
        pageNum++;
      }
      return { ok: true, extra, completed };
    })()`, timeout);
    if (!paged?.ok) return { extraCards: [], completed: false };
    return {
      extraCards: (paged.extra || []).map(channelsPostToCard),
      completed: paged.completed === true,
    };
  } catch {
    return { extraCards: [], completed: false };
  }
}

async function captureManagerResponse(drv, tabId, platform, pageUrl, overallDeadline = Infinity, targetHint = "") {
  await drv.cdpSend(tabId, "Network.enable");
  const responseIds = new Map();
  const requestMeta = new Map();
  let firstRequestUrl = "";
  let firstRequestPostData = "";
  let firstXhsTabParam = null;
  let firstSettled = false;
  const xhsEvents = [];
  const xhsInFlight = new Set();
  let xhsWaiter = null;
  let timer;
  let resolveResponse, rejectResponse;
  const response = new Promise((resolve, reject) => { resolveResponse = resolve; rejectResponse = reject; });
  const observed = response.then((data) => ({ data }), (error) => ({ error }));
  const deliverEvent = (ev) => {
    if (!firstSettled) {
      firstSettled = true;
      if (ev.error) rejectResponse(ev.error);
      else resolveResponse(ev.data);
      return;
    }
    if (platform !== "xhs") return;
    if (xhsWaiter) {
      const waiter = xhsWaiter;
      xhsWaiter = null;
      clearTimeout(waiter.timer);
      waiter.resolve(ev);
    } else {
      xhsEvents.push(ev);
    }
  };
  const waitNextXhsEvent = (waitMs) => {
    if (xhsEvents.length > 0) return Promise.resolve(xhsEvents.shift());
    return new Promise((resolve) => {
      const stepTimer = setTimeout(() => {
        xhsWaiter = null;
        resolve(null);
      }, Math.max(1, waitMs));
      xhsWaiter = { resolve, timer: stepTimer };
    });
  };
  timer = setTimeout(() => {
    if (!firstSettled) {
      firstSettled = true;
      rejectResponse(new Error("限时内未收到作品接口响应"));
    }
  }, Math.max(1, Math.min(55000, overallDeadline - Date.now())));
  const host = platform === "xhs" ? "creator.xiaohongshu.com" : "channels.weixin.qq.com";
  const pathname = platform === "xhs" ? "/api/galaxy/v2/creator/note/user/posted" : "/micro/content/cgi-bin/mmfinderassistant-bin/post/post_list";
  const off = drv.onTabEvent(tabId, (event) => {
    if (event.method === "Network.requestWillBeSent") {
      const reqUrl = event.params?.request?.url;
      if (reqUrl && URL.canParse(reqUrl)) {
        const parsed = new URL(reqUrl);
        if (parsed.protocol === "https:" && parsed.hostname === host && parsed.pathname === pathname) {
          requestMeta.set(event.params.requestId, { url: reqUrl, postData: event.params.request.postData || "" });
          if (platform === "xhs"
            && (event.params.type === "XHR" || event.params.type === "Fetch")
            && event.params.request?.method !== "OPTIONS"
            && (firstXhsTabParam === null || !parsed.searchParams.has("tab") || parsed.searchParams.get("tab") === firstXhsTabParam)) {
            xhsInFlight.add(event.params.requestId);
          }
        }
      }
    } else if (event.method === "Network.responseReceived") {
      if (event.params.type !== "XHR" && event.params.type !== "Fetch") return;
      const info = event.params.response;
      if (!URL.canParse(info.url)) return;
      const url = new URL(info.url);
      if (url.protocol !== "https:" || url.hostname !== host || url.pathname !== pathname) return;
      if (platform === "xhs" && firstXhsTabParam !== null && url.searchParams.has("tab") && url.searchParams.get("tab") !== firstXhsTabParam) {
        xhsInFlight.delete(event.params.requestId);
        return;
      }
      if (info.status < 200 || info.status >= 300) {
        xhsInFlight.delete(event.params.requestId);
        deliverEvent({ error: new Error(`作品接口返回 HTTP ${info.status}`), url: info.url });
        return;
      }
      if (!firstRequestUrl) {
        firstRequestUrl = info.url;
        firstRequestPostData = requestMeta.get(event.params.requestId)?.postData || "";
        if (platform === "xhs") firstXhsTabParam = url.searchParams.get("tab");
      }
      responseIds.set(event.params.requestId, { url: info.url });
      if (platform === "xhs") xhsInFlight.add(event.params.requestId);
    } else if (event.method === "Network.loadingFailed" && (responseIds.has(event.params.requestId) || xhsInFlight.has(event.params.requestId))) {
      const meta = responseIds.get(event.params.requestId) || requestMeta.get(event.params.requestId);
      responseIds.delete(event.params.requestId);
      xhsInFlight.delete(event.params.requestId);
      deliverEvent({ error: new Error("作品接口响应读取失败"), url: meta?.url || "" });
    } else if (event.method === "Network.loadingFinished") {
      if (!responseIds.has(event.params.requestId)) {
        xhsInFlight.delete(event.params.requestId);
        return;
      }
      const reqId = event.params.requestId;
      const meta = responseIds.get(reqId);
      responseIds.delete(reqId);
      drv.cdpSend(tabId, "Network.getResponseBody", { requestId: reqId }, 10000).then((body) => {
        const text = body.base64Encoded ? Buffer.from(body.body, "base64").toString("utf8") : body.body;
        const result = JSON.parse(text);
        if (platform === "xhs") {
          if (result.success !== true || !result.data || !Array.isArray(result.data.notes)) throw new Error("小红书作品接口返回结构无效");
        } else if (result.errCode !== 0 || !result.data || !Array.isArray(result.data.list)
          || typeof result.data.continueFlag !== "boolean" || !Number.isInteger(result.data.totalCount) || result.data.totalCount < 0) {
          throw new Error("视频号作品接口返回结构无效");
        }
        return result.data;
      }).then(
        (data) => deliverEvent({ data, url: meta?.url || "" }),
        (error) => deliverEvent({ error: error instanceof Error ? error : new Error(String(error)), url: meta?.url || "" }),
      ).finally(() => {
        xhsInFlight.delete(reqId);
      });
    }
  });
  try {
    const emptyTerminalPromise = observed.then((r) => {
      if (r.error) return new Promise(() => {});
      const isEmpty = platform === "xhs"
        ? r.data.notes.length === 0 && (r.data.page === -1 || r.data.has_more === false)
        : r.data.list.length === 0 && r.data.continueFlag === false && r.data.totalCount === 0;
      return isEmpty ? { status: "ok", emptyTerminal: true, data: r.data } : new Promise(() => {});
    });
    const pagePromise = waitForCreatorPage(drv, tabId, platform, pageUrl,
      platform === "xhs" ? creatorDomProbe("xhs", "document.querySelectorAll('.note-card').length > 0") : expression(inspectManagerList, platform),
      "限时内未读取到作品列表", overallDeadline);
    let page = await Promise.race([pagePromise, emptyTerminalPromise]);
    if (page.emptyTerminal) {
      return platform === "xhs"
        ? { status: "ok", data: { ...page.data, notes: [], page: -1, has_more: false } }
        : { status: "ok", data: { cards: [], complete: true } };
    }
    if (page.status !== "ok") return page;
    const result = await observed;
    clearTimeout(timer);
    if (result.error) throw result.error;
    if (platform === "xhs") {
      const firstData = result.data;
      const mergedNotes = [];
      const seenIds = new Set();
      const addNotes = (notes) => {
        let added = 0;
        for (const note of Array.isArray(notes) ? notes : []) {
          const key = note?.id ? String(note.id) : "";
          if (key && seenIds.has(key)) continue;
          if (key) seenIds.add(key);
          mergedNotes.push(note);
          added++;
        }
        return added;
      };
      addNotes(firstData.notes);
      let lastPage = firstData.page;
      let lastHasMore = firstData.has_more;
      const isTerminal = (d) => d.page === -1 || d.has_more === false;
      const targetId = targetHint ? workId("xhs", targetHint) : "";
      if (isTerminal(firstData)) {
        return { status: "ok", data: { ...firstData, notes: mergedNotes, page: -1, has_more: false } };
      }
      if (targetId && seenIds.has(targetId)) {
        return { status: "ok", data: { ...firstData, notes: mergedNotes } };
      }

      let completed = false;
      let paginationError = "";
      let consecutiveNoNew = 0;
      let stallRetries = 0;
      let pagesFetched = 1;
      const MAX_XHS_PAGES = 100;
      const MAX_NO_NEW_PAGES = 2;
      const MAX_STALL_RETRIES = 2;

      const applyPageEvent = (ev) => {
        if (ev.error) {
          paginationError = `小红书第 ${pagesFetched + 1} 页翻页失败：${ev.error.message}`;
          return "stop";
        }
        pagesFetched++;
        const added = addNotes(ev.data.notes);
        lastPage = ev.data.page;
        lastHasMore = ev.data.has_more;
        if (isTerminal(ev.data)) {
          completed = true;
          return "stop";
        }
        if (targetId && seenIds.has(targetId)) {
          return "stop";
        }
        if (added === 0) {
          if (ev.data.notes.length === 0) {
            completed = true;
            return "stop";
          }
          consecutiveNoNew++;
          if (consecutiveNoNew >= MAX_NO_NEW_PAGES) {
            paginationError = `小红书翻页连续 ${consecutiveNoNew} 页返回重复数据（当前已加载 ${pagesFetched} 页共 ${mergedNotes.length} 条），未确认到达尾页`;
            return "stop";
          }
        } else {
          consecutiveNoNew = 0;
        }
        stallRetries = 0;
        return "continue";
      };

      while (pagesFetched < MAX_XHS_PAGES) {
        let stopLoop = false;
        while (xhsEvents.length > 0) {
          if (applyPageEvent(xhsEvents.shift()) === "stop") { stopLoop = true; break; }
        }
        if (stopLoop) break;

        const remainingMs = overallDeadline - Date.now();
        if (remainingMs <= 1000) {
          paginationError = `小红书翻页采集超时（已加载 ${pagesFetched} 页共 ${mergedNotes.length} 条）`;
          break;
        }

        let step;
        try {
          step = await drv.evaluate(tabId, expression(triggerXhsPaginationStep, stallRetries > 0), Math.min(8000, remainingMs));
        } catch (err) {
          paginationError = `小红书页面翻页交互异常：${err?.message || String(err)}`;
          break;
        }
        if (step?.action === "expired") {
          return { status: "expired", url: page.url, reason: step.reason || "小红书登录已过期" };
        }
        if (step?.action === "error") {
          paginationError = step.reason || "小红书翻页触发异常";
          break;
        }
        if (step?.action === "exhausted") {
          completed = true;
          break;
        }

        const waitBudget = Math.min(xhsInFlight.size > 0 ? 10000 : 4000, Math.max(500, overallDeadline - Date.now()));
        let ev = await waitNextXhsEvent(waitBudget);
        if (!ev && xhsInFlight.size > 0 && overallDeadline - Date.now() > 500) {
          ev = await waitNextXhsEvent(Math.min(8000, overallDeadline - Date.now()));
        }
        if (!ev) {
          if (step?.hasNoMoreText) {
            completed = true;
            break;
          }
          stallRetries++;
          if (stallRetries >= MAX_STALL_RETRIES) {
            paginationError = `小红书翻页未触发新作品接口响应（方式：${step?.mode || "unknown"}，已重试 ${stallRetries} 次，当前仅加载 ${pagesFetched} 页共 ${mergedNotes.length} 条）`;
            break;
          }
          continue;
        }
        if (applyPageEvent(ev) === "stop") break;
        // Give frontend reactive UI a brief beat to render the newly loaded page before the next click/scroll.
        if (xhsEvents.length === 0 && overallDeadline - Date.now() > 300) await sleep(150);
      }

      if (!completed && !paginationError && !(targetId && seenIds.has(targetId)) && pagesFetched >= MAX_XHS_PAGES) {
        paginationError = `小红书翻页达到安全上限（${MAX_XHS_PAGES} 页共 ${mergedNotes.length} 条）`;
      }

      return {
        status: "ok",
        data: {
          ...firstData,
          notes: mergedNotes,
          page: completed ? -1 : lastPage,
          has_more: completed ? false : lastHasMore,
          ...(paginationError ? { paginationError } : {}),
        },
      };
    }
    const list = result.data;
    const terminal = list.continueFlag === false && list.list.length === list.totalCount;
    const until = Math.min(Date.now() + 10000, overallDeadline);
    while (terminal && page.data.cards.length !== list.totalCount && Date.now() < until) {
      await sleep(500);
      const current = await drv.evaluate(tabId, expression(inspectManagerList, platform), Math.max(1, until - Date.now()));
      if (current?.login || current?.error) return { status: current.login ? "expired" : "error", reason: current.error || "页面明确要求重新登录" };
      if (current?.ready && current.url === page.url) page = { ...page, data: current.data };
    }
    let cards = [...(page.data.cards || [])];
    let complete = terminal && cards.length === list.totalCount;
    if (!complete && list.continueFlag === true) {
      const targetMedia = targetHint ? channelsMediaIdentity(targetHint) : null;
      const alreadyMatchedTarget = Boolean(targetHint && cards.some((card) => {
        if (!card.url) return false;
        if (!targetMedia) return card.url === targetHint;
        const cand = channelsMediaIdentity(card.url);
        return cand !== null && cand.host === targetMedia.host && cand.key === targetMedia.key;
      }));
      if (!alreadyMatchedTarget) {
        const { extraCards, completed } = await fetchChannelsRemainingPostsInTab(
          drv, tabId, firstRequestPostData, list, targetHint, overallDeadline,
        );
        const seenIds = new Set(cards.map((c) => c.id).filter(Boolean));
        for (const extra of extraCards) {
          if (extra.id && seenIds.has(extra.id)) continue;
          if (extra.id) seenIds.add(extra.id);
          cards.push(extra);
        }
        if (completed && cards.length >= list.totalCount) complete = true;
      }
    }
    return { status: "ok", data: { ...page.data, cards, complete } };
  } finally {
    clearTimeout(timer);
    if (xhsWaiter) {
      clearTimeout(xhsWaiter.timer);
      xhsWaiter.resolve(null);
      xhsWaiter = null;
    }
    off();
  }
}

function xhsRecordResult(data, config, url, matchPolicy) {
  const id = workId("xhs", url);
  if (!id && (typeof config.title !== "string" || !config.title.trim())) throw new Error("小红书作品标题缺失");
  const hits = data.notes.filter((note) => id ? note.id === id : note.display_title === config.title.trim());
  if (!hits.length) {
    const diag = data.paginationError ? `（${data.paginationError}）` : "";
    return { status: "状态未确认", url: "", note: `当前作品响应未找到精确匹配${diag}` };
  }
  if (hits.length !== 1) return { status: "出错", url: "", note: "小红书作品匹配不唯一" };
  if (!id && data.page !== -1) {
    const diag = data.paginationError ? `（${data.paginationError}）` : "";
    return { status: "状态未确认", url: "", note: `作品响应未确认加载完整，无法判断标题是否唯一${diag}` };
  }
  const record = hits[0];
  if (typeof record.id !== "string" || !/^[\w-]+$/.test(record.id)) throw new Error("小红书作品缺少有效 ID");
  const resultUrl = "https://www.xiaohongshu.com/explore/" + record.id;
  const visibleMs = Number.isFinite(record.visible_time) && record.visible_time > 0 ? record.visible_time * 1000 : null;
  const createMs = Number.isFinite(record.create_time) && record.create_time > 0
    ? (record.create_time < 100_000_000_000 ? record.create_time * 1000 : record.create_time) : null;
  const earliestMs = visibleMs !== null && createMs !== null ? Math.min(visibleMs, createMs) : (createMs ?? visibleMs);
  const schedMs = Number.isFinite(record.schedule_post_time) && record.schedule_post_time > 0 ? record.schedule_post_time * 1000 : null;
  const matchedBy = id ? "id" : "title";
  if (!id && matchPolicy) {
    const predatesProject = typeof matchPolicy.minCreatedAtMs === "number" && matchPolicy.minCreatedAtMs > 0
      && earliestMs !== null && earliestMs < matchPolicy.minCreatedAtMs;
    if (matchPolicy.allowTitleBind === false || predatesProject) {
      return {
        status: "状态未确认",
        url: "",
        matchedBy,
        candidateUrl: resultUrl,
        createTime: earliestMs,
        note: `小红书发现同名历史作品（${resultUrl}），因未绑定作品 ID 且${matchPolicy.allowTitleBind === false ? "本期尚未发起发布" : "发布时间早于本期登记时间"}，已保留待确认，请核对链接后手动标记`,
      };
    }
  }
  const auditReason = [record.punish_reason, record.modify_advice, record.permission_msg]
    .map((s) => String(s || "").trim())
    .filter(Boolean)
    .join("｜");
  const hasPermissionCode = typeof record.permission_code === "number" && Number.isFinite(record.permission_code);
  const hasPermissionMsg = Boolean(String(record.permission_msg || "").trim());
  const isPermissionLimited = (hasPermissionCode && record.permission_code !== 0) || hasPermissionMsg;

  if (record.tab_status === 3 || record.ref_tip === 2 || Boolean(record.punish_reason)) {
    return {
      status: "未通过",
      url: resultUrl,
      time: visibleMs,
      createTime: visibleMs,
      matchedBy,
      auditStatus: "rejected",
      auditReason: auditReason || "小红书笔记审核未通过",
      note: auditReason || "小红书笔记审核未通过",
      record,
    };
  }
  if (record.tab_status === 2) {
    return { status: "审核中", url: resultUrl, createTime: visibleMs, matchedBy, auditStatus: "", auditReason: "", record };
  }
  if (record.tab_status === 1 && schedMs !== null && schedMs > Date.now()) {
    return {
      status: "定时",
      url: resultUrl,
      time: schedMs,
      createTime: visibleMs,
      matchedBy,
      auditStatus: isPermissionLimited ? "limited" : "",
      auditReason: isPermissionLimited ? (auditReason || "小红书定时笔记权限受限") : "",
      ...(isPermissionLimited ? { note: auditReason || "小红书定时笔记权限受限" } : {}),
      record,
    };
  }
  if (record.tab_status === 1 && record.schedule_post_time === 0 && visibleMs !== null && visibleMs <= Date.now() && hasPermissionCode) {
    return {
      status: "已发布",
      url: resultUrl,
      time: visibleMs,
      createTime: visibleMs,
      matchedBy,
      auditStatus: isPermissionLimited ? "limited" : "ok",
      auditReason: isPermissionLimited ? (auditReason || "小红书笔记限制推荐或权限受限") : "",
      ...(isPermissionLimited ? { note: auditReason || "小红书笔记限制推荐或权限受限" } : {}),
      record,
    };
  }
  return {
    status: "状态未确认",
    url: resultUrl,
    createTime: visibleMs,
    matchedBy,
    ...(isPermissionLimited ? { auditStatus: "limited", auditReason: auditReason || "小红书笔记权限受限" } : {}),
    note: "作品已精确匹配，接口未提供完整的公开发布或权限证据",
    record,
  };
}

async function fetchChannelsPostStatsInTab(drv, tabId, overallDeadline) {
  try {
    const timeout = Math.max(3000, Math.min(15000, overallDeadline - Date.now()));
    return await drv.evaluate(tabId, `(async () => {
      const items = [];
      for (let page = 1; page <= 4; page++) {
        const resp = await fetch("/micro/statistic/cgi-bin/mmfinderassistant-bin/statistic/post_list", {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pageSize: 50, currentPage: page }),
        });
        if (!resp.ok) break;
        const json = await resp.json();
        if (json?.errCode !== 0 || !Array.isArray(json?.data?.list)) break;
        items.push(...json.data.list);
        const total = Number(json.data.totalCount || 0);
        if (json.data.list.length < 50 || (total > 0 && items.length >= total)) break;
      }
      return items.map((it) => ({
        objectId: it.objectId != null ? String(it.objectId) : "",
        description: typeof it.desc?.description === "string" ? it.desc.description.split("\\n")[0].trim() : "",
        mediaUrl: it.desc?.media?.[0]?.url || "",
        readCount: it.readCount,
        likeCount: it.likeCount,
        commentCount: it.commentCount,
        forwardCount: it.forwardCount,
        favCount: it.favCount,
        fullPlayRate: it.fullPlayRate,
        avgPlayTimeSec: it.avgPlayTimeSec,
        followCount: it.followCount,
        fastFlipRate: it.fastFlipRate,
        isDisabled: !!it.disableInfo?.isDisabled,
        disableReason: String(it.disableInfo?.reason || it.disableInfo?.msg || ""),
      }));
    })()`, timeout);
  } catch {
    return [];
  }
}

async function readManagerWork(drv, platform, config, url, cache, overallDeadline, includeChannelsPostStats = false, matchPolicy = undefined) {
  const pageUrl = platform === "xhs" ? "https://creator.xiaohongshu.com/new/note-manager" : "https://channels.weixin.qq.com/platform/post/list";
  const cacheKey = cache ? platform : (platform === "channels" && !url ? "channels:no-link" : platform);
  let snapshot = cache?.get(cacheKey);
  if (!snapshot) {
    // Shared cache (batch metrics) MUST capture the complete inventory without single-item early-exit truncation;
    // single-item sync (no cache) keeps targetHint early-exit optimization.
    const targetHint = cache ? "" : (url || "");
    snapshot = drv.withTab("about:blank", async (tabId) => {
      const page = await captureManagerResponse(drv, tabId, platform, pageUrl, overallDeadline, targetHint);
      if (platform === "channels" && page.status === "ok" && includeChannelsPostStats) {
        const postStats = await fetchChannelsPostStatsInTab(drv, tabId, overallDeadline);
        return { ...page, data: { ...page.data, postStats } };
      }
      return page;
    }, { wait: 0 });
    if (cache) cache.set(cacheKey, snapshot);
  }
  const page = await snapshot;
  if (page.status !== "ok") return { status: page.status === "expired" ? "未登录" : "出错", url: "", note: page.reason };
  if (platform === "xhs") return xhsRecordResult(page.data, config, url, matchPolicy);
  const res = managerCardResult(platform, page.data.cards, config, url, page.data.complete, matchPolicy);
  return page.data.postStats ? { ...res, postStats: page.data.postStats } : res;
}

async function collectCreatorLinks(drv, publisher, project, platforms, workUrls, matchPolicy) {
  const links = {};
  for (const platform of publisher.ORDER) {
    if (!platforms.includes(platform)) continue;
    if (!["douyin", "xhs", "channels"].includes(platform)) {
      links[platform] = { status: "不支持", url: "" };
      continue;
    }
    try {
      if (platform === "xhs" || platform === "channels") {
        const { card, record, postStats, ...result } = await readManagerWork(
          drv, platform, project.platforms[platform], workUrls[platform] || "", undefined, undefined, false, matchPolicy?.[platform],
        );
        links[platform] = result;
        continue;
      }
      links[platform] = await drv.withTab("about:blank", async tabId => {
        const title = project.platforms[platform].title;
        if (typeof title !== "string" || !title.trim()) throw new Error("抖音作品标题缺失");
        const { statistics, awemeId, ...result } = await collectDouyinWorks(
          drv,
          tabId,
          title.trim(),
          workId(platform, workUrls[platform] || ""),
          undefined,
          undefined,
          matchPolicy?.douyin,
          () => fetchDouyinItemCatalog(drv, tabId, Infinity),
        );
        return result;
      }, { wait: 0 });
    } catch (error) {
      links[platform] = { status: "出错", url: "", note: error.message };
    }
  }
  return links;
}

const TITLE_SELECTORS = {
  douyin: 'input[placeholder="填写作品标题，为作品获得更多流量"]',
  xhs: 'input[placeholder="填写标题会有更多赞哦"]',
  channels: 'input[placeholder="填写短标题有机会获得更多流量"]',
};
const SUBMIT_PAGES = {
  douyin: /^https:\/\/creator\.douyin\.com\/creator-micro\/content\/post\/video(?:[/?#]|$)/,
  xhs: /^https:\/\/creator\.xiaohongshu\.com\/publish\/publish(?:[/?#]|$)/,
  channels: /^https:\/\/channels\.weixin\.qq\.com\/platform\/post\/create(?:[/?#]|$)/,
};

function hasVisibleSubmitVerification(root) {
  const marker = /安全验证|滑块|人机验证|扫码验证|请使用微信扫码/;
  if (marker.test(document.body.innerText)) return true;
  if (!root || root === document) return false;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const range = document.createRange();
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!marker.test(node.nodeValue) || getComputedStyle(node.parentElement).visibility !== "visible") continue;
    range.selectNodeContents(node);
    if ([...range.getClientRects()].some(rect => rect.width > 0 && rect.height > 0)) return true;
  }
  return false;
}

const submitExpression = (fn, ...args) =>
  `(() => { ${hasVisibleSubmitVerification.toString()} return ${expression(fn, ...args)}; })()`;

function submitDom(platform, selector, title, schedule, label, click) {
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  if (!root) return { ok: false, reason: "未找到发布表单" };
  if (hasVisibleSubmitVerification(root)) return { ok: false, reason: "发布需要人工验证，未点击发布" };
  const input = root.querySelector(selector);
  if (!input || input.value !== title) return { ok: false, reason: "标题回读不一致，未点击发布" };
  if (schedule) {
    const values = [...root.querySelectorAll("input")].filter(e => e.getClientRects().length).map(e => e.value.trim());
    const date = values.find(v => /^\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?$/.test(v));
    const time = values.find(v => /^\d{1,2}:\d{2}(?::\d{2})?$/.test(v));
    if (!date || (!/[ T]/.test(date) && !time)) return { ok: false, reason: "未读取到可核对的页面定时时间，未点击发布" };
    const displayed = date.replaceAll("/", "-").replace(" ", "T") + (/[ T]/.test(date) ? "" : "T" + time);
    // Creator backends display China standard time regardless of the host machine timezone.
    const actual = Date.parse(displayed + "+08:00");
    if (!Number.isFinite(actual) || Math.abs(actual - Date.parse(schedule)) >= 60000) return { ok: false, reason: "页面定时时间与计划不一致，未点击发布" };
  }
  if (platform === "xhs") return { ok: true };
  if (platform === "douyin") {
    const coverPassed = [...root.querySelectorAll('[class*="coverChecking"]')].some(node =>
      node.getClientRects().length > 0 && getComputedStyle(node).visibility === "visible" && node.innerText.trim() === "封面效果检测通过");
    if (!coverPassed) return { ok: false, waitingForCover: true, reason: "抖音尚未确认封面检测通过，未点击发布" };
  }
  const buttons = [...root.querySelectorAll("button")].filter(b => b.getClientRects().length > 0 && b.innerText.trim() === label);
  if (buttons.length !== 1 || buttons[0].disabled || buttons[0].getAttribute("aria-disabled") === "true" || /disabled/.test(buttons[0].className)) return { ok: false, reason: "唯一可用的「" + label + "」按钮未就绪，未点击发布" };
  const [button] = buttons;
  if (platform === "douyin") {
    button.scrollIntoView({ block: "center", inline: "center" });
    const rect = button.getBoundingClientRect();
    const hit = root.elementFromPoint((rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
    if (!hit || (hit !== button && !button.contains(hit))) return { ok: false, reason: "抖音发布按钮被页面遮挡，未点击发布" };
  }
  if (click) { button.scrollIntoView({ block: "center" }); button.click(); }
  return { ok: true };
}

function prepareSubmitEvidence(platform, token) {
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  const selectors = '[role="alert"], [role="status"], [class*="toast"], [class*="message"], [class*="notification"]';
  const nodes = [...document.querySelectorAll(selectors), ...(root && root !== document ? root.querySelectorAll(selectors) : [])].filter((node) => typeof node.innerText === "string");
  globalThis[token] = new Map(nodes.map((node) => [node, node.innerText.trim()]));
}

function readSubmitEvidence(platform, token, schedule) {
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  const selectors = '[role="alert"], [role="status"], [class*="toast"], [class*="message"], [class*="notification"]';
  const baseline = globalThis[token];
  const nodes = [...document.querySelectorAll(selectors), ...(root && root !== document ? root.querySelectorAll(selectors) : [])].filter((node) => typeof node.innerText === "string");
  const verified = hasVisibleSubmitVerification(root);
  const success = nodes.some((node) => {
    if (!node.getClientRects().length) return false;
    const text = node.innerText.trim();
    if (baseline.has(node) && baseline.get(node) === text) return false;
    return schedule ? /^(定时发布成功|定时发表成功)$/.test(text) : /^(发布成功|发表成功)$/.test(text);
  });
  return { url: location.href, verified, success };
}

async function findXhsRedBtn(drv, tabId, label) {
  await drv.cdpSend(tabId, "DOM.enable");
  const r = await drv.cdpSend(tabId, "Runtime.evaluate", { expression: "document.querySelector('xhs-publish-btn')" });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
  if (!r.result.objectId) return null;
  const desc = await drv.cdpSend(tabId, "DOM.describeNode", { objectId: r.result.objectId, depth: -1, pierce: true });
  const found = [];
  const textOf = n => n.nodeType === 3 ? n.nodeValue : [...(n.children || []), ...(n.shadowRoots || [])].map(textOf).join("");
  const walk = n => {
    if (n.nodeName === "BUTTON" && textOf(n).trim() === label) {
      const attrs = Object.fromEntries(Array.from({ length: n.attributes.length / 2 }, (_, i) => n.attributes.slice(i * 2, i * 2 + 2)));
      if (!("disabled" in attrs) && attrs["aria-disabled"] !== "true" && !/disabled/.test(attrs.class)) found.push(n.backendNodeId);
    }
    for (const child of [...(n.children || []), ...(n.shadowRoots || [])]) walk(child);
  };
  walk(desc.node);
  return found.length === 1 ? found[0] : null;
}

async function submitPlatform(drv, tabId, platform, title, scheduleIso, beforeDispatch) {
  if (typeof title !== "string" || !title.trim()) throw new Error("发布标题缺失");
  const schedule = scheduleIso === undefined ? null : scheduleIso;
  if (schedule !== null && (typeof schedule !== "string" || !Number.isFinite(Date.parse(schedule)))) throw new Error("计划定时时间无效");
  const label = platform === "channels" ? (schedule ? "定时发表" : "发表") : (schedule ? "定时发布" : "发布");
  const url = (await drv.chrome.tabs.get(tabId)).url;
  if (!SUBMIT_PAGES[platform].test(url)) throw new Error("发布页面已离开已知创作者地址");
  const inspect = () => drv.evaluate(tabId, submitExpression(submitDom, platform, TITLE_SELECTORS[platform], title, schedule, label, false));
  const coverDeadline = Date.now() + 45000;
  let check = await inspect();
  while (check.waitingForCover && !cancelled && Date.now() < coverDeadline) {
    await sleep(1000);
    check = await inspect();
  }
  if (!check.ok) return check;
  if (platform === "xhs" && await findXhsRedBtn(drv, tabId, label) === null) {
    return { ok: false, reason: "唯一可用的「" + label + "」按钮未就绪，未点击发布" };
  }
  const token = "__aliasmode_submit_" + crypto.randomUUID().replaceAll("-", "");
  await beforeDispatch();
  let dispatched = false;
  try {
  const recheck = await inspect();
  if (!recheck.ok) return recheck;
  await drv.evaluate(tabId, expression(prepareSubmitEvidence, platform, token));
  if (platform === "xhs") {
    const backendNodeId = await findXhsRedBtn(drv, tabId, label);
    if (backendNodeId === null) return { ok: false, reason: "唯一可用的「" + label + "」按钮未就绪，未点击发布" };
    const { model } = await drv.cdpSend(tabId, "DOM.getBoxModel", { backendNodeId });
    const c = model.content;
    if (model.width <= 0 || model.height <= 0) return { ok: false, reason: "发布按钮不可见，未点击发布" };
    const x = (c[0] + c[4]) / 2, y = (c[1] + c[5]) / 2;
    await drv.cdpSend(tabId, "Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none" });
    dispatched = true;
    await drv.cdpSend(tabId, "Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    await drv.cdpSend(tabId, "Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
  } else {
    dispatched = true;
    const clicked = await drv.evaluate(tabId, submitExpression(submitDom, platform, TITLE_SELECTORS[platform], title, schedule, label, true));
    if (!clicked.ok) { dispatched = false; return clicked; }
  }
  for (let i = 0; i < 10; i++) {
    const st = await drv.evaluate(tabId, submitExpression(readSubmitEvidence, platform, token, schedule));
    if (new URL(st.url).hostname !== new URL(CREATOR_PAGES[platform]).hostname || !st.url.startsWith("https://")) throw new Error("提交后页面离开创作者域名，无法确认结果");
    if (st.verified) return { ok: false, unknown: true, reason: "发布需要人工验证，请先核对平台状态" };
    if (st.success) return { ok: true, state: schedule ? "scheduled" : "published", detail: "平台已确认" + label };
    if (i < 9) await sleep(1500);
  }
  return { ok: false, unknown: true, reason: "已点击「" + label + "」，平台尚未确认结果，请人工核对，勿重复点击" };
  } catch (error) {
    if (!dispatched) throw error;
    return { ok: false, unknown: true, reason: "提交后无法确认结果，请人工核对，勿重复点击：" + error.message };
  }
}

// ---- Followers & Metrics Collectors ----

const SHADOW_TEXT = "(()=>{const R=document.querySelector('wujie-app')&&document.querySelector('wujie-app').shadowRoot;if(!R)return '';const w=document.createTreeWalker(R,NodeFilter.SHOW_TEXT);let s=[],x;while(x=w.nextNode()){const p=x.parentElement;if(p&&/STYLE|SCRIPT/.test(p.tagName))continue;const v=x.textContent.trim().replace(/\\s+/g,' ');if(v)s.push(v)}return s.join(' | ')})()";

function bjDayOffset(daysOffset = 0) {
  return new Date(Date.now() + 8 * 3600_000 + daysOffset * 86400_000).toISOString().slice(0, 10);
}

function fmtPct(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return null;
  const pct = n <= 1.0001 ? n * 100 : n;
  return `${pct.toFixed(1)}%`;
}

function fmtSec(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return null;
  return Number.isInteger(n) ? `${n}s` : `${n.toFixed(1)}s`;
}

function fmtInt(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.round(n);
}

function parseXhsFansPayload(json) {
  const d = json?.data?.thirty || json?.data?.seven;
  if (!d || d.fans_count == null) return null;
  const toMap = (arr) => Object.fromEntries((arr || []).map((i) => [i.date, i.count]));
  const gains = toMap(d.rise_fans_list);
  const losses = toMap(d.leave_fans_list);
  return {
    total: Number(d.fans_count),
    history: (d.fans_list || []).map((i) => ({
      day: dayOf(i.date),
      total: Number(i.count),
      gain: gains[i.date] != null ? Number(gains[i.date]) : null,
      loss: losses[i.date] != null ? Number(losses[i.date]) : null,
    })),
  };
}

async function collectOnePlatformFollowers(drv, platform, xHandle) {
  if (platform === "douyin") {
    return drv.withTab("about:blank", async (tabId) => {
      const url = new URL(DOUYIN_USER_URL);
      const page = await waitForCreatorPage(
        drv,
        tabId,
        "douyin",
        url.href,
        expression(inspectDouyinJson, url.pathname, null),
        "限时内未读取到抖音账号信息",
      );
      if (page.status === "expired") return { expired: true, error: page.reason || "抖音未登录" };
      if (page.status !== "ok") throw new Error(page.reason || "抖音粉丝数读取失败");
      const n = page.data?.followerCount;
      return n != null && Number.isFinite(Number(n)) ? { total: Number(n), history: [] } : null;
    }, { wait: 0 });
  }
  if (platform === "xhs") {
    return drv.withTab("about:blank", async (tabId) => {
      await drv.cdpSend(tabId, "Network.enable");
      const targetIds = new Set();
      let capturedFans = null;
      const off = drv.onTabEvent(tabId, (event) => {
        if (event.method === "Network.responseReceived") {
          const info = event.params.response;
          if (!URL.canParse(info.url)) return;
          const u = new URL(info.url);
          if (u.hostname === "creator.xiaohongshu.com" && u.pathname === "/api/galaxy/creator/data/fans/overall_new" && info.status >= 200 && info.status < 300) {
            targetIds.add(event.params.requestId);
          }
        } else if (event.method === "Network.loadingFinished" && targetIds.has(event.params.requestId)) {
          targetIds.delete(event.params.requestId);
          drv.cdpSend(tabId, "Network.getResponseBody", { requestId: event.params.requestId }, 10000).then((body) => {
            const text = body.base64Encoded ? Buffer.from(body.body, "base64").toString("utf8") : body.body;
            const parsed = parseXhsFansPayload(JSON.parse(text));
            if (parsed) capturedFans = parsed;
          }).catch(() => {});
        }
      });
      try {
        const page = await waitForCreatorPage(
          drv,
          tabId,
          "xhs",
          "https://creator.xiaohongshu.com/statistics/fans-data",
          creatorDomProbe("xhs"),
          "限时内未打开小红书粉丝数据页",
        );
        if (page.status === "expired") return { expired: true, error: page.reason || "小红书未登录" };
        if (page.status !== "ok") throw new Error(page.reason || "小红书粉丝页加载失败");
        for (let i = 0; i < 16 && !capturedFans; i++) await sleep(500);
        if (capturedFans) return capturedFans;
        // Fallback: same-origin credentialed fetch once confirmed on creator.xiaohongshu.com
        const raw = await drv.evaluate(tabId, `(async () => {
          if (location.hostname !== "creator.xiaohongshu.com") return null;
          const r = await fetch("/api/galaxy/creator/data/fans/overall_new", { credentials: "include" });
          if (!r.ok) return null;
          return r.json();
        })()`, 10000).catch(() => null);
        return parseXhsFansPayload(raw);
      } finally {
        off();
      }
    }, { wait: 0 });
  }
  if (platform === "channels") {
    return drv.withTab("about:blank", async (tabId) => {
      await drv.cdpSend(tabId, "Network.enable");
      const reqKind = new Map();
      let apiTotal = null;
      let bestTrend = null;
      const off = drv.onTabEvent(tabId, (event) => {
        if (event.method === "Network.responseReceived") {
          const info = event.params.response;
          if (!URL.canParse(info.url) || info.status < 200 || info.status >= 300) return;
          const u = new URL(info.url);
          if (u.hostname !== "channels.weixin.qq.com") return;
          if (u.pathname.endsWith("/auth/auth_data")) reqKind.set(event.params.requestId, "auth");
          else if (u.pathname.endsWith("/statistic/get-finder-total-statics")) reqKind.set(event.params.requestId, "total");
          else if (u.pathname.endsWith("/statistic/fans_trend")) reqKind.set(event.params.requestId, "trend");
        } else if (event.method === "Network.loadingFinished" && reqKind.has(event.params.requestId)) {
          const kind = reqKind.get(event.params.requestId);
          reqKind.delete(event.params.requestId);
          drv.cdpSend(tabId, "Network.getResponseBody", { requestId: event.params.requestId }, 10000).then((body) => {
            const text = body.base64Encoded ? Buffer.from(body.body, "base64").toString("utf8") : body.body;
            const j = JSON.parse(text);
            if (j?.errCode !== 0 || !j.data) return;
            if (kind === "auth" && j.data.finderUser?.fansCount != null) {
              apiTotal = Number(j.data.finderUser.fansCount);
            } else if (kind === "total" && j.data.fansNum != null) {
              apiTotal = Number(j.data.fansNum);
            } else if (kind === "trend" && Array.isArray(j.data.total)) {
              if (!bestTrend || j.data.total.length >= bestTrend.total.length) bestTrend = j.data;
            }
          }).catch(() => {});
        }
      });
      try {
        await drv.cdpSend(tabId, "Page.navigate", { url: "https://channels.weixin.qq.com/platform/statistic/follower" }, 15000);
        const start = Date.now();
        let text = "";
        while (Date.now() - start < 25000) {
          const info = await drv.evaluate(tabId, `(() => {
            const out = [];
            const walk = (root) => {
              if (!root) return;
              if (root.innerText) out.push(root.innerText);
              for (const el of root.querySelectorAll ? root.querySelectorAll("*") : []) {
                if (el.shadowRoot) walk(el.shadowRoot);
              }
            };
            walk(document.body);
            return { url: location.href, text: out.join("\\n") };
          })()`, 5000).catch(() => null);
          if (info?.url) {
            const issue = creatorPageIssue("channels", info.url, "channels.weixin.qq.com");
            if (issue?.status === "expired") return { expired: true, error: issue.reason || "视频号未登录" };
            if (issue?.status === "error" && Date.now() - start > 6000) throw new Error(issue.reason);
          }
          if (info?.text) {
            if (/扫码登录|请使用微信扫码|微信扫码登录|登录微信视频号/.test(info.text)) {
              return { expired: true, error: "视频号登录已过期，请扫码登录" };
            }
          }
          text = await drv.evaluate(tabId, SHADOW_TEXT, 5000).catch(() => "");
          const elapsed = Date.now() - start;
          if (/关注者总数 \| \d/.test(text) && /\d{4}\/\d+\/\d+ \|/.test(text)) break;
          if (apiTotal != null && bestTrend && elapsed >= 3000) break;
          if (apiTotal != null && elapsed >= 9000) break;
          await sleep(1000);
        }
        const domTotal = parseNum(((text || "").match(/关注者总数 \| ([\d,.万]+)/) || [])[1]);
        const total = apiTotal != null && Number.isFinite(apiTotal) ? apiTotal : domTotal;
        if (total == null) return null;
        let history = [...String(text || "").matchAll(/(\d{4})\/(\d{1,2})\/(\d{1,2}) \| (-?[\d,]+) \| ([\d,]+) \| ([\d,]+) \| ([\d,]+)/g)].map((m) => ({
          day: m[1] + "-" + m[2].padStart(2, "0") + "-" + m[3].padStart(2, "0"),
          total: parseNum(m[7]),
          gain: parseNum(m[5]),
          loss: parseNum(m[6]),
        }));
        if (!history.length && bestTrend && Array.isArray(bestTrend.total) && bestTrend.total.length > 0) {
          const len = bestTrend.total.length;
          history = bestTrend.total.map((tVal, idx) => ({
            day: bjDayOffset(-(len - idx)),
            total: Number(tVal),
            gain: bestTrend.add?.[idx] != null ? Number(bestTrend.add[idx]) : null,
            loss: bestTrend.reduce?.[idx] != null ? Number(bestTrend.reduce[idx]) : null,
          }));
        }
        return { total, history };
      } finally {
        off();
      }
    }, { wait: 0 });
  }
  if (platform === "youtube") {
    const text = await drv.withTab("https://studio.youtube.com/", async (t) => {
      for (let i = 0; i < 8; i++) {
        await sleep(2500);
        const s = await drv.evaluate(t, "document.body.innerText");
        if (/当前订阅人数|Current subscribers/.test(s)) return s;
      }
      return "";
    }, { wait: 9000 });
    const total = parseNum(((text || "").match(/(?:当前订阅人数|Current subscribers)\s*\n?\s*([\d,.]+\s*[万KM]?)/) || [])[1]);
    return total != null ? { total, history: [] } : null;
  }
  if (platform === "x" && xHandle) {
    const s = await drv.withTab("https://x.com/" + xHandle, async (t) => {
      for (let i = 0; i < 6; i++) {
        await sleep(2000);
        const v = await drv.evaluate(t, (() => document.querySelector('a[href$="/verified_followers"],a[href$="/followers"]')?.innerText || '').toString() + "()");
        if (v) return v;
      }
      return "";
    }, { wait: 9000 });
    const total = parseNum(String(s || "").replace(/\n/g, " "));
    return total != null ? { total, history: [] } : null;
  }
  return null;
}

async function fetchDouyinItemCatalog(drv, tabId, overallDeadline) {
  try {
    const timeout = Math.max(3000, Math.min(15000, overallDeadline - Date.now()));
    const res = await drv.evaluate(tabId, `(async () => {
      if (location.hostname !== "creator.douyin.com" || typeof fetch !== "function") {
        return { ok: false, complete: false, items: [] };
      }
      const out = [];
      let cursor = 0;
      const seenCursors = new Set();
      let ok = false;
      let complete = false;
      for (let page = 0; page < 10; page++) {
        const u = "/web/api/creator/item/list?count=50&fields=metrics,review,visibility" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
        const r = await fetch(u, { credentials: "include" });
        if (!r.ok) { ok = false; complete = false; break; }
        const raw = await r.text();
        if (!raw.trim().startsWith("{")) { ok = false; complete = false; break; }
        // Preserve 64-bit snowflake integer IDs before JSON.parse rounds them
        const safe = raw.replace(/"id"\\s*:\\s*(\\d{15,})/g, '"id":"$1"');
        const json = JSON.parse(safe);
        if (!Array.isArray(json?.items)) { ok = false; complete = false; break; }
        ok = true;
        for (const it of json.items) {
          out.push({
            id: String(it.id || ""),
            title: String(it.title || it.item_title || ""),
            metrics: it.metrics || null,
            review: it.review || null,
            visibility: it.visibility ?? null,
            status: it.status ?? null,
          });
        }
        if (json.has_more === false || json.has_more === 0) { complete = true; break; }
        if (!json.has_more || !json.cursor) { complete = false; break; }
        const cursorKey = String(json.cursor);
        if (seenCursors.has(cursorKey)) break;
        seenCursors.add(cursorKey);
        cursor = json.cursor;
      }
      return { ok, complete, items: out };
    })()`, timeout);
    const map = new Map();
    for (const item of res?.items || []) {
      if (item.id) map.set(item.id, item);
    }
    return { map, ok: res?.ok === true, complete: res?.ok === true && res?.complete === true };
  } catch {
    return { map: new Map(), ok: false, complete: false };
  }
}

async function fetchXhsAnalyzeData(drv, overallDeadline) {
  const capDeadline = Math.min(Date.now() + 18000, overallDeadline);
  if (capDeadline - Date.now() < 3000) return { permission: "unknown", tipMsg: "", byId: {} };
  try {
    return await drv.withTab("about:blank", async (tabId) => {
      await drv.cdpSend(tabId, "Network.enable");
      const reqKind = new Map();
      let permission = "unknown";
      let tipMsg = "";
      let listSeen = false;
      const byId = {};
      const off = drv.onTabEvent(tabId, (event) => {
        if (event.method === "Network.responseReceived") {
          const info = event.params.response;
          if (!URL.canParse(info.url) || info.status < 200 || info.status >= 300) return;
          const u = new URL(info.url);
          if (u.hostname !== "creator.xiaohongshu.com") return;
          if (u.pathname === "/api/galaxy/creator/datacenter/permission/query") reqKind.set(event.params.requestId, "perm");
          else if (u.pathname === "/api/galaxy/creator/datacenter/note/analyze/list") reqKind.set(event.params.requestId, "list");
        } else if (event.method === "Network.loadingFinished" && reqKind.has(event.params.requestId)) {
          const kind = reqKind.get(event.params.requestId);
          reqKind.delete(event.params.requestId);
          drv.cdpSend(tabId, "Network.getResponseBody", { requestId: event.params.requestId }, 8000).then((body) => {
            const text = body.base64Encoded ? Buffer.from(body.body, "base64").toString("utf8") : body.body;
            const j = JSON.parse(text);
            if (kind === "perm" && j?.data) {
              tipMsg = String(j.data.tip_msg || "");
              permission = (j.data.display_more_data === 1 || j.data.status === 2) ? "ok" : "unopened";
            } else if (kind === "list" && Array.isArray(j?.data?.note_infos)) {
              listSeen = true;
              for (const n of j.data.note_infos) {
                if (n?.id) byId[String(n.id)] = n;
              }
            }
          }).catch(() => {});
        }
      });
      try {
        const page = await waitForCreatorPage(
          drv,
          tabId,
          "xhs",
          "https://creator.xiaohongshu.com/statistics/data-analysis",
          creatorDomProbe("xhs"),
          "限时内未打开小红书数据看板",
          capDeadline,
        );
        if (page.status !== "ok") return { permission: "unknown", tipMsg: "", byId: {} };
        while (Date.now() < capDeadline) {
          if (permission === "unopened") break;
          if (permission === "ok" && listSeen) break;
          await sleep(400);
        }
        if (permission === "unknown") {
          const bodyText = await drv.evaluate(tabId, "(document.body?.innerText || '').slice(0, 600)", 3000).catch(() => "");
          if (/暂未开通数据权限/.test(bodyText)) permission = "unopened";
        }
        return { permission, tipMsg, byId };
      } finally {
        off();
      }
    }, { wait: 0 });
  } catch {
    return { permission: "unknown", tipMsg: "", byId: {} };
  }
}

async function collectOneEpisodeMetric(drv, platform, { url, p, matchPolicy }, cache) {
  const count = (value) => {
    if (typeof value === "number") return Number.isFinite(value) && value >= 0 ? value : null;
    if (typeof value !== "string" || !/^\d[\d,.]*(?:\s*[万亿kKmMwW])?$/.test(value.trim())) return null;
    const parsed = parseNum(value);
    return Number.isFinite(parsed) ? parsed : null;
  };
  if (platform === "douyin") {
    const getDouyinItemCatalog = async (tabId, deadline) => {
      if (cache) {
        if (!cache.douyinItemCatalog) {
          cache.douyinItemCatalog = await fetchDouyinItemCatalog(drv, tabId, deadline);
        }
        return cache.douyinItemCatalog;
      }
      return fetchDouyinItemCatalog(drv, tabId, deadline);
    };
    const result = cache
      ? await collectDouyinWorks(drv, cache.douyinTab, p.title, workId(platform, url), cache.douyinPages, cache.deadline, matchPolicy, () => getDouyinItemCatalog(cache.douyinTab, cache.deadline))
      : await drv.withTab("about:blank", (tabId) => collectDouyinWorks(drv, tabId, p.title, workId(platform, url), undefined, Infinity, matchPolicy, () => getDouyinItemCatalog(tabId, Infinity)), { wait: 0 });
    const st = result.statistics;
    const views = st ? count(st.play_count) : null;
    if (!st || views === null) {
      if (result.auditStatus && ["deleted", "private", "rejected", "limited"].includes(result.auditStatus)) {
        return {
          metric: null,
          statusResolved: true,
          auditStatus: result.auditStatus,
          auditReason: result.auditReason || result.note || "",
          statusNote: result.note || result.auditReason || "",
        };
      }
      if (!st) throw new Error(result.note || "抖音作品未返回统计数据");
      throw new Error("抖音作品未返回有效播放量");
    }

    const catalog = cache ? await getDouyinItemCatalog(cache.douyinTab, cache.deadline) : null;
    const itemMap = catalog?.map || null;
    const detailItem = result.awemeId && itemMap ? itemMap.get(result.awemeId) : null;
    const dm = detailItem?.metrics;
    const extra = {};
    if (dm) {
      const b2 = fmtPct(dm.bounce_rate_2s); if (b2) extra["2s跳出率"] = b2;
      const c5 = fmtPct(dm.completion_rate_5s); if (c5) extra["5s完播率"] = c5;
      const cr = fmtPct(dm.completion_rate); if (cr) extra["完播率"] = cr;
      const avg = fmtSec(dm.avg_view_second); if (avg) extra["平均播放时长"] = avg;
      const hp = fmtInt(dm.homepage_visit_count); if (hp !== null) extra["主页访问量"] = hp;
      const sub = fmtInt(dm.subscribe_count); if (sub !== null) extra["吸粉量"] = sub;
      const cov = fmtInt(dm.cover_show); if (cov !== null && cov > 0) extra["封面曝光"] = cov;
    }
    let auditStatus = result.auditStatus || "";
    let auditReason = result.auditReason || "";
    if (!auditStatus && detailItem?.review?.status === 5) {
      auditStatus = "limited";
      auditReason = detailItem.review.details?.[0]?.text || "作品流量减少，需优化";
    }
    if (auditStatus === "limited") extra["审核状态"] = "流量减少/需优化";
    else if (auditStatus === "rejected") extra["审核状态"] = "审核未通过";
    else if (auditStatus === "deleted") extra["审核状态"] = "已删除";
    else if (auditStatus === "private") extra["审核状态"] = "未公开";
    else if (auditStatus === "ok") extra["审核状态"] = "正常";
    if (auditReason) extra["审核原因"] = auditReason;

    return {
      metric: {
        views,
        likes: count(st.digg_count),
        comments: count(st.comment_count),
        favorites: count(st.collect_count),
        shares: count(st.share_count),
        ...(Object.keys(extra).length ? { extra } : {}),
      },
      auditStatus,
      auditReason,
    };
  }
  if (platform === "xhs" || platform === "channels") {
    const result = await readManagerWork(drv, platform, p, url, cache?.managers, cache?.deadline, platform === "channels", matchPolicy);
    if (platform === "xhs") {
      if (!result.record) throw new Error(result.note || "作品未找到或匹配不唯一");
      const record = result.record;
      const values = [record.view_count, record.comments_count, record.likes, record.collected_count, record.shared_count];
      if (values.some((value) => typeof value !== "number" || count(value) === null)) throw new Error("小红书作品未返回完整有效的指标");

      let analyze = cache?.xhsAnalyze;
      if (cache && !analyze) {
        analyze = await fetchXhsAnalyzeData(drv, cache.deadline);
        cache.xhsAnalyze = analyze;
      }
      const extra = {};
      const info = analyze?.byId?.[String(record.id)];
      if (info) {
        const imp = fmtInt(info.imp_count); if (imp !== null) extra["曝光量"] = imp;
        const ctr = fmtPct(info.coverClickRate); if (ctr) extra["封面点击率"] = ctr;
        const avg = fmtSec(info.view_time_avg); if (avg) extra["人均观看时长"] = avg;
        const fans = fmtInt(info.increase_fans_count); if (fans !== null) extra["单篇涨粉"] = fans;
      }
      if (analyze?.permission === "unopened") {
        extra["数据权限"] = "暂未开通";
      }
      const auditStatus = result.auditStatus || "";
      const auditReason = result.auditReason || "";
      if (auditStatus === "rejected") extra["审核状态"] = "未通过";
      else if (auditStatus === "limited") extra["审核状态"] = "限制推荐";
      else if (auditStatus === "ok") extra["审核状态"] = "正常";
      if (auditReason) extra["审核原因"] = auditReason;

      return {
        metric: {
          views: values[0],
          comments: values[1],
          likes: values[2],
          favorites: values[3],
          shares: values[4],
          ...(Object.keys(extra).length ? { extra } : {}),
        },
        auditStatus,
        auditReason,
        ...(analyze?.permission && analyze.permission !== "unknown" ? { xhsDataPermission: analyze.permission } : {}),
      };
    }
    if (!result.card) throw new Error(result.note || "作品未找到或匹配不唯一");
    const values = {};
    for (const item of result.card.stats) {
      const key = /eyes/.test(item.html) ? "views" : /outlined-like/.test(item.html) ? "likes" : /comment/.test(item.html) ? "comments" : /icon-share/.test(item.html) ? "shares" : /thumb/.test(item.html) ? "recommend" : "";
      if (key) values[key] = count(item.text);
    }
    let postStat = null;
    if (Array.isArray(result.postStats)) {
      if (result.card.id) {
        postStat = result.postStats.find((s) => s.objectId && String(s.objectId) === String(result.card.id)) || null;
      } else {
        const cardMedia = result.card.url ? channelsMediaIdentity(result.card.url) : null;
        const hits = result.postStats.filter((s) => {
          if (cardMedia && s.mediaUrl) {
            const sm = channelsMediaIdentity(s.mediaUrl);
            if (sm && sm.host === cardMedia.host && sm.key === cardMedia.key) return true;
          }
          return Boolean(!s.objectId && result.card.title && s.description && s.description === result.card.title);
        });
        if (hits.length === 1) postStat = hits[0];
      }
    }
    const views = postStat && count(postStat.readCount) !== null ? count(postStat.readCount) : values.views;
    if (views == null) throw new Error("视频号作品未返回有效播放量");
    const extra = {
      推荐: postStat && count(postStat.favCount) !== null ? count(postStat.favCount) : (values.recommend ?? null),
    };
    let auditStatus = result.auditStatus || "";
    let auditReason = result.auditReason || "";
    if (postStat) {
      const fpr = fmtPct(postStat.fullPlayRate); if (fpr) extra["完播率"] = fpr;
      const avg = fmtSec(postStat.avgPlayTimeSec); if (avg) extra["平均播放时长"] = avg;
      const fol = fmtInt(postStat.followCount); if (fol !== null) extra["单篇关注增量"] = fol;
      const flip = fmtPct(postStat.fastFlipRate); if (flip) extra["快速划走率"] = flip;
      if (postStat.isDisabled) {
        auditStatus = "rejected";
        auditReason = postStat.disableReason || "视频号作品已被限制/禁用";
        extra["审核状态"] = "已禁用/违规";
        extra["审核原因"] = auditReason;
      } else if (!auditStatus) {
        auditStatus = "ok";
      }
    }
    return {
      metric: {
        views,
        likes: postStat && count(postStat.likeCount) !== null ? count(postStat.likeCount) : (values.likes ?? null),
        comments: postStat && count(postStat.commentCount) !== null ? count(postStat.commentCount) : (values.comments ?? null),
        shares: postStat && count(postStat.forwardCount) !== null ? count(postStat.forwardCount) : (values.shares ?? null),
        extra,
      },
      auditStatus,
      auditReason,
    };
  }
  return null;
}

const mapPluginStatus = (s, failure) =>
  s === "待你发布" || s === "已填写" ? "filled"
    : s === "异常" || s === "上传超时" ? "failed"
    : s === "未登录" ? (/^[^（]+没有登录（(?:跳到了登录页|页面显示扫码登录)）/.test(failure) ? "not_logged_in" : "failed")
    : s === "已停止" ? "stopped"
    : s === "跳过" ? "skipped"
    : "running";

function inspectReleaseSurface(platform, titleSelector) {
  const root = platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document;
  const coverSelector = platform === "channels" ? ".vertical-cover-wrap .edit-btn" : ".cover .default";
  const visible = (node) => !!node && node.getClientRects().length > 0;
  return {
    documentState: document.readyState,
    formRoot: !!root,
    titleField: visible(root?.querySelector(titleSelector)),
    coverEntry: visible(root?.querySelector(coverSelector)),
    imageInputs: root ? [...root.querySelectorAll('input[type=file]')].filter(node => node.accept.includes("image")).length : 0,
    confirmVisible: !!root && [...root.querySelectorAll('button,a,[class*=btn]')].some(node =>
      visible(node) && !node.disabled && node.innerText?.trim() === "确认"),
  };
}

async function readReleaseFailureSurface(drv, platform, tabId, creatorUrl) {
  try {
    const tab = await drv.chrome.tabs.get(tabId, 3000);
    const href = new URL(tab.url);
    if (href.origin !== new URL(creatorUrl).origin) return `上传页现场未在创作者域名 (${href.protocol})`;
    const surface = await drv.evaluate(tabId, expression(inspectReleaseSurface, platform, TITLE_SELECTORS[platform]), 3000);
    return `上传页现场 ${href.pathname} ${JSON.stringify(surface)}`;
  } catch (error) {
    return `上传页现场读取失败：${error.message}`;
  }
}

async function captureArchiveShot(drv, archiveDir, epDir, platform, tabId) {
  const shotDir = archiveDir || (epDir ? path.join(epDir, "发布档案") : "");
  if (!shotDir) return;
  const r = await drv.cdpSend(tabId, "Page.captureScreenshot", { format: "jpeg", quality: 70 });
  fs.mkdirSync(shotDir, { recursive: true });
  fs.writeFileSync(path.join(shotDir, platform + ".jpg"), Buffer.from(r.data, "base64"));
}

function isBlankTabUrl(url) {
  return !url || url === "about:blank" || url.startsWith("chrome://newtab") || url.startsWith("edge://newtab");
}

function isActiveSubmitUrl(platform, url) {
  if (!url || !SUBMIT_PAGES[platform]?.test(url)) return false;
  if (platform === "xhs" && /[?&]published=true(?:&|$)/i.test(url)) return false;
  return true;
}

function platformOfCreatorUrl(url) {
  if (!url || !URL.canParse(url)) return "";
  const host = new URL(url).hostname;
  if (host === "creator.douyin.com") return "douyin";
  if (host === "creator.xiaohongshu.com") return "xhs";
  if (host === "channels.weixin.qq.com") return "channels";
  return "";
}

function isStaleAutomatedTabUrl(url, preserveSet, closeFinishedLists) {
  if (!url) return false;
  if (/^https:\/\/creator\.xiaohongshu\.com\/publish\/publish\b.*[?&]published=true(?:&|$)/i.test(url)) return true;
  if (/^https:\/\/creator\.douyin\.com\/creator-micro\/content\/manage\b.*[?&]enter_from=publish(?:&|$)/i.test(url)) return true;
  if (closeFinishedLists && /^https:\/\/channels\.weixin\.qq\.com\/platform\/post\/list(?:[/?#]|$)/i.test(url)) return true;
  const plat = platformOfCreatorUrl(url);
  if (plat && !preserveSet.has(plat) && /\/(?:login\.html|login|signin|passport)(?:[/?#]|$)/i.test(url)) {
    return true;
  }
  return false;
}

function normalizeTabDedupKey(url) {
  if (!url || !URL.canParse(url)) return url || "";
  const u = new URL(url);
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

async function safeCloseTab(drv, tabId) {
  try {
    const targetId = drv.getTargetId(tabId);
    if (!targetId) return false;
    const { targetInfos } = await drv.rawCommand("Target.getTargets", {}, 5000);
    const pages = (targetInfos || []).filter((t) => t.type === "page");
    if (!pages.some((t) => t.targetId === targetId)) return false;
    if (pages.length <= 1) {
      await drv.rawCommand("Target.createTarget", { url: "about:blank", background: true }, 5000).catch(() => {});
    }
    await drv.chrome.tabs.remove(tabId).catch(() => {});
    return true;
  } catch {
    return false;
  }
}

function isMaitianManagedTabUrl(url) {
  return isBlankTabUrl(url) || platformOfCreatorUrl(url) !== "";
}

async function cleanupTabs(drv, options = {}) {
  const preserveSet = new Set(Array.isArray(options.preservePlatforms) ? options.preservePlatforms : []);
  const closeFinishedLists = options.closeFinishedLists !== false;
  const keepUrls = new Set((Array.isArray(options.keepUrls) ? options.keepUrls : []).map(normalizeTabDedupKey));
  const ownedTargetIds = new Set(Array.isArray(options.ownedTargetIds) ? options.ownedTargetIds : []);
  const { targetInfos } = await drv.rawCommand("Target.getTargets", {}, 5000);
  const pages = (targetInfos || []).filter((t) => t.type === "page");
  const activeEditPlatforms = new Set();
  for (const page of pages) {
    for (const plat of Object.keys(SUBMIT_PAGES)) {
      if (isActiveSubmitUrl(plat, page.url || "")) activeEditPlatforms.add(plat);
    }
  }
  if (!pages.length) return { totalBefore: 0, closed: 0, remaining: 0, activeEditPlatforms: [...activeEditPlatforms], userTabCount: 0, hasUserTabs: false };

  const protectedPages = [];
  const keptPages = [];
  const blankPages = [];
  const toClose = [];
  const seenCreatorKeys = new Set();

  for (const page of pages) {
    const url = page.url || "";
    const plat = platformOfCreatorUrl(url);
    const dedupKey = normalizeTabDedupKey(url);
    // Explicitly owned finished/abandoned worker tabs may be closed even on submit URLs
    if (ownedTargetIds.has(page.targetId)) {
      toClose.push(page);
      continue;
    }
    // Never close any active editing/submission page (manual or awaiting_user)
    if (plat && isActiveSubmitUrl(plat, url)) {
      protectedPages.push(page);
      continue;
    }
    const isProtected = (plat && preserveSet.has(plat) && /\/(?:login\.html|login|signin|passport)(?:[/?#]|$)/i.test(url))
      || (dedupKey && keepUrls.has(dedupKey));
    if (isProtected) {
      const key = keepUrls.has(dedupKey) ? dedupKey : url;
      if (seenCreatorKeys.has(key)) toClose.push(page);
      else {
        seenCreatorKeys.add(key);
        if (plat && dedupKey) seenCreatorKeys.add(dedupKey);
        protectedPages.push(page);
      }
      continue;
    }
    if (isBlankTabUrl(url)) {
      blankPages.push(page);
      continue;
    }
    if (isStaleAutomatedTabUrl(url, preserveSet, closeFinishedLists)) {
      toClose.push(page);
      continue;
    }
    // Only deduplicate redundant non-edit creator-backend tabs; never close user-opened tabs
    if (plat && dedupKey) {
      if (seenCreatorKeys.has(dedupKey)) {
        toClose.push(page);
        continue;
      }
      seenCreatorKeys.add(dedupKey);
    }
    keptPages.push(page);
  }

  const keep = [...protectedPages, ...keptPages];
  if (keep.length > 0) {
    toClose.push(...blankPages);
  } else if (blankPages.length > 0) {
    keep.push(blankPages[0]);
    toClose.push(...blankPages.slice(1));
  }

  const userTabCount = keep.filter((p) => !isMaitianManagedTabUrl(p.url || "")).length;
  const hasUserTabs = userTabCount > 0;

  if (toClose.length === 0) {
    return { totalBefore: pages.length, closed: 0, remaining: pages.length, activeEditPlatforms: [...activeEditPlatforms], userTabCount, hasUserTabs };
  }

  if (keep.length === 0) {
    await drv.rawCommand("Target.createTarget", { url: "about:blank", background: true }, 5000);
  }
  let closed = 0;
  for (const page of toClose) {
    try {
      await drv.rawCommand("Target.closeTarget", { targetId: page.targetId }, 5000);
      closed++;
    } catch {}
  }
  return {
    totalBefore: pages.length,
    closed,
    remaining: Math.max(1, keep.length),
    activeEditPlatforms: [...activeEditPlatforms],
    userTabCount,
    hasUserTabs,
  };
}

async function postFillSubmit(drv, cdpMod, archiveDir, epDir, project, platform, tabId, manualPlatforms, beforeDispatch) {
  const p = project.platforms?.[platform] || {};
  await captureArchiveShot(drv, archiveDir, epDir, platform, tabId);

  if (platform === "douyin") {
    const gotTopics = await drv.evaluate(tabId, "[...new Set([...document.querySelectorAll('[data-mention]')].map(e=>e.innerText.trim()).filter(Boolean))]");
    if (Array.isArray(p.topics) && gotTopics.length !== p.topics.length && manualPlatforms.includes("douyin")) {
      return { state: "awaiting_user", detail: "话题识别 " + gotTopics.length + "/" + p.topics.length + " 个，请核对后点发布" };
    }
  }
  if (manualPlatforms.includes(platform)) {
    return { state: "awaiting_user", detail: project.schedule ? "已填好定时，请核对后点「定时发布」" : "已填好表单，请核对后点发布" };
  }
  const r = platform === "douyin" || platform === "xhs" ? await submitPlatform(drv, tabId, platform, p.title, project.schedule, beforeDispatch)
    : platform === "channels" ? await submitPlatform(drv, tabId, platform, p.shortTitle, project.schedule, beforeDispatch)
    : { ok: false, reason: "该平台暂需在已填好的标签页人工点一次发布" };

  if (r.ok) {
    await safeCloseTab(drv, tabId);
    return { state: r.state, detail: r.detail || "", url: r.url || "" };
  }
  return { state: r.unknown ? "submission_unknown" : "awaiting_user", detail: r.reason || "自动提交未确认，请人工看一眼" };
}

let activeDriver;
let cancelled = false;
let nextAck = 0;
const pendingAcks = new Map();
self.onmessage = async (event) => {
  if (event.data.type === "progress-ack") {
    const pending = pendingAcks.get(event.data.id);
    if (pending) { pendingAcks.delete(event.data.id); clearTimeout(pending.timer); pending.resolve(); }
    return;
  }
  if (event.data.type === "abort") {
    cancelled = true;
    for (const pending of pendingAcks.values()) {
      clearTimeout(pending.timer);
      pending.reject(new Error("发布前状态确认已中止"));
    }
    pendingAcks.clear();
    try {
      if (activeDriver) await activeDriver.close();
      self.postMessage({ type: "aborted" });
    } catch (error) {
      self.postMessage({ type: "done", ok: false, error: error.message });
    }
    return;
  }
  const { op, wsUrl, pluginDir, payload } = event.data;
  const drv = activeDriver = createCdpChrome(wsUrl);
  globalThis.chrome = drv.chrome;

  const emit = (progress) => self.postMessage({ type: "progress", progress });
  const beforeDispatch = (platform, tabId) => new Promise((resolve, reject) => {
    const ackId = ++nextAck;
    const timer = setTimeout(() => {
      pendingAcks.delete(ackId);
      reject(new Error("发布前状态持久化确认超时"));
    }, 10000);
    pendingAcks.set(ackId, { resolve, reject, timer });
    self.postMessage({ type: "progress", ackId, progress: { kind: "task", platform, tabId, state: "submission_unknown", detail: "正在提交，平台结果未确认，请勿重复操作" } });
  });
  let completion;

  try {
    if (op === "cleanup-tabs") {
      const summary = await cleanupTabs(drv, {
        preservePlatforms: payload.preservePlatforms || [],
        closeFinishedLists: payload.closeFinishedLists !== false,
        ownedTargetIds: payload.ownedTargetIds || [],
      });
      completion = { type: "done", ok: true, result: summary };
      return;
    }

    if (op === "open-login") {
      const urls = payload.urls || [];
      const { targetInfos } = await drv.rawCommand("Target.getTargets", {}, 5000).catch(() => ({ targetInfos: [] }));
      const existingPages = (targetInfos || []).filter((t) => t.type === "page");
      const usedTargets = new Set();
      let opened = 0;
      let reused = 0;
      for (const u of urls) {
        const key = normalizeTabDedupKey(u);
        const match = existingPages.find((p) => !usedTargets.has(p.targetId) && normalizeTabDedupKey(p.url || "") === key);
        if (match) {
          usedTargets.add(match.targetId);
          await drv.rawCommand("Target.activateTarget", { targetId: match.targetId }, 3000).catch(() => {});
          reused++;
          continue;
        }
        const blank = existingPages.find((p) => !usedTargets.has(p.targetId) && isBlankTabUrl(p.url || ""));
        if (blank) {
          usedTargets.add(blank.targetId);
          try {
            const tabId = drv.adoptTargetId(blank.targetId);
            await drv.rawCommand("Target.activateTarget", { targetId: blank.targetId }, 3000).catch(() => {});
            await drv.cdpSend(tabId, "Page.navigate", { url: u }, 8000);
            reused++;
            continue;
          } catch {}
        }
        await drv.chrome.tabs.create({ url: u, active: true });
        opened++;
      }
      if (payload.autoCleanupTabs !== false && !cancelled) {
        await cleanupTabs(drv, {
          preservePlatforms: payload.preservePlatforms || [],
          keepUrls: urls,
        }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: { opened, reused } };
      return;
    }

    if (op === "keepalive" || op === "doctor") {
      const entries = op === "keepalive" ? Object.entries(payload.urlsByPlatform) : payload.platforms.map(id => [id, CREATOR_PAGES[id]]);
      const out = {};
      for (const [platform, url] of entries) out[platform] = await checkHealth(drv, platform, url);
      if (payload.autoCleanupTabs === true && !cancelled) {
        await cleanupTabs(drv, { preservePlatforms: payload.preservePlatforms || [] }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: out };
      return;
    }

    if (op === "followers") {
      const platforms = payload.platforms || [];
      const out = {};
      for (const p of platforms) {
        try {
          const data = await collectOnePlatformFollowers(drv, p, payload.xHandle || "");
          if (data?.expired) {
            out[p] = { ok: false, expired: true, error: data.error || "未登录" };
          } else {
            out[p] = data ? { ok: true, ...data } : { ok: false, error: "未读取到粉丝数（可能未登录或后台改版）" };
          }
        } catch (err) {
          out[p] = { ok: false, error: err?.message || String(err) };
        }
      }
      if (payload.autoCleanupTabs === true && !cancelled) {
        await cleanupTabs(drv, { preservePlatforms: payload.preservePlatforms || [] }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: out };
      return;
    }

    if (op === "metrics") {
      const items = payload.items || []; // [{ episodeId, platform, url, p }]
      const out = [];
      const cache = {
        managers: new Map(),
        douyinPages: new Map(),
        douyinItemCatalog: null,
        xhsAnalyze: null,
        douyinTab: null,
        deadline: Date.now() + 120000,
      };
      if (items.some((item) => item.platform === "douyin")) cache.douyinTab = (await drv.chrome.tabs.create({ url: "about:blank", active: false })).id;
      try {
        for (const item of items) {
          if (Date.now() >= cache.deadline) {
            out.push({ episodeId: item.episodeId, platform: item.platform, ok: false, error: "采数时间达到上限，本期未采集" });
            continue;
          }
          try {
            const res = await collectOneEpisodeMetric(drv, item.platform, { url: item.url, p: item.p, matchPolicy: item.matchPolicy }, cache);
            const hasMetric = !!res?.metric;
            out.push({
              episodeId: item.episodeId,
              platform: item.platform,
              ok: hasMetric,
              ...(hasMetric ? { metric: res.metric } : {}),
              ...(!hasMetric && res?.statusNote ? { error: res.statusNote } : {}),
              ...(res?.statusResolved ? { statusResolved: true } : {}),
              ...(res?.auditStatus !== undefined ? { auditStatus: res.auditStatus } : {}),
              ...(res?.auditReason !== undefined ? { auditReason: res.auditReason } : {}),
              ...(res?.xhsDataPermission ? { xhsDataPermission: res.xhsDataPermission } : {}),
            });
          } catch (err) {
            out.push({ episodeId: item.episodeId, platform: item.platform, ok: false, error: err?.message || String(err) });
          }
        }
      } finally {
        if (cache.douyinTab !== null) await drv.chrome.tabs.remove(cache.douyinTab).catch(() => {});
      }
      if (payload.autoCleanupTabs === true && !cancelled) {
        await cleanupTabs(drv, { preservePlatforms: payload.preservePlatforms || [] }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: out };
      return;
    }

    if (op === "sync") {
      const { pub } = await loadExternalPlugin(pluginDir);
      if (!payload.workUrls || typeof payload.workUrls !== "object" || Array.isArray(payload.workUrls)) throw new Error("回查缺少已登记作品链接映射");
      const links = await collectCreatorLinks(drv, pub, payload.project, payload.platforms, payload.workUrls, payload.matchPolicy);
      if (payload.autoCleanupTabs === true && !cancelled) {
        await cleanupTabs(drv, { preservePlatforms: payload.preservePlatforms || [] }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: links };
      return;
    }

    if (op === "submit") {
      const { cdp } = pluginDir && fs.existsSync(path.join(pluginDir, "lib", "cdp.js"))
        ? await loadExternalPlugin(pluginDir)
        : { cdp: null };
      const { platform, epDir, archiveDir, project, expectedTargetId } = payload;
      const spec = SUBMIT_PAGES[platform];
      if (!spec) throw new Error("补提交当前支持：抖音 / 小红书 / 视频号");
      const re = spec;
      let tabs = await drv.adoptTargets(re);
      if (typeof expectedTargetId === "string" && expectedTargetId) {
        tabs = tabs.filter((t) => drv.getTargetId(t) === expectedTargetId);
        if (tabs.length === 0) {
          throw new Error("原填表标签页已关闭或变更，请重新填表后再补提交");
        }
      }
      const readyTabs = [];
      for (const t of tabs) {
        if (await drv.evaluate(t, expression((platform, selector) => !!(platform === "channels" ? document.querySelector("wujie-app")?.shadowRoot : document)?.querySelector(selector), platform, TITLE_SELECTORS[platform]))) readyTabs.push(t);
      }
      if (readyTabs.length !== 1) {
        throw new Error("环境浏览器中已填好的 " + platform + " 发布页有 " + readyTabs.length + " 个（必须恰好为 1 个才允许补提交）");
      }
      const outcome = await postFillSubmit(drv, cdp, archiveDir, epDir, project, platform, readyTabs[0], [], () => beforeDispatch(platform, readyTabs[0]));
      completion = { type: "done", ok: true, result: outcome };
      return;
    }

    if (op === "run") {
      const { pub, cdp } = await loadExternalPlugin(pluginDir);
      const { epDir, archiveDir, project, batches, manualPlatforms = [] } = payload;
      const seenBatchPlatforms = new Set();
      for (const rawBatch of batches || []) {
        for (const id of rawBatch || []) {
          if (seenBatchPlatforms.has(id)) {
            throw new Error("发布批次包含重复平台，拒绝重复提交：" + id);
          }
          seenBatchPlatforms.add(id);
        }
      }
      const parentRoot = path.dirname(epDir).replaceAll("\\", "/");
      const leafName = path.basename(epDir);
      const finalStates = {};

      for (const rawBatch of batches) {
        const batch = rawBatch.filter((id) => pub.ADAPTERS[id] && project.platforms?.[id] && !project.platforms[id].skip);
        if (!batch.length) continue;
        const lastByPlatform = {};
        await pub.run(
          { dir: leafName, data: project },
          {
            rootPath: parentRoot,
            platforms: batch,
            onChange: (st) => {
              const errTail = (st.logs || []).filter((l) => l.kind === "err").slice(-1)[0];
              const state = mapPluginStatus(st.status, errTail?.msg);
              const detail = state === "running"
                ? String(st.status || "").replace(/ *\d+%/, "")
                : state === "filled"
                  ? ""
                  : (errTail ? errTail.msg : st.status);
              const targetId = st.tabId ? drv.getTargetId(st.tabId) : undefined;
              lastByPlatform[st.id] = { state, detail, tabId: st.tabId, targetId };
              emit({ kind: "task", platform: st.id, state, detail, tabId: st.tabId, ...(targetId ? { targetId } : {}) });
            },
            shouldStop: () => cancelled,
          },
        );

        for (const id of batch) {
          const item = lastByPlatform[id];
          if (!item) continue;
          if (item.state === "filled" && item.tabId) {
            const sub = await postFillSubmit(drv, cdp, archiveDir, epDir, project, id, item.tabId, manualPlatforms, () => beforeDispatch(id, item.tabId));
            finalStates[id] = { ...sub, ...(item.targetId ? { targetId: item.targetId } : {}) };
            emit({ kind: "task", platform: id, state: sub.state, detail: sub.detail, url: sub.url, ...(item.targetId ? { targetId: item.targetId } : {}) });
          } else {
            finalStates[id] = item;
            if (item.state === "failed" && item.tabId && Object.hasOwn(TITLE_SELECTORS, id)
                && /上传页 60 秒没打开|封面编辑器没有打开|个人主页卡片 3:4编辑框没有打开/.test(item.detail)) {
              const message = await readReleaseFailureSurface(drv, id, item.tabId, pub.ADAPTERS[id].url);
              emit({ kind: "log", platform: id, message });
            }
            if ((item.state === "failed" || item.state === "skipped") && item.tabId) {
              await safeCloseTab(drv, item.tabId);
            }
          }
        }
      }
      if (payload.autoCleanupTabs === true && !cancelled) {
        const keepAttention = new Set(Array.isArray(payload.preservePlatforms) ? payload.preservePlatforms : []);
        for (const [id, st] of Object.entries(finalStates)) {
          if (st?.state === "awaiting_user" || st?.state === "filled" || st?.state === "submission_unknown" || st?.state === "not_logged_in") {
            keepAttention.add(id);
          }
        }
        await cleanupTabs(drv, { preservePlatforms: [...keepAttention] }).catch(() => {});
      }
      completion = { type: "done", ok: true, result: finalStates };
      return;
    }

    throw new Error("未知 Worker 操作：" + op);
  } catch (err) {
    completion = { type: "done", ok: false, error: err?.message || String(err) };
  } finally {
    try {
      await drv.close();
    } catch (error) {
      const reason = completion && !completion.ok ? completion.error + "；" + error.message : error.message;
      completion = { type: "done", ok: false, error: reason };
    }
    if (!cancelled) self.postMessage(completion);
  }
};
