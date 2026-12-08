/**
 * Feishu alert transport for Maitian Ops Center.
 *
 * Supports two delivery modes via the account's `feishuWebhook` target string:
 *   1. `feishu-env:default` (optional `?receive_id_type=open_id&receive_id=ou_...`)
 *      Reads the local `~/.tri-model/feishu.env` credentials (Feishu Open Platform
 *      self-built app `FEISHU_APP_ID` / `FEISHU_APP_SECRET` / `FEISHU_RECEIVE_ID`
 *      or `FEISHU_WEBHOOK_URL` + optional `FEISHU_WEBHOOK_SECRET`) without ever
 *      duplicating secrets into `ops.sqlite`.
 *   2. Direct custom bot Webhook URL (`https://open.feishu.cn/open-apis/bot/v2/hook/...`).
 */

import { createHash, createHmac } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const FEISHU_ENV_DEFAULT_TARGET = "feishu-env:default";
export const DEFAULT_FEISHU_API_BASE = "https://open.feishu.cn/open-apis";
const VALID_RECEIVE_ID_TYPES = new Set(["chat_id", "open_id", "user_id", "union_id", "email"]);
const ALLOWED_FEISHU_HOSTS = new Set(["open.feishu.cn", "open.larksuite.com"]);
const FEISHU_WEBHOOK_PATH_RE = /^\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9._-]+$/;

export interface FeishuSendOptions {
  signal: AbortSignal;
  apiBase?: string;
  envPath?: string;
  now?: () => number;
  /** Test-only escape hatch for loopback HTTP mock servers (`127.0.0.1` / `localhost`). Never enabled in production. */
  allowLoopbackHttp?: boolean;
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "::1" || lower === "[::1]";
}

export function validateFeishuEndpointUrl(
  raw: string,
  kind: "webhook" | "api_base" = "webhook",
  allowLoopbackHttp = false,
): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("飞书告警地址格式无效，须为官方飞书 HTTPS Webhook 或 feishu-env:default");
  }
  if (parsed.username || parsed.password) {
    throw new Error("飞书告警地址不允许在 URL 中携带明文账号密码");
  }
  if (allowLoopbackHttp && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return parsed.toString();
  }
  if (parsed.protocol !== "https:") {
    throw new Error("飞书告警地址仅允许使用 HTTPS 协议，禁止明文 HTTP 传输凭据与消息");
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_FEISHU_HOSTS.has(host) || (parsed.port !== "" && parsed.port !== "443")) {
    throw new Error(`飞书告警地址仅允许官方端点（open.feishu.cn / open.larksuite.com），拒绝发送到 ${host}`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error("飞书服务端点不允许附带额外查询参数或片段");
  }
  if (kind === "webhook") {
    if (!FEISHU_WEBHOOK_PATH_RE.test(parsed.pathname)) {
      throw new Error("飞书 Webhook 路径必须符合 /open-apis/bot/v2/hook/<hook_id>");
    }
  } else if (parsed.pathname !== "/open-apis" && parsed.pathname !== "/open-apis/") {
    throw new Error("飞书开放平台 API 根路径必须为 /open-apis");
  }
  return parsed.toString();
}

interface CachedToken {
  token: string;
  expiresAtMs: number;
}

const tokenCache = new Map<string, CachedToken>();

export function defaultFeishuEnvPath(): string {
  return join(homedir(), ".tri-model", "feishu.env");
}

export function parseFeishuEnvFile(filePath: string): Record<string, string> {
  if (!existsSync(filePath)) return {};
  const out: Record<string, string> = {};
  const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function feishuWebhookSign(timestampSec: string, secret: string): string {
  return createHmac("sha256", `${timestampSec}\n${secret}`).update("").digest("base64");
}

export function buildMaitianFeishuCard(message: string): Record<string, unknown> {
  const lines = message.trim().split(/\r?\n/);
  const title = (lines[0] || "AliasMode 麦田运营提醒").slice(0, 120);
  const body = lines.slice(1).join("\n").trim() || title;
  const template = /测试成功|✅/.test(message)
    ? "green"
    : /未通过|下架|限流|流量减少|掉线|过期|熔断|异常/.test(message)
      ? "red"
      : /人工关注|待确认|偏差|提醒/.test(message)
        ? "orange"
        : "blue";
  return {
    config: { wide_screen_mode: true },
    header: {
      title: { tag: "plain_text", content: title },
      template,
    },
    elements: [
      { tag: "markdown", content: body },
      { tag: "hr" },
      {
        tag: "note",
        elements: [{ tag: "plain_text", content: "AliasMode 麦田多账号运营中心 · 实时告警" }],
      },
    ],
  };
}

async function postFeishuJson(
  url: string,
  body: Record<string, unknown>,
  signal: AbortSignal,
  headers?: Record<string, string>,
): Promise<Record<string, any>> {
  const response = await fetch(url, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/json; charset=utf-8", ...(headers ?? {}) },
    body: JSON.stringify(body),
    signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const result = (await response.json()) as Record<string, any>;
  const code = result.code ?? result.StatusCode;
  if (code !== 0) throw new Error(result.msg ?? result.StatusMessage ?? `飞书响应状态 ${code}`);
  return result;
}

async function getTenantAccessToken(
  apiBase: string,
  appId: string,
  appSecret: string,
  signal: AbortSignal,
  now: () => number,
): Promise<string> {
  const secretHash = createHash("sha256").update(appSecret).digest("hex");
  const key = `${apiBase}|${appId}|${secretHash}`;
  const cached = tokenCache.get(key);
  if (cached && cached.expiresAtMs > now() + 60_000) return cached.token;
  const resp = await postFeishuJson(
    `${apiBase.replace(/\/+$/, "")}/auth/v3/tenant_access_token/internal`,
    { app_id: appId, app_secret: appSecret },
    signal,
  );
  const token = String(resp.tenant_access_token || "");
  if (!token) throw new Error("飞书开放平台未返回 tenant_access_token");
  const rawExpire = Number(resp.expire);
  const expireSec = Math.max(120, Number.isFinite(rawExpire) && rawExpire > 0 ? rawExpire : 7200);
  tokenCache.set(key, { token, expiresAtMs: now() + expireSec * 1000 });
  return token;
}

export function clearFeishuTokenCache(): void {
  tokenCache.clear();
}

export async function sendMaitianFeishuNotification(
  target: string,
  message: string,
  opts: FeishuSendOptions,
): Promise<void> {
  const trimmed = target.trim();
  if (!trimmed) throw new Error("飞书通知目标为空");
  const now = opts.now ?? Date.now;
  const allowLoopbackHttp = opts.allowLoopbackHttp === true;

  if (trimmed === FEISHU_ENV_DEFAULT_TARGET || trimmed.startsWith(`${FEISHU_ENV_DEFAULT_TARGET}?`)) {
    const envFile = opts.envPath ?? defaultFeishuEnvPath();
    const vars = parseFeishuEnvFile(envFile);
    const hasQuery = trimmed.includes("?");
    const query = hasQuery ? new URLSearchParams(trimmed.slice(trimmed.indexOf("?") + 1)) : null;

    const appId = (vars.FEISHU_APP_ID || "").trim();
    const appSecret = (vars.FEISHU_APP_SECRET || "").trim();
    const envWebhook = (vars.FEISHU_WEBHOOK_URL || "").trim();
    const envWebhookSecret = (vars.FEISHU_WEBHOOK_SECRET || "").trim();

    let receiveIdType: string;
    let receiveId: string;

    if (hasQuery && query) {
      const allowedKeys = new Set(["receive_id_type", "receive_id"]);
      for (const key of query.keys()) {
        if (!allowedKeys.has(key)) {
          throw new Error(`不支持的飞书收件人查询参数：${key}（仅支持 receive_id_type 与 receive_id）`);
        }
      }
      if (query.getAll("receive_id_type").length !== 1 || query.getAll("receive_id").length !== 1) {
        throw new Error("带查询参数的 feishu-env:default 必须同时且唯一提供 receive_id_type 与 receive_id");
      }
      receiveIdType = (query.get("receive_id_type") ?? "").trim();
      receiveId = (query.get("receive_id") ?? "").trim();
      if (!VALID_RECEIVE_ID_TYPES.has(receiveIdType)) {
        throw new Error(`不支持的飞书接收目标类型：${receiveIdType || "(空)"}`);
      }
      if (!receiveId) {
        throw new Error("显式指定了飞书收件人参数，但 receive_id 为空");
      }
      if (!appId || !appSecret) {
        throw new Error(`显式指定了飞书收件人（${receiveIdType}=${receiveId}），必须在 ${envFile} 中配置 FEISHU_APP_ID 与 FEISHU_APP_SECRET（严禁回退至默认 Webhook 误发）`);
      }
    } else {
      const rawType = (vars.FEISHU_RECEIVE_ID_TYPE || "").trim();
      const rawId = (vars.FEISHU_RECEIVE_ID || "").trim();
      const hasAnyAppField = Boolean(appId || appSecret || rawId || rawType);
      if (hasAnyAppField) {
        const missing: string[] = [];
        if (!appId) missing.push("FEISHU_APP_ID");
        if (!appSecret) missing.push("FEISHU_APP_SECRET");
        if (!rawId) missing.push("FEISHU_RECEIVE_ID");
        if (missing.length > 0) {
          throw new Error(`检测到 ${envFile} 已配置部分飞书自建应用字段，缺少：${missing.join("、")}（严禁静默回退至旧 Webhook 群）`);
        }
      }
      receiveIdType = rawType || "chat_id";
      receiveId = rawId;
    }

    if (appId && appSecret && receiveId) {
      if (!VALID_RECEIVE_ID_TYPES.has(receiveIdType)) {
        throw new Error(`不支持的飞书接收目标类型：${receiveIdType}`);
      }
      const apiBase = validateFeishuEndpointUrl(opts.apiBase ?? DEFAULT_FEISHU_API_BASE, "api_base", allowLoopbackHttp).replace(/\/+$/, "");
      const token = await getTenantAccessToken(apiBase, appId, appSecret, opts.signal, now);
      const card = buildMaitianFeishuCard(message);
      await postFeishuJson(
        `${apiBase}/im/v1/messages?receive_id_type=${encodeURIComponent(receiveIdType)}`,
        {
          receive_id: receiveId,
          msg_type: "interactive",
          content: JSON.stringify(card),
        },
        opts.signal,
        { Authorization: `Bearer ${token}` },
      );
      return;
    }

    if (envWebhook && !envWebhook.includes("your-webhook-id")) {
      const safeWebhook = validateFeishuEndpointUrl(envWebhook, "webhook", allowLoopbackHttp);
      const card = buildMaitianFeishuCard(message);
      const payload: Record<string, unknown> = { msg_type: "interactive", card };
      if (envWebhookSecret) {
        const ts = String(Math.floor(now() / 1000));
        payload.timestamp = ts;
        payload.sign = feishuWebhookSign(ts, envWebhookSecret);
      }
      await postFeishuJson(safeWebhook, payload, opts.signal);
      return;
    }

    throw new Error(`未在 ${envFile} 中找到有效的飞书自建应用凭证（FEISHU_APP_ID/FEISHU_APP_SECRET/FEISHU_RECEIVE_ID）或 Webhook 配置`);
  }

  const safeDirectWebhook = validateFeishuEndpointUrl(trimmed, "webhook", allowLoopbackHttp);
  await postFeishuJson(safeDirectWebhook, { msg_type: "text", content: { text: message } }, opts.signal);
}
