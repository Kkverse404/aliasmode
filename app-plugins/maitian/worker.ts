/**
 * Isolated Short-Lived Web Worker Executor for Maitian Ops.
 *
 * Why a dedicated Blob Worker per job:
 *   1. `maitian-plugin` (`lib/publish.js` + `lib/cdp.js`) mutates & reads `globalThis.chrome`.
 *      Running each account job in its own Web Worker gives every account its own isolated
 *      global realm and CDP WebSocket (`wsUrl`), eliminating any cross-account contamination
 *      even when multiple accounts execute concurrently.
 *   2. Works identically in `bun cli.ts`, `bun test`, and compiled `aliasmode-sidecar.exe`
 *      (`bun build --compile`) while dynamically loading external hot-updatable `maitian-plugin`
 *      files from disk without modifying a single byte of `maitian-plugin`.
 */

import { existsSync, openSync, readdirSync, readFileSync, readSync, closeSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { inflateSync } from "node:zlib";

export interface MaitianWorkerRequest {
  op: "doctor" | "keepalive" | "open-login" | "cleanup-tabs" | "run" | "submit" | "sync" | "followers" | "metrics";
  wsUrl: string;
  pluginDir?: string | null;
  payload: Record<string, any>;
}

export interface MaitianWorkerProgress {
  kind: "log" | "task";
  platform?: string;
  state?: string;
  detail?: string;
  url?: string;
  tabId?: number;
  targetId?: string;
  message?: string;
}

export interface RunningWorkerHandle<T = any> {
  promise: Promise<T>;
  abort: () => void;
}

const RE_XHS_EXTERNAL = /(拼多多|淘宝|天猫|京东|闲鱼|咸鱼|微信|加V|微信号|私信我|评论区领|主页领|公众号)/i;
const RE_OVERSEAS_MODEL = /\b(OpenAI|ChatGPT|Claude|Anthropic|Gemini|GPT-?\d)\b/i;
const RE_DY_BAN_TOPIC = /^(AI副业|普通人副业|普通人搞钱|副业搞钱|兼职副业|副业思路|海外搞钱|搞钱思路)$/i;
const RE_DY_BAIT_TRIGGER = /(不懂代码|不写代码|不露脸|0代码|零代码|0员工|0雇员|0融资|零融资|0风投|零风投|0成本|零成本|15分钟|12小时|躺赚)/;
const RE_DY_INCOME = /(月入|年入|年化|狂赚|赚到|净赚|破\d+万|赚\d+万|百万|千万)/;
const RE_ABS_CLAIM = /(最稳|绝对稳|史上最强|全网第一|全国第一|世界第一|顶级风投|顶级机构|最牛)/;
const RE_TRAFFIC_DIVERT = /(加V|微信号|私信领|评论区领|主页领|进群领)/i;

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}

/** Sample luminance across an 8-bit non-interlaced PNG to detect solid-black render failures. */
function detectBlackPng(buf: Buffer): { isBlack: boolean; meanLuma: number } | null {
  if (buf.length < 33 || buf.toString("hex", 0, 8) !== "89504e470d0a1a0a") return null;
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  const bitDepth = buf[24]!;
  const colorType = buf[25]!;
  const interlace = buf[28]!;
  if (bitDepth !== 8 || interlace !== 0 || width <= 0 || height <= 0 || width * height > 16_000_000) return null;
  const channels = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 6 ? 4 : 0;
  if (channels === 0) return null;

  const idats: Buffer[] = [];
  let offset = 8;
  while (offset + 12 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.toString("latin1", offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    if (dataEnd > buf.length) break;
    if (type === "IDAT") idats.push(buf.subarray(dataStart, dataEnd));
    else if (type === "IEND") break;
    offset = dataEnd + 4;
  }
  if (!idats.length) return null;
  const maxOutputLength = width * height * channels + height + 1024;
  const raw = inflateSync(Buffer.concat(idats), { maxOutputLength });
  const rowBytes = width * channels;
  const stride = rowBytes + 1;
  if (raw.length < stride * height) return null;

  let prev = new Uint8Array(rowBytes);
  let cur = new Uint8Array(rowBytes);
  const rowStep = Math.max(1, Math.floor(height / 48));
  const colStep = Math.max(1, Math.floor(width / 48));
  let sumLuma = 0;
  let brightCount = 0;
  let sampleCount = 0;

  for (let y = 0; y < height; y++) {
    const rowStart = y * stride;
    const filter = raw[rowStart]!;
    for (let i = 0; i < rowBytes; i++) {
      const x = raw[rowStart + 1 + i]!;
      const a = i >= channels ? cur[i - channels]! : 0;
      const b = prev[i]!;
      const c = i >= channels ? prev[i - channels]! : 0;
      let val = x;
      if (filter === 1) val = (x + a) & 0xff;
      else if (filter === 2) val = (x + b) & 0xff;
      else if (filter === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (x + paethPredictor(a, b, c)) & 0xff;
      cur[i] = val;
    }
    if (y % rowStep === 0) {
      for (let x = 0; x < width; x += colStep) {
        const px = x * channels;
        const luma = channels >= 3
          ? 0.299 * cur[px]! + 0.587 * cur[px + 1]! + 0.114 * cur[px + 2]!
          : cur[px]!;
        sumLuma += luma;
        if (luma >= 18) brightCount++;
        sampleCount++;
      }
    }
    const tmp = prev;
    prev = cur;
    cur = tmp;
  }
  if (sampleCount === 0) return null;
  const meanLuma = sumLuma / sampleCount;
  const brightRatio = brightCount / sampleCount;
  return { isBlack: meanLuma < 5 && brightRatio < 0.01, meanLuma };
}

function checkCoverFile(filePath: string, expectedW: number, expectedH: number, label: string, errors: string[]): void {
  try {
    const stat = statSync(filePath);
    if (stat.size < 25000) {
      errors.push(`封面 ${label} 文件过小（${stat.size}B），疑似黑屏或渲染异常`);
      return;
    }
    const buf = readFileSync(filePath);
    if (buf.length >= 24 && buf.toString("hex", 0, 8) === "89504e470d0a1a0a") {
      const w = buf.readUInt32BE(16);
      const h = buf.readUInt32BE(20);
      if (w !== expectedW || h !== expectedH) {
        errors.push(`封面 ${label} 尺寸为 ${w}×${h}，应为 ${expectedW}×${expectedH}`);
      }
      const luma = detectBlackPng(buf);
      if (luma?.isBlack) {
        errors.push(`封面 ${label} 疑似全黑屏（平均亮度 ${luma.meanLuma.toFixed(1)}），禁止上传`);
      }
    }
  } catch (error) {
    errors.push(`封面 ${label} 无法读取：${error instanceof Error ? error.message : String(error)}`);
  }
}

export function isBeijingNightWindow(ms: number): boolean {
  const bj = new Date(ms + 8 * 3_600_000);
  const hh = bj.getUTCHours();
  const mm = bj.getUTCMinutes();
  return hh < 7 || (hh === 7 && mm < 30);
}

/** V3 platform compliance checks (aligned with `maitian-tech/src/validate.mjs`). */
export function runV3ComplianceChecks(dir: string, project: Record<string, any>, errors: string[]): void {
  if (project.covers?.["4x3"]) checkCoverFile(join(dir, String(project.covers["4x3"])), 1440, 1080, "4:3", errors);
  if (project.covers?.["3x4"]) checkCoverFile(join(dir, String(project.covers["3x4"])), 1080, 1440, "3:4", errors);

  if (project.schedule) {
    const schedMs = Date.parse(String(project.schedule));
    if (Number.isFinite(schedMs) && isBeijingNightWindow(schedMs)) {
      errors.push(`定时时间 ${project.schedule} 处于凌晨 00:00–07:29 高风控时段（易触发平台托管风控），请改为白天 08:30–22:30`);
    }
  }

  const ps = (project.platforms || {}) as Record<string, any>;
  const xhs = ps.xhs;
  if (xhs && !xhs.skip) {
    const txt = [xhs.title || "", xhs.body || xhs.desc || "", ...(Array.isArray(xhs.topics) ? xhs.topics : [])].join("\n");
    const extHits = [...new Set(txt.match(new RegExp(RE_XHS_EXTERNAL.source, "gi")) ?? [])];
    if (extHits.length) errors.push(`小红书文案含站外平台/引流高危词「${extHits.join("、")}」（极易 1 分钟秒限流）`);
    const mMod = txt.match(RE_OVERSEAS_MODEL);
    if (mMod) errors.push(`小红书文案含海外模型直呼名「${mMod[0]}」，请改用「AI/顶尖大模型」`);
    const mAbs = txt.match(RE_ABS_CLAIM);
    if (mAbs) errors.push(`小红书文案含绝对化用语「${mAbs[0]}」`);
  }

  const dy = ps.douyin;
  if (dy && !dy.skip) {
    const title = String(dy.title || "");
    const topics = Array.isArray(dy.topics) ? dy.topics : [];
    const txt = [title, dy.body || dy.desc || "", ...topics].join("\n");
    const badTopics = topics.filter((t: unknown) => RE_DY_BAN_TOPIC.test(String(t || "").trim()));
    if (badTopics.length) errors.push(`抖音话题含高危限流标签「#${badTopics.join(" #")}」（实测极易触发流量减少 0 播）`);
    const mTrig = title.match(RE_DY_BAIT_TRIGGER);
    const mInc = title.match(RE_DY_INCOME);
    if (mTrig && mInc) {
      errors.push(`抖音标题同时命中「${mTrig[0]}」+「${mInc[0]}」（实测极易触发抖音「流量减少/需优化」），请改为商业产品/体验叙事`);
    }
    const mMod = txt.match(RE_OVERSEAS_MODEL);
    if (mMod) errors.push(`抖音文案含海外模型直呼名「${mMod[0]}」，请改用「AI/顶尖大模型」`);
    const mDiv = txt.match(RE_TRAFFIC_DIVERT);
    if (mDiv) errors.push(`抖音文案含引流敏感词「${mDiv[0]}」`);
    const mAbs = txt.match(RE_ABS_CLAIM);
    if (mAbs) errors.push(`抖音文案含绝对化用语「${mAbs[0]}」`);
  }

  const ch = ps.channels;
  if (ch && !ch.skip) {
    const topics = Array.isArray(ch.topics) ? ch.topics : [];
    const txt = [ch.title || "", ch.shortTitle || "", ch.body || ch.desc || "", ...topics].join("\n");
    const mMod = txt.match(RE_OVERSEAS_MODEL);
    if (mMod) errors.push(`视频号文案含海外模型直呼名「${mMod[0]}」，请改用「AI/顶尖大模型」`);
    const mDiv = txt.match(RE_TRAFFIC_DIVERT);
    if (mDiv) errors.push(`视频号文案含引流敏感词「${mDiv[0]}」`);
    const mAbs = txt.match(RE_ABS_CLAIM);
    if (mAbs) errors.push(`视频号文案含绝对化用语「${mAbs[0]}」`);
  }
}

/** Validate a `publish.json` directory (fields, file existence, MP4 faststart, and V3 compliance). */
export async function validateMaitianProjectDir(
  dir: string,
  pluginDir: string | null,
): Promise<{ ok: boolean; errors: string[]; warnings: string[]; text: string; project?: Record<string, any> }> {
  const pjPath = join(dir, "publish.json");
  if (!existsSync(pjPath)) {
    return { ok: false, errors: [`目录中未找到 publish.json：${dir}`], warnings: [], text: `❌ 目录中未找到 publish.json：${dir}` };
  }
  let project: Record<string, any>;
  try {
    project = JSON.parse(readFileSync(pjPath, "utf8"));
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    return { ok: false, errors: [`publish.json 解析失败：${msg}`], warnings: [], text: `❌ publish.json 解析失败：${msg}` };
  }

  const files = new Set<string>();
  const walk = (cur: string) => {
    for (const name of readdirSync(cur)) {
      const full = join(cur, name);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else files.add(relative(dir, full).split(sep).join("/"));
    }
  };
  walk(dir);

  const errors: string[] = [];
  const warnings: string[] = [];
  const lines: string[] = [`工程：${project.name || "(未命名)"}（${project.id || "无ID"}）`];

  if (pluginDir && existsSync(join(pluginDir, "lib", "bundle.js"))) {
    const bundleMod = await import(pathToFileURL(join(pluginDir, "lib", "bundle.js")).href);
    const v = bundleMod.validate(project, files);
    errors.push(...(v.errors || []));
    warnings.push(...(v.warnings || []));
    for (const [id, p] of Object.entries<any>(project.platforms || {})) {
      const spec = bundleMod.PLATFORMS?.[id];
      if (!spec || p?.skip) continue;
      const lens = Object.keys(spec.fields || {}).map((k) => `${k} ${bundleMod.len(p[k])}/${spec.fields[k][1]}`).join("，");
      lines.push(`  ${spec.name}：${lens}；封面 ${(p.covers || []).join("+") || "无"}`);
    }
  } else {
    if (!project.id || !project.name) errors.push("publish.json 缺少 id 或 name");
    if (project.video && !files.has(project.video)) errors.push(`缺少视频文件：${project.video}`);
  }

  // MP4 faststart (`moov` before `mdat`) check
  if (project.video && files.has(project.video)) {
    try {
      const fd = openSync(join(dir, project.video), "r");
      const buf = Buffer.alloc(65536);
      const bytesRead = readSync(fd, buf, 0, buf.length, 0);
      closeSync(fd);
      let off = 0;
      let firstAtom: string | null = null;
      while (off + 8 <= bytesRead) {
        const size = buf.readUInt32BE(off);
        const atom = buf.toString("latin1", off + 4, off + 8);
        if (atom === "moov" || atom === "mdat") {
          firstAtom = atom;
          break;
        }
        if (size < 8) break;
        off += size;
      }
      if (firstAtom === "mdat") {
        errors.push(`成片 ${project.video} 不是 faststart（moov 在文件尾），请用 ffmpeg -c copy -movflags +faststart 重新封装`);
      }
    } catch (error) {
      warnings.push(`成片头部读取失败：${error instanceof Error ? error.message : String(error)}`);
    }
  }

  runV3ComplianceChecks(dir, project, errors);

  for (const w of warnings) lines.push(`⚠️ ${w}`);
  for (const e of errors) lines.push(`❌ ${e}`);
  lines.push(errors.length ? `校验未通过：${errors.length} 个问题` : "✅ 校验通过");
  return { ok: errors.length === 0, errors, warnings, text: lines.join("\n"), project };
}

// Bundled as text so compiled sidecars do not depend on a source file at runtime.
import ISOLATED_WORKER_SOURCE from "./worker-source.js" with { type: "text" };

let cachedWorkerBlobUrl: string | null = null;

function getWorkerBlobUrl(): string {
  if (!cachedWorkerBlobUrl) {
    cachedWorkerBlobUrl = URL.createObjectURL(
      new Blob([ISOLATED_WORKER_SOURCE], { type: "application/javascript" }),
    );
  }
  return cachedWorkerBlobUrl;
}

/** Run one isolated account operation in a dedicated short-lived Web Worker. */
export function runMaitianIsolatedWorker<T = any>(
  request: MaitianWorkerRequest,
  onProgress?: (event: MaitianWorkerProgress) => void,
): RunningWorkerHandle<T> {
  const worker = new Worker(getWorkerBlobUrl());
  let settled = false;
  let cancellation: { reason: unknown; deadline: ReturnType<typeof setTimeout> } | undefined;
  const { promise, resolve, reject } = Promise.withResolvers<T>();
  const readTimeout = ["doctor", "keepalive", "sync", "followers", "metrics"].includes(request.op)
    ? setTimeout(() => cancel(new Error(`麦田 ${request.op} 采集超过 180 秒`)), 180_000)
    : undefined;

  function finish(outcome: () => void): void {
    if (settled) return;
    settled = true;
    if (readTimeout) clearTimeout(readTimeout);
    if (cancellation) clearTimeout(cancellation.deadline);
    worker.terminate();
    outcome();
  }

  function cancel(reason: unknown): void {
    if (settled || cancellation) return;
    cancellation = {
      reason,
      deadline: setTimeout(() => finish(() => reject(reason)), 1500),
    };
    worker.postMessage({ type: "abort" });
  }

  worker.onmessage = (ev: MessageEvent<any>) => {
    if (settled) return;
    const msg = ev.data;
    if (msg.type === "progress") {
      if (cancellation) return;
      try {
        if (msg.ackId !== undefined && !onProgress) throw new Error("发布前状态必须先持久化");
        onProgress?.(msg.progress);
        if (msg.ackId !== undefined) worker.postMessage({ type: "progress-ack", id: msg.ackId });
      } catch (error) {
        cancel(error);
      }
      return;
    }
    if (msg.type === "aborted" || msg.type === "done") {
      const aborted = cancellation;
      finish(() => {
        if (aborted) reject(aborted.reason);
        else if (msg.type === "done" && msg.ok) resolve(msg.result as T);
        else if (msg.type === "done") reject(new Error(msg.error));
        else reject(new Error("Worker 意外中止"));
      });
    } else {
      cancel(new Error("Worker 返回了未知消息类型"));
    }
  };
  worker.onerror = (ev) => {
    finish(() => {
      if (cancellation) reject(cancellation.reason);
      else reject(new Error(ev.message));
    });
  };
  worker.postMessage(request);
  return {
    promise,
    abort: () => cancel(new Error("Maitian Worker 已中止")),
  };
}
