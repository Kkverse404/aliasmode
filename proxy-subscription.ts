/**
 * Subscription fetcher and multi-format proxy node importer.
 *
 * Parses:
 *   1. Plain newline-delimited proxy URIs (vless, vmess, trojan, ss, hy2, tuic, wg, socks5, http, host:port[:u:p])
 *   2. Base64-encoded URI lists (standard V2Ray / airport subscriptions)
 *   3. Clash / Mihomo YAML (`proxies:` section, both block and inline `{ ... }` forms)
 *   4. sing-box JSON (`outbounds` / `endpoints`)
 */

import net, { isIP } from "node:net";
import tls from "node:tls";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { lookup as dnsLookup } from "node:dns/promises";
import { normalizeProxySpec, parseProxySpec } from "./proxy.ts";
import { resolvePublicIpsViaDoh } from "./mihomo-runtime.ts";
import {
  decodeBase64Flexible,
  isForbiddenRemoteServerHost,
  isLoopbackServerHost,
  isMihomoProxyType,
  isPrivateOrReservedHost,
  isTunFakeIp,
  normalizeMihomoScheme,
  sanitizeMihomoProxyEntry,
} from "./mihomo-uri.ts";
import type { ProxySpec } from "./types.ts";

export interface SubscriptionUserInfo {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}

export interface ParsedPoolNode {
  name: string;
  proxy: ProxySpec;
}

export interface ParsedSubscriptionResult {
  format: "uri" | "base64" | "clash-yaml" | "singbox-json";
  nodes: ParsedPoolNode[];
  skipped: number;
}

const MAX_SUBSCRIPTION_BYTES = 10 * 1024 * 1024;
const MAX_SUBSCRIPTION_NODES = 5_000;
const MAX_SUBSCRIPTION_REDIRECTS = 5;
const MAX_YAML_ALIASES = 100;
const MAX_FLOW_MAP_DEPTH = 12;
const DEFAULT_TIMEOUT_MS = 20_000;
const FORBIDDEN_YAML_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function stripForbiddenYamlKeysDeep(value: unknown, depth = 0): any {
  if (depth > MAX_FLOW_MAP_DEPTH) {
    throw new Error("YAML flow structure exceeds maximum nesting depth");
  }
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripForbiddenYamlKeysDeep(item, depth + 1));
  }
  const clean: Record<string, any> = Object.create(null);
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_YAML_KEYS.has(k)) continue;
    clean[k] = stripForbiddenYamlKeysDeep(v, depth + 1);
  }
  return clean;
}

/** Scrub subscription URLs, proxy share URIs, and local filesystem paths (including paths with spaces) from error messages. */
export function sanitizeSubscriptionError(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error ?? "Subscription fetch failed");
  return raw
    .replace(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/(?:\/(?:Users|home|var|tmp|private|opt|etc|Applications|Library|Volumes|mnt|media|run|root)\/[^\r\n"'<>]*)/g, "[path]")
    .replace(/(?:\/[A-Za-z0-9._-]+){2,}/g, "[path]")
    .replace(/[A-Za-z]:\\[^\r\n"'<>]*/g, "[path]")
    .slice(0, 240);
}

/** Parse airport `subscription-userinfo: upload=...; download=...; total=...; expire=...` header. */
export function parseSubscriptionUserInfo(header: string | null | undefined): SubscriptionUserInfo | undefined {
  if (!header) return undefined;
  const info: SubscriptionUserInfo = {};
  for (const part of header.split(";")) {
    const [k, v] = part.split("=").map((s) => s.trim());
    const num = Number(v);
    if (!k || !Number.isFinite(num) || num < 0) continue;
    const key = k.toLowerCase();
    if (key === "upload") info.upload = num;
    else if (key === "download") info.download = num;
    else if (key === "total") info.total = num;
    else if (key === "expire") info.expire = num;
  }
  return Object.keys(info).length ? info : undefined;
}

function defaultNodeName(proxy: ProxySpec, fallbackIndex: number): string {
  if (proxy.label?.trim()) return proxy.label.trim();
  return `${proxy.type.toUpperCase()} ${proxy.host}:${proxy.port}` || `Node ${fallbackIndex + 1}`;
}

function isSafeImportedNode(proxy: ProxySpec): boolean {
  if (proxy.mode === "local-clash") return false;
  if (isPrivateOrReservedHost(proxy.host)) return false;
  if (proxy.mihomo) {
    // WireGuard's `ip` is the local client tunnel interface address (e.g. 10.0.0.2), NOT a remote server (P2-1 fix).
    if (proxy.type !== "wireguard" && proxy.mihomo.ip !== undefined && isPrivateOrReservedHost(String(proxy.mihomo.ip))) {
      return false;
    }
    if (Array.isArray(proxy.mihomo.peers)) {
      for (const peer of proxy.mihomo.peers) {
        if (peer && typeof peer === "object" && !Array.isArray(peer)) {
          const srv = (peer as Record<string, unknown>).server;
          if (srv !== undefined && isPrivateOrReservedHost(String(srv))) return false;
        }
      }
    }
  }
  if (proxy.uri && proxy.type !== "wireguard") {
    try {
      const u = new URL(proxy.uri.replace(/^hy2:\/\//i, "hysteria2://").replace(/^wg:\/\//i, "wireguard://"));
      const ipParam = u.searchParams.get("ip");
      if (ipParam && isPrivateOrReservedHost(ipParam)) return false;
    } catch {}
  }
  return true;
}

function tryParseUriLines(lines: string[]): { nodes: ParsedPoolNode[]; skipped: number } {
  const nodes: ParsedPoolNode[] = [];
  let skipped = 0;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    if (nodes.length >= MAX_SUBSCRIPTION_NODES) {
      skipped++;
      continue;
    }
    try {
      const proxy = parseProxySpec("http", line);
      if (proxy && isSafeImportedNode(proxy)) {
        nodes.push({ name: defaultNodeName(proxy, nodes.length), proxy });
      } else if (proxy) {
        skipped++;
      }
    } catch {
      skipped++;
    }
  }
  return { nodes, skipped };
}

function encodeUriQuery(params: Record<string, string | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") sp.set(k, v);
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

function formatHostForUri(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

const UNEXPANDED_YAML_ALIAS = Symbol("unexpandedYamlAlias");

function hasUnexpandedYamlMergeOrAlias(val: unknown, depth = 0): boolean {
  if (depth > 8) return false;
  if (val === UNEXPANDED_YAML_ALIAS) return true;
  if (Array.isArray(val)) return val.some((item) => hasUnexpandedYamlMergeOrAlias(item, depth + 1));
  if (val && typeof val === "object") {
    if (Object.prototype.hasOwnProperty.call(val, "<<")) return true;
    return Object.values(val as Record<string, unknown>).some((v) => hasUnexpandedYamlMergeOrAlias(v, depth + 1));
  }
  return false;
}

/** Convert a Clash / Mihomo proxy entry object into a canonical ProxySpec (preserving lossless sanitized Mihomo fields). */
export function clashProxyToSpec(entry: Record<string, any>): ParsedPoolNode | null {
  // Never silently downgrade nodes relying on unexpanded YAML merge keys (`<<`) or `*alias` references (R10 P1-2 fix).
  if (hasUnexpandedYamlMergeOrAlias(entry)) return null;
  const type = String(entry.type ?? "").trim().toLowerCase();
  const wgFirstPeer = (type === "wireguard" || type === "wg")
    && Array.isArray(entry.peers) && entry.peers.length > 0 && entry.peers[0] && typeof entry.peers[0] === "object"
    ? (entry.peers[0] as Record<string, unknown>)
    : null;
  const server = String(entry.server ?? wgFirstPeer?.server ?? "").trim();
  const rawPort = entry.port !== undefined && entry.port !== null && String(entry.port).trim() !== ""
    ? String(entry.port).trim()
    : (type === "mieru" && typeof entry["port-range"] === "string"
        ? (entry["port-range"].match(/^\s*(\d+)/)?.[1] ?? "")
        : (wgFirstPeer && wgFirstPeer.port !== undefined && wgFirstPeer.port !== null ? String(wgFirstPeer.port).trim() : ""));
  const port = rawPort;
  const name = String(entry.name ?? "").trim();
  if (!type || !server || !port) return null;
  const hostUri = formatHostForUri(server);
  // Canonicalize server for implicit URI SNI so uncompressed IPv6 / trailing-dot FQDNs match parsed.host (R12 P3-1 fix).
  let canonicalServer = server.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (canonicalServer.includes(":")) {
    try {
      canonicalServer = new URL(`http://[${canonicalServer}]/`).hostname.replace(/^\[|\]$/g, "").toLowerCase();
    } catch {}
  }
  const hash = name ? `#${encodeURIComponent(name)}` : "";

  const normalizedEntry = (): Record<string, any> => {
    const out: Record<string, any> = { ...entry };
    const cleanSni = typeof out.sni === "string" ? out.sni.trim() : "";
    const cleanServername = typeof out.servername === "string" ? out.servername.trim() : "";
    if (type === "vless" || type === "vmess") {
      if (cleanServername) out.servername = cleanServername;
      else if (cleanSni) out.servername = cleanSni;
      else delete out.servername;
      delete out.sni;
    } else if (type === "trojan" || type === "hysteria2" || type === "hy2" || type === "tuic" || type === "anytls" || type === "https" || type === "http") {
      if (cleanSni) out.sni = cleanSni;
      else if (cleanServername) out.sni = cleanServername;
      else delete out.sni;
      delete out.servername;
    }
    return out;
  };

  const attachMihomo = (proxy: ProxySpec | null, forceAttachStd = false): ParsedPoolNode | null => {
    if (!proxy || !isSafeImportedNode(proxy)) return null;
    try {
      const sanitized = sanitizeMihomoProxyEntry(normalizedEntry(), { allowLoopback: false });
      if (isMihomoProxyType(sanitized.type) || forceAttachStd) {
        proxy.mihomo = sanitized.config;
      }
      // Always validate through normalizeProxySpec so split-brain or inconsistent nodes never enter the persistent pool (R8 P1-3 fix).
      const verified = normalizeProxySpec(proxy);
      if (!verified || !isSafeImportedNode(verified)) return null;
      return { name: defaultNodeName(verified, 0), proxy: verified };
    } catch {
      return null;
    }
  };

  try {
    if (type === "http" || type === "https" || type === "socks5" || type === "socks") {
      if (type === "https" && entry.tls === false) return null;
      // Preserve TLS on Clash/Mihomo `type: http` + `tls: true` and support `type: socks` alias (P1-3 / P2-4 / R14 P3-1 fix).
      const effectiveType = type === "socks" ? "socks5" : (type === "http" && entry.tls === true ? "https" : type);
      const user = String(entry.username ?? entry.user ?? "");
      const pass = String(entry.password ?? entry.pass ?? "");
      const proxy = parseProxySpec(effectiveType, `${hostUri}:${port}${user ? `:${user}:${pass}` : ""}`);
      if (!proxy || !isSafeImportedNode(proxy)) return null;
      if (name) proxy.label = name;
      const hasAdvancedStdOpts = Boolean(
        effectiveType === "https"
        || (entry.tls !== undefined && entry.tls !== false && entry.tls !== null)
        || entry.sni
        || entry.servername
        || entry["skip-cert-verify"]
        || entry.fingerprint
        || entry.headers,
      );
      if (hasAdvancedStdOpts) {
        return attachMihomo(proxy, true);
      }
      return { name: defaultNodeName(proxy, 0), proxy };
    }

    if (type === "ss" || type === "shadowsocks") {
      const cipher = String(entry.cipher ?? entry.method ?? "").trim();
      const password = String(entry.password ?? "");
      if (!cipher) return null;
      const userinfo = Buffer.from(`${cipher}:${password}`, "utf8").toString("base64");
      const plugin = entry.plugin ? String(entry.plugin) : "";
      let pluginOpts = "";
      if (entry["plugin-opts"] && typeof entry["plugin-opts"] === "object" && !Array.isArray(entry["plugin-opts"])) {
        const rawPluginOpts = entry["plugin-opts"] as Record<string, unknown>;
        const parts: string[] = [];
        let hasHostOpt = false;
        for (const [k, v] of Object.entries(rawPluginOpts)) {
          if (v === null || v === undefined || typeof v === "object") continue;
          if (k.toLowerCase() === "host" && String(v).trim()) hasHostOpt = true;
          if (typeof v === "boolean") {
            if (v) parts.push(k);
          } else {
            parts.push(`${k}=${v}`);
          }
        }
        // Fallback: carry plugin-opts.headers.Host into synthesized SIP002 URI `host=` when explicit `host` is absent (R12 P1-5 fix).
        if (!hasHostOpt && rawPluginOpts.headers && typeof rawPluginOpts.headers === "object" && !Array.isArray(rawPluginOpts.headers)) {
          for (const [hk, hv] of Object.entries(rawPluginOpts.headers as Record<string, unknown>)) {
            if (hk.toLowerCase() === "host" && typeof hv === "string" && hv.trim()) {
              parts.push(`host=${hv.trim()}`);
              break;
            }
          }
        }
        pluginOpts = parts.join(";");
      }
      const q = plugin ? encodeUriQuery({ plugin: pluginOpts ? `${plugin};${pluginOpts}` : plugin }) : "";
      const uri = `ss://${userinfo}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("ss", uri));
    }

    const getHeaderCaseInsensitive = (headersObj: unknown, headerName: string): unknown => {
      if (!headersObj || typeof headersObj !== "object" || Array.isArray(headersObj)) return undefined;
      const targetLower = headerName.toLowerCase();
      for (const [hk, hv] of Object.entries(headersObj as Record<string, unknown>)) {
        if (hk.toLowerCase() === targetLower) return hv;
      }
      return undefined;
    };
    const firstNonEmptyString = (val: unknown): string => {
      const vals = Array.isArray(val) ? val : val !== undefined && val !== null ? [val] : [];
      for (const item of vals) {
        const s = String(item ?? "").trim();
        if (s) return s;
      }
      return "";
    };

    if (type === "vmess") {
      const uuid = String(entry.uuid ?? "").trim();
      if (!uuid) return null;
      const rawNet = String(entry.network ?? "tcp").toLowerCase();
      const wsOpts = entry["ws-opts"] ?? {};
      const net = rawNet === "ws" && wsOpts["v2ray-http-upgrade"] === true ? "httpupgrade" : rawNet;
      const grpcOpts = entry["grpc-opts"] ?? {};
      const h2Opts = entry["h2-opts"] ?? {};
      const httpOpts = entry["http-opts"] ?? {};
      const xhttpOpts = entry["xhttp-opts"] ?? {};
      const path = net === "ws" ? String(wsOpts.path ?? "/")
        : net === "grpc" ? String(grpcOpts["grpc-service-name"] ?? "")
        : net === "h2" ? (firstNonEmptyString(h2Opts.path) || "/")
        : net === "http" ? (firstNonEmptyString(httpOpts.path) || "/")
        : (net === "xhttp" || net === "httpupgrade") ? String(xhttpOpts.path ?? wsOpts.path ?? "/")
        : "";
      const wsHost = firstNonEmptyString(getHeaderCaseInsensitive(wsOpts.headers, "host"));
      const h2Host = firstNonEmptyString(h2Opts.host);
      const httpHost = firstNonEmptyString(getHeaderCaseInsensitive(httpOpts.headers, "host"));
      const host = net === "ws" ? wsHost
        : net === "h2" ? h2Host
        : net === "http" ? httpHost
        : (net === "xhttp" || net === "httpupgrade") ? (firstNonEmptyString(xhttpOpts.host) || wsHost)
        : "";
      const explicitVmessSni = String(entry.servername ?? "").trim() || String(entry.sni ?? "").trim();
      const vmessSni = explicitVmessSni || (entry.tls === true && net !== "ws" && net !== "httpupgrade" && host.trim() ? canonicalServer : "");
      const payload = {
        v: "2",
        ps: name,
        add: server,
        port: Number(port),
        id: uuid,
        aid: Number(entry.alterId ?? entry.alterid ?? 0) || 0,
        scy: String(entry.cipher ?? "auto"),
        net,
        type: "none",
        host,
        path,
        tls: entry.tls === true ? "tls" : "",
        sni: vmessSni,
        alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : String(entry.alpn ?? ""),
        fp: String(entry["client-fingerprint"] ?? ""),
        allowInsecure: entry["skip-cert-verify"] === true ? "1" : "",
      };
      const uri = `vmess://${Buffer.from(JSON.stringify(payload), "utf8").toString("base64")}`;
      return attachMihomo(parseProxySpec("vmess", uri));
    }

    if (type === "vless") {
      const uuid = String(entry.uuid ?? "").trim();
      if (!uuid) return null;
      const rawNet = String(entry.network ?? "tcp").toLowerCase();
      const wsOpts = entry["ws-opts"] ?? {};
      const net = rawNet === "ws" && wsOpts["v2ray-http-upgrade"] === true ? "httpupgrade" : rawNet;
      const grpcOpts = entry["grpc-opts"] ?? {};
      const h2Opts = entry["h2-opts"] ?? {};
      const httpOpts = entry["http-opts"] ?? {};
      const xhttpOpts = entry["xhttp-opts"] ?? {};
      const realityOpts = entry["reality-opts"] && typeof entry["reality-opts"] === "object" ? entry["reality-opts"] : {};
      const pubKey = typeof realityOpts["public-key"] === "string" ? realityOpts["public-key"].trim() : "";
      const isReality = Boolean(pubKey);
      if (isReality && entry.tls !== true) return null;
      const security = isReality ? "reality" : entry.tls === true ? "tls" : "none";
      const wsHost = firstNonEmptyString(getHeaderCaseInsensitive(wsOpts.headers, "host")) || undefined;
      const h2Host = firstNonEmptyString(h2Opts.host) || undefined;
      const httpHost = firstNonEmptyString(getHeaderCaseInsensitive(httpOpts.headers, "host")) || undefined;
      const xhttpHost = firstNonEmptyString(xhttpOpts.host) || undefined;
      const transportHost = net === "ws" ? wsHost
        : net === "h2" ? h2Host
        : net === "http" ? httpHost
        : net === "httpupgrade" ? wsHost
        : net === "xhttp" ? xhttpHost
        : undefined;
      const transportPath = net === "ws" || net === "httpupgrade" ? String(wsOpts.path ?? "/")
        : net === "h2" ? (firstNonEmptyString(h2Opts.path) || "/")
        : net === "http" ? (firstNonEmptyString(httpOpts.path) || "/")
        : net === "xhttp" ? String(xhttpOpts.path ?? "/")
        : undefined;
      const rawSid = realityOpts["short-id"];
      const vlessSid = rawSid !== undefined && rawSid !== null && typeof rawSid !== "object" && String(rawSid).trim() !== ""
        ? String(rawSid).trim()
        : undefined;
      const explicitVlessSni = String(entry.servername ?? "").trim() || String(entry.sni ?? "").trim();
      const vlessSni = explicitVlessSni || (entry.tls === true && net !== "ws" && net !== "httpupgrade" && transportHost ? canonicalServer : undefined);
      const q = encodeUriQuery({
        encryption: "none",
        security,
        type: net,
        flow: entry.flow ? String(entry.flow) : undefined,
        sni: vlessSni,
        fp: entry["client-fingerprint"] ? String(entry["client-fingerprint"]) : undefined,
        pbk: pubKey || undefined,
        sid: vlessSid,
        alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : undefined,
        allowInsecure: entry["skip-cert-verify"] === true ? "1" : undefined,
        path: transportPath,
        host: transportHost ? String(transportHost).trim() || undefined : undefined,
        serviceName: net === "grpc" ? String(grpcOpts["grpc-service-name"] ?? "") : undefined,
      });
      const uri = `vless://${encodeURIComponent(uuid)}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("vless", uri));
    }

    if (type === "trojan") {
      const password = String(entry.password ?? "");
      if (!password) return null;
      const rawNet = String(entry.network ?? "tcp").toLowerCase();
      const wsOpts = entry["ws-opts"] ?? {};
      const net = rawNet === "ws" && wsOpts["v2ray-http-upgrade"] === true ? "httpupgrade" : rawNet;
      const grpcOpts = entry["grpc-opts"] ?? {};
      const h2Opts = entry["h2-opts"] ?? {};
      const httpOpts = entry["http-opts"] ?? {};
      const xhttpOpts = entry["xhttp-opts"] ?? {};
      const realityOpts = entry["reality-opts"] && typeof entry["reality-opts"] === "object" ? entry["reality-opts"] : {};
      const pubKey = typeof realityOpts["public-key"] === "string" ? realityOpts["public-key"].trim() : "";
      const isReality = Boolean(pubKey);
      const wsHost = firstNonEmptyString(getHeaderCaseInsensitive(wsOpts.headers, "host")) || undefined;
      const h2Host = firstNonEmptyString(h2Opts.host) || undefined;
      const httpHost = firstNonEmptyString(getHeaderCaseInsensitive(httpOpts.headers, "host")) || undefined;
      const xhttpHost = firstNonEmptyString(xhttpOpts.host) || undefined;
      const transportHost = net === "ws" ? wsHost
        : net === "h2" ? h2Host
        : net === "http" ? httpHost
        : net === "httpupgrade" ? wsHost
        : net === "xhttp" ? xhttpHost
        : undefined;
      const transportPath = net === "ws" || net === "httpupgrade" ? String(wsOpts.path ?? "/")
        : net === "h2" ? (firstNonEmptyString(h2Opts.path) || "/")
        : net === "http" ? (firstNonEmptyString(httpOpts.path) || "/")
        : net === "xhttp" ? String(xhttpOpts.path ?? "/")
        : undefined;
      const rawTrojanSid = realityOpts["short-id"];
      const trojanSid = rawTrojanSid !== undefined && rawTrojanSid !== null && typeof rawTrojanSid !== "object" && String(rawTrojanSid).trim() !== ""
        ? String(rawTrojanSid).trim()
        : undefined;
      const explicitTrojanSni = String(entry.sni ?? "").trim() || String(entry.servername ?? "").trim();
      const trojanSni = explicitTrojanSni || (transportHost ? canonicalServer : undefined);
      const q = encodeUriQuery({
        security: isReality ? "reality" : "tls",
        type: net,
        sni: trojanSni,
        fp: entry["client-fingerprint"] ? String(entry["client-fingerprint"]) : undefined,
        pbk: pubKey || undefined,
        sid: trojanSid,
        alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : undefined,
        allowInsecure: entry["skip-cert-verify"] === true ? "1" : undefined,
        path: transportPath,
        host: transportHost ? String(transportHost).trim() || undefined : undefined,
        serviceName: net === "grpc" ? String(grpcOpts["grpc-service-name"] ?? "") : undefined,
      });
      const uri = `trojan://${encodeURIComponent(password)}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("trojan", uri));
    }

    if (type === "hysteria2" || type === "hy2") {
      const password = String(entry.password ?? "");
      if (!password) return null;
      const hy2Sni = String(entry.sni ?? "").trim() || String(entry.servername ?? "").trim() || undefined;
      const rawObfsPw = entry["obfs-password"];
      const obfsPw = rawObfsPw !== undefined && rawObfsPw !== null && typeof rawObfsPw !== "object" && String(rawObfsPw) !== ""
        ? String(rawObfsPw)
        : undefined;
      const q = encodeUriQuery({
        sni: hy2Sni,
        insecure: entry["skip-cert-verify"] === true ? "1" : undefined,
        obfs: entry.obfs ? String(entry.obfs) : undefined,
        "obfs-password": obfsPw,
        alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : undefined,
      });
      const uri = `hysteria2://${encodeURIComponent(password)}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("hysteria2", uri));
    }

    if (type === "tuic") {
      const uuid = String(entry.uuid ?? "").trim();
      const password = String(entry.password ?? "");
      if (uuid) {
        const tuicDisableSni = entry["disable-sni"] === true;
        const tuicSni = tuicDisableSni ? undefined : (String(entry.sni ?? "").trim() || String(entry.servername ?? "").trim() || undefined);
        const q = encodeUriQuery({
          sni: tuicSni,
          ip: entry.ip ? String(entry.ip) : undefined,
          allow_insecure: entry["skip-cert-verify"] === true ? "1" : undefined,
          disable_sni: tuicDisableSni ? "1" : undefined,
          congestion_control: entry["congestion-controller"] ? String(entry["congestion-controller"]) : undefined,
          udp_relay_mode: entry["udp-relay-mode"] ? String(entry["udp-relay-mode"]) : undefined,
          alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : undefined,
        });
        const uri = `tuic://${encodeURIComponent(uuid)}:${encodeURIComponent(password)}@${hostUri}:${port}${q}${hash}`;
        return attachMihomo(parseProxySpec("tuic", uri));
      }
      // TUIC v4 token-based native Mihomo entry
      const sanitized = sanitizeMihomoProxyEntry(entry, { allowLoopback: false });
      const verified = normalizeProxySpec({
        type: "tuic",
        host: sanitized.host,
        port: String(sanitized.port),
        user: "",
        pass: "",
        mihomo: sanitized.config,
        ...(name ? { label: name } : {}),
      });
      if (!verified || !isSafeImportedNode(verified)) return null;
      return { name: defaultNodeName(verified, 0), proxy: verified };
    }

    if (type === "wireguard" || type === "wg") {
      // Multi-peer native Mihomo WireGuard entries preserve lossless mihomo config directly (R12 P2-6 fix).
      if (Array.isArray(entry.peers) && entry.peers.length > 1) {
        const sanitized = sanitizeMihomoProxyEntry(entry, { allowLoopback: false });
        const verified = normalizeProxySpec({
          type: "wireguard",
          host: sanitized.host,
          port: String(sanitized.port),
          user: "",
          pass: "",
          mihomo: sanitized.config,
          ...(name ? { label: name } : {}),
        });
        if (!verified || !isSafeImportedNode(verified)) return null;
        return { name: defaultNodeName(verified, 0), proxy: verified };
      }
      const singlePeer = Array.isArray(entry.peers) && entry.peers.length === 1 && entry.peers[0] && typeof entry.peers[0] === "object"
        ? (entry.peers[0] as Record<string, unknown>)
        : null;
      const privateKey = String(entry["private-key"] ?? entry.private_key ?? "").trim();
      const publicKey = String(entry["public-key"] ?? entry["peer-public-key"] ?? entry.public_key ?? singlePeer?.["public-key"] ?? "").trim();
      if (!privateKey || !publicKey) return null;
      const addresses = [
        ...(Array.isArray(entry.ip) ? entry.ip : entry.ip ? [entry.ip] : []),
        ...(Array.isArray(entry.ipv6) ? entry.ipv6 : entry.ipv6 ? [entry.ipv6] : []),
      ].map((v) => String(v).trim()).filter(Boolean);
      const psk = String(
        singlePeer?.["pre-shared-key"] ?? singlePeer?.["preshared-key"]
        ?? entry["pre-shared-key"] ?? entry["preshared-key"] ?? entry.preshared_key ?? "",
      ).trim();
      const rawReserved = entry.reserved ?? singlePeer?.reserved;
      const reserved = Array.isArray(rawReserved)
        ? rawReserved.map((n: unknown) => String(n).trim()).filter(Boolean).join(",")
        : typeof rawReserved === "string"
          ? rawReserved.trim()
          : "";
      const mtu = entry.mtu !== undefined && entry.mtu !== null && typeof entry.mtu !== "object" && String(entry.mtu).trim() !== ""
        ? String(entry.mtu).trim()
        : "";
      const q = encodeUriQuery({
        publickey: publicKey,
        address: addresses.length ? addresses.join(",") : undefined,
        presharedkey: psk || undefined,
        reserved: reserved || undefined,
        mtu: mtu || undefined,
      });
      const uri = `wireguard://${encodeURIComponent(privateKey)}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("wireguard", uri));
    }

    if (type === "anytls") {
      const password = String(entry.password ?? "");
      if (!password) return null;
      const anytlsSni = String(entry.sni ?? "").trim() || String(entry.servername ?? "").trim() || undefined;
      const q = encodeUriQuery({
        sni: anytlsSni,
        insecure: entry["skip-cert-verify"] === true ? "1" : undefined,
        fp: entry["client-fingerprint"] ? String(entry["client-fingerprint"]) : undefined,
        alpn: Array.isArray(entry.alpn) ? entry.alpn.join(",") : undefined,
      });
      const uri = `anytls://${encodeURIComponent(password)}@${hostUri}:${port}${q}${hash}`;
      return attachMihomo(parseProxySpec("anytls", uri));
    }

    // Native Mihomo-only protocols (hysteria v1, ssr, snell, ssh, mieru): preserve sanitized Mihomo config directly.
    if (normalizeMihomoScheme(type)) {
      const sanitized = sanitizeMihomoProxyEntry(entry, { allowLoopback: false });
      const verified = normalizeProxySpec({
        type: sanitized.type,
        host: sanitized.host,
        port: String(sanitized.port),
        user: "",
        pass: "",
        mihomo: sanitized.config,
        ...(name ? { label: name } : {}),
      });
      if (!verified || !isSafeImportedNode(verified)) return null;
      return { name: defaultNodeName(verified, 0), proxy: verified };
    }
  } catch {
    return null;
  }
  return null;
}

/** Unescape YAML double-quoted escape sequences in a single pass (P1-3 / R8 P2-2 fix). */
function unescapeDoubleQuotedYaml(raw: string): string {
  return raw.replace(/\\(U[0-9A-Fa-f]{8}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|.)/g, (_m, seq: string) => {
    switch (seq) {
      case "n": return "\n";
      case "r": return "\r";
      case "t": return "\t";
      case "\"": return "\"";
      case "\\": return "\\";
      case "/": return "/";
      case "0": return "\0";
      default:
        if (seq.startsWith("U")) {
          const code = Number.parseInt(seq.slice(1), 16);
          return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : seq;
        }
        if (seq.startsWith("x") || seq.startsWith("u")) {
          const code = Number.parseInt(seq.slice(1), 16);
          return Number.isFinite(code) ? String.fromCharCode(code) : seq;
        }
        return seq;
    }
  });
}

function unquoteYaml(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
    return unescapeDoubleQuotedYaml(s.slice(1, -1));
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

/** Strip trailing inline `# comment` outside quotes on a YAML scalar value. */
function stripYamlInlineComment(raw: string): string {
  let quote = "";
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    if (quote) {
      if (quote === "\"" && c === "\\" && i + 1 < raw.length) { i++; continue; }
      if (quote === "'" && c === "'" && raw[i + 1] === "'") { i++; continue; }
      if (c === quote) quote = "";
      continue;
    }
    if (c === "\"" || c === "'") { quote = c; continue; }
    if (c === "#" && (i === 0 || /\s/.test(raw[i - 1]!))) {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

/** Parse a YAML flow-style list `[a, "b, c", { ... }]` respecting quotes and nesting (P1-3 fix). */
function parseFlowList(text: string, flowDepth = 0): any[] {
  if (flowDepth > MAX_FLOW_MAP_DEPTH) return [];
  const trimmed = text.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return [];
  const inner = trimmed.slice(1, -1);
  const items: any[] = [];
  let start = 0;
  let depthCurly = 0;
  let depthSquare = 0;
  let quote = "";
  const pushPart = (rawPart: string) => {
    const part = stripYamlLeadingAnchor(rawPart.trim());
    if (!part) return;
    if (part.startsWith("{") && part.endsWith("}")) {
      items.push(parseFlowMap(part, flowDepth + 1) ?? part);
    } else if (part.startsWith("[") && part.endsWith("]")) {
      items.push(parseFlowList(part, flowDepth + 1));
    } else {
      items.push(coerceYamlScalar(part));
    }
  };
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i]!;
    if (quote) {
      if (quote === "\"" && c === "\\" && i + 1 < inner.length) { i++; continue; }
      if (quote === "'" && c === "'" && inner[i + 1] === "'") { i++; continue; }
      if (c === quote) quote = "";
      continue;
    }
    if (c === "\"" || c === "'") { quote = c; continue; }
    if (c === "{") { depthCurly++; continue; }
    if (c === "}") { depthCurly = Math.max(0, depthCurly - 1); continue; }
    if (c === "[") { depthSquare++; continue; }
    if (c === "]") { depthSquare = Math.max(0, depthSquare - 1); continue; }
    if (c === "," && depthCurly === 0 && depthSquare === 0) {
      pushPart(inner.slice(start, i));
      start = i + 1;
    }
  }
  pushPart(inner.slice(start));
  return items;
}

/** Parse a Clash flow-style inline object `- { name: "US", type: vless, ... }` with recursion depth cap. */
function parseFlowMap(text: string, flowDepth = 0): Record<string, any> | null {
  if (flowDepth > MAX_FLOW_MAP_DEPTH) return null;
  const trimmed = stripYamlInlineComment(text);
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return stripForbiddenYamlKeysDeep(parsed, flowDepth);
  } catch (err) {
    if (err instanceof Error && err.message.includes("nesting depth")) {
      return null;
    }
    // Relaxed YAML flow-style parser (null-prototype map prevents __proto__/constructor/prototype pollution; R8 P1-3 fix)
    const obj: Record<string, any> = Object.create(null);
    const inner = trimmed.slice(1, -1);
    let i = 0;
    // Keep pure whitespace skipping distinct from `,` delimiters so empty flow scalars (`skip-cert-verify: , tls: true`) return null instead of swallowing the next key (R10 P1-2 fix).
    const skipSpaces = () => { while (i < inner.length && /\s/.test(inner[i]!)) i++; };
    const readValue = (): any => {
      skipSpaces();
      // Strip leading YAML `&anchor` tag on flow values before parsing the actual scalar/collection (R11 P1-2 fix).
      if (inner[i] === "&") {
        const restAnchor = inner.slice(i);
        const am = restAnchor.match(/^&[A-Za-z0-9_.-]+/);
        if (am) {
          i += am[0].length;
          skipSpaces();
        }
      }
      if (i >= inner.length || inner[i] === "," || inner[i] === "}") return null;
      const ch = inner[i]!;
      if (ch === "{") {
        let depth = 0, quote = "";
        const start = i;
        while (i < inner.length) {
          const c = inner[i]!;
          if (quote) {
            if (quote === "\"" && c === "\\" && i + 1 < inner.length) { i += 2; continue; }
            if (quote === "'" && c === "'" && inner[i + 1] === "'") { i += 2; continue; }
            if (c === quote) quote = "";
          } else if (c === "\"" || c === "'") quote = c;
          else if (c === "{") depth++;
          else if (c === "}") { depth--; if (depth === 0) { i++; break; } }
          i++;
        }
        return parseFlowMap(inner.slice(start, i), flowDepth + 1) ?? {};
      }
      if (ch === "[") {
        let depth = 0, quote = "";
        const start = i;
        while (i < inner.length) {
          const c = inner[i]!;
          if (quote) {
            if (quote === "\"" && c === "\\" && i + 1 < inner.length) { i += 2; continue; }
            if (quote === "'" && c === "'" && inner[i + 1] === "'") { i += 2; continue; }
            if (c === quote) quote = "";
          } else if (c === "\"" || c === "'") quote = c;
          else if (c === "[") depth++;
          else if (c === "]") { depth--; if (depth === 0) { i++; break; } }
          i++;
        }
        return parseFlowList(inner.slice(start, i), flowDepth + 1);
      }
      if (ch === "\"" || ch === "'") {
        const q = ch;
        const start = i;
        i++;
        while (i < inner.length) {
          const c = inner[i]!;
          if (q === "\"" && c === "\\" && i + 1 < inner.length) { i += 2; continue; }
          if (q === "'" && c === "'" && inner[i + 1] === "'") { i += 2; continue; }
          if (c === q) { i++; break; }
          i++;
        }
        return unquoteYaml(inner.slice(start, i));
      }
      const start = i;
      while (i < inner.length && inner[i] !== "," && inner[i] !== "}") i++;
      return coerceYamlScalar(inner.slice(start, i).trim());
    };
    while (i < inner.length) {
      skipSpaces();
      while (i < inner.length && inner[i] === ",") { i++; skipSpaces(); }
      if (i >= inner.length) break;
      let key = "";
      if (inner[i] === "\"" || inner[i] === "'") {
        key = String(readValue());
      } else {
        const start = i;
        while (i < inner.length && inner[i] !== ":" && inner[i] !== ",") i++;
        key = inner.slice(start, i).trim();
      }
      skipSpaces();
      if (inner[i] !== ":") break;
      i++;
      const val = readValue();
      if (key && !FORBIDDEN_YAML_KEYS.has(key)) obj[key] = val;
      skipSpaces();
      if (inner[i] === ",") i++;
    }
    return Object.keys(obj).length ? obj : null;
  }
}

/** Strip a leading unquoted YAML `&anchor` tag (e.g. `&tls_flag true` -> `true`, `&ro` -> `""`; R11 P1-2 fix). */
function stripYamlLeadingAnchor(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("&")) return trimmed;
  const match = trimmed.match(/^&[A-Za-z0-9_.-]+(?:\s+([\s\S]*))?$/);
  return match ? (match[1] ?? "").trim() : trimmed;
}

function coerceYamlScalar(raw: string): string | number | boolean | null | symbol {
  let s = stripYamlLeadingAnchor(stripYamlInlineComment(raw));
  if (!s) return null;
  // Support YAML 1.2 Core Schema booleans (`true`/`True`/`TRUE`/`false`/`False`/`FALSE` and `!!bool` tag; R14 P1-1 fix).
  const boolTagMatch = s.match(/^!!bool\s+(.+)$/i);
  if (boolTagMatch) {
    const inner = unquoteYaml(boolTagMatch[1]!.trim()).toLowerCase();
    if (inner === "true") return true;
    if (inner === "false") return false;
  }
  if (s === "true" || s === "True" || s === "TRUE") return true;
  if (s === "false" || s === "False" || s === "FALSE") return false;
  if (s === "null" || s === "Null" || s === "NULL" || s === "~") return null;
  // Unquoted YAML alias tokens (`*tls_opts`) are marked so unexpanded aliases never silently strip TLS (R10 P1-2 fix).
  if (/^\*[A-Za-z0-9_.-]+$/.test(s)) return UNEXPANDED_YAML_ALIAS;
  // Preserve leading-zero strings (e.g. hex short-id "012345") AND >53-bit integer passwords/IDs as strings (P2-3 / R8 P2-2 fix).
  if (/^(?:0|-?[1-9]\d*)$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  return unquoteYaml(s);
}

function parseYamlValueToken(raw: string): any {
  const v = stripYamlInlineComment(raw);
  if (v.startsWith("{") && v.endsWith("}")) return parseFlowMap(v) ?? v;
  if (v.startsWith("[") && v.endsWith("]")) return parseFlowList(v);
  return coerceYamlScalar(v);
}

function splitYamlKeyValue(line: string): [string, string] | null {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) {
      if (quote === "\"" && c === "\\" && i + 1 < line.length) { i++; continue; }
      if (quote === "'" && c === "'" && line[i + 1] === "'") { i++; continue; }
      if (c === quote) quote = "";
      continue;
    }
    if (c === "\"" || c === "'") { quote = c; continue; }
    if (c === ":" && (i + 1 === line.length || /\s/.test(line[i + 1]!))) {
      const k = unquoteYaml(line.slice(0, i).trim());
      if (!k) return null;
      return [k, line.slice(i + 1).trim()];
    }
  }
  return null;
}

/** Parse YAML block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`) starting after header line `startIdx`. */
function readYamlBlockScalar(
  lines: string[],
  startIdx: number,
  parentIndent: number,
  indicator: string,
): { value: string; nextIdx: number } {
  const folded = indicator.startsWith(">");
  const chomp = indicator.includes("-") ? "strip" : indicator.includes("+") ? "keep" : "clip";
  const collected: string[] = [];
  let minIndent = Number.POSITIVE_INFINITY;
  let idx = startIdx;
  while (idx < lines.length) {
    const line = lines[idx]!;
    if (!line.trim()) {
      collected.push("");
      idx++;
      continue;
    }
    const lineIndent = line.search(/\S/);
    if (lineIndent <= parentIndent) break;
    if (lineIndent < minIndent) minIndent = lineIndent;
    collected.push(line);
    idx++;
  }
  const stripCols = Number.isFinite(minIndent) ? minIndent : 0;
  const unindented = collected.map((l) => (l.length >= stripCols ? l.slice(stripCols) : ""));
  let trailingBlanks = 0;
  while (unindented.length > 0 && unindented[unindented.length - 1] === "") {
    unindented.pop();
    trailingBlanks++;
  }
  let body: string;
  if (folded) {
    const parts: string[] = [];
    for (let i = 0; i < unindented.length; i++) {
      const cur = unindented[i]!;
      if (i === 0) parts.push(cur);
      else if (cur === "" || unindented[i - 1] === "") parts.push("\n" + cur);
      else parts.push(" " + cur);
    }
    body = parts.join("");
  } else {
    body = unindented.join("\n");
  }
  if (chomp === "keep") body += "\n".repeat(trailingBlanks + (body ? 1 : 0));
  else if (chomp === "clip" && body) body += "\n";
  return { value: body, nextIdx: idx - 1 };
}

/** Indent-stack parser for Clash/Mihomo YAML `proxies:` lists (arbitrary nesting, flow arrays, block scalars; P1-3 fix). */
function parseClashYamlProxies(text: string): Record<string, any>[] {
  const lines = text.split(/\r?\n/);
  const startIdx = lines.findIndex((line) => /^\s*proxies\s*:\s*(?:#.*)?$/.test(line));
  if (startIdx < 0) return [];
  const rootIndent = lines[startIdx]!.search(/\S/);
  const items: Record<string, any>[] = [];

  type StackFrame = {
    keyIndent: number;
    container: Record<string, any> | any[];
    parentObj?: Record<string, any>;
    parentKey?: string;
    provisional?: boolean;
  };
  let current: Record<string, any> | null = null;
  let itemIndent = -1;
  let stack: StackFrame[] = [];

  const popStackFrame = () => {
    const popped = stack.pop();
    if (popped?.provisional && popped.parentObj && popped.parentKey !== undefined) {
      popped.parentObj[popped.parentKey] = null;
    }
  };

  const flush = () => {
    while (stack.length > 0) popStackFrame();
    if (current && Object.keys(current).length) items.push(current);
    current = null;
    stack = [];
  };

  for (let idx = startIdx + 1; idx < lines.length; idx++) {
    const raw = lines[idx]!;
    if (!raw.trim() || /^\s*#/.test(raw)) continue;
    const indent = raw.search(/\S/);
    if (indent <= rootIndent && !/^\s*-/.test(raw)) break;

    const dashMatch = raw.match(/^(\s*)-\s*(.*)$/);
    if (dashMatch && (itemIndent < 0 || indent <= itemIndent)) {
      flush();
      if (items.length >= MAX_SUBSCRIPTION_NODES) break;
      itemIndent = indent;
      const rest = stripYamlLeadingAnchor(stripYamlInlineComment(dashMatch[2]!));
      if (rest.startsWith("{")) {
        const parsed = parseFlowMap(rest);
        if (parsed) items.push(parsed);
        continue;
      }
      current = Object.create(null);
      stack = [{ keyIndent: indent, container: current! }];
      if (rest) {
        const kv = splitYamlKeyValue(rest);
        if (kv) {
          const [k, rawV] = kv;
          const v = stripYamlLeadingAnchor(stripYamlInlineComment(rawV));
          const contentIndent = indent + 2;
          if (/^[|>][+-]?\d*$|^[|>]\d*[+-]?$/.test(v)) {
            const block = readYamlBlockScalar(lines, idx + 1, contentIndent, v);
            if (!FORBIDDEN_YAML_KEYS.has(k)) current![k] = block.value;
            idx = block.nextIdx;
          } else if (!v) {
            const child: Record<string, any> = Object.create(null);
            if (!FORBIDDEN_YAML_KEYS.has(k)) {
              current![k] = child;
              stack.push({ keyIndent: contentIndent, container: child, parentObj: current!, parentKey: k, provisional: true });
            }
          } else {
            if (!FORBIDDEN_YAML_KEYS.has(k)) current![k] = parseYamlValueToken(v);
          }
        }
      }
      continue;
    }

    if (!current || stack.length === 0) continue;

    // Pop stack frames whose defining key indent is >= current line indent (except sequences directly indented at same level as parent key).
    const isSeqItem = /^\s*-\s+(.*)$/.test(raw) || /^\s*-\s*$/.test(raw);
    while (stack.length > 1) {
      const top = stack[stack.length - 1]!;
      if (isSeqItem && top.provisional && indent >= top.keyIndent) break;
      if (isSeqItem && Array.isArray(top.container) && indent >= top.keyIndent) break;
      if (indent <= top.keyIndent) popStackFrame();
      else break;
    }

    const active = stack[stack.length - 1]!;
    if (isSeqItem) {
      const seqMatch = raw.match(/^(\s*)-\s*(.*)$/);
      const itemRest = stripYamlLeadingAnchor(stripYamlInlineComment(seqMatch?.[2] ?? ""));
      if (active.provisional && active.parentObj && active.parentKey !== undefined) {
        const arr: any[] = [];
        active.parentObj[active.parentKey] = arr;
        active.container = arr;
        active.provisional = false;
      }
      if (!Array.isArray(active.container)) continue;
      if (itemRest.startsWith("{") && itemRest.endsWith("}")) {
        active.container.push(parseFlowMap(itemRest) ?? itemRest);
        continue;
      }
      const itemKv = splitYamlKeyValue(itemRest);
      if (itemKv) {
        const elemObj: Record<string, any> = Object.create(null);
        active.container.push(elemObj);
        const elemIndent = indent + 2;
        stack.push({ keyIndent: indent, container: elemObj });
        const [k, rawV] = itemKv;
        const v = stripYamlLeadingAnchor(stripYamlInlineComment(rawV));
        if (/^[|>][+-]?\d*$|^[|>]\d*[+-]?$/.test(v)) {
          const block = readYamlBlockScalar(lines, idx + 1, elemIndent, v);
          if (!FORBIDDEN_YAML_KEYS.has(k)) elemObj[k] = block.value;
          idx = block.nextIdx;
        } else if (!v) {
          const child: Record<string, any> = Object.create(null);
          if (!FORBIDDEN_YAML_KEYS.has(k)) {
            elemObj[k] = child;
            stack.push({ keyIndent: elemIndent, container: child, parentObj: elemObj, parentKey: k, provisional: true });
          }
        } else {
          if (!FORBIDDEN_YAML_KEYS.has(k)) elemObj[k] = parseYamlValueToken(v);
        }
      } else if (itemRest) {
        active.container.push(parseYamlValueToken(itemRest));
      } else {
        // Bare `-` or `- &anchor` sequence item whose key/value map follows on indented lines (R13 P2-8 fix).
        const elemObj: Record<string, any> = Object.create(null);
        active.container.push(elemObj);
        stack.push({ keyIndent: indent, container: elemObj });
      }
      continue;
    }

    if (Array.isArray(active.container)) continue;
    active.provisional = false;
    const kv = splitYamlKeyValue(raw.trim());
    if (!kv) continue;
    const [k, rawV] = kv;
    const v = stripYamlLeadingAnchor(stripYamlInlineComment(rawV));
    if (/^[|>][+-]?\d*$|^[|>]\d*[+-]?$/.test(v)) {
      const block = readYamlBlockScalar(lines, idx + 1, indent, v);
      if (!FORBIDDEN_YAML_KEYS.has(k)) active.container[k] = block.value;
      idx = block.nextIdx;
    } else if (!v) {
      const child: Record<string, any> = Object.create(null);
      if (!FORBIDDEN_YAML_KEYS.has(k)) {
        active.container[k] = child;
        stack.push({ keyIndent: indent, container: child, parentObj: active.container, parentKey: k, provisional: true });
      }
    } else {
      if (!FORBIDDEN_YAML_KEYS.has(k)) active.container[k] = parseYamlValueToken(v);
    }
  }
  flush();
  return items;
}

/** Convert a sing-box outbound JSON entry to a ParsedPoolNode if it is a supported proxy type. */
function singBoxOutboundToNode(ob: Record<string, any>): ParsedPoolNode | null {
  const type = String(ob.type ?? "").trim().toLowerCase();
  const server = String(ob.server ?? "").trim();
  const port = ob.server_port;
  if (!type || !server || !port) return null;
  const name = String(ob.tag ?? "").trim();
  const hostUri = formatHostForUri(server);
  const hash = name ? `#${encodeURIComponent(name)}` : "";
  try {
    if (type === "socks" || type === "http") {
      const scheme = type === "socks" ? "socks5" : ob.tls?.enabled ? "https" : "http";
      const user = String(ob.username ?? "");
      const pass = String(ob.password ?? "");
      const proxy = parseProxySpec(scheme, `${hostUri}:${port}${user ? `:${user}:${pass}` : ""}`);
      if (!proxy) return null;
      if (name) proxy.label = name;
      return { name: defaultNodeName(proxy, 0), proxy };
    }
    if (type === "shadowsocks") {
      const userinfo = Buffer.from(`${ob.method}:${ob.password ?? ""}`, "utf8").toString("base64");
      const proxy = parseProxySpec("ss", `ss://${userinfo}@${hostUri}:${port}${hash}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
    if (type === "vless") {
      const tls = ob.tls ?? {};
      const reality = tls.reality ?? {};
      const transport = ob.transport ?? {};
      const security = reality.enabled ? "reality" : tls.enabled ? "tls" : "none";
      const q = encodeUriQuery({
        encryption: "none",
        security,
        type: transport.type || "tcp",
        flow: ob.flow,
        sni: tls.server_name,
        fp: tls.utls?.fingerprint,
        pbk: reality.public_key,
        sid: reality.short_id,
        alpn: Array.isArray(tls.alpn) ? tls.alpn.join(",") : undefined,
        allowInsecure: tls.insecure ? "1" : undefined,
        path: transport.path,
        host: transport.headers?.Host || (Array.isArray(transport.host) ? transport.host[0] : transport.host),
        serviceName: transport.service_name,
      });
      const proxy = parseProxySpec("vless", `vless://${encodeURIComponent(ob.uuid)}@${hostUri}:${port}${q}${hash}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
    if (type === "trojan") {
      const tls = ob.tls ?? {};
      const reality = tls.reality ?? {};
      const transport = ob.transport ?? {};
      const q = encodeUriQuery({
        security: reality.enabled ? "reality" : tls.enabled === false ? "none" : "tls",
        type: transport.type || "tcp",
        sni: tls.server_name,
        fp: tls.utls?.fingerprint,
        pbk: reality.public_key,
        sid: reality.short_id,
        alpn: Array.isArray(tls.alpn) ? tls.alpn.join(",") : undefined,
        allowInsecure: tls.insecure ? "1" : undefined,
        path: transport.path,
        host: transport.headers?.Host || (Array.isArray(transport.host) ? transport.host[0] : transport.host),
        serviceName: transport.service_name,
      });
      const proxy = parseProxySpec("trojan", `trojan://${encodeURIComponent(ob.password)}@${hostUri}:${port}${q}${hash}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
    if (type === "hysteria2") {
      const tls = ob.tls ?? {};
      const q = encodeUriQuery({
        sni: tls.server_name,
        insecure: tls.insecure ? "1" : undefined,
        obfs: ob.obfs?.type,
        "obfs-password": ob.obfs?.password,
        alpn: Array.isArray(tls.alpn) ? tls.alpn.join(",") : undefined,
      });
      const proxy = parseProxySpec("hysteria2", `hysteria2://${encodeURIComponent(ob.password)}@${hostUri}:${port}${q}${hash}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
    if (type === "vmess") {
      const tls = ob.tls ?? {};
      const transport = ob.transport ?? {};
      const payload = {
        v: "2",
        ps: name,
        add: server,
        port: Number(port),
        id: ob.uuid,
        aid: ob.alter_id ?? 0,
        scy: ob.security ?? "auto",
        net: transport.type ?? "tcp",
        host: transport.headers?.Host || (Array.isArray(transport.host) ? transport.host[0] : transport.host) || "",
        path: transport.path || transport.service_name || "",
        tls: tls.enabled ? "tls" : "",
        sni: tls.server_name || "",
        alpn: Array.isArray(tls.alpn) ? tls.alpn.join(",") : "",
        fp: tls.utls?.fingerprint || "",
        allowInsecure: tls.insecure ? "1" : "",
      };
      const proxy = parseProxySpec("vmess", `vmess://${Buffer.from(JSON.stringify(payload), "utf8").toString("base64")}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
    if (type === "tuic") {
      const tls = ob.tls ?? {};
      const q = encodeUriQuery({
        sni: tls.server_name,
        allow_insecure: tls.insecure ? "1" : undefined,
        congestion_control: ob.congestion_control,
        udp_relay_mode: ob.udp_relay_mode,
        alpn: Array.isArray(tls.alpn) ? tls.alpn.join(",") : undefined,
      });
      const proxy = parseProxySpec("tuic", `tuic://${encodeURIComponent(ob.uuid)}:${encodeURIComponent(ob.password ?? "")}@${hostUri}:${port}${q}${hash}`);
      return proxy ? { name: defaultNodeName(proxy, 0), proxy } : null;
    }
  } catch {
    return null;
  }
  return null;
}

/** Auto-detect and parse raw subscription or pasted proxy list text (with size & node caps). */
export function parseSubscriptionContent(rawText: string): ParsedSubscriptionResult {
  if (Buffer.byteLength(rawText, "utf8") > MAX_SUBSCRIPTION_BYTES) {
    throw new Error("subscription content exceeds 10 MB limit");
  }
  const trimmed = rawText.replace(/^\uFEFF/, "").trim();
  if (!trimmed) return { format: "uri", nodes: [], skipped: 0 };

  // 1. sing-box JSON format
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as { outbounds?: unknown };
      if (Array.isArray(parsed.outbounds)) {
        const nodes: ParsedPoolNode[] = [];
        let skipped = 0;
        for (const item of parsed.outbounds) {
          if (!item || typeof item !== "object") continue;
          const t = String((item as any).type ?? "").toLowerCase();
          if (["direct", "block", "dns", "selector", "urltest"].includes(t)) continue;
          if (nodes.length >= MAX_SUBSCRIPTION_NODES) {
            skipped++;
            continue;
          }
          const converted = singBoxOutboundToNode(item as Record<string, any>);
          if (converted && isSafeImportedNode(converted.proxy)) nodes.push(converted);
          else skipped++;
        }
        return { format: "singbox-json", nodes, skipped };
      }
    } catch {
      // Fall through to other formats
    }
  }

  // 2. Clash / Mihomo YAML format (allow inline comment after `proxies:`; count YAML aliases outside quoted strings/comments; R8 P2-2 / R11 P3-4 / R14 P3-1 fix)
  if (/^\s*proxies\s*:\s*(?:#.*)?$/m.test(trimmed)) {
    let aliasCount = 0;
    let quote = "";
    let inComment = false;
    let prevChar = "\n";
    for (let i = 0; i < trimmed.length; i++) {
      const ch = trimmed[i]!;
      if (inComment) {
        if (ch === "\n") { inComment = false; prevChar = "\n"; }
        continue;
      }
      if (quote) {
        if (quote === "\"" && ch === "\\" && i + 1 < trimmed.length) { i++; continue; }
        if (quote === "'" && ch === "'" && trimmed[i + 1] === "'") { i++; continue; }
        if (ch === quote) quote = "";
        prevChar = "x";
        continue;
      }
      if (ch === "\"" || ch === "'") { quote = ch; prevChar = ch; continue; }
      if (ch === "#" && (prevChar === "\n" || /\s/.test(prevChar))) { inComment = true; continue; }
      if (ch === "*" && (prevChar === "\n" || /[\s,\[{:;]/.test(prevChar))) {
        const next = trimmed[i + 1] ?? "";
        if (/[A-Za-z0-9_.-]/.test(next)) {
          aliasCount++;
          if (aliasCount > MAX_YAML_ALIASES) {
            throw new Error("subscription YAML contains too many alias references");
          }
        }
      }
      prevChar = ch;
    }
    const entries = parseClashYamlProxies(trimmed);
    const nodes: ParsedPoolNode[] = [];
    let skipped = 0;
    for (const entry of entries) {
      if (nodes.length >= MAX_SUBSCRIPTION_NODES) {
        skipped++;
        continue;
      }
      const converted = clashProxyToSpec(entry);
      if (converted && isSafeImportedNode(converted.proxy)) nodes.push(converted);
      else skipped++;
    }
    if (nodes.length > 0 || entries.length > 0) {
      return { format: "clash-yaml", nodes, skipped };
    }
  }

  // 3. Direct URI / host:port lines
  const directLines = trimmed.split(/\r?\n/);
  const hasExplicitScheme = directLines.some((line) => /^[a-z][a-z0-9+.-]*:\/\//i.test(line.trim()));
  if (hasExplicitScheme) {
    return { format: "uri", ...tryParseUriLines(directLines) };
  }

  // 4. Base64-encoded URI list (typical V2Ray subscription body)
  if (!trimmed.includes(":") && /^[A-Za-z0-9+/=_\-\r\n]+$/.test(trimmed)) {
    try {
      const decoded = decodeBase64Flexible(trimmed);
      const decodedLines = decoded.split(/\r?\n/);
      if (decodedLines.some((line) => /^[a-z][a-z0-9+.-]*:\/\//i.test(line.trim()))) {
        return { format: "base64", ...tryParseUriLines(decodedLines) };
      }
    } catch {
      // Fall through
    }
  }

  // 5. Fallback: plain host:port[:user:pass] lines
  return { format: "uri", ...tryParseUriLines(directLines) };
}

export interface FetchSubscriptionOptions {
  fetchFn?: typeof fetch;
  lookupFn?: (hostname: string) => Promise<Array<{ address: string; family?: number }>>;
  dohFetchFn?: typeof fetch;
  timeoutMs?: number;
  /** Optional HTTP proxy URL (e.g. local Clash http://127.0.0.1:7897) to fetch blocked subscription URLs. */
  proxyUrl?: string;
  /** Test-only escape hatch for loopback mock servers. */
  allowPrivateHosts?: boolean;
}

interface PinnedDnsRecord {
  address: string;
  family: 4 | 6;
}

async function assertSafeSubscriptionUrl(url: URL, opts: FetchSubscriptionOptions): Promise<PinnedDnsRecord[]> {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("subscription URL must use http or https");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (isForbiddenRemoteServerHost(host)) {
    throw new Error("subscription URL host is forbidden");
  }
  if (opts.allowPrivateHosts) return [];
  if (isPrivateOrReservedHost(host)) {
    throw new Error("subscription URL must not point to loopback or private network addresses");
  }
  // Check DNS resolution against forbidden/private/loopback IPs (handling host Clash/Mihomo TUN Fake-IP 198.18.0.0/15 via DoH; P0-1 fix).
  if ((!opts.fetchFn || opts.lookupFn) && isIP(host) === 0) {
    let resolved: Array<{ address: string; family?: number }>;
    try {
      resolved = opts.lookupFn
        ? await opts.lookupFn(host)
        : await dnsLookup(host, { all: true });
    } catch {
      if (!opts.proxyUrl) {
        throw new Error("subscription URL hostname could not be resolved safely");
      }
      resolved = [];
    }
    if (!resolved.length && !opts.proxyUrl) {
      throw new Error("subscription URL hostname returned no DNS records");
    }
    const nonFake = resolved.filter((rec) => !isTunFakeIp(rec.address));
    for (const record of nonFake) {
      if (isForbiddenRemoteServerHost(record.address) || isPrivateOrReservedHost(record.address)) {
        throw new Error("subscription URL resolved to a loopback or private network address");
      }
    }
    if (resolved.length > 0 && nonFake.length === 0) {
      // Host OS TUN returned Fake-IP (198.18.0.0/15 or fc00::/18): verify real public IP via pure-IP DoH and pin it for both direct and Local Clash fetches (R13 P2-7 fix).
      const doh = await resolvePublicIpsViaDoh(host, { fetchFn: opts.dohFetchFn });
      if (doh.sawForbidden) {
        throw new Error("subscription URL resolved to a loopback or private network address");
      }
      const pinned = doh.publicIps
        .map((ip) => {
          const fam = isIP(ip);
          return fam === 4 || fam === 6 ? { address: ip, family: fam as 4 | 6 } : null;
        })
        .filter((item): item is PinnedDnsRecord => item !== null);
      if (!pinned.length) {
        throw new Error("subscription URL hostname could not be resolved to a public IP via DoH");
      }
      return pinned;
    }
    if (!resolved.length && opts.proxyUrl) {
      const doh = await resolvePublicIpsViaDoh(host, { fetchFn: opts.dohFetchFn });
      if (doh.sawForbidden) {
        throw new Error("subscription URL resolved to a loopback or private network address");
      }
      const pinned = doh.publicIps
        .map((ip) => {
          const fam = isIP(ip);
          return fam === 4 || fam === 6 ? { address: ip, family: fam as 4 | 6 } : null;
        })
        .filter((item): item is PinnedDnsRecord => item !== null);
      // Fail-Closed even under useLocalClash if neither OS DNS nor DoH resolves a valid public IP (R14 P1-2 fix).
      if (!pinned.length) {
        throw new Error("subscription URL hostname could not be resolved to a public IP via DoH");
      }
      return pinned;
    }
    const pinnedNonFake = nonFake
      .map((rec) => {
        const fam = isIP(rec.address);
        return fam === 4 || fam === 6 ? { address: rec.address, family: fam as 4 | 6 } : null;
      })
      .filter((item): item is PinnedDnsRecord => item !== null);
    if (!pinnedNonFake.length) {
      throw new Error("subscription URL hostname returned no usable public IP records");
    }
    return pinnedNonFake;
  }
  return [];
}

/**
 * O(N) incremental RFC 9112 HTTP/1.1 chunked transfer-coding decoder (eliminates O(N^2) Buffer.concat re-scans; R9 P2-5 fix).
 */
class IncrementalChunkedDecoder {
  private state: "size" | "data" | "data_cr" | "data_lf" | "trailers" | "done" = "size";
  private lineBuf = "";
  private chunkRemaining = 0;
  private readonly chunks: Buffer[] = [];
  private decodedBytes = 0;
  private trailerBytes = 0;

  constructor(private readonly maxBytes: number) {}

  get done(): boolean {
    return this.state === "done";
  }

  feed(buf: Buffer): boolean {
    let pos = 0;
    while (pos < buf.length && this.state !== "done") {
      if (this.state === "size") {
        const nl = buf.indexOf(0x0a, pos);
        const lineContribution = nl < 0 ? (buf.length - pos) : (nl - pos + 1);
        if (this.lineBuf.length + lineContribution > 4096) {
          throw new Error("malformed chunked HTTP size line");
        }
        if (nl < 0) {
          this.lineBuf += buf.subarray(pos).toString("latin1");
          return false;
        }
        this.lineBuf += buf.subarray(pos, nl + 1).toString("latin1");
        pos = nl + 1;
        if (!this.lineBuf.endsWith("\r\n")) throw new Error("malformed chunked HTTP response");
        const sizeHex = this.lineBuf.slice(0, -2).split(";")[0]!.trim();
        this.lineBuf = "";
        if (!/^[0-9a-fA-F]+$/.test(sizeHex)) throw new Error("malformed chunked HTTP size");
        const chunkSize = Number.parseInt(sizeHex, 16);
        if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) throw new Error("malformed chunked HTTP size");
        if (chunkSize === 0) {
          this.state = "trailers";
        } else {
          if (this.decodedBytes + chunkSize > this.maxBytes) {
            throw new Error("subscription response exceeds 10 MB limit");
          }
          this.chunkRemaining = chunkSize;
          this.state = "data";
        }
      } else if (this.state === "data") {
        const take = Math.min(this.chunkRemaining, buf.length - pos);
        if (take > 0) {
          this.chunks.push(buf.subarray(pos, pos + take));
          this.decodedBytes += take;
          this.chunkRemaining -= take;
          pos += take;
        }
        if (this.chunkRemaining === 0) {
          this.state = "data_cr";
        }
      } else if (this.state === "data_cr") {
        if (buf[pos] !== 0x0d) throw new Error("malformed chunked HTTP chunk framing");
        pos++;
        this.state = "data_lf";
      } else if (this.state === "data_lf") {
        if (buf[pos] !== 0x0a) throw new Error("malformed chunked HTTP chunk framing");
        pos++;
        this.state = "size";
      } else if (this.state === "trailers") {
        const nl = buf.indexOf(0x0a, pos);
        if (nl < 0) {
          const piece = buf.subarray(pos).toString("latin1");
          this.lineBuf += piece;
          this.trailerBytes += piece.length;
          if (this.trailerBytes > 64 * 1024) throw new Error("chunked HTTP trailers too large");
          return false;
        }
        const piece = buf.subarray(pos, nl + 1).toString("latin1");
        this.lineBuf += piece;
        this.trailerBytes += piece.length;
        pos = nl + 1;
        if (this.trailerBytes > 64 * 1024) throw new Error("chunked HTTP trailers too large");
        if (!this.lineBuf.endsWith("\r\n")) throw new Error("malformed chunked HTTP trailers");
        const isEmpty = this.lineBuf === "\r\n";
        this.lineBuf = "";
        if (isEmpty) {
          this.state = "done";
          return true;
        }
      }
    }
    return this.state === "done";
  }

  finish(): Buffer {
    if (this.state !== "done") throw new Error("truncated chunked HTTP response");
    return Buffer.concat(this.chunks, this.decodedBytes);
  }
}

/**
 * Direct HTTP/HTTPS GET connecting strictly to pre-validated public IP records via
 * `tls.connect` (with explicit cleaned `servername` SNI + `rejectUnauthorized: true`) or `net.connect`,
 * with deterministic per-IP timeout and sequential multi-IP fallback.
 * Bypasses Bun 1.2.21's `node:https` `lookup`/`createConnection` SNI bugs (P0-2 / P3-2 fix).
 */
export async function fetchSubscriptionWithPinnedLookup(
  url: URL,
  pinnedRecords: PinnedDnsRecord[],
  headers: Record<string, string>,
  timeoutMs: number,
  maxBytes: number,
  proxyUrl?: string,
): Promise<{ status: number; location: string | null; userInfoHeader: string | null; bodyText: string }> {
  const isHttps = url.protocol === "https:";
  const cleanHost = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const targetPort = Number(url.port) || (isHttps ? 443 : 80);
  const hostHeaderBase = isIP(cleanHost) === 6 ? `[${cleanHost}]` : cleanHost;
  const hostHeader = url.port ? `${hostHeaderBase}:${url.port}` : hostHeaderBase;
  const parsedProxy = proxyUrl ? new URL(proxyUrl) : null;
  if (parsedProxy && parsedProxy.protocol !== "http:") {
    throw new Error("subscription proxyUrl must use http://");
  }
  const proxyHost = parsedProxy ? parsedProxy.hostname.replace(/^\[|\]$/g, "") : "";
  const proxyPort = parsedProxy ? (Number(parsedProxy.port) || 80) : 0;
  const proxyAuthHeader = parsedProxy && (parsedProxy.username || parsedProxy.password)
    ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(parsedProxy.username)}:${decodeURIComponent(parsedProxy.password)}`).toString("base64")}\r\n`
    : "";
  const reqPath = `${url.pathname || "/"}${url.search}`;
  const MAX_HEADER_BYTES = 64 * 1024;
  const deadline = Date.now() + timeoutMs;
  let lastError: Error = new Error("subscription request failed");

  for (let i = 0; i < pinnedRecords.length; i++) {
    const rec = pinnedRecords[i]!;
    const remaining = Math.max(500, deadline - Date.now());
    const attemptsLeft = pinnedRecords.length - i;
    const attemptTimeout = attemptsLeft > 1
      ? Math.max(1_000, Math.min(remaining, Math.floor(remaining / attemptsLeft)))
      : remaining;

    try {
      return await new Promise((resolveReq, rejectReq) => {
        let settled = false;
        let receivedHeaders = false;
        let attemptTimer: ReturnType<typeof setTimeout> | undefined;
        let activeSock: net.Socket | null = null;
        const clearTimer = () => {
          if (attemptTimer !== undefined) {
            clearTimeout(attemptTimer);
            attemptTimer = undefined;
          }
        };

        const finishOk = (value: { status: number; location: string | null; userInfoHeader: string | null; bodyText: string }) => {
          if (settled) return;
          settled = true;
          clearTimer();
          try { activeSock?.destroy(); } catch {}
          resolveReq(value);
        };
        const finishErr = (err: Error, retryable: boolean) => {
          if (settled) return;
          settled = true;
          clearTimer();
          try { activeSock?.destroy(); } catch {}
          (err as Error & { _retryable?: boolean })._retryable = retryable;
          rejectReq(err);
        };

        const headerLines = [
          `GET ${reqPath} HTTP/1.1`,
          `Host: ${hostHeader}`,
          ...Object.entries(headers)
            .filter(([k]) => !/^(?:host|connection|accept-encoding)$/i.test(k))
            .map(([k, v]) => `${k.replace(/[\r\n]/g, "")}: ${v.replace(/[\r\n]/g, "")}`),
          "Accept-Encoding: identity",
          "Connection: close",
          "",
          "",
        ];
        const rawReq = headerLines.join("\r\n");

        const attachHttpSocket = (sock: net.Socket, writeImmediately: boolean) => {
          activeSock = sock;
          const onReady = () => {
            if (settled) return;
            if (isHttps && !(sock as tls.TLSSocket).authorized) {
              finishErr(new Error(`TLS certificate verification failed: ${(sock as tls.TLSSocket).authorizationError ?? "unauthorized"}`), false);
              return;
            }
            sock.write(rawReq);
          };
          if (writeImmediately) onReady();
          else sock.once(isHttps ? "secureConnect" : "connect", onReady);

          let headBuf: Buffer = Buffer.alloc(0);
          let interimHeaderCount = 0;
          let status = 0;
          let resHeaders: Record<string, string> = {};
          let isChunked = false;
          let chunkedDecoder: IncrementalChunkedDecoder | null = null;
          let expectedLen: number | null = null;
          const bodyChunks: Buffer[] = [];
          let bodyBytes = 0;

          const finalizeBody = () => {
            if (settled) return;
            try {
              let body: Buffer;
              if (isChunked && chunkedDecoder) {
                body = chunkedDecoder.finish();
              } else {
                body = Buffer.concat(bodyChunks, bodyBytes);
                if (expectedLen !== null) {
                  if (body.length < expectedLen) {
                    throw new Error("truncated HTTP subscription response body");
                  }
                  if (body.length > expectedLen) {
                    body = body.subarray(0, expectedLen);
                  }
                }
              }
              const encoding = (resHeaders["content-encoding"] ?? "").trim().toLowerCase();
              // Skip zlib decompression on empty responses (e.g. 404 with Content-Encoding: gzip and Content-Length: 0; R14 P3-2 fix).
              if (body.length > 0) {
                if (encoding === "gzip" || encoding === "x-gzip") {
                  body = gunzipSync(body, { maxOutputLength: maxBytes });
                } else if (encoding === "deflate") {
                  body = inflateSync(body, { maxOutputLength: maxBytes });
                } else if (encoding === "br") {
                  body = brotliDecompressSync(body, { maxOutputLength: maxBytes });
                }
              }
              finishOk({
                status,
                location: resHeaders.location ?? null,
                userInfoHeader: resHeaders["subscription-userinfo"] ?? null,
                bodyText: body.toString("utf8"),
              });
            } catch (err) {
              finishErr(err instanceof Error ? err : new Error(String(err)), false);
            }
          };

          const pushBody = (buf: Buffer) => {
            if (isChunked && chunkedDecoder) {
              try {
                if (buf.length > 0 && chunkedDecoder.feed(buf)) {
                  finalizeBody();
                }
              } catch (err) {
                finishErr(err instanceof Error ? err : new Error(String(err)), false);
              }
              return;
            }
            if (buf.length > 0) {
              bodyBytes += buf.byteLength;
              if (bodyBytes > maxBytes) {
                finishErr(new Error("subscription response exceeds 10 MB limit"), false);
                return;
              }
              bodyChunks.push(buf);
            }
            if (expectedLen !== null && bodyBytes >= expectedLen) {
              finalizeBody();
            }
          };

          sock.on("data", (chunk: Buffer | Uint8Array) => {
            if (settled) return;
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (!receivedHeaders) {
              headBuf = headBuf.length ? Buffer.concat([headBuf, buf]) : buf;
              while (!receivedHeaders) {
                const sepIdx = headBuf.indexOf("\r\n\r\n");
                if (sepIdx < 0 ? headBuf.byteLength > MAX_HEADER_BYTES : sepIdx > MAX_HEADER_BYTES) {
                  finishErr(new Error("subscription response headers too large"), false);
                  return;
                }
                if (sepIdx < 0) return;
                const headText = headBuf.subarray(0, sepIdx).toString("latin1");
                headBuf = headBuf.subarray(sepIdx + 4);
                const lines = headText.split("\r\n");
                const statusMatch = (lines[0] ?? "").match(/^HTTP\/1\.[01]\s+(\d{3})\b/i);
                if (!statusMatch) {
                  finishErr(new Error("invalid HTTP response from subscription server"), false);
                  return;
                }
                status = Number(statusMatch[1]);
                // Skip RFC 9110 1xx interim informational responses (e.g. 103 Early Hints, 100 Continue; R9 P3-1 fix).
                if (status >= 100 && status < 200) {
                  interimHeaderCount++;
                  if (interimHeaderCount > 8) {
                    finishErr(new Error("too many interim 1xx HTTP responses"), false);
                    return;
                  }
                  continue;
                }
                receivedHeaders = true;
                const extra = headBuf;
                headBuf = Buffer.alloc(0);
                resHeaders = {};
                for (let li = 1; li < lines.length; li++) {
                  const line = lines[li]!;
                  const colon = line.indexOf(":");
                  if (colon <= 0) continue;
                  const hk = line.slice(0, colon).trim().toLowerCase();
                  const hv = line.slice(colon + 1).trim();
                  if (!hk) continue;
                  if (hk === "content-length") {
                    if (!/^\d+$/.test(hv)) {
                      finishErr(new Error("invalid Content-Length header"), false);
                      return;
                    }
                    if (hk in resHeaders && resHeaders[hk] !== hv) {
                      finishErr(new Error("conflicting Content-Length headers"), false);
                      return;
                    }
                    resHeaders[hk] = hv;
                  } else if (hk in resHeaders) {
                    resHeaders[hk] = `${resHeaders[hk]}, ${hv}`;
                  } else {
                    resHeaders[hk] = hv;
                  }
                }
                if (status === 204 || status === 304 || (status >= 300 && status < 400)) {
                  finishOk({
                    status,
                    location: status >= 300 && status < 400 ? (resHeaders.location ?? null) : null,
                    userInfoHeader: resHeaders["subscription-userinfo"] ?? null,
                    bodyText: "",
                  });
                  return;
                }
                isChunked = /\bchunked\b/i.test(resHeaders["transfer-encoding"] ?? "");
                if (isChunked) {
                  chunkedDecoder = new IncrementalChunkedDecoder(maxBytes);
                } else if (resHeaders["content-length"] !== undefined) {
                  const cl = Number(resHeaders["content-length"]);
                  if (!Number.isSafeInteger(cl) || cl < 0) {
                    finishErr(new Error("invalid Content-Length header"), false);
                    return;
                  }
                  if (cl > maxBytes) {
                    finishErr(new Error("subscription response exceeds 10 MB limit"), false);
                    return;
                  }
                  expectedLen = cl;
                }
                pushBody(extra);
                return;
              }
              return;
            }
            pushBody(buf);
          });

          sock.once("end", () => {
            if (settled) return;
            if (!receivedHeaders) {
              finishErr(new Error("subscription server closed connection before sending headers"), true);
              return;
            }
            finalizeBody();
          });

          sock.once("error", (err) => {
            const e = err instanceof Error ? err : new Error(String(err));
            const code = String((e as NodeJS.ErrnoException).code ?? "");
            const isCertErr = /CERT|TLS|SSL|ALTNAME|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code)
              || /certificate|altname|self[- ]signed|unable to verify/i.test(e.message);
            finishErr(e, !receivedHeaders && !isCertErr);
          });
        };

        attemptTimer = setTimeout(() => {
          finishErr(new Error("subscription request timed out"), !receivedHeaders);
        }, attemptTimeout);

        if (parsedProxy) {
          // Tunnel strictly to the pinned public IP through Local Clash via HTTP CONNECT so Local Clash never re-resolves the hostname (R13 P2-7 fix).
          const pinnedAuthority = `${rec.family === 6 ? `[${rec.address}]` : rec.address}:${targetPort}`;
          const tunnelSock = net.connect({ host: proxyHost, port: proxyPort });
          activeSock = tunnelSock;
          let connectBuf: Buffer = Buffer.alloc(0);
          tunnelSock.once("connect", () => {
            if (settled) return;
            tunnelSock.write(`CONNECT ${pinnedAuthority} HTTP/1.1\r\nHost: ${pinnedAuthority}\r\n${proxyAuthHeader}Connection: keep-alive\r\n\r\n`);
          });
          const onTunnelData = (chunk: Buffer | Uint8Array) => {
            if (settled) return;
            connectBuf = connectBuf.length ? Buffer.concat([connectBuf, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]) : (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            const headerEnd = connectBuf.indexOf("\r\n\r\n");
            if (headerEnd < 0) {
              if (connectBuf.byteLength > 16 * 1024) {
                finishErr(new Error("subscription proxy CONNECT response headers too large"), false);
              }
              return;
            }
            const firstLine = connectBuf.subarray(0, headerEnd).toString("latin1").split("\r\n")[0] ?? "";
            const m = firstLine.match(/^HTTP\/1\.[01]\s+(\d{3})\b/i);
            if (!m || Number(m[1]) !== 200) {
              finishErr(new Error(`subscription proxy CONNECT failed: ${firstLine || "bad response"}`), true);
              return;
            }
            const leftover = connectBuf.subarray(headerEnd + 4);
            tunnelSock.removeListener("data", onTunnelData);
            tunnelSock.removeAllListeners("error");
            tunnelSock.removeAllListeners("close");
            if (isHttps) {
              const tlsSock = tls.connect({
                socket: tunnelSock,
                ...(isIP(cleanHost) === 0 ? { servername: cleanHost } : {}),
                ALPNProtocols: ["http/1.1"],
                rejectUnauthorized: true,
              });
              attachHttpSocket(tlsSock, false);
            } else {
              attachHttpSocket(tunnelSock, true);
              if (leftover.length > 0) tunnelSock.emit("data", leftover);
            }
          };
          tunnelSock.on("data", onTunnelData);
          tunnelSock.once("error", (err) => finishErr(err instanceof Error ? err : new Error(String(err)), true));
          tunnelSock.once("close", () => {
            if (!settled) finishErr(new Error("subscription proxy CONNECT closed unexpectedly"), true);
          });
        } else {
          const sock: net.Socket = isHttps
            ? tls.connect({
                host: rec.address,
                port: targetPort,
                ...(isIP(cleanHost) === 0 ? { servername: cleanHost } : {}),
                ALPNProtocols: ["http/1.1"],
                rejectUnauthorized: true,
              })
            : net.connect({ host: rec.address, port: targetPort });
          attachHttpSocket(sock, false);
        }
      });
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
      const retryable = (lastError as Error & { _retryable?: boolean })._retryable === true;
      if (!retryable || i === pinnedRecords.length - 1 || Date.now() >= deadline) {
        throw lastError;
      }
    }
  }
  throw lastError;
}

async function readResponseTextCapped(response: Response, maxBytes: number): Promise<string> {
  const contentLength = Number(response.headers.get("content-length") ?? 0);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new Error("subscription response exceeds 10 MB limit");
  }
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error("subscription response exceeds 10 MB limit");
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error("subscription response exceeds 10 MB limit");
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Fetch a remote http(s) proxy subscription URL and parse its nodes + userinfo header (SSRF & size hardened). */
export async function fetchProxySubscription(
  rawUrl: string,
  opts: FetchSubscriptionOptions = {},
): Promise<ParsedSubscriptionResult & { userInfo?: SubscriptionUserInfo }> {
  let currentUrl: URL;
  try {
    currentUrl = new URL(rawUrl.trim());
  } catch {
    throw new Error("invalid subscription URL");
  }
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  let bodyText = "";
  let userInfoHeader: string | null = null;
  let gotResponse = false;

  for (let hop = 0; hop <= MAX_SUBSCRIPTION_REDIRECTS; hop++) {
    const pinnedRecords = await assertSafeSubscriptionUrl(currentUrl, opts);
    const headers: Record<string, string> = {
      "User-Agent": "clash.meta/v1.19.34",
      Accept: "*/*",
    };
    let status: number;
    let location: string | null;
    // Pin validated public IPs on both direct and Local Clash HTTP/HTTPS requests (tunneling CONNECT <pinnedIp> through proxyUrl; P1-4 / R13 P2-7 fix).
    if (pinnedRecords.length > 0 && !opts.fetchFn) {
      const pinnedRes = await fetchSubscriptionWithPinnedLookup(
        currentUrl,
        pinnedRecords,
        headers,
        timeoutMs,
        MAX_SUBSCRIPTION_BYTES,
        opts.proxyUrl,
      );
      status = pinnedRes.status;
      location = pinnedRes.location;
      userInfoHeader = pinnedRes.userInfoHeader;
      bodyText = pinnedRes.bodyText;
    } else {
      const init: RequestInit & { proxy?: string } = {
        method: "GET",
        redirect: "manual",
        headers,
        signal: AbortSignal.timeout(timeoutMs),
        ...(opts.proxyUrl ? { proxy: opts.proxyUrl } : {}),
      };
      const res = await fetchFn(currentUrl.toString(), init);
      status = res.status;
      location = res.headers.get("location");
      if (!(status >= 300 && status < 400)) {
        if (!res.ok) {
          throw new Error(`subscription server returned HTTP ${status}`);
        }
        userInfoHeader = res.headers.get("subscription-userinfo");
        bodyText = await readResponseTextCapped(res, MAX_SUBSCRIPTION_BYTES);
      }
    }
    if (status >= 300 && status < 400) {
      if (!location) throw new Error(`subscription server returned redirect HTTP ${status} without Location`);
      if (hop === MAX_SUBSCRIPTION_REDIRECTS) throw new Error("subscription URL exceeded maximum redirect hops");
      try {
        currentUrl = new URL(location, currentUrl);
      } catch {
        throw new Error("subscription redirect Location is invalid");
      }
      continue;
    }
    if (status < 200 || status >= 300) {
      throw new Error(`subscription server returned HTTP ${status}`);
    }
    gotResponse = true;
    break;
  }

  if (!gotResponse) throw new Error("subscription request produced no response");
  const parsed = parseSubscriptionContent(bodyText);
  const userInfo = parseSubscriptionUserInfo(userInfoHeader);
  return { ...parsed, ...(userInfo ? { userInfo } : {}) };
}
