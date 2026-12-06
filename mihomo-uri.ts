/**
 * Parser, validator, and strict sanitizer for Mihomo (Clash Meta) proxy share URIs
 * and native Mihomo YAML proxy objects.
 *
 * Supports share URIs: vless, vmess, trojan, ss (shadowsocks incl. SS-2022),
 * hysteria2 / hy2, tuic, wireguard / wg, anytls.
 * Supports native Mihomo YAML protocols: all of the above plus hysteria, ssr,
 * snell, ssh, mieru — always filtered through a strict per-protocol field allowlist
 * so untrusted subscriptions cannot inject interface-name, routing-mark,
 * dialer-proxy, or filesystem-reading keys (ca, certificate, client-cert, etc.).
 */

import { isIP } from "node:net";
import type { MihomoProxyType, ProxyType } from "./types.ts";

export const MIHOMO_URI_PROXY_TYPES = new Set<MihomoProxyType>([
  "vless",
  "vmess",
  "trojan",
  "ss",
  "hysteria2",
  "tuic",
  "wireguard",
  "anytls",
]);

export const MIHOMO_PROXY_TYPES = new Set<MihomoProxyType>([
  "vless",
  "vmess",
  "trojan",
  "ss",
  "hysteria2",
  "tuic",
  "wireguard",
  "anytls",
  "hysteria",
  "ssr",
  "snell",
  "ssh",
  "mieru",
]);

export function isMihomoProxyType(value: unknown): value is MihomoProxyType {
  return typeof value === "string" && MIHOMO_PROXY_TYPES.has(value as MihomoProxyType);
}

export function normalizeMihomoScheme(scheme: string): MihomoProxyType | null {
  const s = scheme.trim().toLowerCase().replace(/:$/, "");
  if (s === "vless") return "vless";
  if (s === "vmess") return "vmess";
  if (s === "trojan") return "trojan";
  if (s === "ss" || s === "shadowsocks") return "ss";
  if (s === "hysteria2" || s === "hy2") return "hysteria2";
  if (s === "hysteria") return "hysteria";
  if (s === "tuic") return "tuic";
  if (s === "wireguard" || s === "wg") return "wireguard";
  if (s === "anytls") return "anytls";
  if (s === "ssr") return "ssr";
  if (s === "snell") return "snell";
  if (s === "ssh") return "ssh";
  if (s === "mieru") return "mieru";
  return null;
}

export function normalizeMihomoUriScheme(scheme: string): MihomoProxyType | null {
  const normalized = normalizeMihomoScheme(scheme);
  return normalized && MIHOMO_URI_PROXY_TYPES.has(normalized) ? normalized : null;
}

export interface MihomoTlsConfig {
  enabled: boolean;
  serverName?: string;
  insecure?: boolean;
  alpn?: string[];
  fingerprint?: string;
  reality?: {
    enabled: boolean;
    publicKey: string;
    shortId?: string;
  };
}

export interface MihomoTransportConfig {
  type: "ws" | "grpc" | "http" | "h2" | "httpupgrade" | "xhttp";
  path?: string;
  host?: string;
  headers?: Record<string, string>;
  serviceName?: string;
}

export interface ParsedVlessNode {
  type: "vless";
  host: string;
  port: number;
  label: string;
  uri: string;
  uuid: string;
  flow?: string;
  packetEncoding?: string;
  tls?: MihomoTlsConfig;
  transport?: MihomoTransportConfig;
}

export interface ParsedVmessNode {
  type: "vmess";
  host: string;
  port: number;
  label: string;
  uri: string;
  uuid: string;
  alterId: number;
  security: string;
  tls?: MihomoTlsConfig;
  transport?: MihomoTransportConfig;
}

export interface ParsedTrojanNode {
  type: "trojan";
  host: string;
  port: number;
  label: string;
  uri: string;
  password: string;
  tls?: MihomoTlsConfig;
  transport?: MihomoTransportConfig;
}

export interface ParsedShadowsocksNode {
  type: "ss";
  host: string;
  port: number;
  label: string;
  uri: string;
  method: string;
  password: string;
  plugin?: string;
  pluginOpts?: string;
}

export interface ParsedHysteria2Node {
  type: "hysteria2";
  host: string;
  port: number;
  label: string;
  uri: string;
  password: string;
  upMbps?: number;
  downMbps?: number;
  obfs?: { type: string; password: string };
  tls: MihomoTlsConfig;
}

export interface ParsedTuicNode {
  type: "tuic";
  host: string;
  port: number;
  label: string;
  uri: string;
  uuid: string;
  password: string;
  ip?: string;
  disableSni?: boolean;
  congestionControl?: string;
  udpRelayMode?: string;
  zeroRttHandshake?: boolean;
  tls: MihomoTlsConfig;
}

export interface ParsedWireGuardNode {
  type: "wireguard";
  host: string;
  port: number;
  label: string;
  uri: string;
  privateKey: string;
  peerPublicKey: string;
  preSharedKey?: string;
  localAddresses: string[];
  reserved?: number[];
  mtu?: number;
}

export interface ParsedAnyTlsNode {
  type: "anytls";
  host: string;
  port: number;
  label: string;
  uri: string;
  password: string;
  tls: MihomoTlsConfig;
}

export type ParsedMihomoNode =
  | ParsedVlessNode
  | ParsedVmessNode
  | ParsedTrojanNode
  | ParsedShadowsocksNode
  | ParsedHysteria2Node
  | ParsedTuicNode
  | ParsedWireGuardNode
  | ParsedAnyTlsNode;

export function decodeBase64Flexible(raw: string): string {
  const cleaned = raw.trim().replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  const padded = cleaned.length % 4 === 0 ? cleaned : cleaned + "=".repeat(4 - (cleaned.length % 4));
  return Buffer.from(padded, "base64").toString("utf8");
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [parts[0]!, parts[1]!, parts[2]!, parts[3]!];
}

function parseIpv6Groups(raw: string): number[] | null {
  let clean = raw.trim().replace(/^\[|\]$/g, "").toLowerCase();
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx >= 0) clean = clean.slice(0, zoneIdx);
  if (isIP(clean) !== 6) return null;

  // Handle trailing dotted IPv4 embedded in IPv6 (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(":");
  if (lastColon >= 0 && clean.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(clean.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const full = [...left, ...Array.from({ length: Math.max(0, missing) }, () => "0"), ...right];
  if (full.length !== 8) return null;
  const groups = full.map((h) => Number.parseInt(h, 16));
  if (groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function extractEmbeddedIpv4(groups: number[]): [number, number, number, number] | null {
  const isAllZeroPrefix = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0;
  // IPv4-mapped ::ffff:0:0/96, IPv4-translated ::ffff:0:0:0/96, or IPv4-compatible ::/96
  const isV4Mapped = isAllZeroPrefix && groups[5] === 0xffff;
  const isV4Translated = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0
    && groups[4] === 0xffff && groups[5] === 0;
  const isV4Compat = isAllZeroPrefix && groups[5] === 0 && (groups[6] !== 0 || groups[7]! > 1);
  // Well-known NAT64 64:ff9b::/96 and local NAT64 64:ff9b:1::/48
  const isNat64 = groups[0] === 0x0064 && groups[1] === 0xff9b && (
    (groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0)
    || groups[2] === 0x0001
  );
  if (isV4Mapped || isV4Translated || isV4Compat || isNat64) {
    return [
      (groups[6]! >>> 8) & 0xff,
      groups[6]! & 0xff,
      (groups[7]! >>> 8) & 0xff,
      groups[7]! & 0xff,
    ];
  }
  // 6to4 2002::/16 embeds IPv4 in groups[1] and groups[2]
  if (groups[0] === 0x2002) {
    return [
      (groups[1]! >>> 8) & 0xff,
      groups[1]! & 0xff,
      (groups[2]! >>> 8) & 0xff,
      groups[2]! & 0xff,
    ];
  }
  return null;
}

function isIpv6SpecialOrTransitional(groups: number[]): boolean {
  // Unspecified ::
  if (groups.every((g) => g === 0)) return true;
  // Link-local fe80::/10, multicast ff00::/8, ULA fc00::/7
  if ((groups[0]! & 0xffc0) === 0xfe80) return true;
  if ((groups[0]! & 0xff00) === 0xff00) return true;
  if ((groups[0]! & 0xfe00) === 0xfc00) return true;
  // Discard-only 100::/64
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
  // IPv4-translated ::ffff:0:0:0/96
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) return true;
  // 6to4 2002::/16
  if (groups[0] === 0x2002) return true;
  // Local-use NAT64 64:ff9b:1::/48 & well-known NAT64 64:ff9b::/96
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && (
    groups[2] === 0x0001
    || (groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0)
  )) return true;
  // Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
  if (groups[0] === 0x2001 && groups[1] === 0x0000) return true;
  if (groups[0] === 0x2001 && groups[1] === 0x0002 && groups[2] === 0x0000) return true;
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;
  return false;
}

function isIpv4Loopback(v4: [number, number, number, number]): boolean {
  return v4[0] === 127;
}

function isIpv4ForbiddenRemote(v4: [number, number, number, number]): boolean {
  // Unspecified 0.0.0.0/8, Alibaba Cloud IMDS 100.100.100.200/32, link-local / cloud metadata 169.254.0.0/16, TUN Fake-IP / RFC 2544 198.18.0.0/15, multicast/reserved 224.0.0.0/4+
  if (v4[0] === 0) return true;
  if (v4[0] === 100 && v4[1] === 100 && v4[2] === 100 && v4[3] === 200) return true;
  if (v4[0] === 169 && v4[1] === 254) return true;
  if (isIpv4TunFakeIp(v4)) return true;
  if (v4[0] >= 224) return true;
  return false;
}

function isIpv4TunFakeIp(v4: [number, number, number, number]): boolean {
  return v4[0] === 198 && (v4[1] === 18 || v4[1] === 19);
}

/** True when an IP belongs to Clash/Mihomo TUN Fake-IP ranges (IPv4 198.18.0.0/15 or IPv6 fc00::/18; R13 P2-7 fix). */
export function isTunFakeIp(ip: string): boolean {
  const normalized = normalizeHostForCheck(ip);
  const v4 = parseIpv4Octets(normalized);
  if (v4) return isIpv4TunFakeIp(v4);
  const v6 = parseIpv6Groups(normalized);
  if (v6) {
    // Mihomo/Clash default IPv6 fake-ip-range6 is fc00::/18 (fc00:0000:: - fc00:3fff::; excludes fd00:ec2::254).
    if (v6[0] === 0xfc00 && (v6[1]! & 0xc000) === 0) return true;
    const isStrictV4Mapped = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff;
    if (isStrictV4Mapped) {
      return isIpv4TunFakeIp([
        (v6[6]! >>> 8) & 0xff,
        v6[6]! & 0xff,
        (v6[7]! >>> 8) & 0xff,
        v6[7]! & 0xff,
      ]);
    }
  }
  return false;
}

function isIpv4PrivateOrSpecial(v4: [number, number, number, number]): boolean {
  if (isIpv4Loopback(v4) || isIpv4ForbiddenRemote(v4)) return true;
  if (v4[0] === 10) return true;
  if (v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127) return true; // CGNAT 100.64.0.0/10
  if (v4[0] === 172 && v4[1] >= 16 && v4[1] <= 31) return true;
  if (v4[0] === 192 && v4[1] === 168) return true;
  if (isIpv4TunFakeIp(v4)) return true; // Benchmark / Fake-IP 198.18.0.0/15 (still rejected as literal input)
  return false;
}

function normalizeHostForCheck(host: string): string {
  const cleaned = host.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!cleaned || cleaned.includes(":")) return cleaned;
  // Canonicalize alternative IPv4 encodings (0x7f000001, 127.1, 2852039166, 0177.0.0.1) via WHATWG URL parser.
  try {
    const parsed = new URL(`http://${cleaned}/`);
    if (parsed.hostname && !parsed.username && !parsed.password && !parsed.port && parsed.pathname === "/") {
      return parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
    }
  } catch {}
  return cleaned;
}

export function isLoopbackServerHost(host: string): boolean {
  const normalized = normalizeHostForCheck(host);
  if (!normalized) return false;
  // Only exact `localhost` (not `*.localhost`, which can resolve to arbitrary IPs in custom resolvers; R13 P2-7 fix).
  if (normalized === "localhost") return true;
  const v4 = parseIpv4Octets(normalized);
  if (v4) return isIpv4Loopback(v4);
  const v6 = parseIpv6Groups(normalized);
  if (v6) {
    // Strict IPv6 loopback ::1
    if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1) {
      return true;
    }
    // Strict IPv4-mapped IPv6 loopback ::ffff:127.0.0.0/104 only (never NAT64 / 6to4 transitional prefixes)
    const isStrictV4Mapped = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff;
    if (isStrictV4Mapped) {
      return ((v6[6]! >>> 8) & 0xff) === 127;
    }
  }
  return false;
}

export function isForbiddenRemoteServerHost(host: string): boolean {
  const normalized = normalizeHostForCheck(host);
  if (!normalized) return true;
  if (normalized === "metadata.google.internal" || normalized === "metadata") return true;
  const v4 = parseIpv4Octets(normalized);
  if (v4) return isIpv4ForbiddenRemote(v4);
  const v6 = parseIpv6Groups(normalized);
  if (v6) {
    // Unspecified ::
    if (v6.every((g) => g === 0)) return true;
    // Link-local fe80::/10, multicast ff00::/8, AWS EC2 IPv6 IMDSv2 fd00:ec2::/32 (R11 P1-1 fix), IPv6 TUN Fake-IP fc00::/18 (R14 P3-1 fix)
    if ((v6[0]! & 0xffc0) === 0xfe80) return true;
    if ((v6[0]! & 0xff00) === 0xff00) return true;
    if (v6[0] === 0xfd00 && v6[1] === 0x0ec2) return true;
    if (v6[0] === 0xfc00 && (v6[1]! & 0xc000) === 0) return true;
    // IPv4-translated ::ffff:0:0:0/96, IPv4-compatible ::/96, 6to4 2002::/16, NAT64 64:ff9b::/96 & 64:ff9b:1::/48
    if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0xffff && v6[5] === 0) return true;
    if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0 && (v6[6] !== 0 || v6[7]! > 1)) return true;
    if (v6[0] === 0x2002) return true;
    if (v6[0] === 0x0064 && v6[1] === 0xff9b && (
      v6[2] === 0x0001
      || (v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0)
    )) return true;
    const embedded = extractEmbeddedIpv4(v6);
    if (embedded) return isIpv4ForbiddenRemote(embedded);
  }
  return false;
}

/** True for loopback, unspecified, link-local/metadata, RFC1918, CGNAT, Fake-IP, ULA, IPv4-mapped/translated/6to4/NAT64/Teredo/Docs special IPs. */
export function isPrivateOrReservedHost(host: string): boolean {
  const normalized = normalizeHostForCheck(host);
  if (!normalized) return true;
  if (normalized.endsWith(".localhost")) return true;
  if (isLoopbackServerHost(normalized) || isForbiddenRemoteServerHost(normalized)) return true;
  const v4 = parseIpv4Octets(normalized);
  if (v4) return isIpv4PrivateOrSpecial(v4);
  const v6 = parseIpv6Groups(normalized);
  if (v6) {
    if (isIpv6SpecialOrTransitional(v6)) return true;
    const embedded = extractEmbeddedIpv4(v6);
    if (embedded) return isIpv4PrivateOrSpecial(embedded);
  }
  return false;
}

function validateHost(raw: string, options: { rejectLoopback?: boolean } = {}): string {
  const trimmed = raw.trim();
  let host = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (!host) throw new Error("proxy host is empty");
  if (/[\s\u0000-\u001f\u007f]/.test(host)) throw new Error("proxy host contains whitespace or control characters");
  if (/[\[\]\\/@?#%]/.test(host)) throw new Error("proxy host contains invalid characters");
  if (host.includes(":")) {
    if (isIP(host) !== 6) throw new Error("proxy host contains an invalid IPv6 address");
    try {
      host = new URL(`http://[${host}]/`).hostname.replace(/^\[|\]$/g, "").toLowerCase();
    } catch {
      throw new Error("proxy host contains an invalid IPv6 address");
    }
  } else {
    try {
      const parsed = new URL(`http://${host}/`);
      if (!parsed.hostname || parsed.username || parsed.password || parsed.port || parsed.pathname !== "/") {
        throw new Error("invalid");
      }
      host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      if (!host) throw new Error("invalid");
    } catch {
      throw new Error("proxy host is not a valid hostname or IP address");
    }
  }
  if (isForbiddenRemoteServerHost(host)) {
    throw new Error("proxy host points to a forbidden link-local or unspecified address");
  }
  if (options.rejectLoopback && isLoopbackServerHost(host)) {
    throw new Error("proxy node host must not point to loopback");
  }
  return host;
}

function validatePort(raw: string | number): number {
  const text = String(raw ?? "").trim();
  const port = Number(text);
  if (!/^\d+$/.test(text) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`invalid proxy port: ${text || "(empty)"}`);
  }
  return port;
}

function parseBoolParam(value: string | null): boolean {
  if (!value) return false;
  const v = value.trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

function parseAlpn(value: string | null | undefined): string[] | undefined {
  if (!value) return undefined;
  const list = value.split(",").map((s) => s.trim()).filter(Boolean);
  return list.length ? list : undefined;
}

function parseTransportFromParams(params: URLSearchParams): MihomoTransportConfig | undefined {
  const netType = (params.get("type") ?? params.get("net") ?? "tcp").trim().toLowerCase();
  if (!netType || netType === "tcp" || netType === "raw" || netType === "none") return undefined;
  if (netType === "ws" || netType === "websocket") {
    const path = params.get("path") || "/";
    const host = params.get("host") || undefined;
    return {
      type: "ws",
      path,
      ...(host ? { host, headers: { Host: host } } : {}),
    };
  }
  if (netType === "grpc") {
    const serviceName = params.get("serviceName") || params.get("service_name") || params.get("path") || "";
    return { type: "grpc", ...(serviceName ? { serviceName } : {}) };
  }
  if (netType === "http") {
    const path = params.get("path") || "/";
    const host = params.get("host") || undefined;
    return { type: "http", path, ...(host ? { host } : {}) };
  }
  if (netType === "h2") {
    const path = params.get("path") || "/";
    const host = params.get("host") || undefined;
    return { type: "h2", path, ...(host ? { host } : {}) };
  }
  if (netType === "httpupgrade") {
    const path = params.get("path") || "/";
    const host = params.get("host") || undefined;
    return { type: "httpupgrade", path, ...(host ? { host } : {}) };
  }
  if (netType === "xhttp" || netType === "splithttp") {
    const path = params.get("path") || "/";
    const host = params.get("host") || undefined;
    return { type: "xhttp", path, ...(host ? { host } : {}) };
  }
  return undefined;
}

function parseTlsFromParams(
  params: URLSearchParams,
  fallbackHost: string,
  defaultTls: boolean,
): MihomoTlsConfig | undefined {
  const security = (params.get("security") ?? "").trim().toLowerCase();
  if (security === "none") return undefined;
  const isReality = security === "reality" || !!params.get("pbk");
  const isTls = isReality || security === "tls" || security === "xtls" || defaultTls;
  if (!isTls) return undefined;
  const serverName = (params.get("sni")?.trim() || params.get("peer")?.trim() || params.get("host")?.trim() || fallbackHost).trim();
  const insecure = parseBoolParam(params.get("allowInsecure") ?? params.get("insecure") ?? params.get("skip-cert-verify"));
  const alpn = parseAlpn(params.get("alpn"));
  const fingerprint = (params.get("fp") || params.get("fingerprint") || (isReality ? "chrome" : "")).trim() || undefined;
  const pbk = (params.get("pbk") || "").trim();
  const sid = (params.get("sid") || "").trim();
  if (isReality && !pbk) throw new Error("VLESS/Trojan reality URI is missing public key (pbk)");
  return {
    enabled: true,
    ...(serverName ? { serverName } : {}),
    ...(insecure ? { insecure: true } : {}),
    ...(alpn ? { alpn } : {}),
    ...(fingerprint ? { fingerprint } : {}),
    ...(isReality ? { reality: { enabled: true, publicKey: pbk, ...(sid ? { shortId: sid } : {}) } } : {}),
  };
}

function parseUrlSafe(raw: string): URL {
  try {
    return new URL(raw);
  } catch {
    throw new Error("invalid proxy share URI");
  }
}

function parseVless(raw: string): ParsedVlessNode {
  const url = parseUrlSafe(raw);
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port);
  const uuid = safeDecode(url.username).trim();
  if (!uuid) throw new Error("VLESS URI is missing UUID");
  const params = url.searchParams;
  const flow = (params.get("flow") ?? "").trim() || undefined;
  const packetEncoding = (params.get("packetEncoding") ?? params.get("packet_encoding") ?? "").trim() || undefined;
  const tls = parseTlsFromParams(params, host, false);
  const transport = parseTransportFromParams(params);
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "vless",
    host,
    port,
    label,
    uri: raw.trim(),
    uuid,
    ...(flow ? { flow } : {}),
    ...(packetEncoding ? { packetEncoding } : {}),
    ...(tls ? { tls } : {}),
    ...(transport ? { transport } : {}),
  };
}

function parseVmess(raw: string): ParsedVmessNode {
  const trimmed = raw.trim();
  const payload = trimmed.slice("vmess://".length);
  if (!payload.includes("@")) {
    const hashIdx = payload.indexOf("#");
    const b64Part = hashIdx >= 0 ? payload.slice(0, hashIdx) : payload;
    const hashLabel = hashIdx >= 0 ? safeDecode(payload.slice(hashIdx + 1)).trim() : "";
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(decodeBase64Flexible(b64Part)) as Record<string, unknown>;
    } catch {
      throw new Error("invalid VMess base64 JSON URI");
    }
    if (!json || typeof json !== "object" || Array.isArray(json)) {
      throw new Error("invalid VMess JSON payload");
    }
    const host = validateHost(String(json.add ?? ""), { rejectLoopback: true });
    const port = validatePort(String(json.port ?? ""));
    const uuid = String(json.id ?? "").trim();
    if (!uuid) throw new Error("VMess URI is missing UUID (id)");
    const alterId = Number.isFinite(Number(json.aid)) ? Math.max(0, Math.floor(Number(json.aid))) : 0;
    const security = String(json.scy ?? json.security ?? "auto").trim() || "auto";
    const label = String(json.ps ?? "").trim() || hashLabel;

    const net = String(json.net ?? "tcp").trim().toLowerCase();
    const path = String(json.path ?? "").trim();
    const reqHost = String(json.host ?? "").trim();
    let transport: MihomoTransportConfig | undefined;
    if (net === "ws" || net === "websocket") {
      transport = { type: "ws", path: path || "/", ...(reqHost ? { host: reqHost, headers: { Host: reqHost } } : {}) };
    } else if (net === "grpc") {
      transport = { type: "grpc", ...(path ? { serviceName: path } : {}) };
    } else if (net === "http") {
      transport = { type: "http", path: path || "/", ...(reqHost ? { host: reqHost } : {}) };
    } else if (net === "h2") {
      transport = { type: "h2", path: path || "/", ...(reqHost ? { host: reqHost } : {}) };
    } else if (net === "httpupgrade") {
      transport = { type: "httpupgrade", path: path || "/", ...(reqHost ? { host: reqHost } : {}) };
    } else if (net === "xhttp" || net === "splithttp") {
      throw new Error("vmess does not support xhttp transport in Mihomo");
    }

    const tlsRaw = String(json.tls ?? "").trim().toLowerCase();
    let tls: MihomoTlsConfig | undefined;
    if (tlsRaw === "tls" || tlsRaw === "1" || tlsRaw === "true") {
      const serverName = (String(json.sni ?? "").trim() || reqHost || host).trim();
      const insecure = parseBoolParam(String(json.skipCertVerify ?? json.allowInsecure ?? ""));
      const alpn = parseAlpn(typeof json.alpn === "string" ? json.alpn : undefined);
      const fingerprint = String(json.fp ?? "").trim() || undefined;
      tls = {
        enabled: true,
        ...(serverName ? { serverName } : {}),
        ...(insecure ? { insecure: true } : {}),
        ...(alpn ? { alpn } : {}),
        ...(fingerprint ? { fingerprint } : {}),
      };
    }

    return {
      type: "vmess",
      host,
      port,
      label,
      uri: trimmed,
      uuid,
      alterId,
      security,
      ...(tls ? { tls } : {}),
      ...(transport ? { transport } : {}),
    };
  }

  const url = parseUrlSafe(trimmed);
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port);
  const uuid = safeDecode(url.username).trim();
  if (!uuid) throw new Error("VMess URI is missing UUID");
  const params = url.searchParams;
  const alterId = Number.isFinite(Number(params.get("aid") ?? "0")) ? Math.max(0, Math.floor(Number(params.get("aid") ?? "0"))) : 0;
  const security = (params.get("encryption") || params.get("scy") || "auto").trim();
  const tls = parseTlsFromParams(params, host, false);
  const transport = parseTransportFromParams(params);
  if (transport?.type === "xhttp") {
    throw new Error("vmess does not support xhttp transport in Mihomo");
  }
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "vmess",
    host,
    port,
    label,
    uri: trimmed,
    uuid,
    alterId,
    security,
    ...(tls ? { tls } : {}),
    ...(transport ? { transport } : {}),
  };
}

function parseTrojan(raw: string): ParsedTrojanNode {
  const url = parseUrlSafe(raw);
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port);
  const password = safeDecode(url.username);
  if (!password) throw new Error("Trojan URI is missing password");
  const params = url.searchParams;
  if ((params.get("security") ?? "").trim().toLowerCase() === "none") {
    throw new Error("Trojan URI cannot disable TLS (security=none)");
  }
  const tls = parseTlsFromParams(params, host, true);
  const transport = parseTransportFromParams(params);
  if (transport && transport.type !== "ws" && transport.type !== "grpc") {
    throw new Error(`trojan does not support ${transport.type} transport in Mihomo`);
  }
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "trojan",
    host,
    port,
    label,
    uri: raw.trim(),
    password,
    ...(tls ? { tls } : {}),
    ...(transport ? { transport } : {}),
  };
}

function parseHostPortDirect(rawHostPort: string): { host: string; port: string } {
  const cleaned = rawHostPort.trim().replace(/\/+$/, "");
  if (!cleaned) throw new Error("invalid Shadowsocks host:port");
  const ipv6 = cleaned.match(/^\[([^\]]+)\]:(\d+)$/);
  if (ipv6) return { host: ipv6[1]!, port: ipv6[2]! };
  const lastColon = cleaned.lastIndexOf(":");
  if (lastColon <= 0 || cleaned.includes("[") || cleaned.includes("]")) {
    throw new Error("invalid Shadowsocks host:port");
  }
  const host = cleaned.slice(0, lastColon);
  const port = cleaned.slice(lastColon + 1);
  if (!host || !/^\d+$/.test(port)) throw new Error("invalid Shadowsocks host:port");
  return { host, port };
}

function parseShadowsocks(raw: string): ParsedShadowsocksNode {
  const trimmed = raw.trim();
  const afterScheme = trimmed.replace(/^(?:ss|shadowsocks):\/\//i, "");
  const hashIdx = afterScheme.indexOf("#");
  const label = hashIdx >= 0 ? safeDecode(afterScheme.slice(hashIdx + 1)).trim() : "";
  const withoutHash = hashIdx >= 0 ? afterScheme.slice(0, hashIdx) : afterScheme;
  const queryIdx = withoutHash.indexOf("?");
  const queryStr = queryIdx >= 0 ? withoutHash.slice(queryIdx + 1) : "";
  const authority = queryIdx >= 0 ? withoutHash.slice(0, queryIdx) : withoutHash;

  let method = "";
  let password = "";
  let host = "";
  let port = 0;

  if (authority.includes("@")) {
    const atIdx = authority.lastIndexOf("@");
    const userinfoRaw = safeDecode(authority.slice(0, atIdx));
    const hostPort = authority.slice(atIdx + 1);
    const decodedInfo = userinfoRaw.includes(":") ? userinfoRaw : decodeBase64Flexible(userinfoRaw);
    const colonIdx = decodedInfo.indexOf(":");
    if (colonIdx <= 0) throw new Error("Shadowsocks URI has invalid method:password");
    method = decodedInfo.slice(0, colonIdx).trim();
    password = decodedInfo.slice(colonIdx + 1);
    // Parse host:port directly so port 80 is never stripped by `new URL("http://...")` (P1-6 fix).
    const parsedHostPort = parseHostPortDirect(hostPort);
    host = validateHost(parsedHostPort.host, { rejectLoopback: true });
    port = validatePort(parsedHostPort.port);
  } else {
    const decoded = decodeBase64Flexible(authority);
    const atIdx = decoded.lastIndexOf("@");
    if (atIdx <= 0) throw new Error("invalid Shadowsocks base64 URI");
    const creds = decoded.slice(0, atIdx);
    const hostPort = decoded.slice(atIdx + 1);
    const colonIdx = creds.indexOf(":");
    if (colonIdx <= 0) throw new Error("Shadowsocks URI has invalid method:password");
    method = creds.slice(0, colonIdx).trim();
    password = creds.slice(colonIdx + 1);
    const parsedHostPort = parseHostPortDirect(hostPort);
    host = validateHost(parsedHostPort.host, { rejectLoopback: true });
    port = validatePort(parsedHostPort.port);
  }

  if (!method) throw new Error("Shadowsocks URI is missing encryption method");
  let plugin: string | undefined;
  let pluginOpts: string | undefined;
  if (queryStr) {
    const params = new URLSearchParams(queryStr);
    const pluginParam = params.get("plugin");
    if (pluginParam) {
      const semiIdx = pluginParam.indexOf(";");
      if (semiIdx >= 0) {
        plugin = pluginParam.slice(0, semiIdx).trim();
        pluginOpts = pluginParam.slice(semiIdx + 1).trim();
      } else {
        plugin = pluginParam.trim();
      }
      if (plugin) {
        // Validate against Mihomo's 7 supported SS plugins immediately at URI parse time (R14 P1-3 fix).
        parseSsPluginOpts(plugin, pluginOpts);
      }
    }
  }

  return {
    type: "ss",
    host,
    port,
    label,
    uri: trimmed,
    method,
    password,
    ...(plugin ? { plugin } : {}),
    ...(pluginOpts ? { pluginOpts } : {}),
  };
}

function parseHysteria2(raw: string): ParsedHysteria2Node {
  const trimmed = raw.trim();
  const normalizedForUrl = trimmed.replace(/^hy2:\/\//i, "hysteria2://");
  const url = parseUrlSafe(normalizedForUrl);
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port || "443");
  const password = url.password
    ? `${safeDecode(url.username)}:${safeDecode(url.password)}`
    : safeDecode(url.username);
  if (!password) throw new Error("Hysteria2 URI is missing password");
  const params = url.searchParams;
  if (params.get("ip")?.trim()) {
    validateHost(params.get("ip")!, { rejectLoopback: true });
  }
  const serverName = (params.get("sni")?.trim() || host).trim();
  const insecure = parseBoolParam(params.get("insecure") ?? params.get("allowInsecure") ?? params.get("skip-cert-verify"));
  const alpn = parseAlpn(params.get("alpn"));
  const obfsType = (params.get("obfs") ?? "").trim();
  const obfsPassword = (params.get("obfs-password") ?? "").trim();
  const upMbps = params.get("upmbps") ? Number(params.get("upmbps")) : undefined;
  const downMbps = params.get("downmbps") ? Number(params.get("downmbps")) : undefined;
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "hysteria2",
    host,
    port,
    label,
    uri: trimmed,
    password,
    ...(Number.isFinite(upMbps) && upMbps! > 0 ? { upMbps: Math.floor(upMbps!) } : {}),
    ...(Number.isFinite(downMbps) && downMbps! > 0 ? { downMbps: Math.floor(downMbps!) } : {}),
    ...(obfsType && obfsType !== "none" ? { obfs: { type: obfsType, password: obfsPassword } } : {}),
    tls: {
      enabled: true,
      ...(serverName ? { serverName } : {}),
      ...(insecure ? { insecure: true } : {}),
      ...(alpn ? { alpn } : {}),
    },
  };
}

function parseTuic(raw: string): ParsedTuicNode {
  const url = parseUrlSafe(raw.trim());
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port || "443");
  const uuid = safeDecode(url.username).trim();
  const password = safeDecode(url.password);
  if (!uuid) throw new Error("TUIC URI is missing UUID");
  const params = url.searchParams;
  const rawIp = params.get("ip")?.trim();
  let ip: string | undefined;
  if (rawIp) {
    const validatedIp = validateHost(rawIp, { rejectLoopback: true });
    if (isIP(validatedIp) === 0) {
      throw new Error("tuic ip override must be a valid IP literal, not a hostname");
    }
    ip = validatedIp;
  }
  const disableSni = parseBoolParam(params.get("disable_sni"));
  const serverName = disableSni ? undefined : (params.get("sni")?.trim() || host).trim();
  const insecure = parseBoolParam(params.get("allow_insecure") ?? params.get("insecure") ?? params.get("allowInsecure"));
  const alpn = parseAlpn(params.get("alpn"));
  const congestionControl = (params.get("congestion_control") ?? "bbr").trim() || undefined;
  const udpRelayMode = (params.get("udp_relay_mode") ?? "").trim() || undefined;
  const zeroRttHandshake = parseBoolParam(params.get("reduce_rtt") ?? params.get("zero_rtt_handshake"));
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "tuic",
    host,
    port,
    label,
    uri: raw.trim(),
    uuid,
    password,
    ...(ip ? { ip } : {}),
    ...(disableSni ? { disableSni: true } : {}),
    ...(congestionControl ? { congestionControl } : {}),
    ...(udpRelayMode ? { udpRelayMode } : {}),
    ...(zeroRttHandshake ? { zeroRttHandshake: true } : {}),
    tls: {
      enabled: true,
      ...(serverName ? { serverName } : {}),
      ...(insecure ? { insecure: true } : {}),
      ...(alpn ? { alpn } : {}),
    },
  };
}

function parseWireGuard(raw: string): ParsedWireGuardNode {
  const trimmed = raw.trim();
  const normalizedForUrl = trimmed.replace(/^wg:\/\//i, "wireguard://");
  const url = parseUrlSafe(normalizedForUrl);
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port || "51820");
  const privateKey = safeDecode(url.username).trim();
  const params = url.searchParams;
  const peerPublicKey = (params.get("publickey") || params.get("public_key") || params.get("pubkey") || "").trim();
  if (!privateKey) throw new Error("WireGuard URI is missing private key");
  if (!peerPublicKey) throw new Error("WireGuard URI is missing peer publickey");
  const addressRaw = (params.get("address") || params.get("ip") || "10.0.0.2/32").trim();
  const localAddresses = addressRaw
    .split(",")
    .map((addr) => addr.trim())
    .filter(Boolean)
    .map((addr) => (addr.includes("/") ? addr : addr.includes(":") ? `${addr}/128` : `${addr}/32`));
  const preSharedKey = (params.get("presharedkey") || params.get("pre_shared_key") || params.get("psk") || "").trim() || undefined;
  const mtuVal = params.get("mtu") ? Number(params.get("mtu")) : undefined;
  const reservedRaw = (params.get("reserved") ?? "").trim();
  let reserved: number[] | undefined;
  if (reservedRaw) {
    const nums = reservedRaw.split(",").map((n) => Number(n.trim()));
    if (nums.length === 3 && nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      reserved = nums;
    }
  }
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "wireguard",
    host,
    port,
    label,
    uri: trimmed,
    privateKey,
    peerPublicKey,
    ...(preSharedKey ? { preSharedKey } : {}),
    localAddresses,
    ...(reserved ? { reserved } : {}),
    ...(Number.isFinite(mtuVal) && mtuVal! >= 576 && mtuVal! <= 65535 ? { mtu: Math.floor(mtuVal!) } : {}),
  };
}

function parseAnyTls(raw: string): ParsedAnyTlsNode {
  const url = parseUrlSafe(raw.trim());
  const host = validateHost(url.hostname, { rejectLoopback: true });
  const port = validatePort(url.port || "443");
  const password = safeDecode(url.username);
  if (!password) throw new Error("AnyTLS URI is missing password");
  const params = url.searchParams;
  const tls = parseTlsFromParams(params, host, true) ?? { enabled: true, serverName: host };
  const label = safeDecode(url.hash.replace(/^#/, "")).trim();
  return {
    type: "anytls",
    host,
    port,
    label,
    uri: raw.trim(),
    password,
    tls,
  };
}

/** Parse any supported Mihomo share URI into a validated structured node. */
export function parseMihomoUri(raw: string): ParsedMihomoNode {
  const trimmed = raw.trim();
  const match = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (!match) throw new Error("proxy URI must start with a protocol scheme");
  const type = normalizeMihomoUriScheme(match[1]!);
  if (!type) throw new Error(`unsupported Mihomo proxy scheme: ${match[1]}`);
  switch (type) {
    case "vless": return parseVless(trimmed);
    case "vmess": return parseVmess(trimmed);
    case "trojan": return parseTrojan(trimmed);
    case "ss": return parseShadowsocks(trimmed);
    case "hysteria2": return parseHysteria2(trimmed);
    case "tuic": return parseTuic(trimmed);
    case "wireguard": return parseWireGuard(trimmed);
    case "anytls": return parseAnyTls(trimmed);
  }
  throw new Error(`unsupported Mihomo proxy scheme: ${match[1]}`);
}

// ---------------------------------------------------------------------------
// Strict allowlist sanitizer for native Mihomo YAML proxy objects (D1-09 fix).
// Never passes through interface-name, routing-mark, dialer-proxy, or file-path
// fields (ca, certificate, client-cert, client-key, private-key-path, etc.).
// ---------------------------------------------------------------------------

const COMMON_MIHOMO_KEYS = new Set([
  "type",
  "server",
  "port",
  "udp",
  "tfo",
  "mptcp",
  "ip-version",
  "smux",
]);

const TLS_MIHOMO_KEYS = new Set([
  "tls",
  "sni",
  "servername",
  "skip-cert-verify",
  "fingerprint",
  "client-fingerprint",
  "alpn",
  "reality-opts",
  "ech-opts",
]);

const TRANSPORT_MIHOMO_KEYS = new Set([
  "network",
  "ws-opts",
  "grpc-opts",
  "h2-opts",
  "http-opts",
  "xhttp-opts",
]);

const VMESS_TRANSPORT_MIHOMO_KEYS = new Set([
  "network",
  "ws-opts",
  "grpc-opts",
  "h2-opts",
  "http-opts",
]);

const TROJAN_TRANSPORT_MIHOMO_KEYS = new Set([
  "network",
  "ws-opts",
  "grpc-opts",
]);

const PROTOCOL_MIHOMO_KEYS: Record<ProxyType, ReadonlySet<string>> = {
  http: new Set(["username", "password", "tls", "sni", "servername", "skip-cert-verify", "fingerprint", "headers"]),
  https: new Set(["username", "password", "tls", "sni", "servername", "skip-cert-verify", "fingerprint", "headers"]),
  // Mihomo socks5 ignores sni/servername; keep only bound fields (R13 P2-6 fix).
  socks5: new Set(["username", "password", "tls", "skip-cert-verify", "fingerprint"]),
  vless: new Set(["uuid", "flow", "packet-encoding", "encryption", ...TLS_MIHOMO_KEYS, ...TRANSPORT_MIHOMO_KEYS]),
  vmess: new Set(["uuid", "alterId", "cipher", "packet-encoding", "global-padding", "authenticated-length", ...TLS_MIHOMO_KEYS, ...VMESS_TRANSPORT_MIHOMO_KEYS]),
  trojan: new Set(["password", "ss-opts", ...TLS_MIHOMO_KEYS, ...TROJAN_TRANSPORT_MIHOMO_KEYS]),
  ss: new Set(["cipher", "password", "plugin", "plugin-opts", "udp-over-tcp", "udp-over-tcp-version", "client-fingerprint"]),
  ssr: new Set(["cipher", "password", "obfs", "protocol", "obfs-param", "protocol-param"]),
  hysteria2: new Set(["password", "ports", "hop-interval", "up", "down", "obfs", "obfs-password", "cwnd", ...TLS_MIHOMO_KEYS]),
  hysteria: new Set(["auth-str", "auth_str", "ports", "hop-interval", "up", "down", "obfs", "protocol", "recv-window-conn", "recv-window", "fast-open", ...TLS_MIHOMO_KEYS]),
  tuic: new Set(["token", "uuid", "password", "ip", "heartbeat-interval", "reduce-rtt", "request-timeout", "udp-relay-mode", "congestion-controller", "disable-sni", "max-udp-relay-packet-size", "fast-open", "max-open-streams", ...TLS_MIHOMO_KEYS]),
  wireguard: new Set(["ip", "ipv6", "private-key", "public-key", "pre-shared-key", "preshared-key", "reserved", "mtu", "peers", "remote-dns-resolve", "amnezia-wg-option"]),
  anytls: new Set(["password", "idle-session-check-interval", "idle-session-timeout", "min-idle-session", ...TLS_MIHOMO_KEYS]),
  snell: new Set(["psk", "version", "obfs-opts"]),
  ssh: new Set(["username", "password", "private-key", "private-key-passphrase", "host-key", "host-key-algorithms"]),
  mieru: new Set(["username", "password", "port-range", "transport", "multiplexing", "handshake-mode"]),
};

const FORBIDDEN_TOP_LEVEL_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "ca",
  "ca-str",
  "certificate",
  "client-cert",
  "client-key",
  "private-key-path",
  "interface-name",
  "routing-mark",
  "dialer-proxy",
  "download-settings",
  "download_settings",
]);

// Nested option maps (e.g. SS plugin-opts) must also block `cert`, `private-key`, `private_key`, `key` so Mihomo's tls.NewCertConfig cannot read host files (R12 P1-1 / R14 P1-3 fix: allow `key` only for kcptun).
const FORBIDDEN_NESTED_KEYS = new Set([
  ...FORBIDDEN_TOP_LEVEL_KEYS,
  "cert",
  "private-key",
  "private_key",
  "key",
]);

const SUPPORTED_SS_PLUGINS = new Set([
  "obfs",
  "v2ray-plugin",
  "gost-plugin",
  "shadow-tls",
  "restls",
  "kcptun",
  "jls",
]);

export function isForbiddenMihomoOptionKey(key: string, options: { allowKcptunKey?: boolean } = {}): boolean {
  const lower = key.trim().toLowerCase();
  if (!lower) return true;
  if (lower === "key" && options.allowKcptunKey) return false;
  if (FORBIDDEN_NESTED_KEYS.has(lower)) return true;
  if (lower.endsWith("-path") || lower.endsWith("_path") || lower.endsWith("-file") || lower.endsWith("_file")) return true;
  return false;
}

// Nested boolean keys decoded with mapstructure WeaklyTypedInput in Mihomo must be strict booleans (R13 P1-1 / R14 P2-2 fix).
const STRICT_NESTED_BOOLEAN_KEYS = new Set([
  "tls",
  "skip-cert-verify",
  "v2ray-http-upgrade",
  "v2ray-http-upgrade-fast-open",
  "mux",
  "enabled",
  "enable",
  "fast-open",
  "nocomp",
  "only-tcp",
  "padding",
  "brutal",
]);

function cloneSafeJson(
  value: unknown,
  depth = 0,
  preserveHeaderKeys = false,
  allowKcptunKey = false,
): unknown {
  if (depth > 6) return undefined;
  if (value === null) return undefined;
  if (typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value.slice(0, 64)) {
      const cloned = cloneSafeJson(item, depth + 1, false, false);
      if (cloned !== undefined) out.push(cloned);
    }
    return out;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (isForbiddenMihomoOptionKey(key, { allowKcptunKey })) continue;
      let canonKey = preserveHeaderKeys ? key.trim() : key.trim().toLowerCase();
      if (!canonKey) continue;
      // Mihomo http-opts/ws-opts/plugin-opts read exact `"Host"` case-sensitively: canonicalize any `host` variant inside headers to `"Host"` (R14 P1-6 fix).
      if (preserveHeaderKeys && canonKey.toLowerCase() === "host") {
        canonKey = "Host";
        if (Object.prototype.hasOwnProperty.call(out, "Host")) {
          throw new Error("duplicate Host header in mihomo options");
        }
      } else if (!preserveHeaderKeys && Object.prototype.hasOwnProperty.call(out, canonKey)) {
        throw new Error(`duplicate mihomo option key: ${canonKey}`);
      }
      const cloned = cloneSafeJson(val, depth + 1, !preserveHeaderKeys && canonKey === "headers", false);
      if (cloned === undefined) continue;
      if (!preserveHeaderKeys && STRICT_NESTED_BOOLEAN_KEYS.has(canonKey) && typeof cloned !== "boolean") {
        throw new Error(`mihomo option ${canonKey} must be a boolean`);
      }
      out[canonKey] = cloned;
    }
    return out;
  }
  return undefined;
}

/** Parse SIP002 Shadowsocks plugin options into canonical Mihomo plugin + plugin-opts (shared by config builder & split-brain validator; R11 P1-3 / R12 P1-5 / R13 P1-1 / R14 P1-3 fix). */
export function parseSsPluginOpts(plugin: string, rawOpts?: string): { plugin: string; opts?: Record<string, unknown> } {
  const normalized = plugin.trim().toLowerCase();
  const mappedPlugin = normalized === "obfs-local" || normalized === "simple-obfs" ? "obfs" : normalized;
  if (!SUPPORTED_SS_PLUGINS.has(mappedPlugin)) {
    throw new Error(`unsupported Shadowsocks plugin in Mihomo: ${plugin}`);
  }
  const allowKcptunKey = mappedPlugin === "kcptun";
  const opts: Record<string, unknown> = {};
  if (rawOpts?.trim()) {
    for (const part of rawOpts.split(";")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf("=");
      if (eq > 0) {
        const k = trimmed.slice(0, eq).trim().toLowerCase();
        const v = trimmed.slice(eq + 1).trim();
        if (isForbiddenMihomoOptionKey(k, { allowKcptunKey })) continue;
        if (k === "obfs") opts.mode = v;
        else if (k === "obfs-host") opts.host = v;
        else if (v === "true") opts[k] = true;
        else if (v === "false") opts[k] = false;
        else if (STRICT_NESTED_BOOLEAN_KEYS.has(k) && (v === "1" || v === "0")) opts[k] = v === "1";
        else opts[k] = v;
      } else {
        const kl = trimmed.toLowerCase();
        if (isForbiddenMihomoOptionKey(kl, { allowKcptunKey })) continue;
        opts[kl] = true;
      }
    }
  }
  // Apply standard SIP002 default modes required by Mihomo (`v2ray-plugin`/`gost-plugin` -> `websocket`, `obfs` -> `http`; R12 P1-5 fix).
  if ((mappedPlugin === "v2ray-plugin" || mappedPlugin === "gost-plugin") && !opts.mode) {
    opts.mode = "websocket";
  } else if (mappedPlugin === "obfs" && !opts.mode) {
    opts.mode = "http";
  }
  return { plugin: mappedPlugin, ...(Object.keys(opts).length ? { opts } : {}) };
}

export interface SanitizedMihomoProxy {
  type: ProxyType;
  host: string;
  port: number;
  config: Record<string, unknown>;
}

/**
 * Strictly validate and allowlist-sanitize a raw Clash/Mihomo proxy map.
 * Enforces per-protocol required credentials and strips dangerous keys.
 */
const STRING_CREDENTIAL_MIHOMO_KEYS = new Set([
  "password",
  "uuid",
  "token",
  "psk",
  "auth-str",
  "auth_str",
  "short-id",
  "private-key-passphrase",
  "username",
  "obfs-password",
  "protocol-param",
  "obfs-param",
  "public-key",
  "private-key",
  "pre-shared-key",
  "preshared-key",
]);

function coerceNumericCredentialFields(obj: Record<string, unknown>, protocolType: ProxyType): void {
  for (const [k, v] of Object.entries(obj)) {
    const kl = k.toLowerCase();
    if (typeof v === "number" && Number.isFinite(v)) {
      if (STRING_CREDENTIAL_MIHOMO_KEYS.has(kl) || (protocolType === "hysteria" && kl === "obfs")) {
        obj[k] = String(v);
      }
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      const child = v as Record<string, unknown>;
      if (kl === "plugin-opts" || kl === "reality-opts") {
        for (const [ck, cv] of Object.entries(child)) {
          const ckl = ck.toLowerCase();
          if (typeof cv === "number" && Number.isFinite(cv) && (STRING_CREDENTIAL_MIHOMO_KEYS.has(ckl) || ckl === "key" || ckl === "passwd" || ckl === "auth" || ckl === "secret")) {
            child[ck] = String(cv);
          }
        }
      }
    }
  }
}

const INLINE_PRIVATE_KEY_PEM_RE = /^\s*-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]*PRIVATE KEY-----\s*$/;

export function sanitizeMihomoProxyEntry(
  raw: Record<string, unknown>,
  options: { allowLoopback?: boolean } = {},
): SanitizedMihomoProxy {
  const rawType = String(raw.type ?? "").trim().toLowerCase();
  if (rawType === "https" && raw.tls === false) {
    throw new Error("https proxy cannot disable tls");
  }
  // Map Clash/Mihomo `type: http` + `tls: true` consistently to `https` so re-normalization is idempotent (P1-3 / P2-4 / P3-3 fix).
  const normalizedType: ProxyType | null =
    rawType === "https" || (rawType === "http" && raw.tls === true) ? "https"
    : rawType === "http" ? "http"
    : rawType === "socks5" || rawType === "socks" ? "socks5"
    : normalizeMihomoScheme(rawType);
  if (!normalizedType) {
    throw new Error(`unsupported Mihomo proxy type: ${rawType || "(empty)"}`);
  }

  // Support peers[]-only WireGuard YAML entries where server/port live on peers[0] (R12 P2-6 fix).
  const wgFirstPeer = normalizedType === "wireguard" && Array.isArray(raw.peers) && raw.peers.length > 0 && raw.peers[0] && typeof raw.peers[0] === "object"
    ? (raw.peers[0] as Record<string, unknown>)
    : null;
  const rawServerVal = (raw.server !== undefined && raw.server !== null && String(raw.server).trim() !== "")
    ? String(raw.server)
    : (wgFirstPeer && wgFirstPeer.server !== undefined ? String(wgFirstPeer.server) : "");
  const host = validateHost(rawServerVal, { rejectLoopback: !options.allowLoopback });
  // For mieru with `port-range`, require strict hyphenated string `START-END` (Mihomo rejects single-port & numeric port-range; R13 P2-2 fix).
  let mieruRangeStart = "";
  let mieruCanonicalRange = "";
  if (normalizedType === "mieru" && raw["port-range"] !== undefined && raw["port-range"] !== null && String(raw["port-range"]).trim() !== "") {
    if (typeof raw["port-range"] !== "string") {
      throw new Error(`invalid mieru port-range: must be a "START-END" string`);
    }
    const rangeStr = raw["port-range"].trim();
    const rm = rangeStr.match(/^(\d+)-(\d+)$/);
    if (!rm) throw new Error(`invalid mieru port-range: ${rangeStr}`);
    const pStart = validatePort(rm[1]!);
    const pEnd = validatePort(rm[2]!);
    if (pEnd < pStart) throw new Error(`invalid mieru port-range: ${rangeStr}`);
    mieruRangeStart = String(pStart);
    mieruCanonicalRange = `${pStart}-${pEnd}`;
  }
  const rawPortFallback = (raw.port !== undefined && raw.port !== null && String(raw.port).trim() !== "")
    ? (raw.port as string | number)
    : (wgFirstPeer && wgFirstPeer.port !== undefined ? (wgFirstPeer.port as string | number) : "");
  const rawPortVal = mieruRangeStart || rawPortFallback;
  const port = validatePort(rawPortVal);
  const allowed = PROTOCOL_MIHOMO_KEYS[normalizedType];

  const out: Record<string, unknown> = {
    type: normalizedType === "https" ? "http" : normalizedType,
    server: host,
    port,
  };

  const BOOLEAN_MIHOMO_KEYS = new Set([
    "skip-cert-verify",
    "tls",
    "udp",
    "disable-sni",
    "tfo",
    "mptcp",
    "udp-over-tcp",
    "reduce-rtt",
    "fast-open",
    "global-padding",
    "authenticated-length",
    "skip-domain-verify",
  ]);
  const rawSsPlugin = normalizedType === "ss" && typeof raw.plugin === "string"
    ? raw.plugin.trim().toLowerCase()
    : "";
  const allowedLowerMap = new Map<string, string>();
  for (const k of COMMON_MIHOMO_KEYS) allowedLowerMap.set(k.toLowerCase(), k);
  for (const k of allowed) allowedLowerMap.set(k.toLowerCase(), k);

  for (const [key, val] of Object.entries(raw)) {
    const lower = key.trim().toLowerCase();
    if (lower === "name" || lower === "type" || lower === "server" || lower === "port") continue;
    if (FORBIDDEN_TOP_LEVEL_KEYS.has(lower)) continue;
    const canonKey = allowedLowerMap.get(lower);
    if (!canonKey) continue;
    if (Object.prototype.hasOwnProperty.call(out, canonKey)) {
      throw new Error(`duplicate mihomo option key: ${canonKey}`);
    }
    if (BOOLEAN_MIHOMO_KEYS.has(canonKey)) {
      if (val === null || val === undefined) continue;
      if (typeof val !== "boolean") {
        throw new Error(`mihomo option ${canonKey} must be a boolean`);
      }
    }
    const allowKcptunKey = rawSsPlugin === "kcptun" && canonKey === "plugin-opts";
    const cloned = cloneSafeJson(val, 0, canonKey === "headers", allowKcptunKey);
    if (cloned !== undefined) out[canonKey] = cloned;
  }
  // Support standard `user`/`pass` aliases on HTTP/HTTPS/SOCKS5 Clash entries (P2-4 fix).
  if (normalizedType === "http" || normalizedType === "https" || normalizedType === "socks5") {
    if (out.username === undefined && raw.user !== undefined && String(raw.user)) {
      out.username = String(raw.user);
    }
    if (out.password === undefined && raw.pass !== undefined && String(raw.pass)) {
      out.password = String(raw.pass);
    }
  }
  if (normalizedType === "https") {
    out.tls = true;
    const sniCandidate = typeof out.sni === "string" && out.sni.trim()
      ? out.sni.trim()
      : typeof out.servername === "string" && out.servername.trim()
        ? out.servername.trim()
        : host;
    out.sni = sniCandidate;
    delete out.servername;
  } else {
    if (out.sni !== undefined) {
      const trimmedSni = typeof out.sni === "string" ? out.sni.trim() : "";
      if (trimmedSni) out.sni = trimmedSni;
      else delete out.sni;
    }
    if (out.servername !== undefined) {
      const trimmedServername = typeof out.servername === "string" ? out.servername.trim() : "";
      if (trimmedServername) out.servername = trimmedServername;
      else delete out.servername;
    }
  }
  if (out["reality-opts"] && typeof out["reality-opts"] === "object" && !Array.isArray(out["reality-opts"])) {
    const ro = out["reality-opts"] as Record<string, unknown>;
    const pub = typeof ro["public-key"] === "string" ? ro["public-key"].trim() : "";
    if (!pub) {
      delete out["reality-opts"];
    } else {
      ro["public-key"] = pub;
      if (ro["short-id"] === undefined || ro["short-id"] === null || String(ro["short-id"]).trim() === "") {
        delete ro["short-id"];
      }
      if (normalizedType === "vless" && out.tls !== true) {
        throw new Error("vless reality proxy requires tls: true");
      }
    }
  }
  // Enforce protocol-specific transport fidelity matching real Mihomo bindings (R13 P2-6 / R14 P1-5 / P1-7 fix).
  if (normalizedType === "vless" || normalizedType === "vmess") {
    const rawNet = typeof out.network === "string" ? out.network.trim().toLowerCase() : "";
    if (normalizedType === "vmess" && (rawNet === "xhttp" || rawNet === "splithttp")) {
      throw new Error("vmess does not support xhttp transport in Mihomo");
    }
    // Mihomo only implements HTTPUpgrade via `network: "ws"` + `ws-opts["v2ray-http-upgrade"]: true`; rewrite `network: "httpupgrade"` canonically (R14 P1-5 fix).
    if (rawNet === "httpupgrade") {
      out.network = "ws";
      const wsOpts = out["ws-opts"] && typeof out["ws-opts"] === "object" && !Array.isArray(out["ws-opts"])
        ? (out["ws-opts"] as Record<string, unknown>)
        : {};
      if (typeof wsOpts.path !== "string" || !wsOpts.path.trim()) wsOpts.path = "/";
      wsOpts["v2ray-http-upgrade"] = true;
      out["ws-opts"] = wsOpts;
    }
  } else if (normalizedType === "trojan") {
    const rawNet = typeof out.network === "string" ? out.network.trim().toLowerCase() : "";
    if (rawNet && rawNet !== "tcp" && rawNet !== "ws" && rawNet !== "websocket" && rawNet !== "grpc") {
      throw new Error(`trojan does not support ${rawNet} transport in Mihomo`);
    }
    const wsOpts = out["ws-opts"] && typeof out["ws-opts"] === "object" ? (out["ws-opts"] as Record<string, unknown>) : undefined;
    if (wsOpts?.["v2ray-http-upgrade"] === true) {
      throw new Error("trojan does not support httpupgrade transport in Mihomo");
    }
  }
  // Clean empty/whitespace elements from h2-opts.host, http-opts.path, http-opts.headers.Host & ws-opts.headers.Host so Mihomo never picks "" at random (R14 P1-7 fix).
  if (out["h2-opts"] && typeof out["h2-opts"] === "object" && !Array.isArray(out["h2-opts"])) {
    const h2 = out["h2-opts"] as Record<string, unknown>;
    if (Array.isArray(h2.host)) {
      const cleaned = h2.host.map((v) => String(v ?? "").trim()).filter(Boolean);
      if (cleaned.length) h2.host = cleaned;
      else delete h2.host;
    } else if (typeof h2.host === "string") {
      const trimmed = h2.host.trim();
      if (trimmed) h2.host = trimmed;
      else delete h2.host;
    }
    if (typeof h2.path === "string" && !h2.path.trim()) delete h2.path;
  }
  if (out["http-opts"] && typeof out["http-opts"] === "object" && !Array.isArray(out["http-opts"])) {
    const ho = out["http-opts"] as Record<string, unknown>;
    if (Array.isArray(ho.path)) {
      const cleaned = ho.path.map((v) => String(v ?? "").trim()).filter(Boolean);
      if (cleaned.length) ho.path = cleaned;
      else ho.path = ["/"];
    } else if (typeof ho.path === "string") {
      const trimmed = ho.path.trim();
      ho.path = trimmed ? [trimmed] : ["/"];
    }
    if (ho.headers && typeof ho.headers === "object" && !Array.isArray(ho.headers)) {
      const hh = ho.headers as Record<string, unknown>;
      if (Array.isArray(hh.Host)) {
        const cleaned = hh.Host.map((v) => String(v ?? "").trim()).filter(Boolean);
        if (cleaned.length) hh.Host = cleaned;
        else delete hh.Host;
      } else if (typeof hh.Host === "string") {
        const trimmed = hh.Host.trim();
        if (trimmed) hh.Host = trimmed;
        else delete hh.Host;
      }
    }
  }
  if (out["ws-opts"] && typeof out["ws-opts"] === "object" && !Array.isArray(out["ws-opts"])) {
    const wo = out["ws-opts"] as Record<string, unknown>;
    if (wo.headers && typeof wo.headers === "object" && !Array.isArray(wo.headers)) {
      const wh = wo.headers as Record<string, unknown>;
      if (typeof wh.Host === "string" && !wh.Host.trim()) delete wh.Host;
    }
  }
  coerceNumericCredentialFields(out, normalizedType);

  // Enforce required per-protocol fields matching real Mihomo bindings (D2/P2 / R14 P1-3 / P2-2 fix).
  switch (normalizedType) {
    case "vless":
      if (typeof out.uuid !== "string" || !out.uuid.trim()) {
        throw new Error("vless proxy is missing uuid");
      }
      break;
    case "vmess":
      if (typeof out.uuid !== "string" || !out.uuid.trim()) {
        throw new Error("vmess proxy is missing uuid");
      }
      if (out.alterId === undefined) {
        out.alterId = 0;
      } else if (typeof out.alterId !== "number" || !Number.isInteger(out.alterId) || out.alterId < 0) {
        throw new Error("vmess proxy alterId must be a non-negative integer");
      }
      if (typeof out.cipher !== "string" || !out.cipher.trim()) {
        out.cipher = "auto";
      }
      break;
    case "trojan":
    case "hysteria2":
    case "anytls":
      if (typeof out.password !== "string" || !out.password) {
        throw new Error(`${normalizedType} proxy is missing password`);
      }
      break;
    case "ss":
      if (typeof out.cipher !== "string" || !out.cipher.trim()) {
        throw new Error("ss proxy is missing cipher");
      }
      if (typeof out.password !== "string" || !out.password) {
        throw new Error("ss proxy is missing password");
      }
      if (out.plugin !== undefined && String(out.plugin).trim() !== "") {
        const rawPlug = String(out.plugin).trim().toLowerCase();
        const mappedPlug = rawPlug === "obfs-local" || rawPlug === "simple-obfs" ? "obfs" : rawPlug;
        if (!SUPPORTED_SS_PLUGINS.has(mappedPlug)) {
          throw new Error(`unsupported Shadowsocks plugin in Mihomo: ${rawPlug}`);
        }
        out.plugin = mappedPlug;
      }
      break;
    case "ssr":
      if (typeof out.cipher !== "string" || !out.cipher.trim()) {
        throw new Error("ssr proxy is missing cipher");
      }
      if (typeof out.password !== "string" || !out.password) {
        throw new Error("ssr proxy is missing password");
      }
      if (typeof out.protocol !== "string" || !out.protocol.trim()) {
        throw new Error("ssr proxy is missing protocol");
      }
      if (typeof out.obfs !== "string" || !out.obfs.trim()) {
        throw new Error("ssr proxy is missing obfs");
      }
      break;
    case "tuic": {
      // TUIC v5 allows empty string password alongside UUID (R13 P2-4 fix).
      const hasV5 = typeof out.uuid === "string" && out.uuid.trim().length > 0 && (out.password === undefined || typeof out.password === "string");
      const hasV4 = typeof out.token === "string" && out.token.trim().length > 0;
      if (!hasV5 && !hasV4) {
        throw new Error("tuic proxy requires uuid (v5) or token (v4)");
      }
      if (hasV5 && out.password === undefined) out.password = "";
      if (out.ip !== undefined) {
        const validatedIp = validateHost(String(out.ip), { rejectLoopback: !options.allowLoopback });
        if (isIP(validatedIp) === 0) {
          throw new Error("tuic ip override must be a valid IP literal, not a hostname");
        }
        out.ip = validatedIp;
      }
      break;
    }
    case "wireguard": {
      const hasPriv = typeof out["private-key"] === "string" && out["private-key"].trim().length > 0;
      const hasPeer = (typeof out["public-key"] === "string" && out["public-key"].trim().length > 0)
        || (Array.isArray(out.peers) && out.peers.length > 0);
      if (!hasPriv || !hasPeer) {
        throw new Error("wireguard proxy requires private-key and public-key/peers");
      }
      // Mihomo only reads `pre-shared-key` (ignoring `preshared-key`); canonicalize alias to prevent silent PSK stripping (R12 P1-3 fix).
      if (out["preshared-key"] !== undefined) {
        const aliasPsk = String(out["preshared-key"]);
        if (out["pre-shared-key"] !== undefined && String(out["pre-shared-key"]) !== aliasPsk) {
          throw new Error("wireguard pre-shared-key and preshared-key conflict");
        }
        out["pre-shared-key"] = aliasPsk;
        delete out["preshared-key"];
      }
      if (Array.isArray(out.peers)) {
        const topLevelPsk = typeof out["pre-shared-key"] === "string" && out["pre-shared-key"] !== ""
          ? out["pre-shared-key"]
          : undefined;
        const sanitizedPeers: Record<string, unknown>[] = [];
        for (const peer of out.peers) {
          if (!peer || typeof peer !== "object" || Array.isArray(peer)) {
            throw new Error("wireguard peer entry must be an object");
          }
          const p = peer as Record<string, unknown>;
          const peerHost = validateHost(String(p.server ?? ""), { rejectLoopback: !options.allowLoopback });
          const peerPort = validatePort(p.port as string | number);
          const peerPub = typeof p["public-key"] === "string" ? p["public-key"].trim() : "";
          if (!peerPub) throw new Error("wireguard peer is missing public-key");
          const peerEntry: Record<string, unknown> = {
            server: peerHost,
            port: peerPort,
            "public-key": peerPub,
          };
          if (p["pre-shared-key"] !== undefined && p["preshared-key"] !== undefined && String(p["pre-shared-key"]) !== String(p["preshared-key"])) {
            throw new Error("wireguard peer pre-shared-key and preshared-key conflict");
          }
          const peerPsk = p["pre-shared-key"] !== undefined ? String(p["pre-shared-key"])
            : p["preshared-key"] !== undefined ? String(p["preshared-key"])
            : undefined;
          if (topLevelPsk !== undefined && peerPsk !== undefined && topLevelPsk !== peerPsk) {
            throw new Error("wireguard top-level pre-shared-key conflicts with peer pre-shared-key");
          }
          // Mihomo ignores top-level pre-shared-key when peers[] is present: propagate top-level PSK into each peer (R13 P1-5 fix).
          const effectivePeerPsk = peerPsk ?? topLevelPsk;
          if (effectivePeerPsk !== undefined && effectivePeerPsk !== "") {
            peerEntry["pre-shared-key"] = effectivePeerPsk;
          }
          // Mihomo requires allowed-ips on every peers[] entry; normalize allowed_ips -> allowed-ips and default to ["0.0.0.0/0", "::/0"] (R13 P1-5 fix).
          const rawAllowedIps = p["allowed-ips"] !== undefined ? p["allowed-ips"] : p["allowed_ips"];
          const normalizedAllowedIps = Array.isArray(rawAllowedIps)
            ? rawAllowedIps.map((v) => String(v ?? "").trim()).filter(Boolean)
            : typeof rawAllowedIps === "string"
              ? rawAllowedIps.split(",").map((v) => v.trim()).filter(Boolean)
              : [];
          peerEntry["allowed-ips"] = normalizedAllowedIps.length > 0 ? normalizedAllowedIps : ["0.0.0.0/0", "::/0"];
          if (p.reserved !== undefined) peerEntry.reserved = p.reserved;
          sanitizedPeers.push(peerEntry);
        }
        out.peers = sanitizedPeers;
        if (topLevelPsk !== undefined && sanitizedPeers.length > 0) {
          delete out["pre-shared-key"];
        }
      }
      // Mihomo requires ip or ipv6 on wireguard entries; default ip to 172.16.0.2 if both omitted (R14 P2-2 fix).
      const hasWgIp = (typeof out.ip === "string" && out.ip.trim() !== "")
        || (typeof out.ipv6 === "string" && out.ipv6.trim() !== "");
      if (!hasWgIp) {
        out.ip = "172.16.0.2";
      }
      // Enforce remote DNS resolution to prevent plaintext target-domain leaks (D1-07 fix).
      out["remote-dns-resolve"] = true;
      break;
    }
    case "snell":
      if (typeof out.psk !== "string" || !out.psk) {
        throw new Error("snell proxy is missing psk");
      }
      break;
    case "hysteria": {
      // Mihomo hysteria only binds `auth-str` (ignoring `auth_str`); canonicalize alias (R13 P2-6 fix).
      if (out["auth_str"] !== undefined) {
        const aliasAuth = String(out["auth_str"]);
        if (out["auth-str"] !== undefined && String(out["auth-str"]) !== aliasAuth) {
          throw new Error("hysteria auth-str and auth_str conflict");
        }
        out["auth-str"] = aliasAuth;
        delete out["auth_str"];
      }
      if (typeof out["auth-str"] !== "string" || !out["auth-str"]) {
        throw new Error("hysteria proxy is missing auth-str");
      }
      const hasUp = (typeof out.up === "string" && out.up.trim() !== "") || (typeof out.up === "number" && Number.isFinite(out.up) && out.up > 0);
      const hasDown = (typeof out.down === "string" && out.down.trim() !== "") || (typeof out.down === "number" && Number.isFinite(out.down) && out.down > 0);
      if (!hasUp || !hasDown) {
        throw new Error("hysteria proxy requires up and down bandwidth limits");
      }
      break;
    }
    case "ssh": {
      if (typeof out.username !== "string" || !out.username) {
        throw new Error("ssh proxy is missing username");
      }
      if (out["private-key"] !== undefined) {
        // Mihomo's ssh.go calls os.ReadFile on any private-key value not starting with -----BEGIN;
        // strictly require a complete inline PEM private key block (P0-1 fix).
        if (typeof out["private-key"] !== "string" || !INLINE_PRIVATE_KEY_PEM_RE.test(out["private-key"])) {
          throw new Error("ssh private-key must be an inline PEM private key block (filesystem paths are forbidden)");
        }
      }
      const hasPassword = typeof out.password === "string" && out.password.length > 0;
      const hasPrivateKey = typeof out["private-key"] === "string" && INLINE_PRIVATE_KEY_PEM_RE.test(out["private-key"]);
      if (!hasPassword && !hasPrivateKey) {
        throw new Error("ssh proxy requires password or private-key (inline PEM)");
      }
      break;
    }
    case "mieru": {
      if (typeof out.username !== "string" || !out.username || typeof out.password !== "string" || !out.password) {
        throw new Error("mieru proxy requires username and password");
      }
      const mieruTransport = typeof out.transport === "string" ? out.transport.trim().toUpperCase() : "";
      if (mieruTransport !== "TCP" && mieruTransport !== "UDP") {
        throw new Error("mieru proxy requires transport (TCP or UDP)");
      }
      out.transport = mieruTransport;
      // Mihomo rejects mieru entries that specify both `port` and `port-range` (R9 P1-5 / R13 P2-2 fix).
      if (mieruCanonicalRange) {
        out["port-range"] = mieruCanonicalRange;
        delete out.port;
      }
      break;
    }
    default:
      break;
  }

  return { type: normalizedType, host, port, config: out };
}
