/**
 * Canonical proxy parsing and rendering.
 *
 * Every proxy ingress (UI, AdsPower import/API, hub, proxy pool, and persisted
 * profiles) must pass through this module. Launch routing must never guess a
 * protocol from an arbitrary string: a malformed/unknown type is rejected
 * before any account traffic can start.
 */

import { createHash } from "node:crypto";
import type { ProxySpec, ProxyType } from "./types.ts";
import { isIP } from "node:net";
import {
  isForbiddenRemoteServerHost,
  isMihomoProxyType,
  normalizeMihomoScheme,
  normalizeMihomoUriScheme,
  parseMihomoUri,
  parseSsPluginOpts,
  sanitizeMihomoProxyEntry,
} from "./mihomo-uri.ts";

export type ProxyInput = {
  type?: unknown;
  host?: unknown;
  port?: unknown;
  user?: unknown;
  pass?: unknown;
  uri?: unknown;
  mihomo?: Record<string, unknown> | null;
  label?: unknown;
  mode?: unknown;
  preProxy?: ProxyInput | ProxySpec | null;
};

const MAX_PRE_PROXY_DEPTH = 3;
const STANDARD_PROXY_TYPES = new Set<ProxyType>(["http", "https", "socks5"]);

export function normalizeProxyType(value: unknown, fallback: ProxyType = "http"): ProxyType {
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === "socks") return "socks5";
  if (STANDARD_PROXY_TYPES.has(raw as ProxyType)) return raw as ProxyType;
  const mihomo = normalizeMihomoScheme(raw);
  if (mihomo) return mihomo;
  throw new Error(`unsupported proxy type: ${raw} (use http, https, socks5, vless, vmess, trojan, ss, hysteria2, tuic, wireguard, or anytls)`);
}

export function isSocksProxyType(type: ProxyType): boolean {
  return type === "socks5";
}

export function isHttpProxyType(type: ProxyType): boolean {
  return type === "http" || type === "https";
}

/** True when this proxy must be routed through the embedded Mihomo sidecar. */
export function isMihomoProxy(proxy: ProxySpec | null | undefined): boolean {
  return !!proxy && (isMihomoProxyType(proxy.type) || !!proxy.preProxy || !!proxy.mihomo);
}

function normalizeHost(value: unknown): string {
  const raw = String(value ?? "").trim();
  const hasOpeningBracket = raw.startsWith("[");
  const hasClosingBracket = raw.endsWith("]");
  if (hasOpeningBracket !== hasClosingBracket) throw new Error("proxy host has invalid bracket syntax");
  const host = hasOpeningBracket && hasClosingBracket ? raw.slice(1, -1) : raw;
  if (!host) throw new Error("proxy host is empty");
  if (hasOpeningBracket && isIP(host) !== 6) {
    throw new Error("proxy host brackets are only valid around an IPv6 address");
  }
  if (/[\s\u0000-\u001f\u007f]/.test(host)) {
    throw new Error(`proxy host ${JSON.stringify(host)} contains whitespace or control characters`);
  }
  if (/[\[\]\\/@?#%]/.test(host)) throw new Error("proxy host contains a URL delimiter or invalid bracket");
  let canonical: string;
  if (host.includes(":")) {
    if (isIP(host) !== 6) throw new Error("proxy host contains an invalid IPv6 address");
    try {
      canonical = new URL(`http://[${host}]/`).hostname.replace(/^\[|\]$/g, "").toLowerCase();
    } catch {
      throw new Error("proxy host contains an invalid IPv6 address");
    }
  } else {
    try {
      const parsed = new URL(`http://${host}/`);
      if (!parsed.hostname || parsed.username || parsed.password || parsed.port || parsed.pathname !== "/") {
        throw new Error("invalid");
      }
      canonical = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      if (!canonical) throw new Error("invalid");
    } catch {
      throw new Error("proxy host is not a valid hostname or IP address");
    }
  }
  if (isForbiddenRemoteServerHost(canonical)) {
    throw new Error("proxy host points to a forbidden link-local or unspecified address");
  }
  return canonical;
}

function normalizePort(value: unknown): string {
  const port = String(value ?? "").trim();
  const portNumber = Number(port);
  if (!/^\d+$/.test(port) || !Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) {
    throw new Error(`invalid proxy port: ${port || "(empty)"}`);
  }
  return String(portNumber);
}

/** Normalize an object-shaped proxy (including optional Mihomo URI/config, local-clash mode & preProxy chain). A fully blank object means no proxy. */
export function normalizeProxySpec(input: ProxyInput | ProxySpec | null | undefined, depth = 0): ProxySpec | null {
  if (!input) return null;
  if (depth > MAX_PRE_PROXY_DEPTH) throw new Error("proxy chain is too deep");

  const uriRaw = typeof input.uri === "string" ? input.uri.trim() : "";
  const rawMihomo = input.mihomo && typeof input.mihomo === "object" && !Array.isArray(input.mihomo)
    ? input.mihomo
    : null;
  const labelRaw = typeof input.label === "string" ? input.label.trim() : "";
  const modeRaw = String(input.mode ?? "").trim().toLowerCase();
  const isLocalClash = modeRaw === "local-clash"
    || String(input.type ?? "").trim().toLowerCase() === "local-clash"
    || uriRaw.toLowerCase() === "local-clash://";
  const preProxy = input.preProxy ? normalizeProxySpec(input.preProxy, depth + 1) : null;

  if (isLocalClash) {
    const hostRaw = String(input.host ?? "").trim();
    const portRaw = String(input.port ?? "").trim();
    const fallbackType = String(input.type ?? "").trim().toLowerCase();
    const clashType = fallbackType === "socks5" ? "socks5" : "http";
    const user = String(input.user ?? "").trim();
    const pass = String(input.pass ?? "");
    return {
      type: clashType,
      host: hostRaw ? normalizeHost(hostRaw) : "127.0.0.1",
      port: portRaw ? normalizePort(portRaw) : "7897",
      user,
      pass,
      label: labelRaw || "Local Clash",
      mode: "local-clash",
      ...(preProxy ? { preProxy } : {}),
    };
  }

  if (uriRaw) {
    const schemeMatch = uriRaw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    if (schemeMatch && normalizeMihomoUriScheme(schemeMatch[1]!)) {
      const parsed = parseMihomoUri(uriRaw);
      const label = labelRaw || parsed.label;
      let sanitizedMihomo: Record<string, unknown> | undefined;
      if (rawMihomo) {
        const sanitized = sanitizeMihomoProxyEntry(rawMihomo);
        if (
          sanitized.type !== parsed.type
          || normalizeHost(sanitized.host) !== normalizeHost(parsed.host)
          || sanitized.port !== parsed.port
        ) {
          throw new Error("mihomo config does not match proxy URI type, host, or port");
        }
        assertUriMatchesMihomoConfig(parsed, sanitized.config);
        sanitizedMihomo = sanitized.config;
      }
      return {
        type: parsed.type,
        host: parsed.host,
        port: String(parsed.port),
        user: "",
        pass: "",
        uri: parsed.uri,
        ...(sanitizedMihomo ? { mihomo: sanitizedMihomo } : {}),
        ...(label ? { label } : {}),
        ...(preProxy ? { preProxy } : {}),
      };
    }
    const parsedStd = parseProxyUrl(uriRaw);
    let sanitizedStdMihomo: Record<string, unknown> | undefined;
    if (rawMihomo) {
      const sanitized = sanitizeMihomoProxyEntry(rawMihomo, { allowLoopback: true });
      if (
        sanitized.type !== parsedStd.type
        || normalizeHost(sanitized.host) !== normalizeHost(parsedStd.host)
        || String(sanitized.port) !== parsedStd.port
      ) {
        throw new Error("mihomo config does not match proxy URI type, host, or port");
      }
      assertStandardUriMatchesMihomoConfig(parsedStd, sanitized.config);
      sanitizedStdMihomo = sanitized.config;
    }
    const label = labelRaw || parsedStd.label;
    return {
      ...parsedStd,
      ...(sanitizedStdMihomo ? { mihomo: sanitizedStdMihomo } : {}),
      ...(label ? { label } : {}),
      ...(preProxy ? { preProxy } : {}),
    };
  }

  if (rawMihomo) {
    const rawType = String(rawMihomo.type ?? "").trim().toLowerCase();
    const allowLoopback = rawType === "http" || rawType === "https" || rawType === "socks5" || rawType === "socks";
    const sanitized = sanitizeMihomoProxyEntry(rawMihomo, { allowLoopback });
    const mihomoUser = typeof sanitized.config.username === "string" ? sanitized.config.username : "";
    const mihomoPass = typeof sanitized.config.password === "string" ? sanitized.config.password : "";
    return {
      type: sanitized.type,
      host: sanitized.host,
      port: String(sanitized.port),
      user: isMihomoProxyType(sanitized.type) ? "" : mihomoUser,
      pass: isMihomoProxyType(sanitized.type) ? "" : mihomoPass,
      mihomo: sanitized.config,
      ...(labelRaw ? { label: labelRaw } : {}),
      ...(preProxy ? { preProxy } : {}),
    };
  }

  const hostRaw = String(input.host ?? "").trim();
  const portRaw = String(input.port ?? "").trim();
  if (!hostRaw && !portRaw) {
    if (preProxy) throw new Error("pre-proxy requires a primary proxy");
    return null;
  }

  // Convenience: if caller put a full Mihomo URI into host with blank port, parse it cleanly.
  if (hostRaw && !portRaw && /^[a-z][a-z0-9+.-]*:\/\//i.test(hostRaw)) {
    const scheme = hostRaw.match(/^([a-z][a-z0-9+.-]*):\/\//i)?.[1] ?? "";
    if (normalizeMihomoUriScheme(scheme)) {
      const parsed = parseMihomoUri(hostRaw);
      const label = labelRaw || parsed.label;
      return {
        type: parsed.type,
        host: parsed.host,
        port: String(parsed.port),
        user: "",
        pass: "",
        uri: parsed.uri,
        ...(label ? { label } : {}),
        ...(preProxy ? { preProxy } : {}),
      };
    }
  }

  const normalizedType = normalizeProxyType(input.type);
  if (isMihomoProxyType(normalizedType)) {
    throw new Error(`${normalizedType} proxy requires a full share URI or Mihomo config`);
  }

  if (!hostRaw) throw new Error("proxy host is empty");
  if (!portRaw) throw new Error("invalid proxy port: (empty)");
  const user = String(input.user ?? "").trim();
  const pass = String(input.pass ?? "");
  if (!user && pass) throw new Error("proxy password requires a non-empty username");
  return {
    type: normalizedType,
    host: normalizeHost(hostRaw),
    port: normalizePort(portRaw),
    user,
    pass,
    ...(labelRaw ? { label: labelRaw } : {}),
    ...(preProxy ? { preProxy } : {}),
  };
}

function assertStandardUriMatchesMihomoConfig(parsedStd: ProxySpec, config: Record<string, unknown>): void {
  const cfgUser = typeof config.username === "string" ? config.username : "";
  const cfgPass = typeof config.password === "string" ? config.password : "";
  if (cfgUser !== parsedStd.user || cfgPass !== parsedStd.pass) {
    throw new Error("mihomo config credentials do not match proxy URI");
  }
  if (parsedStd.type === "https" && config.tls !== true) {
    throw new Error("mihomo config tls setting does not match https proxy URI");
  }
  if ((parsedStd.type === "http" || parsedStd.type === "socks5") && config.tls === true) {
    throw new Error(`mihomo config tls setting does not match ${parsedStd.type} proxy URI`);
  }
  if (Boolean(config["skip-cert-verify"])) {
    throw new Error("mihomo config skip-cert-verify does not match standard proxy URI");
  }
  if (typeof config.fingerprint === "string" && config.fingerprint.trim()) {
    throw new Error("mihomo config fingerprint bypasses CA verification and does not match standard proxy URI");
  }
  const cfgSniField = String(config.sni ?? "").trim().toLowerCase();
  const cfgServername = String(config.servername ?? "").trim().toLowerCase();
  if (cfgServername && cfgServername !== cfgSniField) {
    throw new Error("mihomo config standard proxy must use sni instead of servername");
  }
  if (cfgSniField && cfgSniField !== parsedStd.host.toLowerCase()) {
    throw new Error("mihomo config SNI does not match standard proxy URI");
  }
  // Standard HTTP/HTTPS proxy URIs cannot express custom CONNECT headers (e.g. hidden Proxy-Authorization or Host override; R14 P2-1 fix).
  if (config.headers && typeof config.headers === "object" && !Array.isArray(config.headers) && Object.keys(config.headers as Record<string, unknown>).length > 0) {
    throw new Error("mihomo config headers do not match standard proxy URI");
  }
}

function assertUriMatchesMihomoConfig(parsed: ReturnType<typeof parseMihomoUri>, config: Record<string, unknown>): void {
  // Verify primary credential, cipher, TLS/Reality, skip-cert-verify, per-protocol SNI, WireGuard peers, & TUIC consistency (P2-1 / R8 P1-4 fix).
  const p = parsed as unknown as Record<string, unknown>;
  if (typeof p.uuid === "string" && typeof config.uuid === "string" && p.uuid !== config.uuid) {
    throw new Error("mihomo config uuid does not match proxy URI");
  }
  if (typeof p.password === "string" && typeof config.password === "string" && p.password !== config.password) {
    throw new Error("mihomo config password does not match proxy URI");
  }
  if (typeof p.privateKey === "string" && typeof config["private-key"] === "string" && p.privateKey !== config["private-key"]) {
    throw new Error("mihomo config private-key does not match proxy URI");
  }
  if (parsed.type === "ss") {
    const uriMethod = typeof p.method === "string" ? p.method.trim().toLowerCase() : "";
    const cfgCipher = typeof config.cipher === "string" ? config.cipher.trim().toLowerCase() : "";
    if (uriMethod && cfgCipher && uriMethod !== cfgCipher) {
      throw new Error("mihomo config shadowsocks cipher does not match proxy URI");
    }
    const parsedSsPlugin = typeof p.plugin === "string" && p.plugin.trim()
      ? parseSsPluginOpts(p.plugin, typeof p.pluginOpts === "string" ? p.pluginOpts : undefined)
      : { plugin: "" };
    const cfgPluginRaw = typeof config.plugin === "string" ? config.plugin.trim().toLowerCase() : "";
    const cfgPlugin = cfgPluginRaw === "obfs-local" || cfgPluginRaw === "simple-obfs" ? "obfs" : cfgPluginRaw;
    if (parsedSsPlugin.plugin !== cfgPlugin) {
      throw new Error("mihomo config shadowsocks plugin does not match proxy URI");
    }
    const pluginOpts = config["plugin-opts"] && typeof config["plugin-opts"] === "object"
      ? (config["plugin-opts"] as Record<string, unknown>)
      : undefined;
    const uriOpts = parsedSsPlugin.opts;
    if (pluginOpts?.tls !== undefined && typeof pluginOpts.tls !== "boolean") {
      throw new Error("mihomo config shadowsocks plugin tls must be boolean");
    }
    const uriHasPluginTls = uriOpts?.tls === true || uriOpts?.tls === "1";
    const cfgHasPluginTls = pluginOpts?.tls === true;
    if (uriHasPluginTls !== cfgHasPluginTls) {
      throw new Error("mihomo config shadowsocks plugin tls does not match proxy URI");
    }
    if (pluginOpts?.["skip-cert-verify"] !== undefined && typeof pluginOpts["skip-cert-verify"] !== "boolean") {
      throw new Error("mihomo config plugin-opts skip-cert-verify must be boolean");
    }
    const uriSkipVerify = uriOpts?.["skip-cert-verify"] === true
      || uriOpts?.["skip-cert-verify"] === "1"
      || uriOpts?.insecure === true
      || uriOpts?.insecure === "1";
    if (pluginOpts?.["skip-cert-verify"] === true && !uriSkipVerify) {
      throw new Error("mihomo config plugin-opts skip-cert-verify does not match proxy URI");
    }
    // Reject plugin-opts.fingerprint & name-cert-verify that bypass CA/SAN verification unless URI explicitly allows insecure TLS (R13 P1-2 fix).
    if (pluginOpts?.fingerprint !== undefined && String(pluginOpts.fingerprint).trim() !== "" && !uriSkipVerify) {
      throw new Error("mihomo config shadowsocks plugin-opts fingerprint bypasses CA verification");
    }
    if (pluginOpts?.["name-cert-verify"] !== undefined && String(pluginOpts["name-cert-verify"]).trim() !== "" && !uriSkipVerify) {
      throw new Error("mihomo config shadowsocks plugin-opts name-cert-verify overrides certificate hostname verification");
    }
    if (parsedSsPlugin.plugin === "shadow-tls") {
      const uriVersion = String(uriOpts?.version ?? "").trim();
      const cfgVersion = String(pluginOpts?.version ?? "").trim();
      if ((uriVersion || cfgVersion) && uriVersion !== cfgVersion) {
        throw new Error("mihomo config shadowsocks shadow-tls version does not match proxy URI");
      }
    }
    const requiresExplicitMode = parsedSsPlugin.plugin === "v2ray-plugin"
      || parsedSsPlugin.plugin === "gost-plugin"
      || parsedSsPlugin.plugin === "obfs";
    const uriPluginMode = String(uriOpts?.mode ?? "").trim().toLowerCase();
    const cfgPluginMode = typeof pluginOpts?.mode === "string" ? pluginOpts.mode.trim().toLowerCase() : "";
    if (requiresExplicitMode && !cfgPluginMode) {
      throw new Error("mihomo config shadowsocks plugin-opts mode is required");
    }
    if (uriPluginMode !== cfgPluginMode) {
      throw new Error("mihomo config shadowsocks plugin-opts mode does not match proxy URI");
    }
    const pluginHeaders = pluginOpts?.headers && typeof pluginOpts.headers === "object" && !Array.isArray(pluginOpts.headers)
      ? (pluginOpts.headers as Record<string, unknown>)
      : undefined;
    const pluginHeaderHosts: string[] = [];
    if (pluginHeaders) {
      for (const [hk, hv] of Object.entries(pluginHeaders)) {
        if (hk.toLowerCase() !== "host") continue;
        const vals = Array.isArray(hv) ? hv : [hv];
        for (const item of vals) {
          const cfgHeaderHost = String(item ?? "").trim().toLowerCase();
          if (cfgHeaderHost) pluginHeaderHosts.push(cfgHeaderHost);
        }
      }
    }
    const uriPluginHost = String(uriOpts?.host ?? "").trim().toLowerCase();
    const explicitCfgPluginHost = String(pluginOpts?.host ?? "").trim().toLowerCase();
    const cfgPluginHost = explicitCfgPluginHost || (pluginHeaderHosts[0] ?? "");
    if ((uriPluginHost || cfgPluginHost) && uriPluginHost !== cfgPluginHost) {
      throw new Error("mihomo config shadowsocks plugin-opts host does not match proxy URI");
    }
    const uriPluginPw = String(uriOpts?.password ?? "");
    const cfgPluginPw = String(pluginOpts?.password ?? "");
    if ((uriPluginPw || cfgPluginPw) && uriPluginPw !== cfgPluginPw) {
      throw new Error("mihomo config shadowsocks plugin-opts password does not match proxy URI");
    }
    if (pluginHeaderHosts.length) {
      const expectedHeaderHost = uriPluginHost || parsed.host.toLowerCase();
      for (const cfgHeaderHost of pluginHeaderHosts) {
        if (cfgHeaderHost !== expectedHeaderHost) {
          throw new Error("mihomo config shadowsocks plugin-opts headers Host does not match proxy URI");
        }
      }
    }
  }
  if (parsed.type === "vmess") {
    const uriCipher = String(p.security ?? "auto").trim().toLowerCase() || "auto";
    const cfgCipher = String(config.cipher ?? "auto").trim().toLowerCase() || "auto";
    if (uriCipher !== cfgCipher) {
      throw new Error("mihomo config vmess cipher does not match proxy URI");
    }
  }
  if (parsed.type === "hysteria2") {
    const uriObfs = p.obfs as { type?: string; password?: string } | undefined;
    const uriObfsType = String(uriObfs?.type ?? "").trim().toLowerCase();
    const cfgObfsType = String(config.obfs ?? "").trim().toLowerCase();
    if (uriObfsType !== cfgObfsType) {
      throw new Error("mihomo config hysteria2 obfs does not match proxy URI");
    }
    const uriObfsPw = String(uriObfs?.password ?? "");
    const cfgObfsPw = String(config["obfs-password"] ?? "");
    if (uriObfsPw !== cfgObfsPw) {
      throw new Error("mihomo config hysteria2 obfs-password does not match proxy URI");
    }
  }
  const parsedTls = p.tls as {
    enabled?: boolean;
    insecure?: boolean;
    serverName?: string;
    reality?: { publicKey?: string; shortId?: string };
  } | undefined;
  if (parsed.type === "trojan" && !parsedTls?.enabled) {
    throw new Error("mihomo config trojan requires TLS and cannot match security=none URI");
  }
  if (parsed.type === "vless" || parsed.type === "vmess") {
    const cfgTls = config.tls === true;
    if (Boolean(parsedTls?.enabled) !== cfgTls) {
      throw new Error("mihomo config tls setting does not match proxy URI");
    }
  }
  if (Boolean(parsedTls?.insecure) !== Boolean(config["skip-cert-verify"])) {
    throw new Error("mihomo config skip-cert-verify does not match proxy URI");
  }
  // Mihomo `fingerprint` (unlike `client-fingerprint`) pins a cert SHA-256 and sets InsecureSkipVerify=true (R12 P1-2 fix).
  if (typeof config.fingerprint === "string" && config.fingerprint.trim() && !parsedTls?.insecure) {
    throw new Error("mihomo config fingerprint bypasses CA verification and does not match proxy URI");
  }
  const cfgServername = String(config.servername ?? "").trim().toLowerCase();
  const cfgSniField = String(config.sni ?? "").trim().toLowerCase();
  if (cfgServername && cfgSniField && cfgServername !== cfgSniField) {
    throw new Error("mihomo config servername and sni conflict");
  }
  const usesServernameKey = parsed.type === "vless" || parsed.type === "vmess";
  if (usesServernameKey && cfgSniField && cfgSniField !== cfgServername) {
    throw new Error(`mihomo config ${parsed.type} must use servername instead of sni`);
  }
  if (!usesServernameKey && cfgServername && cfgServername !== cfgSniField) {
    throw new Error(`mihomo config ${parsed.type} must use sni instead of servername`);
  }
  const effectiveCfgSni = usesServernameKey ? cfgServername : cfgSniField;
  const uriSni = String(parsedTls?.serverName ?? "").trim().toLowerCase();
  let hasExplicitUriSni = false;
  if (parsed.type === "vmess" && /^vmess:\/\//i.test(parsed.uri) && !parsed.uri.slice(8).includes("@")) {
    try {
      const b64 = parsed.uri.slice(8).split("#")[0] ?? "";
      const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
      const json = JSON.parse(Buffer.from(norm + "=".repeat((4 - (norm.length % 4)) % 4), "base64").toString("utf8")) as Record<string, unknown>;
      hasExplicitUriSni = typeof json.sni === "string" && json.sni.trim().length > 0;
    } catch {}
  } else {
    try {
      const sp = new URL(parsed.uri.replace(/^hy2:\/\//i, "hysteria2://")).searchParams;
      hasExplicitUriSni = Boolean(sp.get("sni")?.trim() || sp.get("peer")?.trim());
    } catch {}
  }
  const hostLower = parsed.host.toLowerCase();
  if (uriSni) {
    if (hasExplicitUriSni && config["disable-sni"] === true) {
      throw new Error("mihomo config disable-sni conflicts with proxy URI SNI");
    }
    if (effectiveCfgSni) {
      if (hasExplicitUriSni && uriSni !== effectiveCfgSni) {
        throw new Error("mihomo config SNI does not match proxy URI");
      }
      if (!hasExplicitUriSni && effectiveCfgSni !== uriSni && effectiveCfgSni !== hostLower) {
        throw new Error("mihomo config SNI does not match proxy URI");
      }
    } else if (hasExplicitUriSni && uriSni !== hostLower) {
      throw new Error("mihomo config SNI is missing for custom proxy URI SNI");
    }
  } else if (effectiveCfgSni && effectiveCfgSni !== hostLower && (
    parsed.type === "vless" || parsed.type === "vmess" || parsed.type === "trojan"
    || parsed.type === "hysteria2" || parsed.type === "anytls"
    || (parsed.type === "tuic" && config["disable-sni"] !== true)
  )) {
    throw new Error("mihomo config SNI does not match proxy URI");
  }
  // Verify network & transport Host headers (ws-opts, h2-opts, http-opts, xhttp-opts) so Mihomo never drifts on transport or SNI (R9 P1-4 / R10 P1-3 / R12 P1-2 / P2-2 fix).
  if (parsed.type === "vless" || parsed.type === "vmess" || parsed.type === "trojan") {
    const wsOpts = config["ws-opts"] && typeof config["ws-opts"] === "object"
      ? (config["ws-opts"] as Record<string, unknown>)
      : undefined;
    const normUriNet = (rawNet: string): string => {
      const n = rawNet.trim().toLowerCase();
      if (!n || n === "tcp" || n === "raw" || n === "none") return "tcp";
      if (n === "ws" || n === "websocket") return "ws";
      if (n === "h2") return "h2";
      if (n === "http") return "http";
      if (n === "httpupgrade") return "httpupgrade";
      if (n === "xhttp" || n === "splithttp") return "xhttp";
      return n;
    };
    const normCfgNet = (rawNet: string): string => {
      const n = rawNet.trim().toLowerCase();
      if ((n === "ws" || n === "websocket") && wsOpts?.["v2ray-http-upgrade"] === true) {
        return "httpupgrade";
      }
      // Mihomo ignores raw `network: "httpupgrade"` (requires `network: "ws"` + `v2ray-http-upgrade: true`; R14 P1-5 fix).
      if (n === "httpupgrade") return "raw-httpupgrade-invalid";
      return normUriNet(n);
    };
    const parsedTransport = p.transport as { type?: string; host?: string } | undefined;
    const uriNet = normUriNet(String(parsedTransport?.type ?? "tcp"));
    const cfgNet = normCfgNet(String(config.network ?? "tcp"));
    if (uriNet !== cfgNet) {
      throw new Error("mihomo config network transport does not match proxy URI");
    }
    const uriTransportHost = String(parsedTransport?.host ?? "").trim().toLowerCase();

    const extractHeaderHosts = (headersObj: unknown): string[] => {
      if (!headersObj || typeof headersObj !== "object" || Array.isArray(headersObj)) return [];
      const found: string[] = [];
      for (const [hk, hv] of Object.entries(headersObj as Record<string, unknown>)) {
        if (hk.toLowerCase() !== "host") continue;
        const vals = Array.isArray(hv) ? hv : [hv];
        for (const item of vals) {
          const s = String(item ?? "").trim().toLowerCase();
          if (s) found.push(s);
        }
      }
      return found;
    };
    const extractStringOrList = (val: unknown): string[] => {
      const vals = Array.isArray(val) ? val : val !== undefined && val !== null ? [val] : [];
      return vals.map((v) => String(v ?? "").trim().toLowerCase()).filter(Boolean);
    };

    const wsHosts = extractHeaderHosts(wsOpts?.headers);
    for (const cfgWsHost of wsHosts) {
      if (uriTransportHost && cfgWsHost !== uriTransportHost) {
        throw new Error("mihomo config ws-opts Host header does not match proxy URI");
      }
      if (!uriTransportHost && cfgWsHost !== hostLower) {
        throw new Error("mihomo config ws-opts Host header does not match proxy URI");
      }
    }

    const h2Opts = config["h2-opts"] && typeof config["h2-opts"] === "object"
      ? (config["h2-opts"] as Record<string, unknown>)
      : undefined;
    const h2Hosts = extractStringOrList(h2Opts?.host);
    if (h2Hosts.length) {
      // Multi-element h2-opts.host arrays from Clash YAML are valid as long as the primary URI host is included (R12 P3-2 fix).
      if (uriTransportHost) {
        if (!h2Hosts.includes(uriTransportHost)) {
          throw new Error("mihomo config h2-opts host does not match proxy URI");
        }
      } else if (h2Hosts.some((h) => h !== hostLower)) {
        throw new Error("mihomo config h2-opts host does not match proxy URI");
      }
    }

    const httpOpts = config["http-opts"] && typeof config["http-opts"] === "object"
      ? (config["http-opts"] as Record<string, unknown>)
      : undefined;
    const httpHosts = extractHeaderHosts(httpOpts?.headers);
    if (httpHosts.length) {
      if (uriTransportHost) {
        if (!httpHosts.includes(uriTransportHost)) {
          throw new Error("mihomo config http-opts Host header does not match proxy URI");
        }
      } else if (httpHosts.some((h) => h !== hostLower)) {
        throw new Error("mihomo config http-opts Host header does not match proxy URI");
      }
    }

    const xhttpOpts = config["xhttp-opts"] && typeof config["xhttp-opts"] === "object"
      ? (config["xhttp-opts"] as Record<string, unknown>)
      : undefined;
    const xhttpHosts = extractStringOrList(xhttpOpts?.host);
    for (const cfgXhttpHost of xhttpHosts) {
      if (uriTransportHost && cfgXhttpHost !== uriTransportHost) {
        throw new Error("mihomo config xhttp-opts host does not match proxy URI");
      }
      if (!uriTransportHost && cfgXhttpHost !== hostLower) {
        throw new Error("mihomo config xhttp-opts host does not match proxy URI");
      }
    }

    // If URI specifies a custom transport host (e.g. ?type=ws&host=cdn.cloudflare.com), mihomo must NOT omit it.
    if (uriTransportHost && uriTransportHost !== hostLower) {
      if ((uriNet === "ws" || uriNet === "httpupgrade") && !wsHosts.includes(uriTransportHost)) {
        throw new Error("mihomo config ws-opts Host header is missing for proxy URI host");
      }
      if (uriNet === "h2" && !h2Hosts.includes(uriTransportHost)) {
        throw new Error("mihomo config h2-opts host is missing for proxy URI host");
      }
      if (uriNet === "http" && !httpHosts.includes(uriTransportHost)) {
        throw new Error("mihomo config http-opts host is missing for proxy URI host");
      }
      if (uriNet === "xhttp" && !xhttpHosts.includes(uriTransportHost)) {
        throw new Error("mihomo config xhttp-opts host is missing for proxy URI host");
      }
    }
    // Compare Mihomo's ACTUAL effective ClientHello SNI (VLESS/VMess+WS falls back servername -> ws-opts.headers.Host -> server; Trojan never falls back to WS Host; R12 P1-2 fix).
    if (parsedTls?.enabled && uriSni) {
      const mihomoEffectiveSni = (parsed.type === "vless" || parsed.type === "vmess") && (uriNet === "ws" || uriNet === "httpupgrade")
        ? (effectiveCfgSni || wsHosts[0] || hostLower)
        : (effectiveCfgSni || hostLower);
      if (hasExplicitUriSni && mihomoEffectiveSni !== uriSni) {
        throw new Error("mihomo config SNI does not match proxy URI");
      }
      if (!hasExplicitUriSni && uriSni !== hostLower && mihomoEffectiveSni !== uriSni) {
        throw new Error("mihomo config SNI is missing for custom proxy URI SNI");
      }
    }
  }
  // Reject ECH override (`ech-opts`), Trojan `ss-opts`, and Hysteria2 `ports` mismatches that silently override URI TLS/transport/port semantics (R14 P2-1 fix).
  const echOpts = config["ech-opts"] && typeof config["ech-opts"] === "object" && !Array.isArray(config["ech-opts"])
    ? (config["ech-opts"] as Record<string, unknown>)
    : undefined;
  if (echOpts && (echOpts.enable === true || (typeof echOpts.config === "string" && echOpts.config.trim() !== ""))) {
    throw new Error("mihomo config ech-opts overrides TLS outer SNI and does not match proxy URI");
  }
  if (parsed.type === "trojan") {
    const ssOpts = config["ss-opts"] && typeof config["ss-opts"] === "object" && !Array.isArray(config["ss-opts"])
      ? (config["ss-opts"] as Record<string, unknown>)
      : undefined;
    if (ssOpts && ssOpts.enabled === true) {
      throw new Error("mihomo config trojan ss-opts does not match proxy URI");
    }
  }
  if (parsed.type === "hysteria2" && config.ports !== undefined && String(config.ports).trim() !== "") {
    let uriMport = "";
    try {
      uriMport = new URL(parsed.uri.replace(/^hy2:\/\//i, "hysteria2://")).searchParams.get("mport")?.trim() ?? "";
    } catch {}
    if (String(config.ports).trim() !== uriMport) {
      throw new Error("mihomo config hysteria2 ports does not match proxy URI");
    }
  }
  const cfgReality = config["reality-opts"] && typeof config["reality-opts"] === "object"
    ? (config["reality-opts"] as Record<string, unknown>)
    : undefined;
  const uriReality = parsedTls?.reality;
  if (Boolean(uriReality?.publicKey) !== Boolean(cfgReality?.["public-key"])) {
    throw new Error("mihomo config reality public-key does not match proxy URI");
  }
  if (uriReality?.publicKey && String(cfgReality?.["public-key"] ?? "") !== uriReality.publicKey) {
    throw new Error("mihomo config reality public-key does not match proxy URI");
  }
  if ((uriReality?.shortId ?? "") !== String(cfgReality?.["short-id"] ?? "")) {
    throw new Error("mihomo config reality short-id does not match proxy URI");
  }
  if (parsed.type === "wireguard") {
    const uriPub = typeof p.peerPublicKey === "string" ? p.peerPublicKey : "";
    const cfgPub = typeof config["public-key"] === "string" ? config["public-key"] : "";
    if (uriPub && cfgPub && uriPub !== cfgPub) {
      throw new Error("mihomo config wireguard public-key does not match proxy URI");
    }
    if (config["preshared-key"] !== undefined) {
      throw new Error("mihomo config wireguard must use pre-shared-key instead of preshared-key");
    }
    const uriPsk = typeof p.preSharedKey === "string" ? p.preSharedKey : "";
    const cfgPsk = String(config["pre-shared-key"] ?? "");
    if (uriPsk !== cfgPsk && !(Array.isArray(config.peers) && config.peers.length === 1)) {
      throw new Error("mihomo config wireguard pre-shared-key does not match proxy URI");
    }
    if (Array.isArray(config.peers) && config.peers.length > 0) {
      if (config.peers.length !== 1) {
        throw new Error("mihomo config wireguard peers do not match single-endpoint proxy URI");
      }
      const peer = config.peers[0] as Record<string, unknown>;
      if (peer?.["preshared-key"] !== undefined) {
        throw new Error("mihomo config wireguard peer must use pre-shared-key instead of preshared-key");
      }
      const peerServer = typeof peer?.server === "string" ? normalizeHost(peer.server) : "";
      const peerPort = Number(peer?.port);
      const peerPub = typeof peer?.["public-key"] === "string" ? peer["public-key"] : "";
      // Mihomo ignores top-level pre-shared-key when peers[] is present; compare strictly against peer pre-shared-key (R13 P1-5 fix).
      const peerPsk = String(peer?.["pre-shared-key"] ?? "");
      if (
        peerServer !== normalizeHost(parsed.host)
        || peerPort !== parsed.port
        || (uriPub && peerPub && peerPub !== uriPub)
        || uriPsk !== peerPsk
      ) {
        throw new Error("mihomo config wireguard peer does not match proxy URI");
      }
    }
  }
  if (parsed.type === "tuic") {
    if (typeof p.uuid === "string" && p.uuid && typeof config.token === "string" && config.token) {
      throw new Error("mihomo config tuic token conflicts with v5 uuid proxy URI");
    }
    // Use parsed boolean directly so disable_sni=yes/1/true matches parseTuic exactly (R12 P2-5 fix).
    const uriDisableSni = Boolean(p.disableSni);
    if (Boolean(config["disable-sni"]) !== uriDisableSni) {
      throw new Error("mihomo config tuic disable-sni does not match proxy URI");
    }
    const uriIp = typeof p.ip === "string" ? p.ip : "";
    const rawCfgIp = typeof config.ip === "string" ? config.ip.trim() : "";
    const normUriIp = uriIp ? normalizeHost(uriIp) : "";
    const normCfgIp = rawCfgIp ? normalizeHost(rawCfgIp) : "";
    if (normCfgIp !== normUriIp) {
      throw new Error("mihomo config tuic ip does not match proxy URI");
    }
  }
}
function decodeCredential(value: string, label: "username" | "password"): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new Error(`proxy ${label} has invalid percent-encoding`);
  }
}

function parseProxyUrl(raw: string): ProxySpec {
  const schemeMatch = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (schemeMatch && normalizeMihomoUriScheme(schemeMatch[1]!)) {
    const parsed = parseMihomoUri(raw);
    return {
      type: parsed.type,
      host: parsed.host,
      port: String(parsed.port),
      user: "",
      pass: "",
      uri: parsed.uri,
      ...(parsed.label ? { label: parsed.label } : {}),
    };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("invalid proxy URL");
  }
  if ((url.pathname && url.pathname !== "/") || url.search || url.hash) {
    throw new Error("proxy URL must not contain a path, query, or fragment");
  }
  const defaultPort = url.protocol === "https:" ? "443" : url.protocol === "http:" ? "80" : "";
  return normalizeProxySpec({
    type: url.protocol.replace(/:$/, ""),
    host: url.hostname,
    port: url.port || defaultPort,
    user: decodeCredential(url.username, "username"),
    pass: decodeCredential(url.password, "password"),
  })!;
}

/**
 * Parse either a standard proxy URL, a Mihomo share URI (vless/vmess/trojan/ss/hy2/tuic/wg/anytls),
 * or AdsPower's legacy `host:port[:user:password]` representation.
 */
export function parseProxySpec(type: unknown, value: unknown): ProxySpec | null {
  // Copied text often carries invisible marks or no-break spaces.
  const raw = String(value ?? "").replace(/[\u200b-\u200d\u2060\ufeff]/g, "").replace(/\u00a0/g, " ").trim();
  if (String(type ?? "").trim().toLowerCase() === "local-clash" || raw.toLowerCase() === "local-clash" || raw.toLowerCase() === "local-clash://") {
    return normalizeProxySpec({ mode: "local-clash" });
  }
  if (!raw) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return parseProxyUrl(raw);
  // A type word in front: "socks5 1.2.3.4:1080:user:pass".
  const typed = raw.match(/^(https?|socks5?)\s+(\S.*)$/i);
  if (typed) return parseProxySpec(typed[1], typed[2]);
  try {
    return parseLegacyProxy(type, raw);
  } catch (error) {
    // Other common pastes, tried only when the strict form fails so valid proxies never change.
    // "user:pass@host:port" without a scheme.
    const at = raw.lastIndexOf("@");
    if (at > 0 && !/\s/.test(raw)) {
      try {
        const [user, ...pass] = raw.slice(0, at).split(":");
        const target = parseLegacyProxy(type, raw.slice(at + 1));
        if (target && user && !target.user) return normalizeProxySpec({ ...target, user, pass: pass.join(":") });
      } catch {}
    }
    // Spaces or tabs instead of colons: "1.2.3.4 8080 user pass" or "1.2.3.4:8080 user:pass".
    const words = raw.split(/\s+/);
    if (words.length > 1) {
      try {
        return parseLegacyProxy(type, words.join(":"));
      } catch {}
    }
    throw error;
  }
}

function parseLegacyProxy(type: unknown, raw: string): ProxySpec | null {
  // Bracketed IPv6 legacy form: [2001:db8::1]:1080:user:password.
  const ipv6 = raw.match(/^\[([^\]]+)]:(\d+)(?::([^:]*)(?::(.*))?)?$/);
  if (ipv6) {
    return normalizeProxySpec({
      type,
      host: ipv6[1],
      port: ipv6[2],
      user: ipv6[3] ?? "",
      pass: ipv6[4] ?? "",
    });
  }

  const parts = raw.split(":");
  if (parts.length < 2) throw new Error("proxy must be host:port[:user:password] or a proxy URL");
  // Unbracketed IPv6 host: the port sits before user:password or at the end.
  let portIndex = 1;
  for (const index of [parts.length - 3, parts.length - 1]) {
    if (index >= 2 && /^\d+$/.test(parts[index]!) && isIP(parts.slice(0, index).join(":")) === 6) {
      portIndex = index;
      break;
    }
  }
  return normalizeProxySpec({
    type,
    host: parts.slice(0, portIndex).join(":"),
    port: parts[portIndex],
    user: parts[portIndex + 1] ?? "",
    // Passwords may contain colons; preserve everything after the user field.
    pass: parts.slice(portIndex + 2).join(":"),
  });
}

function authorityHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

/** Host/port form for redacted displays; brackets make IPv6 unambiguous. */
export function proxyHostPort(proxy: ProxySpec): string {
  return `${authorityHost(proxy.host)}:${proxy.port}`;
}

/** Redacted display string showing protocol, host:port, and chain indicator (never secrets). */
export function proxyDisplaySummary(proxy: ProxySpec): string {
  const head = proxy.mode === "local-clash"
    ? `Local Clash (${proxyHostPort(proxy)})`
    : `${proxy.type}://${proxyHostPort(proxy)}`;
  if (!proxy.preProxy) return head;
  const preHead = proxy.preProxy.mode === "local-clash"
    ? "Local Clash"
    : `${proxy.preProxy.type}://${proxyHostPort(proxy.preProxy)}`;
  return `${head} via ${preHead}`;
}

const LABEL_SECRET_MIHOMO_KEYS = new Set([
  "password", "uuid", "private-key", "pre-shared-key", "preshared-key",
  "public-key", "peer-public-key", "public_key", "pubkey", "short-id",
  "token", "psk", "auth-str", "auth_str", "username", "obfs-password",
  "private-key-passphrase", "protocol-param", "obfs-param",
]);

const LABEL_SECRET_HEADER_RE = /(?:auth|token|cookie|key|secret|pass)/i;
const URI_SCHEME_RE = /[a-z][a-z0-9+.-]*:\/\//i;
const PEM_BOUNDARY_RE = /^-----+(?:BEGIN|END)\b/i;
const HAS_PEM_BOUNDARY_RE = /-----+(?:BEGIN|END)[^-]+-----+/i;
const PEM_BOUNDARY_STRIP_RE = /-----+(?:BEGIN|END)[^-]+-----+/gi;

/** Decode valid %XX UTF-8 runs individually so a literal `%` (e.g. "100% Fast ss%3A%2F%2F...") never aborts decoding (P1-2 fix). */
function safeDecodeForRedaction(value: string): string {
  return value.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

function hopLabelContainsSecret(lower: string, decodedLower: string, hop: ProxySpec): boolean {
  const hostLower = hop.host.toLowerCase();
  if (hostLower && (lower.includes(hostLower) || decodedLower.includes(hostLower))) return true;
  const checkHighEntropyToken = (rawTok: string): boolean => {
    const coreLower = rawTok.replace(/=+$/, "").toLowerCase();
    if (coreLower.length < 12) return false;
    const variants = new Set<string>([
      coreLower,
      coreLower.replace(/\+/g, "-").replace(/\//g, "_"),
      coreLower.replace(/-/g, "+").replace(/_/g, "/"),
    ]);
    for (const v of variants) {
      if (lower.includes(v) || decodedLower.includes(v)) return true;
    }
    for (const candidate of [lower, decodedLower]) {
      const runs = candidate.match(/[a-z0-9+/=_.-]{12,}/g);
      if (!runs) continue;
      for (const run of runs) {
        for (const v of variants) {
          if (v.includes(run)) return true;
          if (run.length > 12) {
            for (let offset = 0; offset + 12 <= run.length; offset += 1) {
              if (v.includes(run.slice(offset, offset + 12))) return true;
            }
          }
        }
      }
    }
    return false;
  };
  const checkScalar = (raw: string): boolean => {
    const trimmed = raw.trim();
    if (trimmed.length >= 2) {
      const needle = trimmed.toLowerCase();
      if (lower.includes(needle) || decodedLower.includes(needle)) return true;
    }
    // Single-line AND whitespace-delimited high-entropy credentials (WireGuard keys without '=', truncated UUIDs, Bearer JWTs, Cookie sid=tok; R13 P1-3 / R14 P1-4 fix).
    if (!HAS_PEM_BOUNDARY_RE.test(trimmed)) {
      if (!trimmed.includes("\n") && !trimmed.includes("\r") && !/\s/.test(trimmed)) {
        if (checkHighEntropyToken(trimmed)) return true;
      } else {
        for (const piece of trimmed.split(/[\s;]+/)) {
          const t = piece.trim();
          if (!t) continue;
          if (checkHighEntropyToken(t)) return true;
          const eq = t.indexOf("=");
          if (eq > 0 && checkHighEntropyToken(t.slice(eq + 1))) return true;
        }
      }
    }
    // Multiline AND single-line (spaced or compact) PEM secrets: strip BEGIN/END banners & RFC 1421 headers precisely (without eating single-line body), compact body, and check Base64 runs with sliding 12-char windows (R11 P1-4 / R13 P1-3 / R14 P1-4 fix).
    if (trimmed.includes("\n") || trimmed.includes("\r") || HAS_PEM_BOUNDARY_RE.test(trimmed)) {
      const stripped = trimmed
        .replace(PEM_BOUNDARY_STRIP_RE, "\n")
        .replace(/\bProc-Type:\s*\d+\s*,\s*ENCRYPTED\b/gi, "\n")
        .replace(/\bDEK-Info:\s*[A-Za-z0-9-]+,\s*[0-9A-Fa-f]+\b/gi, "\n");
      const pemCompact = stripped.replace(/\s+/g, "").toLowerCase();
      for (const token of stripped.split(/\s+/)) {
        const part = token.trim();
        if (part.length < 4 || PEM_BOUNDARY_RE.test(part)) continue;
        const pLower = part.toLowerCase();
        if (lower.includes(pLower) || decodedLower.includes(pLower)) return true;
      }
      if (pemCompact.length >= 12) {
        for (const candidate of [lower, decodedLower]) {
          const runs = candidate.match(/[a-z0-9+/=_-]{12,}/g);
          if (!runs) continue;
          for (const run of runs) {
            if (pemCompact.includes(run)) return true;
            if (run.length > 12) {
              for (let offset = 0; offset + 12 <= run.length; offset += 1) {
                if (pemCompact.includes(run.slice(offset, offset + 12))) return true;
              }
            }
          }
        }
      }
    }
    return false;
  };
  const check = (val: unknown): boolean => {
    if (typeof val === "string") return checkScalar(val);
    if (typeof val === "number" && Number.isFinite(val)) return checkScalar(String(val));
    if (Array.isArray(val)) return val.some(check);
    return false;
  };
  if (check(hop.pass) || check(hop.user)) return true;
  if (hop.mihomo) {
    const walk = (node: unknown, depth = 0, parentKey = ""): boolean => {
      if (depth > 6 || !node || typeof node !== "object") return false;
      if (Array.isArray(node)) return node.some((item) => walk(item, depth + 1, parentKey));
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const kl = k.toLowerCase();
        if (LABEL_SECRET_MIHOMO_KEYS.has(kl) && check(v)) return true;
        // Hysteria v1 `obfs` is a shared obfuscation password.
        if (hop.type === "hysteria" && kl === "obfs" && check(v)) return true;
        // Secondary endpoints (wireguard peers[].server, tuic.ip)
        if ((parentKey === "peers" && kl === "server") || (hop.type === "tuic" && kl === "ip")) {
          if (check(v)) return true;
        }
        // Shadowsocks plugin-opts `key` (e.g. kcptun) / `passwd` / `auth` carry secrets.
        if (parentKey === "plugin-opts" && (kl === "key" || kl === "passwd" || kl === "auth" || kl === "secret") && check(v)) return true;
        // HTTP/WS/H2 custom headers (scalar OR array values) with auth/token/cookie/key values.
        if (parentKey === "headers" && LABEL_SECRET_HEADER_RE.test(kl) && check(v)) return true;
        if (v && typeof v === "object" && walk(v, depth + 1, kl)) return true;
      }
      return false;
    };
    if (walk(hop.mihomo)) return true;
  }
  if (hop.uri) {
    // Check raw/unpadded/URL-safe Base64 credential payload segments on ss:// and vmess:// even without scheme prefix (P1-2 / P2-2 fix).
    const checkBase64Variants = (rawSeg: string): boolean => {
      const trimmed = rawSeg.trim();
      if (trimmed.length < 6) return false;
      if (checkScalar(trimmed)) return true;
      const unpadded = trimmed.replace(/=+$/, "");
      if (unpadded.length < 6) return false;
      return checkScalar(unpadded)
        || checkScalar(unpadded.replace(/\+/g, "-").replace(/\//g, "_"))
        || checkScalar(unpadded.replace(/-/g, "+").replace(/_/g, "/"));
    };
    if (/^(?:ss|shadowsocks):\/\//i.test(hop.uri)) {
      const body = hop.uri.replace(/^(?:ss|shadowsocks):\/\//i, "").split("#")[0]!.split("?")[0]!;
      const seg = body.includes("@") ? body.slice(0, body.lastIndexOf("@")) : body;
      if (checkBase64Variants(seg)) return true;
      try {
        const decodedSeg = decodeURIComponent(seg);
        if (decodedSeg !== seg && checkBase64Variants(decodedSeg)) return true;
      } catch {}
    } else if (/^vmess:\/\//i.test(hop.uri) && !hop.uri.slice(8).includes("@")) {
      const b64 = hop.uri.slice(8).split("#")[0]!;
      if (checkBase64Variants(b64)) return true;
    }
    try {
      const parsed = parseMihomoUri(hop.uri) as unknown as Record<string, unknown>;
      for (const k of ["password", "uuid", "privateKey", "peerPublicKey", "preSharedKey", "token", "username"]) {
        if (check(parsed[k])) return true;
      }
      const obfs = parsed.obfs as Record<string, unknown> | undefined;
      if (obfs && check(obfs.password)) return true;
      const tls = parsed.tls as Record<string, unknown> | undefined;
      const reality = tls?.reality as Record<string, unknown> | undefined;
      if (reality && (check(reality.publicKey) || check(reality.shortId))) return true;
      // Extract secrets embedded inside SIP002 ?plugin=key=val;password=... parameters (P3-1 / P1-1 fix).
      if (typeof parsed.pluginOpts === "string" && parsed.pluginOpts) {
        for (const part of parsed.pluginOpts.split(";")) {
          const eq = part.indexOf("=");
          if (eq <= 0) continue;
          const pk = part.slice(0, eq).trim().toLowerCase();
          if (LABEL_SECRET_MIHOMO_KEYS.has(pk) || pk === "passwd" || pk === "auth" || pk === "key" || pk === "secret") {
            if (check(part.slice(eq + 1))) return true;
          }
        }
      }
    } catch {}
    try {
      const u = new URL(hop.uri.replace(/^hy2:\/\//i, "hysteria2://").replace(/^wg:\/\//i, "wireguard://"));
      for (const qk of ["public_key", "pubkey", "publickey", "peer_public_key", "presharedkey", "pre_shared_key", "psk", "pbk", "sid", "obfs-password", "password", "token"]) {
        if (check(u.searchParams.get(qk))) return true;
      }
    } catch {}
  }
  return false;
}

export function labelContainsProxySecret(label: string, proxy: ProxySpec): boolean {
  const decoded = safeDecodeForRedaction(label);
  if (label.includes("@") || decoded.includes("@")) return true;
  // Never echo any embedded proxy/share URI or PEM banner as a safe label.
  if (URI_SCHEME_RE.test(label) || URI_SCHEME_RE.test(decoded)) return true;
  if (HAS_PEM_BOUNDARY_RE.test(label) || HAS_PEM_BOUNDARY_RE.test(decoded)) return true;
  const lower = label.toLowerCase();
  const decodedLower = decoded.toLowerCase();
  let cursor: ProxySpec | undefined = proxy;
  let hops = 0;
  while (cursor && hops < 16) {
    if (hopLabelContainsSecret(lower, decodedLower, cursor)) return true;
    cursor = cursor.preProxy;
    hops++;
  }
  return false;
}

/** Redacted agent/MCP-safe label that never leaks credentials or unnamed server:port (D1-10 / P1-5 / R9 P1-7 fix). */
export function proxyRedactedLabel(proxy: ProxySpec, rootProxy: ProxySpec = proxy): string {
  if (proxy.mode === "local-clash") {
    return proxy.preProxy ? `Local Clash via ${proxyRedactedLabel(proxy.preProxy, rootProxy)}` : "Local Clash";
  }
  const explicit = proxy.label?.trim();
  const safeLabel = explicit && !labelContainsProxySecret(explicit, rootProxy)
    ? explicit
    : `${proxy.type}-${createHash("sha256").update(`${proxy.type}:${proxy.host}:${proxy.port}`).digest("hex").slice(0, 8)}`;
  if (!proxy.preProxy) return safeLabel;
  return `${safeLabel} via ${proxyRedactedLabel(proxy.preProxy, rootProxy)}`;
}

function stableCanonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableCanonical).join(",")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableCanonical((value as Record<string, unknown>)[k])}`).join(",")}}`;
}

function canonicalIdentityUri(type: ProxySpec["type"], uri: string): string {
  const trimmed = uri.trim();
  if (!trimmed) return "";
  if (type === "vmess" && /^vmess:\/\//i.test(trimmed)) {
    try {
      const parsed = parseMihomoUri(trimmed);
      if (parsed.type === "vmess") {
        const { label: _label, uri: _uri, ...rest } = parsed;
        return JSON.stringify(rest);
      }
    } catch {
      // Fall back to raw URI string.
    }
  }
  const hashIdx = trimmed.indexOf("#");
  return hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
}

/** In-memory identity only; never include this credential-bearing key in responses. */
export function proxyIdentityKey(input: ProxyInput | ProxySpec | null): string {
  const proxy = normalizeProxySpec(input);
  if (!proxy) return "null";
  const host = new URL(`http://${authorityHost(proxy.host)}/`).hostname.toLowerCase();
  const base = [proxy.type, host, proxy.port, proxy.user, proxy.pass];
  if (!proxy.uri && !proxy.mihomo && !proxy.preProxy && !proxy.mode) return JSON.stringify(base);
  return JSON.stringify([
    ...base,
    proxy.uri ? canonicalIdentityUri(proxy.type, proxy.uri) : "",
    ...(proxy.mihomo ? [stableCanonical(proxy.mihomo)] : []),
    proxy.preProxy ? proxyIdentityKey(proxy.preProxy) : "",
    ...(proxy.mode ? [proxy.mode] : []),
  ]);
}

/** Editable/export form, including optional credentials or full Mihomo URI. */
export function proxyLegacyString(proxy: ProxySpec): string {
  if (proxy.mode === "local-clash") return "local-clash://";
  if (proxy.uri) return proxy.uri;
  const base = proxyHostPort(proxy);
  return proxy.user ? `${base}:${proxy.user}:${proxy.pass}` : base;
}

/** Render a canonical proxy URL suitable for CloakBrowser's --proxy-server (standard types only). */
export function proxyUrl(proxy: ProxySpec): string {
  if (proxy.uri) return proxy.uri;
  const auth = proxy.user
    ? `${encodeURIComponent(proxy.user)}:${encodeURIComponent(proxy.pass)}@`
    : "";
  return `${proxy.type}://${auth}${proxyHostPort(proxy)}`;
}
