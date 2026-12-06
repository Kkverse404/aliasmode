/**
 * Builds a minimal, leak-free Mihomo (Clash Meta v1.19+) JSON configuration
 * for a single profile proxy or multi-hop proxy chain (`preProxy`).
 *
 * Traffic flow:
 *   Browser / Fetch -> 127.0.0.1:<listenPort> (mixed HTTP+SOCKS5 inbound)
 *                   -> target outbound ("proxy")
 *                   --[dialer-proxy]--> preProxy ("chain-N") -> ... -> Internet
 *
 * Anti-leak & anti-deadlock guarantees:
 *   - `allow-lan: false`, `bind-address: "127.0.0.1"`, `profile: { store-selected: false, store-fake-ip: false }`
 *   - Pure-IP DoH (`proxy-server-nameserver`) avoids Clash TUN Fake-IP (`198.18.0.2`) DNS deadlocks
 *     and plaintext UDP/53 leaks, while `respect-rules: true` + `MATCH,proxy` keeps target-domain
 *     resolution inside the proxy tunnel (`wireguard` always enforces `remote-dns-resolve: true`).
 *   - Physical `interface-name` bypasses host TUN ONLY when outermost hop is NOT loopback.
 *   - Link-local metadata (`169.254.0.0/16`) and loopback targets (`127.0.0.0/8`, `::1/128`) are
 *     explicitly REJECTed unless `allowLoopbackTargets` is enabled for loopback unit tests.
 */

import type { ProxySpec } from "./types.ts";
import { isIP } from "node:net";
import {
  isForbiddenRemoteServerHost,
  isLoopbackServerHost,
  isMihomoProxyType,
  parseMihomoUri,
  parseSsPluginOpts,
  sanitizeMihomoProxyEntry,
  type MihomoTlsConfig,
  type MihomoTransportConfig,
  type ParsedMihomoNode,
} from "./mihomo-uri.ts";

export const MAX_PROXY_CHAIN_DEPTH = 4;

export interface MihomoConfig {
  "mixed-port": number;
  "bind-address": string;
  "allow-lan": boolean;
  mode: "rule";
  "log-level": string;
  "find-process-mode": "off";
  ipv6: boolean;
  profile: {
    "store-selected": boolean;
    "store-fake-ip": boolean;
  };
  "interface-name"?: string;
  hosts?: Record<string, string | string[]>;
  dns: Record<string, unknown>;
  proxies: Array<Record<string, unknown>>;
  rules: string[];
}

export interface BuildMihomoConfigOptions {
  /** Pre-resolved IPv4/IPv6 addresses keyed by lowercase proxy hostname to avoid cold DoH stalls. */
  predefinedHosts?: Record<string, string[]>;
  /** Physical NIC name for host TUN bypass (applied only when outermost hop is non-loopback). */
  interfaceName?: string;
  /** Opt-in for loopback integration tests targeting a local HTTP origin server on 127.0.0.1. */
  allowLoopbackTargets?: boolean;
}

const DEFAULT_PROXY_SERVER_DOH = [
  "https://223.5.5.5/dns-query",
  "https://223.6.6.6/dns-query",
  "https://1.12.12.12/dns-query",
];

const DEFAULT_PROXY_TARGET_DOH = [
  "https://1.1.1.1/dns-query",
  "https://8.8.8.8/dns-query",
];

function buildMihomoDnsConfig(): Record<string, unknown> {
  const override = (process.env.ALIASMODE_MIHOMO_DNS ?? process.env.ALIASMODE_SINGBOX_DNS ?? "").trim();
  let proxyServerNameservers = DEFAULT_PROXY_SERVER_DOH;
  let defaultNameservers = ["223.5.5.5", "1.12.12.12"];

  if (override === "system" || override === "local") {
    proxyServerNameservers = ["system"];
    defaultNameservers = ["system"];
  } else if (override) {
    try {
      const parsed = new URL(/^https?:\/\//i.test(override) ? override : `https://${override}/dns-query`);
      if (parsed.hostname) {
        const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "");
        proxyServerNameservers = [parsed.toString()];
        // Mihomo requires default-nameserver entries to be pure IP addresses (or "system"), never domain names (P2-1 fix).
        if (isIP(cleanHost) !== 0) {
          defaultNameservers = [cleanHost];
        }
      }
    } catch {
      // Fall back to pure-IP DoH defaults.
    }
  }

  return {
    enable: true,
    ipv6: true,
    "enhanced-mode": "normal",
    "prefer-h3": false,
    "use-hosts": true,
    "respect-rules": true,
    "default-nameserver": defaultNameservers,
    "proxy-server-nameserver": proxyServerNameservers,
    nameserver: DEFAULT_PROXY_TARGET_DOH,
  };
}

function applyTlsFields(target: Record<string, unknown>, tls: MihomoTlsConfig | undefined, sniKey: "servername" | "sni"): void {
  if (!tls?.enabled) return;
  if (sniKey === "servername") target.tls = true;
  if (tls.serverName) target[sniKey] = tls.serverName;
  if (tls.insecure) target["skip-cert-verify"] = true;
  if (tls.alpn?.length) target.alpn = tls.alpn;
  if (tls.fingerprint) target["client-fingerprint"] = tls.fingerprint;
  if (tls.reality?.enabled) {
    target["reality-opts"] = {
      "public-key": tls.reality.publicKey,
      ...(tls.reality.shortId ? { "short-id": tls.reality.shortId } : {}),
    };
  }
}

function applyTransportFields(target: Record<string, unknown>, transport: MihomoTransportConfig | undefined): void {
  if (!transport) return;
  if (transport.type === "ws") {
    target.network = "ws";
    target["ws-opts"] = {
      path: transport.path || "/",
      ...(transport.headers ? { headers: transport.headers } : transport.host ? { headers: { Host: transport.host } } : {}),
    };
  } else if (transport.type === "httpupgrade") {
    target.network = "ws";
    target["ws-opts"] = {
      path: transport.path || "/",
      "v2ray-http-upgrade": true,
      ...(transport.host ? { headers: { Host: transport.host } } : {}),
    };
  } else if (transport.type === "xhttp") {
    target.network = "xhttp";
    target["xhttp-opts"] = {
      path: transport.path || "/",
      ...(transport.host ? { host: transport.host } : {}),
    };
  } else if (transport.type === "grpc") {
    target.network = "grpc";
    target["grpc-opts"] = {
      "grpc-service-name": transport.serviceName || "",
    };
  } else if (transport.type === "http") {
    target.network = "http";
    target["http-opts"] = {
      path: [transport.path || "/"],
      ...(transport.host ? { headers: { Host: [transport.host] } } : {}),
    };
  } else if (transport.type === "h2") {
    target.network = "h2";
    target["h2-opts"] = {
      path: transport.path || "/",
      ...(transport.host ? { host: [transport.host] } : {}),
    };
  }
}

function buildParsedNodeProxy(
  node: ParsedMihomoNode,
  name: string,
  dialerProxy?: string,
): Record<string, unknown> {
  const dialer = dialerProxy ? { "dialer-proxy": dialerProxy } : {};
  switch (node.type) {
    case "vless": {
      const entry: Record<string, unknown> = {
        name,
        type: "vless",
        server: node.host,
        port: node.port,
        uuid: node.uuid,
        udp: true,
        ...(node.flow ? { flow: node.flow } : {}),
        ...(node.packetEncoding ? { "packet-encoding": node.packetEncoding } : {}),
        ...dialer,
      };
      applyTlsFields(entry, node.tls, "servername");
      applyTransportFields(entry, node.transport);
      return entry;
    }
    case "vmess": {
      const entry: Record<string, unknown> = {
        name,
        type: "vmess",
        server: node.host,
        port: node.port,
        uuid: node.uuid,
        alterId: node.alterId,
        cipher: node.security || "auto",
        udp: true,
        ...dialer,
      };
      applyTlsFields(entry, node.tls, "servername");
      applyTransportFields(entry, node.transport);
      return entry;
    }
    case "trojan": {
      const entry: Record<string, unknown> = {
        name,
        type: "trojan",
        server: node.host,
        port: node.port,
        password: node.password,
        udp: true,
        ...dialer,
      };
      applyTlsFields(entry, node.tls, "sni");
      applyTransportFields(entry, node.transport);
      return entry;
    }
    case "ss": {
      const parsedPlugin = node.plugin ? parseSsPluginOpts(node.plugin, node.pluginOpts) : null;
      return {
        name,
        type: "ss",
        server: node.host,
        port: node.port,
        cipher: node.method,
        password: node.password,
        udp: true,
        ...(parsedPlugin ? { plugin: parsedPlugin.plugin, ...(parsedPlugin.opts ? { "plugin-opts": parsedPlugin.opts } : {}) } : {}),
        ...dialer,
      };
    }
    case "hysteria2": {
      const entry: Record<string, unknown> = {
        name,
        type: "hysteria2",
        server: node.host,
        port: node.port,
        password: node.password,
        ...(node.upMbps ? { up: `${node.upMbps} Mbps` } : {}),
        ...(node.downMbps ? { down: `${node.downMbps} Mbps` } : {}),
        ...(node.obfs ? { obfs: node.obfs.type, ...(node.obfs.password ? { "obfs-password": node.obfs.password } : {}) } : {}),
        ...dialer,
      };
      applyTlsFields(entry, node.tls, "sni");
      return entry;
    }
    case "tuic": {
      const entry: Record<string, unknown> = {
        name,
        type: "tuic",
        server: node.host,
        port: node.port,
        uuid: node.uuid,
        password: node.password,
        ...(node.ip ? { ip: node.ip } : {}),
        ...(node.disableSni ? { "disable-sni": true } : {}),
        ...(node.congestionControl ? { "congestion-controller": node.congestionControl } : {}),
        ...(node.udpRelayMode ? { "udp-relay-mode": node.udpRelayMode } : {}),
        ...(node.zeroRttHandshake ? { "reduce-rtt": true } : {}),
        ...dialer,
      };
      applyTlsFields(entry, node.disableSni ? { ...node.tls, serverName: undefined } : node.tls, "sni");
      return entry;
    }
    case "wireguard": {
      const ipv4 = node.localAddresses.find((a) => !a.includes(":"))?.split("/")[0] || "10.0.0.2";
      const ipv6 = node.localAddresses.find((a) => a.includes(":"))?.split("/")[0];
      return {
        name,
        type: "wireguard",
        server: node.host,
        port: node.port,
        ip: ipv4,
        ...(ipv6 ? { ipv6 } : {}),
        "private-key": node.privateKey,
        "public-key": node.peerPublicKey,
        ...(node.preSharedKey ? { "pre-shared-key": node.preSharedKey } : {}),
        ...(node.reserved ? { reserved: node.reserved } : {}),
        ...(node.mtu ? { mtu: node.mtu } : {}),
        "remote-dns-resolve": true,
        udp: true,
        ...dialer,
      };
    }
    case "anytls": {
      const entry: Record<string, unknown> = {
        name,
        type: "anytls",
        server: node.host,
        port: node.port,
        password: node.password,
        udp: true,
        ...dialer,
      };
      applyTlsFields(entry, node.tls, "sni");
      return entry;
    }
  }
}

function buildHop(
  proxy: ProxySpec,
  name: string,
  dialerProxy?: string,
  allowLoopback = false,
): Record<string, unknown> {
  const dialer = dialerProxy ? { "dialer-proxy": dialerProxy } : {};

  // Lossless sanitized native Mihomo YAML entry (preserves Mihomo-specific options cleanly).
  if (proxy.mihomo && typeof proxy.mihomo === "object") {
    const sanitized = sanitizeMihomoProxyEntry(proxy.mihomo, { allowLoopback });
    return {
      ...sanitized.config,
      name,
      ...dialer,
    };
  }

  if (isMihomoProxyType(proxy.type)) {
    if (!proxy.uri) throw new Error(`missing URI or Mihomo config for ${proxy.type} proxy`);
    const parsed = parseMihomoUri(proxy.uri);
    return buildParsedNodeProxy(parsed, name, dialerProxy);
  }

  // Defense-in-depth: reject forbidden literal IPs (IMDS/metadata/Fake-IP/link-local) even if caller bypassed normalizeProxySpec (R12 P3-3 fix).
  if (!isLoopbackServerHost(proxy.host) && isForbiddenRemoteServerHost(proxy.host)) {
    throw new Error("proxy host points to a forbidden link-local, metadata, or reserved address");
  }
  const serverPort = Number(proxy.port);
  if (proxy.type === "socks5") {
    return {
      name,
      type: "socks5",
      server: proxy.host,
      port: serverPort,
      udp: true,
      ...(proxy.user ? { username: proxy.user, password: proxy.pass } : {}),
      ...dialer,
    };
  }
  return {
    name,
    type: "http",
    server: proxy.host,
    port: serverPort,
    ...(proxy.user ? { username: proxy.user, password: proxy.pass } : {}),
    ...(proxy.type === "https" ? { tls: true, sni: proxy.host } : {}),
    ...dialer,
  };
}

/**
 * Flatten a proxy chain from outermost transit hop to innermost landing hop.
 * Example: target (with preProxy = transit) -> [transit, target].
 */
export function flattenProxyChain(proxy: ProxySpec): ProxySpec[] {
  const hops: ProxySpec[] = [];
  let cursor: ProxySpec | undefined = proxy;
  while (cursor) {
    if (hops.length >= MAX_PROXY_CHAIN_DEPTH) {
      throw new Error(`proxy chain exceeds maximum depth of ${MAX_PROXY_CHAIN_DEPTH}`);
    }
    hops.unshift(cursor);
    cursor = cursor.preProxy;
  }
  return hops;
}

/** Build a complete Mihomo JSON configuration binding to 127.0.0.1:<listenPort>. */
export function buildMihomoConfig(
  proxy: ProxySpec,
  listenPort: number,
  options: BuildMihomoConfigOptions = {},
): MihomoConfig {
  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
    throw new Error(`invalid Mihomo listen port: ${listenPort}`);
  }

  const hosts: Record<string, string | string[]> = {};
  if (options.predefinedHosts) {
    for (const [host, ips] of Object.entries(options.predefinedHosts)) {
      const cleanHost = host.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
      const validIps = ips.filter(Boolean);
      if (cleanHost && validIps.length) {
        hosts[cleanHost] = validIps.length === 1 ? validIps[0]! : validIps;
      }
    }
  }

  const hops = flattenProxyChain(proxy);
  const outermostIsLoopback = hops.length > 0 && isLoopbackServerHost(hops[0]!.host);
  const proxies: Array<Record<string, unknown>> = [];

  for (let i = 0; i < hops.length; i++) {
    const isFinal = i === hops.length - 1;
    const name = isFinal ? "proxy" : `chain-${i}`;
    const dialerProxy = i > 0 ? `chain-${i - 1}` : undefined;
    const hopIsStdOrLocal = hops[i]!.mode === "local-clash" || !isMihomoProxyType(hops[i]!.type);
    proxies.push(buildHop(hops[i]!, name, dialerProxy, hopIsStdOrLocal));
  }

  const bypassDisabled = process.env.ALIASMODE_MIHOMO_AUTO_DETECT_INTERFACE === "0"
    || process.env.ALIASMODE_SINGBOX_AUTO_DETECT_INTERFACE === "0";
  const interfaceName = !bypassDisabled && !outermostIsLoopback && options.interfaceName?.trim()
    ? options.interfaceName.trim()
    : undefined;

  const rules: string[] = [];
  if (!options.allowLoopbackTargets) {
    rules.push(
      "DOMAIN,localhost,REJECT",
      "DOMAIN-SUFFIX,localhost,REJECT",
      "DOMAIN,metadata,REJECT",
      "DOMAIN,metadata.google.internal,REJECT",
      "IP-CIDR,0.0.0.0/8,REJECT,no-resolve",
      "IP-CIDR,100.100.100.200/32,REJECT,no-resolve",
      "IP-CIDR,169.254.0.0/16,REJECT,no-resolve",
      "IP-CIDR,127.0.0.0/8,REJECT,no-resolve",
      "IP-CIDR6,::/128,REJECT,no-resolve",
      "IP-CIDR6,::1/128,REJECT,no-resolve",
      "IP-CIDR6,::/96,REJECT,no-resolve",
      "IP-CIDR6,fc00::/7,REJECT,no-resolve",
      "IP-CIDR6,fe80::/10,REJECT,no-resolve",
      "IP-CIDR6,64:ff9b::/96,REJECT,no-resolve",
      "IP-CIDR6,64:ff9b:1::/48,REJECT,no-resolve",
      "IP-CIDR6,2002::/16,REJECT,no-resolve",
      "IP-CIDR6,::ffff:0:0:0/96,REJECT,no-resolve",
      "IP-CIDR6,::ffff:100.100.100.200/128,REJECT,no-resolve",
      "IP-CIDR6,::ffff:127.0.0.0/104,REJECT,no-resolve",
      "IP-CIDR6,::ffff:169.254.0.0/112,REJECT,no-resolve",
    );
  }
  rules.push("MATCH,proxy");

  return {
    "mixed-port": listenPort,
    "bind-address": "127.0.0.1",
    "allow-lan": false,
    mode: "rule",
    "log-level": "info",
    "find-process-mode": "off",
    ipv6: true,
    profile: {
      "store-selected": false,
      "store-fake-ip": false,
    },
    ...(interfaceName ? { "interface-name": interfaceName } : {}),
    ...(Object.keys(hosts).length ? { hosts } : {}),
    dns: buildMihomoDnsConfig(),
    proxies,
    rules,
  };
}
