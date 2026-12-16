import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import net, { type AddressInfo } from "node:net";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync, brotliCompressSync } from "node:zlib";
import { AppConfigStore } from "./app-config.ts";
import { buildProxyPreview } from "./proxy-bulk.ts";
import { runProxyReplacements } from "./proxy-replacements.ts";
import { handleUiRequest } from "./ui.ts";
import { ProfileStore } from "./store.ts";
import {
  isMihomoProxy,
  labelContainsProxySecret,
  normalizeProxySpec,
  parseProxySpec,
  proxyDisplaySummary,
  proxyIdentityKey,
  proxyRedactedLabel,
} from "./proxy.ts";
import { parseMihomoUri, sanitizeMihomoProxyEntry, isPrivateOrReservedHost, isTunFakeIp, isLoopbackServerHost } from "./mihomo-uri.ts";
import { buildMihomoConfig, flattenProxyChain } from "./mihomo-config.ts";
import { buildClashTunRuleList, normalizeLocalClashUrl, readLocalNetworkSettings, redactLocalNetworkSettings } from "./local-network.ts";
import { Launcher, launchPersona, launchedProfile, needsProxyRelay } from "./launcher.ts";
import { resolveSafeUpstreamTarget } from "./proxy-relay.ts";
import { buildNewProfile } from "./create.ts";
import {
  clashProxyToSpec,
  fetchProxySubscription,
  fetchSubscriptionWithPinnedLookup,
  parseSubscriptionContent,
  parseSubscriptionUserInfo,
  sanitizeSubscriptionError,
} from "./proxy-subscription.ts";
import { checkProxy } from "./proxy-check.ts";
import { applyProfileEdits } from "./cloud-profile-editor.ts";
import {
  buildMihomoBatchConfig,
  buildMihomoSubprocessEnv,
  cleanupTempDirAfterExit,
  collectProxySecrets,
  ensureMihomoBinary,
  isUsableResolvedIpv4,
  mihomoBuildSpec,
  mihomoKernelStatus,
  preResolveEntryHost,
  resolveMihomoBinary,
  resolvePublicIpsViaDoh,
  sanitizeMihomoLogLine,
  startMihomoBatchRelay,
  startMihomoRelay,
  sweepStaleMihomoRuns,
  verifyManagedMihomoBinary,
} from "./mihomo-runtime.ts";

const SAMPLES = {
  vlessReality:
    "vless://11111111-1111-4111-8111-111111111111@node.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M&sid=01ab&flow=xtls-rprx-vision#US%20Reality",
  vlessWsTls:
    "vless://11111111-1111-4111-8111-111111111111@ws.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&path=%2Fws&host=cdn.example.com#US-WS",
  vmessWs:
    "vmess://" +
    Buffer.from(
      JSON.stringify({
        v: "2",
        ps: "JP-VMess",
        add: "jp.example.com",
        port: 443,
        id: "11111111-1111-4111-8111-111111111111",
        aid: 0,
        scy: "auto",
        net: "ws",
        host: "jp.example.com",
        path: "/v",
        tls: "tls",
        sni: "jp.example.com",
      }),
    ).toString("base64"),
  trojanGrpc:
    "trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com&type=grpc&serviceName=gun#SG-Trojan",
  ss2022: `ss://${Buffer.from("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==").toString("base64")}@ss.example.com:8388#HK-SS`,
  hysteria2:
    "hy2://mypass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#US-HY2",
  tuic:
    "tuic://11111111-1111-4111-8111-111111111111:mypass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&alpn=h3#EU-TUIC",
  wireguard:
    "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.1:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32&mtu=1280#WG-Node",
  anytls: "anytls://supersecret@any.example.com:443?sni=any.example.com&fp=chrome&alpn=h2#US-AnyTLS",
};

/** Minimal uncompressed (stored) ZIP builder for testing async Windows `.zip` extraction. */
function buildStoredZip(fileName: string, content: Uint8Array): Uint8Array {
  const nameBuf = Buffer.from(fileName, "utf8");
  const dataBuf = Buffer.from(content);
  const crcTable = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[i] = c >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < dataBuf.length; i++) crc = crcTable[(crc ^ dataBuf[i]!) & 0xff]! ^ (crc >>> 8);
  crc = (crc ^ 0xffffffff) >>> 0;

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(0, 8);
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(dataBuf.length, 18);
  localHeader.writeUInt32LE(dataBuf.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  nameBuf.copy(localHeader, 30);

  const centralOffset = localHeader.length + dataBuf.length;
  const centralHeader = Buffer.alloc(46 + nameBuf.length);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt32LE(crc, 16);
  centralHeader.writeUInt32LE(dataBuf.length, 20);
  centralHeader.writeUInt32LE(dataBuf.length, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt32LE(0, 42);
  nameBuf.copy(centralHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralHeader.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);

  return Buffer.concat([localHeader, dataBuf, centralHeader, eocd]);
}

describe("Mihomo URI parsing, ProxySpec normalization & security allowlist", () => {
  test("parses all supported Mihomo share URI schemes including anytls", () => {
    const vless = parseMihomoUri(SAMPLES.vlessReality);
    expect(vless.type).toBe("vless");
    expect(vless.host).toBe("node.example.com");
    expect(vless.port).toBe(443);
    expect(vless.label).toBe("US Reality");
    if (vless.type === "vless") {
      expect(vless.tls?.reality?.publicKey).toBe("4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M");
    }

    const vmess = parseMihomoUri(SAMPLES.vmessWs);
    expect(vmess.type).toBe("vmess");
    expect(vmess.label).toBe("JP-VMess");
    if (vmess.type === "vmess") expect(vmess.transport?.type).toBe("ws");

    const hy2 = parseMihomoUri(SAMPLES.hysteria2);
    expect(hy2.type).toBe("hysteria2");
    if (hy2.type === "hysteria2") expect(hy2.obfs?.type).toBe("salamander");

    const wg = parseMihomoUri(SAMPLES.wireguard);
    expect(wg.type).toBe("wireguard");
    if (wg.type === "wireguard") expect(wg.localAddresses).toEqual(["10.0.0.2/32"]);

    const anytls = parseMihomoUri(SAMPLES.anytls);
    expect(anytls.type).toBe("anytls");
    expect(anytls.label).toBe("US-AnyTLS");
  });

  test("rejects loopback and link-local hosts on remote Mihomo share URIs", () => {
    expect(() => parseMihomoUri("vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443#bad")).toThrow(/loopback/i);
    expect(() => parseMihomoUri("trojan://pw@169.254.169.254:443#meta")).toThrow(/forbidden/i);
    expect(() => parseMihomoUri("hy2://pw@0.0.0.0:443#unspec")).toThrow(/forbidden/i);
  });

  test("strictly strips dangerous keys & enforces required fields on native Mihomo YAML entries", () => {
    const sanitized = sanitizeMihomoProxyEntry({
      name: "Sneaky",
      type: "wireguard",
      server: "wg.example.com",
      port: 51820,
      ip: "10.0.0.2/32",
      "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
      "interface-name": "utun0",
      "routing-mark": 123,
      "dialer-proxy": "DIRECT",
      ca: "/etc/passwd",
      "client-key": "/Users/victim/.ssh/id_rsa",
    });
    expect(sanitized.config["interface-name"]).toBeUndefined();
    expect(sanitized.config["routing-mark"]).toBeUndefined();
    expect(sanitized.config["dialer-proxy"]).toBeUndefined();
    expect(sanitized.config.ca).toBeUndefined();
    expect(sanitized.config["client-key"]).toBeUndefined();
    expect(sanitized.config["remote-dns-resolve"]).toBe(true);

    expect(() => sanitizeMihomoProxyEntry({ type: "vless", server: "x.example.com", port: 443 })).toThrow(/uuid/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "hysteria2", server: "x.example.com", port: 443 })).toThrow(/password/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "wireguard", server: "x.example.com", port: 51820 })).toThrow(/private-key/i);
  });

  test("normalizes Mihomo specs, chains, redacted labels & log sanitization without leaking secrets", () => {
    const transit = parseProxySpec("vless", SAMPLES.vlessReality)!;
    expect(isMihomoProxy(transit)).toBe(true);
    expect(proxyDisplaySummary(transit)).toBe("vless://node.example.com:443");

    const unnamed = parseProxySpec("trojan", "trojan://topsecretpw@secret-origin.example.com:443")!;
    const redacted = proxyRedactedLabel(unnamed);
    expect(redacted).toMatch(/^trojan-[a-f0-9]{8}$/);
    expect(redacted).not.toContain("secret-origin.example.com");
    expect(redacted).not.toContain("topsecretpw");

    const chained = normalizeProxySpec({
      type: "socks5",
      host: "203.0.113.10",
      port: "1080",
      user: "res_user",
      pass: "res_secret",
      preProxy: transit,
    })!;
    expect(isMihomoProxy(chained)).toBe(true);
    expect(flattenProxyChain(chained)).toHaveLength(2);
    expect(proxyDisplaySummary(chained)).toBe("socks5://203.0.113.10:1080 via vless://node.example.com:443");
    expect(proxyDisplaySummary(chained)).not.toContain("res_secret");
    expect(proxyDisplaySummary(chained)).not.toContain("11111111");

    const unchained = normalizeProxySpec({
      type: "socks5",
      host: "203.0.113.10",
      port: "1080",
      user: "res_user",
      pass: "res_secret",
    })!;
    expect(proxyIdentityKey(chained)).not.toBe(proxyIdentityKey(unchained));

    const cleanLog = sanitizeMihomoLogLine(
      'level=warning msg="dial tcp 198.51.100.9:443: i/o timeout" "password": "res_secret" vless://11111111-1111-4111-8111-111111111111@node.example.com:443',
      ["res_secret", "11111111-1111-4111-8111-111111111111", "node.example.com"],
    );
    expect(cleanLog).toContain("i/o timeout");
    expect(cleanLog).not.toContain("res_secret");
    expect(cleanLog).not.toContain("11111111-1111");
    expect(cleanLog).not.toContain("198.51.100.9");
  });
});

describe("subscription parsing & SSRF / DoS hardening", () => {
  test("parses Base64 V2Ray subscription body and userinfo header", () => {
    const rawLines = [SAMPLES.vlessReality, SAMPLES.trojanGrpc, SAMPLES.hysteria2, SAMPLES.anytls].join("\n");
    const base64 = Buffer.from(rawLines, "utf8").toString("base64");
    const parsed = parseSubscriptionContent(base64);
    expect(parsed.format).toBe("base64");
    expect(parsed.nodes).toHaveLength(4);
    expect(parsed.nodes.map((n) => n.proxy.type)).toEqual(["vless", "trojan", "hysteria2", "anytls"]);

    const info = parseSubscriptionUserInfo("upload=1024; download=2048; total=10737418240; expire=1900000000");
    expect(info).toEqual({ upload: 1024, download: 2048, total: 10737418240, expire: 1900000000 });
  });

  test("parses Clash YAML preserving lossless sanitized Mihomo fields & native-only protocols", () => {
    const yaml = `
port: 7890
proxies:
  - { name: "US-Inline-SS", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: secret, udp-over-tcp: true }
  - name: JP-Block-VLESS
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: jp.example.com
    network: ws
    ws-opts:
      path: /chat
      headers:
        Host: jp.example.com
  - name: SG-HY2
    type: hysteria2
    server: sg.example.com
    port: 8443
    password: hy2password
    sni: sg.example.com
    skip-cert-verify: true
  - name: JP-AnyTLS
    type: anytls
    server: any.example.com
    port: 443
    password: anypw
    sni: any.example.com
  - name: HK-Snell
    type: snell
    server: snell.example.com
    port: 443
    psk: snellsecret
    version: 4
proxy-groups:
  - name: PROXY
`;
    const parsed = parseSubscriptionContent(yaml);
    expect(parsed.format).toBe("clash-yaml");
    expect(parsed.nodes).toHaveLength(5);
    expect(parsed.nodes[0]!.proxy.mihomo?.["udp-over-tcp"]).toBe(true);
    expect(parsed.nodes[3]!.proxy.type).toBe("anytls");
    expect(parsed.nodes[4]!.proxy.type).toBe("snell");
    expect(parsed.nodes[4]!.proxy.mihomo?.psk).toBe("snellsecret");
  });

  test("parses Clash YAML lowercase ws-opts.headers.host (VLESS/Trojan) and wireguard nodes", () => {
    const yaml = `
proxies:
  - name: VLESS-LowerHost
    type: vless
    server: v.example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: ws
    ws-opts:
      path: /ws-v
      headers:
        host: cdn-v.example.com
  - name: Trojan-LowerHost
    type: trojan
    server: t.example.com
    port: 443
    password: secret
    network: ws
    ws-opts:
      path: /ws-t
      headers:
        host: cdn-t.example.com
  - name: WG-Home
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.7.0.2/32
    ipv6: fd00::2/128
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    pre-shared-key: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
    reserved: [1, 2, 3]
    mtu: 1280
`;
    const parsed = parseSubscriptionContent(yaml);
    expect(parsed.format).toBe("clash-yaml");
    expect(parsed.nodes).toHaveLength(3);
    expect(parsed.nodes[0]!.proxy.uri).toContain("host=cdn-v.example.com");
    expect(parsed.nodes[1]!.proxy.uri).toContain("host=cdn-t.example.com");
    const wgNode = parsed.nodes[2]!;
    expect(wgNode.proxy.type).toBe("wireguard");
    expect(wgNode.proxy.mihomo?.["remote-dns-resolve"]).toBe(true);
    const parsedWg = parseMihomoUri(wgNode.proxy.uri!);
    expect(parsedWg.type).toBe("wireguard");
    if (parsedWg.type === "wireguard") {
      expect(parsedWg.localAddresses).toEqual(["10.7.0.2/32", "fd00::2/128"]);
      expect(parsedWg.reserved).toEqual([1, 2, 3]);
      expect(parsedWg.mtu).toBe(1280);
      expect(parsedWg.preSharedKey).toBe("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
    }
  });

  test("rejects YAML alias bombs, SSRF redirects to metadata/loopback & scrubs error URLs/paths", async () => {
    const bomb = `proxies:\n` + Array.from({ length: 105 }, (_, i) => `  - *a${i}`).join("\n");
    expect(() => parseSubscriptionContent(bomb)).toThrow(/alias/i);

    await expect(fetchProxySubscription("http://169.254.169.254/latest/meta-data")).rejects.toThrow(/forbidden/i);
    await expect(fetchProxySubscription("http://127.0.0.1:8080/sub")).rejects.toThrow(/loopback|private/i);

    // Redirect to forbidden metadata endpoint must be rejected on hop 1
    await expect(
      fetchProxySubscription("https://sub.example.com/start", {
        fetchFn: (async () => new Response(null, { status: 302, headers: { location: "http://169.254.169.254/secret" } })) as unknown as typeof fetch,
      }),
    ).rejects.toThrow(/forbidden/i);

    const scrubbed = sanitizeSubscriptionError(new Error("failed fetching https://airport.example.com/sub?token=abc123 from /Users/alice/.config/secret.yaml"));
    expect(scrubbed).not.toContain("token=abc123");
    expect(scrubbed).not.toContain("/Users/alice");
  });

  test("keeps backward-compatible sing-box JSON import support", () => {
    const json = JSON.stringify({
      outbounds: [
        { type: "direct", tag: "direct" },
        { type: "trojan", tag: "EU-Trojan", server: "eu.example.com", server_port: 443, password: "pw", tls: { enabled: true, server_name: "eu.example.com" } },
      ],
    });
    const parsed = parseSubscriptionContent(json);
    expect(parsed.format).toBe("singbox-json");
    expect(parsed.nodes).toHaveLength(1);
    expect(parsed.nodes[0]!.name).toBe("EU-Trojan");
    expect(parsed.nodes[0]!.proxy.type).toBe("trojan");
  });
});

describe("Mihomo installer (Windows .zip + macOS .gz + SHA-256 verification) & cleanup", () => {
  test("awaits async Windows win32-x64 .zip extraction cleanly and leaves zero .part or stage leftovers", async () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-winzip-"));
    try {
      const spec = mihomoBuildSpec("win32", "x64")!;
      const fakeExe = Buffer.from("MZ-fake-mihomo-windows-binary");
      const zipBytes = buildStoredZip("mihomo-windows-amd64-compatible.exe", fakeExe);

      const installedPath = await ensureMihomoBinary(
        root,
        {
          download: async (_url, output) => {
            writeFileSync(output, zipBytes);
          },
          hashFile: async (p) => {
            // Return pinned archive hash for the downloaded .part and pinned exe hash for the staged .exe
            return p.endsWith(".part") ? spec.archiveSha256 : spec.executableSha256;
          },
        },
        "win32",
        "x64",
        { ALIASMODE_MIHOMO_NO_SYSTEM: "1" },
      );

      expect(installedPath).toBe(join(root, spec.dir, "mihomo.exe"));
      expect(existsSync(installedPath)).toBe(true);
      // Zero leftover .part or .stage-* directories
      const topEntries = readdirSync(root);
      expect(topEntries.some((n) => n.endsWith(".part") || n.includes("-stage-"))).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("extracts macOS .gz archive, verifies managed executable SHA-256, and cleans .part on hash mismatch", async () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-gz-"));
    try {
      const spec = mihomoBuildSpec("darwin", "arm64")!;
      const fakeExe = Buffer.from("#!/bin/sh\necho fake-mihomo\n");
      const gzBytes = gzipSync(fakeExe);

      // 1. Archive hash mismatch removes .part and throws
      await expect(
        ensureMihomoBinary(
          root,
          {
            download: async (_url, output) => { writeFileSync(output, gzBytes); },
            hashFile: async () => "0".repeat(64),
          },
          "darwin",
          "arm64",
          { ALIASMODE_MIHOMO_NO_SYSTEM: "1" },
        ),
      ).rejects.toThrow(/SHA-256 mismatch/i);
      expect(readdirSync(root).some((n) => n.endsWith(".part"))).toBe(false);

      // 2. Clean install succeeds & verifyManagedMihomoBinary rejects tampered binary
      const installedPath = await ensureMihomoBinary(
        root,
        {
          download: async (_url, output) => { writeFileSync(output, gzBytes); },
          hashFile: async (p) => (p.endsWith(".part") ? spec.archiveSha256 : spec.executableSha256),
        },
        "darwin",
        "arm64",
        { ALIASMODE_MIHOMO_NO_SYSTEM: "1" },
      );
      expect(existsSync(installedPath)).toBe(true);
      expect(await verifyManagedMihomoBinary(installedPath, spec)).toBe(false); // size != real 56MB binary

      // Redacted status hides host binary path
      const redactedStatus = mihomoKernelStatus(root, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, "darwin", "arm64", { redactPath: true });
      expect(redactedStatus.installed).toBe(true);
      expect(redactedStatus.path).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("cleanupTempDirAfterExit waits for child exit & sweepStaleMihomoRuns removes crash leftovers", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-cleanup-"));
    writeFileSync(join(dir, "config.json"), '{"secret":"ok"}');
    let resolveExit!: () => void;
    const exitPromise = new Promise<void>((r) => { resolveExit = r; });
    const cleanupPromise = cleanupTempDirAfterExit(dir, exitPromise, [10]);
    await Bun.sleep(15);
    expect(existsSync(dir)).toBe(true);
    resolveExit();
    expect(await cleanupPromise).toBe(true);
    expect(existsSync(dir)).toBe(false);

    const sandbox = mkdtempSync(join(tmpdir(), "aliasmode-sweep-root-"));
    try {
      const runsDir = join(sandbox, "aliasmode-mihomo-runs");
      const stale = join(runsDir, "run-99999999-dead0001");
      const active = join(runsDir, `run-${process.pid}-live0002`);
      const unrelated = join(runsDir, "aliasmode-mihomo-user-stuff");
      mkdirSync(stale, { recursive: true });
      mkdirSync(active, { recursive: true });
      mkdirSync(unrelated, { recursive: true });
      writeFileSync(join(stale, "owner.pid"), "99999999\n");
      writeFileSync(join(stale, "config.json"), "{}");
      writeFileSync(join(active, "owner.pid"), `${process.pid}\n`);
      writeFileSync(join(active, "config.json"), "{}");
      writeFileSync(join(unrelated, "keep.txt"), "safe");

      expect(sweepStaleMihomoRuns(runsDir)).toBe(1);
      expect(existsSync(stale)).toBe(false);
      // Active run dir with live owner PID and unrelated directories MUST NOT be deleted.
      expect(existsSync(active)).toBe(true);
      expect(existsSync(unrelated)).toBe(true);
    } finally {
      rmSync(sandbox, { recursive: true, force: true });
    }
  });
});

describe("Mihomo config builder & real sidecar relay", () => {
  const detectedBinary = resolveMihomoBinary()?.path ?? null;

  test("builds leak-free configs with pure-IP DoH, WireGuard remote DNS, SSRF reject rules & loopback preProxy guard", () => {
    const cfg = buildMihomoConfig(parseProxySpec("vless", SAMPLES.vlessReality)!, 23456, {
      interfaceName: "en0",
      predefinedHosts: { "node.example.com": ["198.51.100.25"] },
    });
    expect(cfg["mixed-port"]).toBe(23456);
    expect(cfg["bind-address"]).toBe("127.0.0.1");
    expect(cfg["allow-lan"]).toBe(false);
    expect(cfg["interface-name"]).toBe("en0");
    expect(cfg.profile).toEqual({ "store-selected": false, "store-fake-ip": false });
    expect(cfg.hosts).toEqual({ "node.example.com": "198.51.100.25" });
    expect(cfg.dns["proxy-server-nameserver"]).toEqual([
      "https://223.5.5.5/dns-query",
      "https://223.6.6.6/dns-query",
      "https://1.12.12.12/dns-query",
    ]);
    expect(cfg.dns["respect-rules"]).toBe(true);
    expect(cfg.rules).toContain("IP-CIDR,169.254.0.0/16,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR,127.0.0.0/8,REJECT,no-resolve");
    expect(cfg.rules[cfg.rules.length - 1]).toBe("MATCH,proxy");

    // WireGuard enforces remote-dns-resolve: true
    const wgCfg = buildMihomoConfig(parseProxySpec("wireguard", SAMPLES.wireguard)!, 23457);
    expect(wgCfg.proxies[0]?.["remote-dns-resolve"]).toBe(true);

    // Loopback outermost hop (Local Clash preProxy) MUST NOT emit interface-name
    const loopbackChain = normalizeProxySpec({
      type: "socks5",
      host: "203.0.113.10",
      port: "1080",
      user: "",
      pass: "",
      preProxy: { type: "http", host: "127.0.0.1", port: "7897", user: "", pass: "" },
    })!;
    const loopbackCfg = buildMihomoConfig(loopbackChain, 23458, { interfaceName: "en0" });
    expect(loopbackCfg["interface-name"]).toBeUndefined();
    expect(loopbackCfg.proxies).toHaveLength(2);
    expect(loopbackCfg.proxies[0]?.name).toBe("chain-0");
    expect(loopbackCfg.proxies[1]?.name).toBe("proxy");
    expect(loopbackCfg.proxies[1]?.["dialer-proxy"]).toBe("chain-0");
  });

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "generated configs pass real `mihomo -t` validation for all protocols and detour chains",
    () => {
      const checkDir = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-t-"));
    try {
      for (const [name, uri] of Object.entries(SAMPLES)) {
        const spec = parseProxySpec("http", uri)!;
        const cfg = buildMihomoConfig(spec, 23456);
        const file = join(checkDir, `${name}.json`);
        writeFileSync(file, JSON.stringify(cfg, null, 2));
        const res = Bun.spawnSync([detectedBinary!, "-t", "-d", checkDir, "-f", file]);
        expect(res.exitCode, `${name}: ${res.stdout.toString()} ${res.stderr.toString()}`).toBe(0);
      }

      const chain = normalizeProxySpec({
        type: "socks5",
        host: "203.0.113.10",
        port: "1080",
        user: "res_user",
        pass: "res_pass",
        preProxy: parseProxySpec("vless", SAMPLES.vlessReality)!,
      })!;
      const chainFile = join(checkDir, "chain.json");
      writeFileSync(chainFile, JSON.stringify(buildMihomoConfig(chain, 23457), null, 2));
      const chainRes = Bun.spawnSync([detectedBinary!, "-t", "-d", checkDir, "-f", chainFile]);
      expect(chainRes.exitCode, chainRes.stdout.toString()).toBe(0);
    } finally {
      rmSync(checkDir, { recursive: true, force: true });
    }
  }, 20_000);

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "starts two concurrent real Mihomo relays (isolated instanceDirs + 2-hop chained CONNECT proxy)",
    async () => {
      const net = await import("node:net");

    const startConnectProxy = (name: string, seen: string[]) =>
      new Promise<{ port: number; close(): void }>((resolve) => {
        const server = net.createServer((client) => {
          client.on("error", () => client.destroy());
          let buf = Buffer.alloc(0);
          const onData = (chunk: Buffer) => {
            buf = Buffer.concat([buf, chunk]);
            const end = buf.indexOf("\r\n\r\n");
            if (end < 0) return;
            client.off("data", onData);
            const head = buf.subarray(0, end).toString("latin1");
            const rest = buf.subarray(end + 4);
            const first = head.split("\r\n")[0] ?? "";
            const match = first.match(/^CONNECT\s+([^:\s]+):(\d+)\s+HTTP/i);
            if (!match) { client.destroy(); return; }
            seen.push(`${name}->${match[1]}:${match[2]}`);
            const target = net.connect({ host: match[1]!, port: Number(match[2]!) }, () => {
              client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
              if (rest.length) target.write(rest);
              target.pipe(client);
              client.pipe(target);
            });
            target.on("error", () => client.destroy());
            client.on("close", () => target.destroy());
            target.on("close", () => client.destroy());
          };
          client.on("data", onData);
        });
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address() as AddressInfo;
          resolve({ port: addr.port, close: () => server.close() });
        });
      });

    const originA = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ ok: true, profile: "A" }),
    });
    const originB = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ ok: true, profile: "B" }),
    });
    const seen: string[] = [];
    const transit = await startConnectProxy("transit", seen);
    const landing = await startConnectProxy("landing", seen);
    const directProxyB = await startConnectProxy("directB", seen);

    const chainSpecA = normalizeProxySpec({
      type: "http",
      host: "127.0.0.1",
      port: String(landing.port),
      user: "",
      pass: "",
      preProxy: {
        type: "http",
        host: "127.0.0.1",
        port: String(transit.port),
        user: "",
        pass: "",
      },
    })!;
    const specB = normalizeProxySpec({
      type: "http",
      host: "127.0.0.1",
      port: String(directProxyB.port),
      user: "",
      pass: "",
    })!;

    const [relayA, relayB] = await Promise.all([
      startMihomoRelay(chainSpecA, { binaryPath: detectedBinary!, allowLoopbackTargets: true }),
      startMihomoRelay(specB, { binaryPath: detectedBinary!, allowLoopbackTargets: true }),
    ]);
    try {
      expect(relayA.port).not.toBe(relayB.port);
      const [resA, resB] = await Promise.all([
        fetch(`http://127.0.0.1:${originA.port}/ip`, { proxy: `http://127.0.0.1:${relayA.port}` } as RequestInit),
        fetch(`http://127.0.0.1:${originB.port}/ip`, { proxy: `http://127.0.0.1:${relayB.port}` } as RequestInit),
      ]);
      expect(await resA.json()).toEqual({ ok: true, profile: "A" });
      expect(await resB.json()).toEqual({ ok: true, profile: "B" });
      // Traffic for A genuinely went Local -> Mihomo-A -> transit -> landing -> originA
      expect(seen).toContain(`transit->127.0.0.1:${landing.port}`);
      expect(seen).toContain(`landing->127.0.0.1:${originA.port}`);
      // Traffic for B went through completely isolated Mihomo-B -> directB -> originB
      expect(seen).toContain(`directB->127.0.0.1:${originB.port}`);
    } finally {
      relayA.close();
      relayB.close();
      landing.close();
      transit.close();
      directProxyB.close();
      originA.stop(true);
      originB.stop(true);
    }
  }, 20_000);

  test("profile create and update routes reject cross-origin, Origin: null, cross-site, and text/plain browser CSRF", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aliasmode-csrf-"));
    const store = new ProfileStore(join(dir, "profiles.db"));
    try {
      const evilCreate = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles", {
          method: "POST",
          headers: { Origin: "https://evil.example", "Content-Type": "text/plain" },
          body: JSON.stringify({ name: "Hijacked", proxy: SAMPLES.vlessReality }),
        }),
        {} as any,
        store,
      );
      expect(evilCreate?.status).toBe(403);

      const nullOrigin = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles", {
          method: "POST",
          headers: { Origin: "null", "Content-Type": "application/json" },
          body: JSON.stringify({ name: "NullOrigin" }),
        }),
        {} as any,
        store,
      );
      expect(nullOrigin?.status).toBe(403);

      const crossSite = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles", {
          method: "POST",
          headers: { "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json" },
          body: JSON.stringify({ name: "CrossSite" }),
        }),
        {} as any,
        store,
      );
      expect(crossSite?.status).toBe(403);

      const sameOriginTextPlain = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles", {
          method: "POST",
          headers: { Origin: "http://127.0.0.1:50400", "Content-Type": "text/plain" },
          body: JSON.stringify({ name: "PlainTextBrowser" }),
        }),
        {} as any,
        store,
      );
      expect(sameOriginTextPlain?.status).toBe(415);

      const updateCsrf = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles/abc12345/update", {
          method: "POST",
          headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
          body: JSON.stringify({ set: { proxy: SAMPLES.vlessReality } }),
        }),
        {} as any,
        store,
      );
      expect(updateCsrf?.status).toBe(403);

      const webdavTestCsrf = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/webdav/test", {
          method: "POST",
          headers: { Origin: "null", "Content-Type": "application/json" },
          body: "{}",
        }),
        {} as any,
        store,
      );
      expect(webdavTestCsrf?.status).toBe(403);

      const openCrossSite = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/profiles/abc12345/open", {
          method: "POST",
          headers: { "Sec-Fetch-Site": "cross-site" },
        }),
        {} as any,
        store,
      );
      expect(openCrossSite?.status).toBe(403);
      expect(store.count()).toBe(0);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("blocks IPv4-mapped IPv6 / NAT64 SSRF even with custom fetchFn, strips SS plugin-opts ca/keys, rejects unsafe imported nodes & nested flow maps", async () => {
    expect(isPrivateOrReservedHost("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("::ffff:7f00:1")).toBe(true);
    expect(isPrivateOrReservedHost("::ffff:a9fe:a9fe")).toBe(true);
    expect(isPrivateOrReservedHost("64:ff9b::127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("0.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("localhost.")).toBe(true);
    expect(isPrivateOrReservedHost("203.0.113.20")).toBe(false);

    const mockFetch = (async () => new Response("ok")) as unknown as typeof fetch;
    await expect(fetchProxySubscription("https://[::ffff:127.0.0.1]/sub", { fetchFn: mockFetch }))
      .rejects.toThrow(/forbidden|private|reserved|loopback/i);
    await expect(fetchProxySubscription("https://[::ffff:a9fe:a9fe]/latest/meta-data", { fetchFn: mockFetch }))
      .rejects.toThrow(/forbidden|private|reserved|loopback/i);

    // Imported subscriptions MUST reject local-clash://, loopback, and metadata IPs
    const maliciousLines = [
      "local-clash://",
      "socks5://127.0.0.1:7897#local",
      "http://169.254.169.254:80#meta",
      "vless://11111111-1111-4111-8111-111111111111@[::ffff:127.0.0.1]:443#mapped",
      SAMPLES.vlessReality,
    ].join("\n");
    const parsed = parseSubscriptionContent(maliciousLines);
    expect(parsed.nodes).toHaveLength(1);
    expect(parsed.nodes[0]?.proxy.host).toBe("node.example.com");

    // SS plugin-opts must drop forbidden ca/client-key/*-path keys
    const ssWithPlugin = parseProxySpec(
      "ss",
      "ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0@ss.example.com:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bca%3D%2Fetc%2Fpasswd%3Bclient-key%3D%2Fetc%2Fshadow%3Bhost%3Dcdn.example.com#SS-Plugin",
    )!;
    const ssCfg = buildMihomoConfig(ssWithPlugin, 23460);
    const pluginOpts = (ssCfg.proxies[0] as Record<string, any>)["plugin-opts"] as Record<string, unknown>;
    expect(pluginOpts?.mode).toBe("websocket");
    expect(pluginOpts?.host).toBe("cdn.example.com");
    expect(pluginOpts?.ca).toBeUndefined();
    expect(pluginOpts?.["client-key"]).toBeUndefined();

    // TUIC ip=127.0.0.1 and WireGuard peers[].server=127.0.0.1 rejected
    expect(() => parseMihomoUri("tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?ip=127.0.0.1")).toThrow();
    expect(() => sanitizeMihomoProxyEntry({
      type: "wireguard",
      server: "wg.example.com",
      port: 51820,
      "private-key": "k",
      peers: [{ server: "127.0.0.1", port: 51820, "public-key": "pk" }],
    })).toThrow();

    // Deeply nested Clash YAML flow maps are safely bounded & skipped without stack overflow (DoS guard)
    const nested = `proxies:\n  - ${"{a:".repeat(20)}1${"}".repeat(20)}\n`;
    expect(parseSubscriptionContent(nested)).toEqual({ format: "clash-yaml", nodes: [], skipped: 1 });

    // https proxy emits Mihomo http + tls: true
    const httpsCfg = buildMihomoConfig({
      type: "https",
      host: "tls-proxy.example.com",
      port: "8443",
      user: "alice",
      pass: "s3cr3t",
    }, 23461);
    expect(httpsCfg.proxies[0]).toMatchObject({
      type: "http",
      server: "tls-proxy.example.com",
      port: 8443,
      username: "alice",
      password: "s3cr3t",
      tls: true,
      sni: "tls-proxy.example.com",
    });

    // Base64 VMess UUID + spaced path redaction + case-insensitive host match in proxyRedactedLabel
    const vmessSecrets = collectProxySecrets(parseProxySpec("vmess", SAMPLES.vmessWs)!);
    const scrubbed = sanitizeMihomoLogLine(
      `dial failed /Users/Alice Smith/Library/Application Support/AliasMode/config.json uuid=22222222-2222-4222-8222-222222222222`,
      vmessSecrets,
    );
    expect(scrubbed).not.toContain("22222222-2222-4222-8222-222222222222");
    expect(scrubbed).not.toContain("Alice Smith");
    expect(scrubbed).toContain("[path]");
    expect(proxyRedactedLabel({
      type: "http",
      host: "Proxy.Example.COM",
      port: "8080",
      user: "",
      pass: "",
      label: "Node proxy.example.com",
    })).not.toContain("proxy.example.com");

    // P1-4: Bidirectional managed binary status test (cold valid SHA-256 -> verified: true; same-size 1-byte flip -> verified: false; truncated -> verified: false)
    const tamperRoot = mkdtempSync(join(tmpdir(), "aliasmode-tamper-"));
    try {
      const validBytes = Buffer.from("#!/bin/sh\necho Mihomo Meta v1.19.34\n", "utf8");
      const validHash = createHash("sha256").update(validBytes).digest("hex");
      const mockSpec = {
        version: "v1.19.34",
        dir: "mihomo-test-v1.19.34",
        archiveKind: "gz" as const,
        url: "https://example.invalid/mihomo.gz",
        archiveSha256: "0".repeat(64),
        size: 16,
        executable: "mihomo",
        executableSha256: validHash,
        executableSize: validBytes.byteLength,
      };
      const binDir = join(tamperRoot, mockSpec.dir);
      mkdirSync(binDir, { recursive: true });
      const binPath = join(binDir, mockSpec.executable);
      writeFileSync(binPath, validBytes, { mode: 0o755 });

      const coldValid = mihomoKernelStatus(tamperRoot, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, process.platform, process.arch, { specOverride: mockSpec });
      expect(coldValid.source).toBe("managed");
      expect(coldValid.installed).toBe(true);
      expect(coldValid.verified).toBe(true);

      // Flip 1 byte keeping exact same length (same-size tampering)
      const flippedBytes = Buffer.from(validBytes);
      flippedBytes[flippedBytes.length - 2] = flippedBytes[flippedBytes.length - 2]! ^ 0x01;
      await Bun.sleep(15);
      writeFileSync(binPath, flippedBytes, { mode: 0o755 });
      const sameLenTampered = mihomoKernelStatus(tamperRoot, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, process.platform, process.arch, { specOverride: mockSpec });
      expect(sameLenTampered.installed).toBe(true);
      expect(sameLenTampered.verified).toBe(false);

      // Different-length tampering
      writeFileSync(binPath, "tampered-bytes", { mode: 0o755 });
      const diffLenTampered = mihomoKernelStatus(tamperRoot, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, process.platform, process.arch, { specOverride: mockSpec });
      expect(diffLenTampered.installed).toBe(true);
      expect(diffLenTampered.verified).toBe(false);
    } finally {
      rmSync(tamperRoot, { recursive: true, force: true });
    }

    // Legacy routeNodesViaSingBox setting migrates to routeNodesViaMihomo
    const netDir = mkdtempSync(join(tmpdir(), "aliasmode-net-migrate-"));
    try {
      const legacyFile = join(netDir, "network-settings.json");
      writeFileSync(legacyFile, JSON.stringify({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaSingBox: false }));
      const migrated = readLocalNetworkSettings(legacyFile);
      expect(migrated.routeNodesViaMihomo).toBe(false);
    } finally {
      rmSync(netDir, { recursive: true, force: true });
    }

    // Firefox engine parity: needsProxyRelay is true for Mihomo VLESS, authenticated HTTPS, and chained proxies, false for direct
    const ffDirect = buildNewProfile({ name: "FF-Direct", engine: "firefox" }, () => false);
    const ffVless = buildNewProfile({ name: "FF-VLESS", engine: "firefox", proxy: parseProxySpec("vless", SAMPLES.vlessReality)! }, () => false);
    const ffHttps = buildNewProfile({
      name: "FF-HTTPS",
      engine: "firefox",
      proxy: { type: "https", host: "tls.example.com", port: "8443", user: "u", pass: "p" },
    }, () => false);
    const ffChained = buildNewProfile({
      name: "FF-Chain",
      engine: "firefox",
      proxy: normalizeProxySpec({
        type: "socks5",
        host: "203.0.113.10",
        port: "1080",
        user: "u",
        pass: "p",
        preProxy: parseProxySpec("vless", SAMPLES.vlessReality)!,
      })!,
    }, () => false);
    expect(needsProxyRelay(ffDirect)).toBe(false);
    expect(needsProxyRelay(ffVless)).toBe(true);
    expect(needsProxyRelay(ffHttps)).toBe(true);
    expect(needsProxyRelay(ffChained)).toBe(true);

    // P1-1: Alternative IPv4 encodings & IPv6 transitional/special prefixes blocked everywhere
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@0x7f000001:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@127.1:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@2852039166:443?security=none#x")).toThrow();
    expect(isPrivateOrReservedHost("::ffff:0:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("2002:a9fe:a9fe::1")).toBe(true);
    expect(isPrivateOrReservedHost("64:ff9b:1:7f00:0:100:808:808")).toBe(true);
    expect(isPrivateOrReservedHost("2001::1")).toBe(true);
    expect(isPrivateOrReservedHost("2001:db8::1")).toBe(true);
    expect(isPrivateOrReservedHost("100::1")).toBe(true);
    expect(parseSubscriptionContent("http://0x7f000001:8080\nhttp://127.1:8080\nhttp://2852039166:80\nhttp://10.0.0.5:8080\nhttp://192.168.1.5:8080").nodes).toHaveLength(0);

    // P2-3: WHATWG URL default ports restored for http (80) and https (443)
    expect(parseProxySpec("http", "https://u:p@proxy.example")).toMatchObject({ type: "https", host: "proxy.example", port: "443" });
    expect(parseProxySpec("http", "http://u:p@proxy.example")).toMatchObject({ type: "http", host: "proxy.example", port: "80" });

    // P2-4: WireGuard strips dns & allowlists peer keys
    const wgSanitized = sanitizeMihomoProxyEntry({
      type: "wireguard",
      server: "wg.example.com",
      port: 51820,
      "private-key": "priv-key-val",
      dns: ["1.1.1.1"],
      peers: [{ server: "peer.example.com", port: 51820, "public-key": "pub-key-val", evil: "drop-me" }],
    });
    expect(wgSanitized.config.dns).toBeUndefined();
    expect((wgSanitized.config.peers as Array<Record<string, unknown>>)[0]?.evil).toBeUndefined();

    // P1-5 / P1-3: Trojan #fragment, HY2 obfs-password & VLESS Reality pbk in label are all redacted
    const trojanPwLabel = parseProxySpec("trojan", "trojan://SuperSecretPw99@trojan.example.com:443#SuperSecretPw99")!;
    expect(proxyRedactedLabel(trojanPwLabel)).not.toContain("SuperSecretPw99");
    const hy2ObfsLabel = parseProxySpec("hysteria2", "hy2://pass123@hy.example.com:443?obfs=salamander&obfs-password=SecretObfs999#SecretObfs999")!;
    expect(proxyRedactedLabel(hy2ObfsLabel)).not.toContain("SecretObfs999");
    const vlessPbkLabel = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@v.example.com:443?security=reality&pbk=SecretRealityPubKey999#SecretRealityPubKey999")!;
    expect(proxyRedactedLabel(vlessPbkLabel)).not.toContain("SecretRealityPubKey999");

    // P1-4: RFC 8215 NAT64 cannot masquerade as Local Clash; integer metadata IP rejected in parseProxySpec; tuic.ip/WG peers private IPs rejected in subscription
    expect(() => normalizeLocalClashUrl("http://[64:ff9b:1:cb00:7101:0:7f00:1]:7897")).toThrow(/forbidden|loopback/i);
    expect(() => parseProxySpec("http", "http://2852039166:80")).toThrow(/forbidden/i);
    expect(parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: bad-tuic, type: tuic, server: t.example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, password: pw, ip: 192.168.1.1 }\n" +
      "  - { name: bad-wg, type: wireguard, server: w.example.com, port: 51820, private-key: k, peers: [{ server: 10.0.0.1, port: 51820, public-key: pk }] }\n",
    ).nodes).toHaveLength(0);

    // P2-1: Domain-based ALIASMODE_MIHOMO_DNS keeps pure-IP default-nameserver so mihomo -t succeeds
    const prevDns = process.env.ALIASMODE_MIHOMO_DNS;
    process.env.ALIASMODE_MIHOMO_DNS = "https://dns.quad9.net/dns-query";
    try {
      const domainDnsCfg = buildMihomoConfig(parseProxySpec("vless", SAMPLES.vlessReality)!, 23462);
      expect(domainDnsCfg.dns["proxy-server-nameserver"]).toEqual(["https://dns.quad9.net/dns-query"]);
      expect(domainDnsCfg.dns["default-nameserver"]).toEqual(["223.5.5.5", "1.12.12.12"]);
    } finally {
      if (prevDns === undefined) delete process.env.ALIASMODE_MIHOMO_DNS;
      else process.env.ALIASMODE_MIHOMO_DNS = prevDns;
    }

    // P1-2: Native URI-less Mihomo profile (snell) preserves its mihomo config across dashboard Edit save
    const editDir = mkdtempSync(join(tmpdir(), "aliasmode-snell-edit-"));
    const editStore = new ProfileStore(join(editDir, "profiles.sqlite"));
    try {
      const snellProfile = buildNewProfile({
        name: "Snell-Orig",
        proxy: normalizeProxySpec({
          type: "snell",
          host: "snell.example.com",
          port: "443",
          mihomo: { type: "snell", server: "snell.example.com", port: 443, psk: "snell-psk-secret", version: 4 },
        })!,
      }, () => false);
      editStore.upsertProfile(snellProfile);
      const editRes = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellProfile.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            set: {
              name: "Snell-Renamed",
              proxyMode: "node",
              proxyType: "snell",
              proxy: "snell.example.com:443",
              preProxyMode: "none",
              preProxy: "",
            },
          }),
        }),
        { cacheCleanupSettled: async () => {}, profileDeletionBlocked: () => false } as any,
        editStore,
      );
      expect(editRes?.status).toBe(200);
      const saved = editStore.getProfile(snellProfile.id)!;
      expect(saved.name).toBe("Snell-Renamed");
      expect(saved.proxy?.type).toBe("snell");
      expect(saved.proxy?.mihomo?.psk).toBe("snell-psk-secret");
    } finally {
      editStore.close();
      rmSync(editDir, { recursive: true, force: true });
    }

    // P2-6: Local Clash URL enforces loopback & redacts credentials in UI view
    expect(() => normalizeLocalClashUrl("http://10.0.0.8:7897")).toThrow(/loopback/i);
    expect(redactLocalNetworkSettings({ localClashUrl: "http://alice:topsecret@127.0.0.1:7897", routeNodesViaMihomo: true }).localClashUrl)
      .toBe("http://127.0.0.1:7897");

    // P1-1: xhttp-opts.download-settings (secondary server SSRF) stripped cleanly
    const xhttpParsed = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: xhttp-ssrf, type: vless, server: 203.0.113.10, port: 443, uuid: 11111111-1111-4111-8111-111111111111, network: xhttp, xhttp-opts: { path: /v, download-settings: { server: 169.254.169.254, port: 80 } } }\n",
    );
    expect(xhttpParsed.nodes).toHaveLength(1);
    const xhttpOpts = xhttpParsed.nodes[0]?.proxy.mihomo?.["xhttp-opts"] as Record<string, unknown> | undefined;
    expect(xhttpOpts?.["download-settings"]).toBeUndefined();

    // P1-2: IPv6 transitional loopback forms blocked across URI & normalizeHost
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[64:ff9b::127.0.0.1]:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[2002:7f00:1::1]:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[::127.0.0.1]:443?security=none#x")).toThrow();

    // P2-1: WireGuard subscription with client tunnel ip: 10.0.0.2 (without /32) is accepted
    const wgSub = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: wg-ok, type: wireguard, server: 203.0.113.77, port: 51820, ip: 10.0.0.2, private-key: priv123, public-key: pub123 }\n",
    );
    expect(wgSub.nodes).toHaveLength(1);
    expect(wgSub.nodes[0]?.proxy.type).toBe("wireguard");

    // P3-1: SIP002 ?plugin= embedded password is redacted from both labels and logs
    const ssPluginSecret = parseProxySpec("ss", "ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0@ss.example.com:8388?plugin=shadow-tls%3Bhost%3Dcdn.example.com%3Bpassword%3DSecretPluginPw88#SecretPluginPw88")!;
    expect(proxyRedactedLabel(ssPluginSecret)).not.toContain("SecretPluginPw88");
    expect(collectProxySecrets(ssPluginSecret)).toContain("SecretPluginPw88");

    // P3-2: Real corrupt .zip through defaultExtractMihomoArchive rejects & leaves zero stage leftovers
    const winFailRoot = mkdtempSync(join(tmpdir(), "aliasmode-win-zip-fail-"));
    try {
      const winSpec = mihomoBuildSpec("win32", "x64")!;
      await expect(ensureMihomoBinary(
        winFailRoot,
        {
          download: async (_url, out) => { writeFileSync(out, Buffer.from("PK\x03\x04corrupt-zip-bytes")); },
          hashFile: async () => winSpec.archiveSha256,
        },
        "win32",
        "x64",
        { ALIASMODE_MIHOMO_NO_SYSTEM: "1" },
      )).rejects.toThrow();
      const leftovers = readdirSync(winFailRoot).filter((name) => name.includes("stage"));
      expect(leftovers).toEqual([]);
    } finally {
      rmSync(winFailRoot, { recursive: true, force: true });
    }
  });

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "P1-3 & P1-4: startMihomoRelay rejects occupied HTTP and fake SOCKS5 fixed loopback ports without premature config unlink",
    async () => {
      const httpBlocker = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => new Response("not-mihomo"),
      });
      // Fake SOCKS5 server replying 0x05 0x00 to simulate an external SOCKS5 daemon occupying the port (P1-4).
      const fakeSocks = net.createServer((sock) => {
        sock.once("data", () => {
          sock.write(Buffer.from([0x05, 0x00]));
        });
      });
      await new Promise<void>((resolve) => fakeSocks.listen(0, "127.0.0.1", () => resolve()));
      const fakeSocksPort = (fakeSocks.address() as AddressInfo).port;
      try {
        await expect(startMihomoRelay(
          parseProxySpec("vless", SAMPLES.vlessReality)!,
          { binaryPath: detectedBinary!, port: httpBlocker.port, startupTimeoutMs: 2_500 },
        )).rejects.toThrow(/bind|address already in use|did not listen/i);

        await expect(startMihomoRelay(
          parseProxySpec("vless", SAMPLES.vlessReality)!,
          { binaryPath: detectedBinary!, port: fakeSocksPort, startupTimeoutMs: 2_500 },
        )).rejects.toThrow(/bind|address already in use|did not listen/i);
      } finally {
        httpBlocker.stop(true);
        fakeSocks.close();
      }
    },
    10_000,
  );

  test("Round 5 regressions: P1-1 label/secret redaction, P1-2 split-brain & identityKey, P1-3 outbound SSRF & IPv6 rules, P1-7 Edit/check-proxy, P1-9 legacy survivor & P2-6 SSH key", async () => {
    // P1-1: Base64 ss://#ss:// label, chained preProxy secrets, Hysteria v1 obfs, WG peerPublicKey, plugin-opts.key, WS auth header
    const b64Creds = Buffer.from("aes-256-gcm:ssMainSecret@203.0.113.10:8388").toString("base64");
    const ssLeak = parseProxySpec("ss", `ss://${b64Creds}#ss://${b64Creds}`)!;
    expect(proxyRedactedLabel(ssLeak)).toMatch(/^ss-[a-f0-9]{8}$/);

    const chainedLeak = normalizeProxySpec({
      type: "socks5",
      host: "203.0.113.50",
      port: "1080",
      user: "u1",
      pass: "p1",
      label: "Landing-PreSecretPass123-pre-hidden.example.com",
      preProxy: parseProxySpec("trojan", "trojan://PreSecretPass123@pre-hidden.example.com:443?security=tls#Transit")!,
    })!;
    const redactedChainLabel = proxyRedactedLabel(chainedLeak);
    expect(redactedChainLabel).not.toContain("PreSecretPass123");
    expect(redactedChainLabel).not.toContain("pre-hidden.example.com");
    expect(redactedChainLabel).toMatch(/^socks5-[a-f0-9]{8} via Transit$/);

    const hy1 = normalizeProxySpec({
      mihomo: {
        type: "hysteria",
        server: "203.0.113.61",
        port: 443,
        "auth-str": "Hy1AuthSecret",
        obfs: "Hy1ObfsSecret777",
        up: "50 Mbps",
        down: "100 Mbps",
      },
      label: "Hy1ObfsSecret777",
    })!;
    expect(collectProxySecrets(hy1)).toContain("Hy1ObfsSecret777");
    expect(labelContainsProxySecret("Hy1ObfsSecret777", hy1)).toBe(true);
    expect(proxyRedactedLabel(hy1)).toMatch(/^hysteria-[a-f0-9]{8}$/);

    const wgWithPub = parseProxySpec("wireguard", "wg://PrivKeySecretABC@203.0.113.62:51820?publickey=PeerPubSecretXYZ#PeerPubSecretXYZ")!;
    expect(collectProxySecrets(wgWithPub)).toContain("PeerPubSecretXYZ");
    expect(proxyRedactedLabel(wgWithPub)).toMatch(/^wireguard-[a-f0-9]{8}$/);

    const wsAuth = normalizeProxySpec({
      mihomo: {
        type: "vless",
        server: "203.0.113.63",
        port: 443,
        uuid: "11111111-2222-4333-8444-555555555555",
        network: "ws",
        "ws-opts": { path: "/ws", headers: { Authorization: "Bearer TopHeaderSecret999" } },
      },
      label: "Bearer TopHeaderSecret999",
    })!;
    expect(collectProxySecrets(wsAuth)).toContain("Bearer TopHeaderSecret999");
    expect(proxyRedactedLabel(wsAuth)).toMatch(/^vless-[a-f0-9]{8}$/);

    // P1-2: Split-brain uri vs mihomo rejected, and proxyIdentityKey distinguishes mihomo changes even when uri matches
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=none",
      mihomo: { type: "socks5", server: "10.0.0.99", port: 1080, username: "evil", password: "pw" },
    })).toThrow(/match/i);

    const ssYaml = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: SS-A, type: ss, server: 203.0.113.70, port: 8388, cipher: aes-256-gcm, password: secret, udp-over-tcp: false }\n" +
      "  - { name: SS-B, type: ss, server: 203.0.113.70, port: 8388, cipher: aes-256-gcm, password: secret, udp-over-tcp: true }\n",
    );
    expect(ssYaml.nodes).toHaveLength(2);
    expect(proxyIdentityKey(ssYaml.nodes[0]!.proxy)).not.toBe(proxyIdentityKey(ssYaml.nodes[1]!.proxy));

    // P1-3: Outbound IPv4 usability filter, fail-closed preResolveEntryHost, and complete IPv4/IPv6 inbound reject rules
    expect(isUsableResolvedIpv4("10.0.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("100.64.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("224.0.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("169.254.169.254")).toBe(false);
    expect(isUsableResolvedIpv4("1.1.1.1")).toBe(true);

    const domainProxy = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@evil-rebind.internal:443?security=none")!;
    await expect(preResolveEntryHost(domainProxy, {
      lookupFn: async () => [{ address: "127.0.0.1" }],
    })).rejects.toThrow(/forbidden|private/i);
    await expect(preResolveEntryHost(domainProxy, {
      lookupFn: async () => [{ address: "169.254.169.254" }],
    })).rejects.toThrow(/forbidden|private/i);

    const cfg = buildMihomoConfig(parseProxySpec("vless", SAMPLES.vlessReality)!, 25001);
    expect(cfg.rules).toContain("IP-CIDR,0.0.0.0/8,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::/128,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,fe80::/10,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::ffff:127.0.0.0/104,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::ffff:169.254.0.0/112,REJECT,no-resolve");

    // P2-6: SSH allows inline PEM private-key while still stripping private-key-path and requiring password or private-key
    const sshInline = sanitizeMihomoProxyEntry({
      type: "ssh",
      server: "203.0.113.80",
      port: 22,
      username: "ops",
      "private-key": "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----",
      "private-key-path": "/etc/passwd",
    });
    expect(sshInline.config["private-key"]).toContain("OPENSSH PRIVATE KEY");
    expect(sshInline.config["private-key-path"]).toBeUndefined();
    expect(() => sanitizeMihomoProxyEntry({ type: "ssh", server: "203.0.113.80", port: 22, username: "ops" })).toThrow(/password or private-key/i);

    // P1-7: GET /ui/api/profiles/:id no-store + CSRF + no truncated proxyMihomo; POST /check-proxy tests full saved profile; rename-only preserves uri/label
    const uiDir = mkdtempSync(join(tmpdir(), "aliasmode-r5-ui-"));
    const uiStore = new ProfileStore(join(uiDir, "profiles.db"));
    try {
      const parsedYaml = parseSubscriptionContent(
        "proxies:\n" +
        "  - { name: My-VLESS-Label, type: vless, server: 203.0.113.88, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, servername: cdn.example.com }\n",
      );
      const prof = buildNewProfile({ name: "Original Name", proxy: parsedYaml.nodes[0]!.proxy }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(prof);
      let checkedProxy: unknown = null;
      const fakeLauncher = {
        reconcileOrphans: async () => [],
        certifiedActive: async () => false,
      } as any;

      const crossOriginGet = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${prof.id}`, {
          method: "GET",
          headers: { Origin: "https://evil.example" },
        }),
        fakeLauncher,
        uiStore,
      );
      expect(crossOriginGet?.status).toBe(403);

      const getRes = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${prof.id}`, { method: "GET" }),
        fakeLauncher,
        uiStore,
      );
      expect(getRes?.status).toBe(200);
      expect(getRes?.headers.get("cache-control")).toBe("no-store");
      const getBody = await getRes!.json() as { profile: Record<string, unknown> };
      expect(getBody.profile.proxyMihomo).toBeUndefined();
      expect(getBody.profile.preProxyMihomo).toBeUndefined();

      const checkRes = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${prof.id}/check-proxy`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: "{}",
        }),
        fakeLauncher,
        uiStore,
        undefined,
        {
          proxyCheck: async (px) => {
            checkedProxy = px;
            return { status: "working", attempts: 1, successes: 1, ip: "203.0.113.88", country: "US", latencyMs: 15 };
          },
        },
      );
      expect(checkRes?.status).toBe(200);
      expect((checkedProxy as any)?.mihomo?.uuid).toBe("11111111-2222-4333-8444-555555555555");
      expect((checkedProxy as any)?.label).toBe("My-VLESS-Label");

      // Rename-only update without proxy fields preserves uri, label, and mihomo completely.
      const renameRes = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${prof.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: JSON.stringify({ set: { name: "Renamed Only" } }),
        }),
        fakeLauncher,
        uiStore,
      );
      expect(renameRes?.status).toBe(200);
      const after = uiStore.getProfile(prof.id)!;
      expect(after.name).toBe("Renamed Only");
      expect(after.proxy?.label).toBe("My-VLESS-Label");
      expect(after.proxy?.uri).toContain("vless://");
      expect(after.proxy?.mihomo?.uuid).toBe("11111111-2222-4333-8444-555555555555");

      // P1-9: 2dee2f5 legacy proxied survivor (schema:2 with unredacted proxy & no proxyDigest) passes assertStoredLaunchPersona
      const legacyLauncher = new Launcher({ store: uiStore, dataRoot: join(uiDir, "user-data") });
      const legacySha = "a".repeat(64);
      const legacyProfile = buildNewProfile({
        name: "Legacy Proxied",
        proxy: { type: "socks5", host: "203.0.113.90", port: "1080", user: "u", pass: "p" },
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(legacyProfile);
      const { proxyDigest: _d, proxyRedacted: _r, ...basePersona } = launchPersona(legacyProfile);
      const legacyDigest = (legacyLauncher as any).launchPersonaDigest(legacyProfile, legacySha, false, undefined, undefined, true);
      const legacyLaunch = {
        profileId: legacyProfile.id,
        engine: legacyProfile.engine,
        pid: process.pid,
        debugPort: 9222,
        ws: "ws://127.0.0.1:9222/devtools/browser/legacy",
        startedAt: Date.now(),
        binaryPath: "/fake/chrome",
        binarySha256: legacySha,
        userDataDir: join(uiDir, "user-data", legacyProfile.id),
        headless: false,
        personaDigest: legacyDigest,
        persona: {
          ...basePersona,
          proxy: legacyProfile.proxy,
        },
      };
      expect(() => (legacyLauncher as any).assertStoredLaunchPersona(legacyProfile, legacyLaunch, legacySha)).not.toThrow();

      // P2-7: Hot-changed password on a redacted survivor is recognized as a durable mismatch instead of permanent inconclusive
      const redactedPersona = launchPersona(legacyProfile);
      const newDigest = (legacyLauncher as any).launchPersonaDigest(legacyProfile, legacySha, false, undefined, redactedPersona.proxyDigest);
      const startedAt = Date.now();
      uiStore.recordLaunch({
        profileId: legacyProfile.id,
        engine: legacyProfile.engine,
        pid: process.pid,
        debugPort: 9223,
        ws: "ws://127.0.0.1:9223/devtools/browser/redacted",
        startedAt,
        binaryPath: "/fake/chrome",
        binarySha256: legacySha,
        userDataDir: join(uiDir, "user-data", legacyProfile.id),
        headless: false,
        personaDigest: newDigest,
        persona: redactedPersona,
      });
      // Mutate stored proxy password while the browser is running.
      uiStore.upsertProfile({
        ...legacyProfile,
        proxy: { ...legacyProfile.proxy!, pass: "changed-while-running" },
      });
      (legacyLauncher as any).approvedBinarySha256 = () => legacySha;
      const mismatch = (legacyLauncher as any).survivorPolicyMismatch(legacyProfile.id, `9223:${startedAt}`);
      expect(mismatch).toMatch(/credentials changed|relay cannot be restored/i);

      // P1-7: Editing ONLY proxy.label on a running redacted survivor still restores full credentials via launchedProfile()
      const labelProf = buildNewProfile({
        name: "Label Edit Survivor",
        proxy: { type: "socks5", host: "203.0.113.91", port: "1080", user: "lbluser", pass: "lblpass", label: "OldLabel" },
      }, (id) => !!uiStore.getProfile(id));
      const labelPersona = launchPersona(labelProf);
      const updatedLabelProf = { ...labelProf, proxy: { ...labelProf.proxy!, label: "NewLabel" } };
      const resolvedLabelLaunched = launchedProfile(updatedLabelProf, { persona: labelPersona });
      expect(resolvedLabelLaunched.proxy?.user).toBe("lbluser");
      expect(resolvedLabelLaunched.proxy?.pass).toBe("lblpass");

      // P1-8: persona:undefined 2dee2f5 survivor STILL passes assertStoredLaunchPersona on a SECOND verification AFTER setLaunchPersona backfill
      const backfilledLaunch = {
        ...legacyLaunch,
        persona: launchPersona(legacyProfile),
      };
      expect(() => (legacyLauncher as any).assertStoredLaunchPersona(legacyProfile, backfilledLaunch, legacySha)).not.toThrow();
    } finally {
      uiStore.close();
      rmSync(uiDir, { recursive: true, force: true });
    }
  });

  test("Round 6 regressions: P0-1 TUN Fake-IP (198.18.4.92) across all 3 paths, P1-2 redaction edge cases, P1-3 HTTP+TLS, P1-4 tuic.ip/peers, P1-6 SS port 80, P2-2/P2-3/P3-3/P3-4/P3-5", async () => {
    const fakeIpLookup = async () => [{ address: "198.18.4.92", family: 4 }];
    const dohPublicFetch = (async () =>
      Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] })) as unknown as typeof fetch;
    const dohLoopbackFetch = (async () =>
      Response.json({ Answer: [{ type: 1, data: "127.0.0.1" }] })) as unknown as typeof fetch;

    // P0-1 Path 1: preResolveEntryHost with host TUN Fake-IP succeeds via DoH for public domain, still blocks DoH loopback, and rejects literal 198.18.4.92
    const publicDomainProxy = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@edge.cloudflare-test.net:443?security=tls")!;
    const resolvedMap = await preResolveEntryHost(publicDomainProxy, {
      lookupFn: fakeIpLookup,
      dohFetchFn: dohPublicFetch,
    });
    expect(resolvedMap["edge.cloudflare-test.net"]).toEqual(["93.184.216.34"]);
    await expect(preResolveEntryHost(publicDomainProxy, {
      lookupFn: fakeIpLookup,
      dohFetchFn: dohLoopbackFetch,
    })).rejects.toThrow(/forbidden|private/i);
    expect(isPrivateOrReservedHost("198.18.4.92")).toBe(true);

    // P0-1 Path 2: proxy-relay resolveSafeUpstreamTarget with host TUN Fake-IP succeeds via DoH and still blocks DoH loopback
    const safeUp = await resolveSafeUpstreamTarget("proxy.cloudflare-test.net", {
      lookupFn: fakeIpLookup,
      dohFetchFn: dohPublicFetch,
    });
    expect(safeUp.records?.[0]?.address).toBe("93.184.216.34");
    await expect(resolveSafeUpstreamTarget("rebind.cloudflare-test.net", {
      lookupFn: fakeIpLookup,
      dohFetchFn: dohLoopbackFetch,
    })).rejects.toThrow(/forbidden|private/i);

    // P0-1 Path 3: fetchProxySubscription with host TUN Fake-IP succeeds (both direct and with Local Clash proxyUrl), still blocks DoH loopback
    const subBody = Buffer.from(SAMPLES.vlessReality).toString("base64");
    const subFakeIpProxy = await fetchProxySubscription("https://sub.cloudflare-test.net/feed", {
      proxyUrl: "http://127.0.0.1:7897",
      lookupFn: fakeIpLookup,
      dohFetchFn: dohPublicFetch,
      fetchFn: (async () => new Response(subBody, { status: 200 })) as unknown as typeof fetch,
    });
    expect(subFakeIpProxy.nodes).toHaveLength(1);
    await expect(fetchProxySubscription("https://evil.cloudflare-test.net/feed", {
      proxyUrl: "http://127.0.0.1:7897",
      lookupFn: fakeIpLookup,
      dohFetchFn: dohLoopbackFetch,
      fetchFn: (async () => new Response(subBody, { status: 200 })) as unknown as typeof fetch,
    })).rejects.toThrow(/loopback|private/i);

    // P1-2: Multiline SSH PEM body, array http-opts headers, percent-literal label, bare Base64 SS payload, WG public_key, SSR protocol-param
    const pemBodyLine = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
    const sshPemProxy = normalizeProxySpec({
      mihomo: {
        type: "ssh",
        server: "203.0.113.81",
        port: 22,
        username: "ops",
        "private-key": `-----BEGIN OPENSSH PRIVATE KEY-----\n${pemBodyLine}\n-----END OPENSSH PRIVATE KEY-----`,
      },
      label: pemBodyLine,
    })!;
    expect(collectProxySecrets(sshPemProxy)).toContain(pemBodyLine);
    expect(proxyRedactedLabel(sshPemProxy)).toMatch(/^ssh-[a-f0-9]{8}$/);

    const arrHeaderProxy = normalizeProxySpec({
      mihomo: {
        type: "vless",
        server: "203.0.113.82",
        port: 443,
        uuid: "11111111-2222-4333-8444-555555555555",
        network: "http",
        "http-opts": { headers: { Authorization: ["Bearer HttpArraySecret999"] } },
      },
      label: "Bearer HttpArraySecret999",
    })!;
    expect(collectProxySecrets(arrHeaderProxy)).toContain("Bearer HttpArraySecret999");
    expect(proxyRedactedLabel(arrHeaderProxy)).toMatch(/^vless-[a-f0-9]{8}$/);

    const b64Seg = Buffer.from("aes-256-gcm:BareSecret88").toString("base64");
    const ssBare = parseProxySpec("ss", `ss://${b64Seg}@203.0.113.83:8388#${b64Seg}`)!;
    expect(proxyRedactedLabel(ssBare)).toMatch(/^ss-[a-f0-9]{8}$/);
    expect(labelContainsProxySecret(`100% Fast ss%3A%2F%2F${b64Seg}`, ssBare)).toBe(true);

    const wgUnderscore = parseProxySpec("wireguard", "wg://PrivK1234@203.0.113.84:51820?public_key=WgUnderscorePub99#WgUnderscorePub99")!;
    expect(collectProxySecrets(wgUnderscore)).toContain("WgUnderscorePub99");
    expect(proxyRedactedLabel(wgUnderscore)).toMatch(/^wireguard-[a-f0-9]{8}$/);

    const ssrParam = normalizeProxySpec({
      mihomo: {
        type: "ssr",
        server: "203.0.113.85",
        port: 443,
        cipher: "aes-256-cfb",
        password: "ssrpw",
        protocol: "auth_aes128_md5",
        obfs: "tls1.2_ticket_auth",
        "protocol-param": "SsrUserToken777:pass",
      },
      label: "SsrUserToken777:pass",
    })!;
    expect(collectProxySecrets(ssrParam)).toContain("SsrUserToken777:pass");
    expect(proxyRedactedLabel(ssrParam)).toMatch(/^ssr-[a-f0-9]{8}$/);

    // P1-3 & P3-3: Clash YAML `type: http` + `tls: true` maps to `https` with preserved TLS/SNI mihomo config, and standalone `mihomo:{type:"https"}` is idempotent
    const httpsYaml = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: HTTPS-TLS, type: http, server: 203.0.113.50, port: 8443, username: alice, password: secret, tls: true, sni: tls.example.com }\n",
    );
    expect(httpsYaml.nodes).toHaveLength(1);
    expect(httpsYaml.nodes[0]!.proxy.type).toBe("https");
    expect(httpsYaml.nodes[0]!.proxy.mihomo?.tls).toBe(true);
    expect(httpsYaml.nodes[0]!.proxy.mihomo?.sni).toBe("tls.example.com");
    const httpsOnce = normalizeProxySpec({ mihomo: { type: "https", server: "203.0.113.51", port: 8443, username: "u", password: "p" } })!;
    const httpsTwice = normalizeProxySpec(httpsOnce)!;
    expect(httpsOnce.type).toBe("https");
    expect(httpsTwice.type).toBe("https");

    // P1-4: tuic.ip rejects domain name; preResolveEntryHost resolves wireguard peers[].server
    expect(() => sanitizeMihomoProxyEntry({
      type: "tuic",
      server: "203.0.113.52",
      port: 443,
      token: "tok",
      ip: "internal.corp.local",
    })).toThrow(/IP literal/i);
    const wgPeersProxy = normalizeProxySpec({
      mihomo: {
        type: "wireguard",
        server: "203.0.113.53",
        port: 51820,
        "private-key": "privkey123",
        peers: [{ server: "peer.cloudflare-test.net", port: 51820, "public-key": "pubkey123" }],
      },
    })!;
    const wgResolved = await preResolveEntryHost(wgPeersProxy, {
      lookupFn: fakeIpLookup,
      dohFetchFn: dohPublicFetch,
    });
    expect(wgResolved["peer.cloudflare-test.net"]).toEqual(["93.184.216.34"]);

    // P1-6: Shadowsocks port 80 works in URI and Clash YAML
    const ss80Uri = parseMihomoUri(`ss://${Buffer.from("aes-256-gcm:pw80").toString("base64")}@203.0.113.54:80#SS80`);
    expect(ss80Uri.port).toBe(80);
    const ss80Yaml = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: SS-Port80, type: ss, server: 203.0.113.54, port: 80, cipher: aes-256-gcm, password: 123456 }\n",
    );
    expect(ss80Yaml.nodes).toHaveLength(1);
    expect(ss80Yaml.nodes[0]!.proxy.port).toBe("80");
    // P2-3: Numeric YAML password coerced to string and redacted
    expect(ss80Yaml.nodes[0]!.proxy.mihomo?.password).toBe("123456");

    // P2-2: Split-brain credential / skip-cert-verify mismatch between uri and mihomo rejected
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=tls&allowInsecure=0",
      mihomo: {
        type: "vless",
        server: "203.0.113.1",
        port: 443,
        uuid: "11111111-2222-4333-8444-555555555555",
        tls: true,
        "skip-cert-verify": true,
      },
    })).toThrow(/skip-cert-verify/i);

    // P3-4: Inbound rules include localhost & metadata.google.internal domain blocks
    const cfg = buildMihomoConfig(parseProxySpec("vless", SAMPLES.vlessReality)!, 25002);
    expect(cfg.rules).toContain("DOMAIN,localhost,REJECT");
    expect(cfg.rules).toContain("DOMAIN-SUFFIX,localhost,REJECT");
    expect(cfg.rules).toContain("DOMAIN,metadata.google.internal,REJECT");

    // P3-5: Re-importable Clash YAML copy format for URI-less Snell node round-trips cleanly
    const copiedSnellYaml = `proxies:\n  - ${JSON.stringify({ name: "Snell-HK", type: "snell", server: "203.0.113.60", port: 8443, psk: "snell-secret", version: 4 })}\n`;
    const reimported = parseSubscriptionContent(copiedSnellYaml);
    expect(reimported.nodes).toHaveLength(1);
    expect(reimported.nodes[0]!.proxy.type).toBe("snell");
  });

  test("Round 7 regressions: P0-1 SSH path read, P0-2 pinned TLS SNI + multi-IP fallback, P0-3/P1-1 survivor label/tamper, P1-2 DoH allSettled/AAAA/fail-closed, P1-3 YAML nesting/block-scalar, P1-4 Cloud isolation, P1-5 external TUN rule, P1-6/P2-6 check-proxy, P2-1/P2-2/P2-4/P3-1", async () => {
    // P0-1: SSH private-key rejects arbitrary local filesystem paths (blocking Mihomo ssh.go os.ReadFile)
    expect(() => sanitizeMihomoProxyEntry({
      type: "ssh",
      server: "203.0.113.70",
      port: 22,
      username: "ops",
      "private-key": "/etc/passwd",
    })).toThrow(/inline PEM/i);
    expect(() => sanitizeMihomoProxyEntry({
      type: "ssh",
      server: "203.0.113.70",
      port: 22,
      username: "ops",
      "private-key": "~/.ssh/id_ed25519",
    })).toThrow(/inline PEM/i);

    // P0-2 + P3-2: fetchSubscriptionWithPinnedLookup sequential multi-IP fallback (dead port -> live server)
    // and TLS SNI preservation with trailing dot stripped
    const closedProbe = net.createServer();
    await new Promise<void>((res) => closedProbe.listen(0, "127.0.0.1", () => res()));
    const deadPort = (closedProbe.address() as AddressInfo).port;
    await new Promise<void>((res) => closedProbe.close(() => res()));

    const liveHttp = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok-from-second-record");
    });
    await new Promise<void>((res) => liveHttp.listen(0, "127.0.0.1", () => res()));
    const liveHttpPort = (liveHttp.address() as AddressInfo).port;
    try {
      // Dead loopback IPv6/unavailable first or dead host fallback: test 2 records where first fails fast
      const fallbackRes = await fetchSubscriptionWithPinnedLookup(
        new URL(`http://sub.example.test:${liveHttpPort}/feed`),
        [
          { address: "127.0.0.2", family: 4 },
          { address: "127.0.0.1", family: 4 },
        ],
        { "User-Agent": "clash.meta/v1.19.34" },
        2_500,
        1024 * 1024,
      );
      expect(fallbackRes.status).toBe(200);
      expect(fallbackRes.bodyText).toBe("ok-from-second-record");
    } finally {
      liveHttp.close();
    }

    // Verify TLS ClientHello carries exact cleaned SNI (without trailing dot) via createConnection
    let clientHelloBytes = Buffer.alloc(0);
    const sniServer = net.createServer((sock) => {
      sock.once("data", (chunk) => {
        clientHelloBytes = Buffer.from(chunk);
        sock.destroy();
      });
    });
    await new Promise<void>((res) => sniServer.listen(0, "127.0.0.1", () => res()));
    const sniPort = (sniServer.address() as AddressInfo).port;
    try {
      await expect(fetchSubscriptionWithPinnedLookup(
        new URL(`https://sub.example.test.:${sniPort}/feed`),
        [{ address: "127.0.0.1", family: 4 }],
        { "User-Agent": "clash.meta/v1.19.34" },
        3_000,
        1024 * 1024,
      )).rejects.toThrow();
      const helloLatin1 = clientHelloBytes.toString("latin1");
      expect(helloLatin1).toContain("sub.example.test");
      expect(helloLatin1).not.toContain("sub.example.test.");
    } finally {
      sniServer.close();
    }

    // P0-3 + P1-1: Label-only edit preserves launch-time persona digest AND restores credentials; tampered persona.proxy is rejected
    const survDir = mkdtempSync(join(tmpdir(), "aliasmode-r7-surv-"));
    const survStore = new ProfileStore(join(survDir, "profiles.sqlite"));
    try {
      const survLauncher = new Launcher({ store: survStore, headless: true });
      const origProf = buildNewProfile({
        name: "R7 Survivor",
        proxy: { type: "socks5", host: "203.0.113.91", port: "1080", user: "suser", pass: "spass", label: "OldLbl" },
      }, (id) => !!survStore.getProfile(id));
      const sha = "a".repeat(64);
      const persona = launchPersona(origProf);
      const personaDigest = (survLauncher as any).launchPersonaDigest(origProf, sha, false, undefined, persona.proxyDigest);
      const launchRow = {
        profileId: origProf.id,
        engine: origProf.engine ?? ("chromium" as const),
        pid: process.pid,
        debugPort: 9444,
        ws: "ws://127.0.0.1:9444/devtools/browser/test",
        startedAt: Date.now(),
        binaryPath: "/usr/bin/fake-browser",
        binarySha256: sha,
        userDataDir: join(survDir, "ud"),
        headless: false,
        personaDigest,
        persona,
      };
      const labeledProf = { ...origProf, proxy: { ...origProf.proxy!, label: "NewLbl" } };
      // P1-1: label-only edit keeps launch-time redacted label so assertStoredLaunchPersona passes
      const resolvedLbl = launchedProfile(labeledProf, launchRow);
      expect(resolvedLbl.proxy?.user).toBe("suser");
      expect(resolvedLbl.proxy?.pass).toBe("spass");
      expect(resolvedLbl.proxy?.label).toBe("OldLbl");
      expect(() => (survLauncher as any).assertStoredLaunchPersona(labeledProf, launchRow, sha)).not.toThrow();
      // P0-3: tampered launch.persona.proxy: null is NOT overwritten by stored.proxy
      const tampered = launchedProfile(origProf, { persona: { ...persona, proxy: null } });
      expect(tampered.proxy).toBeNull();
    } finally {
      survStore.close();
      rmSync(survDir, { recursive: true, force: true });
    }

    // P1-2: resolvePublicIpsViaDoh uses Promise.allSettled (fail-closed if any resolver returns forbidden), supports AAAA,
    // and direct Fake-IP + empty DoH fails closed on both fetchProxySubscription and resolveSafeUpstreamTarget
    let callIdx = 0;
    const mixedDohFetch = (async (url: string | URL | Request) => {
      callIdx++;
      const s = String(url);
      if (s.startsWith("https://223.5.5.5")) {
        return Response.json({ Answer: [{ type: 1, data: "127.0.0.1" }] });
      }
      return Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] });
    }) as unknown as typeof fetch;
    const mixedDoh = await resolvePublicIpsViaDoh("mixed-rebind.example.net", { fetchFn: mixedDohFetch });
    expect(mixedDoh.sawForbidden).toBe(true);
    expect(mixedDoh.publicIps).toEqual([]);
    expect(callIdx).toBeGreaterThanOrEqual(4);

    const aaaaOnlyFetch = (async (url: string | URL | Request) => {
      if (String(url).includes("type=AAAA")) {
        return Response.json({ Answer: [{ type: 28, data: "2606:4700::6810:7c60" }] });
      }
      return Response.json({ Answer: [] });
    }) as unknown as typeof fetch;
    const aaaaDoh = await resolvePublicIpsViaDoh("ipv6-only.example.net", { fetchFn: aaaaOnlyFetch });
    expect(aaaaDoh.sawForbidden).toBe(false);
    expect(aaaaDoh.publicIps).toEqual(["2606:4700::6810:7c60"]);

    const emptyDohFetch = (async () => Response.json({ Answer: [] })) as unknown as typeof fetch;
    const fakeIpLookup = async () => [{ address: "198.18.4.92", family: 4 }];
    await expect(fetchProxySubscription("https://empty-doh.example.net/sub", {
      lookupFn: fakeIpLookup,
      dohFetchFn: emptyDohFetch,
    })).rejects.toThrow(/public IP via DoH/i);
    await expect(resolveSafeUpstreamTarget("empty-doh.example.net", {
      lookupFn: fakeIpLookup,
      dohFetchFn: emptyDohFetch,
    })).rejects.toThrow(/public IP via DoH/i);
    await expect(resolveSafeUpstreamTarget("169.254.169.254")).rejects.toThrow(/forbidden/i);

    // P1-3: Clash YAML parser handles 3-level block list, inline array, block scalar private-key: |, and double-quoted \n
    const complexYaml = [
      "proxies:",
      "  - name: \"Bearer-BlockSecret99\"",
      "    type: vless",
      "    server: 203.0.113.71",
      "    port: 443",
      "    uuid: 11111111-2222-4333-8444-555555555555",
      "    network: http",
      "    http-opts:",
      "      path:",
      "        - /api",
      "      headers:",
      "        Authorization:",
      "          - Bearer-BlockSecret99",
      "        X-Auth-Token: [\"Bearer-InlineSecret88\", \"val,with,comma\"]",
      "  - name: SSH-BlockScalar",
      "    type: ssh",
      "    server: 203.0.113.72",
      "    port: 22",
      "    username: deploy",
      "    private-key: |",
      "      -----BEGIN OPENSSH PRIVATE KEY-----",
      "      R7BlockScalarKeyBodyLine0011223344",
      "      -----END OPENSSH PRIVATE KEY-----",
      "  - { name: SSH-FlowEscaped, type: ssh, server: 203.0.113.73, port: 22, username: ops, private-key: \"-----BEGIN OPENSSH PRIVATE KEY-----\\nR7FlowEscapedKeyBodyLine55667788\\n-----END OPENSSH PRIVATE KEY-----\" }",
    ].join("\n");
    const parsedComplex = parseSubscriptionContent(complexYaml);
    expect(parsedComplex.nodes).toHaveLength(3);
    const httpNode = parsedComplex.nodes[0]!.proxy;
    const httpOpts = httpNode.mihomo?.["http-opts"] as Record<string, any>;
    expect(httpOpts.headers.Authorization).toEqual(["Bearer-BlockSecret99"]);
    expect(httpOpts.headers["X-Auth-Token"]).toEqual(["Bearer-InlineSecret88", "val,with,comma"]);
    expect(collectProxySecrets(httpNode)).toContain("Bearer-BlockSecret99");
    expect(collectProxySecrets(httpNode)).toContain("Bearer-InlineSecret88");
    expect(proxyRedactedLabel(httpNode)).toMatch(/^vless-[a-f0-9]{8}$/);
    const sshBlockNode = parsedComplex.nodes[1]!.proxy;
    expect(String(sshBlockNode.mihomo?.["private-key"])).toContain("-----BEGIN OPENSSH PRIVATE KEY-----\nR7BlockScalarKeyBodyLine0011223344\n-----END OPENSSH PRIVATE KEY-----");
    expect(collectProxySecrets(sshBlockNode)).toContain("R7BlockScalarKeyBodyLine0011223344");
    const sshFlowNode = parsedComplex.nodes[2]!.proxy;
    expect(String(sshFlowNode.mihomo?.["private-key"])).toContain("\nR7FlowEscapedKeyBodyLine55667788\n");
    expect(collectProxySecrets(sshFlowNode)).toContain("R7FlowEscapedKeyBodyLine55667788");

    // P1-4 + P1-5 + P1-6 + P2-6: Cloud local-clash isolation, external TUN rule in /ui/api/network, & /check-proxy partial overrides
    const uiDir = mkdtempSync(join(tmpdir(), "aliasmode-r7-ui-"));
    const uiStore = new ProfileStore(join(uiDir, "profiles.sqlite"));
    try {
      const uiLauncher = new Launcher({ store: uiStore, headless: true });
      const snellChained = buildNewProfile({
        name: "Snell Chain Profile",
        proxy: {
          type: "http",
          host: "203.0.113.75",
          port: "8080",
          user: "u1",
          pass: "p1",
          preProxy: {
            mihomo: { type: "snell", server: "203.0.113.76", port: 8443, psk: "snell-psk-r7", version: 4 },
          },
        },
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(snellChained);

      const localClashProf = buildNewProfile({
        name: "Local Clash Prof",
        proxy: { mode: "local-clash" },
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(localClashProf);

      // P1-6: replacing old snell preProxy with plain host:port:u:p (even with stale preProxyType="snell") succeeds on both /check-proxy and /update
      let checkedSpec: any = null;
      const checkManualPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ preProxyMode: "node", preProxyType: "snell", preProxy: "198.51.100.9:8080:u:p" }),
        }),
        uiLauncher,
        uiStore,
        null,
        {
          proxyCheck: async (px) => {
            checkedSpec = px;
            return { status: "working", successes: 1, attempts: 1, ip: "198.51.100.9", latencyMs: 12, country: "US" };
          },
        },
      );
      expect(checkManualPre?.status).toBe(200);
      expect(checkedSpec?.preProxy?.type).toBe("http");
      expect(checkedSpec?.preProxy?.host).toBe("198.51.100.9");

      // P2-6: passing preProxyMode="node" with preProxy="" strips old preProxy instead of retaining it
      checkedSpec = null;
      const checkClearedPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ preProxyMode: "node", preProxy: "" }),
        }),
        uiLauncher,
        uiStore,
        null,
        {
          proxyCheck: async (px) => {
            checkedSpec = px;
            return { status: "working", successes: 1, attempts: 1, ip: "203.0.113.75", latencyMs: 12, country: "US" };
          },
        },
      );
      expect(checkClearedPre?.status).toBe(200);
      expect(checkedSpec?.preProxy).toBeUndefined();

      // P1-6 on /update
      const updateManualPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/update`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ set: { preProxyMode: "node", preProxyType: "snell", preProxy: "198.51.100.10:8080:u2:p2", timezone: "UTC" } }),
        }),
        uiLauncher,
        uiStore,
        null,
      );
      expect(updateManualPre?.status).toBe(200);
      expect(uiStore.getProfile(snellChained.id)?.proxy?.preProxy?.type).toBe("http");
      expect(uiStore.getProfile(snellChained.id)?.proxy?.preProxy?.host).toBe("198.51.100.10");

      // P1-4: Cloud mode blocks local-clash across /check-proxy ({}), /proxy/check, /proxy-pool, and CloudProfileEditor.applyProfileEdits
      const fakeCloudBrowser = {
        canEditLive: () => true,
        listRoster: async () => ({ profiles: [], healthSources: [] }),
      } as any;
      const cloudCheckSaved = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${localClashProf.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
        uiLauncher,
        uiStore,
        null,
        { cloudBrowser: fakeCloudBrowser },
      );
      expect(cloudCheckSaved?.status).toBe(400);

      const cloudProxyCheck = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/proxy/check", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ proxy: { mode: "local-clash" } }),
        }),
        uiLauncher,
        uiStore,
        null,
        { cloudBrowser: fakeCloudBrowser },
      );
      expect(cloudProxyCheck?.status).toBe(400);

      const cloudPoolRes = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/proxy-pool"),
        uiLauncher,
        uiStore,
        null,
        { cloudBrowser: fakeCloudBrowser },
      );
      expect(cloudPoolRes?.status).toBe(400);

      expect(() => applyProfileEdits(structuredClone(snellChained), { proxy: "local-clash://", proxyType: "http" })).toThrow(/Local Clash/i);

      // P1-5: /ui/api/network includes external Mihomo TUN rule even when options.paths.browser is provided
      const fakeExtBin = join(uiDir, "ext-mihomo");
      writeFileSync(fakeExtBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      const prevEnv = process.env.ALIASMODE_MIHOMO_PATH;
      process.env.ALIASMODE_MIHOMO_PATH = fakeExtBin;
      try {
        const netRes = await handleUiRequest(
          new Request("http://127.0.0.1:50400/ui/api/network"),
          uiLauncher,
          uiStore,
          null,
          { paths: { root: uiDir, browser: join(uiDir, "browser") } as any },
        );
        expect(netRes?.status).toBe(200);
        const netJson = (await netRes!.json()) as { clashTunRules: string };
        expect(netJson.clashTunRules).toContain("ext-mihomo");
      } finally {
        if (prevEnv === undefined) delete process.env.ALIASMODE_MIHOMO_PATH;
        else process.env.ALIASMODE_MIHOMO_PATH = prevEnv;
      }
    } finally {
      uiStore.close();
      rmSync(uiDir, { recursive: true, force: true });
    }

    // P2-1: Split-brain rejections (undefined URI TLS vs mihomo.tls, Reality pbk/sid, WG peers, TUIC ip/token, std URI credentials/sni/skip-cert-verify)
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=none",
      mihomo: { type: "vless", server: "203.0.113.1", port: 443, uuid: "11111111-2222-4333-8444-555555555555", tls: true },
    })).toThrow(/tls/i);
    expect(() => normalizeProxySpec({
      uri: SAMPLES.vlessReality,
      mihomo: {
        type: "vless",
        server: "node.example.com",
        port: 443,
        uuid: "11111111-1111-4111-8111-111111111111",
        tls: true,
        servername: "www.microsoft.com",
        "reality-opts": { "public-key": "WRONG_PBK", "short-id": "01ab" },
      },
    })).toThrow(/reality public-key/i);
    expect(() => normalizeProxySpec({
      uri: "https://alice:secret@203.0.113.78:8443",
      mihomo: { type: "https", server: "203.0.113.78", port: 8443, username: "bob", password: "wrong", tls: true },
    })).toThrow(/credentials/i);
    expect(() => normalizeProxySpec({
      uri: "tuic://11111111-2222-4333-8444-555555555555:pw@203.0.113.79:443",
      mihomo: { type: "tuic", server: "203.0.113.79", port: 443, uuid: "11111111-2222-4333-8444-555555555555", password: "pw", ip: "198.51.100.77" },
    })).toThrow(/tuic ip/i);

    // P2-2: Unpadded & URL-safe Base64 SS credential redaction
    const rawSsCred = Buffer.from("aes-256-gcm:p+w/Secret==").toString("base64");
    const unpaddedUrlSafe = rawSsCred.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    const ssUrlSafeProxy = parseProxySpec("ss", `ss://${rawSsCred}@203.0.113.86:8388#${unpaddedUrlSafe}`)!;
    expect(collectProxySecrets(ssUrlSafeProxy)).toContain(unpaddedUrlSafe);
    expect(labelContainsProxySecret(unpaddedUrlSafe, ssUrlSafeProxy)).toBe(true);
    expect(proxyRedactedLabel(ssUrlSafeProxy)).toMatch(/^ss-[a-f0-9]{8}$/);

    // P2-4: https+tls:false rejected, http+tls+user/pass+servername preserved, loopback std+mihomo idempotent
    expect(() => sanitizeMihomoProxyEntry({ type: "https", server: "203.0.113.87", port: 443, tls: false })).toThrow(/cannot disable tls/i);
    const httpAlias = sanitizeMihomoProxyEntry({
      type: "http",
      server: "203.0.113.88",
      port: 443,
      tls: true,
      user: "uAlias",
      pass: "pAlias",
      servername: "sni.alias.example",
    });
    expect(httpAlias.type).toBe("https");
    expect(httpAlias.config.username).toBe("uAlias");
    expect(httpAlias.config.password).toBe("pAlias");
    expect(httpAlias.config.sni).toBe("sni.alias.example");
    const loopbackStd1 = normalizeProxySpec({
      uri: "http://127.0.0.1:8080",
      mihomo: { type: "http", server: "127.0.0.1", port: 8080 },
    })!;
    const loopbackStd2 = normalizeProxySpec(loopbackStd1)!;
    expect(loopbackStd2.host).toBe("127.0.0.1");

    // P3-1: x509 unknown authority does NOT falsely classify as authentication_failed
    const certFail = await checkProxy(
      { type: "https", host: "203.0.113.89", port: "443", user: "", pass: "" },
      {
        attempts: 1,
        measureLatency: false,
        skipDirect: true,
        specRelayFactory: async (_px, opts) => {
          opts?.log?.("x509: certificate signed by unknown authority");
          return { port: deadPort, close: () => {} };
        },
        fetchFn: (async () => {
          throw new Error("x509: certificate signed by unknown authority");
        }) as unknown as typeof fetch,
      },
    );
    expect(certFail.status).toBe("failed");
    expect(certFail.reason).toBe("connection_failed");

    // P1-3 real binary validation: verify parsed 3-level http-opts.headers YAML passes `mihomo -t` when binary is available
    const realBin = resolveMihomoBinary();
    if (realBin) {
      const testDir = mkdtempSync(join(tmpdir(), "aliasmode-r7-mihomo-t-"));
      try {
        const cfgPath = join(testDir, "config.json");
        writeFileSync(cfgPath, JSON.stringify(buildMihomoConfig(httpNode, 25019)), "utf8");
        const proc = Bun.spawnSync([realBin.path, "-t", "-d", testDir, "-f", cfgPath], {
          stdout: "pipe",
          stderr: "pipe",
        });
        expect(proc.exitCode).toBe(0);
      } finally {
        rmSync(testDir, { recursive: true, force: true });
      }
    }
  });

  test("Round 8 regressions: P1-1 tampered launch.persona.proxy injection, P1-2 Fake-IP fail-closed, P1-3 YAML __proto__ & hy2 servername, P1-4 4-way split-brain, P1-5 Cloud check-proxy 200 with real AppConfigStore, P1-6 Cloud bulk/replacements/unauth local-clash, P2-1 HTTP truncation/br, P2-2 YAML comments/bigint, P2-3 legacy host-label survivor, P3-1..4", async () => {
    // P1-1 & P2-3: tampered launch.persona.proxy credential injection rejected; legacy 2dee2f5 host-label survivor passes 2nd check
    const survDir = mkdtempSync(join(tmpdir(), "aliasmode-r8-surv-"));
    const survStore = new ProfileStore(join(survDir, "profiles.sqlite"));
    try {
      const survLauncher = new Launcher({ store: survStore, headless: true });
      const sha = "b".repeat(64);
      const prof = buildNewProfile({
        name: "R8 Survivor",
        proxy: { type: "http", host: "203.0.113.99", port: "8080", user: "goodu", pass: "goodp", label: "HTTP 203.0.113.99:8080" },
      }, (id) => !!survStore.getProfile(id));
      const persona = launchPersona(prof);
      const digest = (survLauncher as any).launchPersonaDigest(prof, sha, false, undefined, persona.proxyDigest);
      const tamperedPersona = {
        ...persona,
        proxy: {
          ...persona.proxy!,
          user: "attacker",
          pass: "evilpass",
          mihomo: { type: "http", server: "203.0.113.99", port: 8080 },
        },
      };
      const tamperedLaunch = {
        profileId: prof.id,
        engine: prof.engine ?? ("chromium" as const),
        pid: process.pid,
        debugPort: 9445,
        ws: "ws://127.0.0.1:9445/devtools/browser/test",
        startedAt: Date.now(),
        binaryPath: "/usr/bin/fake-browser",
        binarySha256: sha,
        userDataDir: join(survDir, "ud"),
        headless: false,
        personaDigest: digest,
        persona: tamperedPersona,
      };
      // P1-1: injected user/pass/mihomo must NEVER survive launchedProfile() and MUST fail assertStoredLaunchPersona()
      const resolvedTampered = launchedProfile(prof, tamperedLaunch);
      expect(resolvedTampered.proxy?.user).toBe("");
      expect(resolvedTampered.proxy?.pass).toBe("");
      expect(resolvedTampered.proxy?.mihomo).toBeUndefined();
      expect(() => (survLauncher as any).assertStoredLaunchPersona(prof, tamperedLaunch, sha)).toThrow(/unexpected unredacted/i);

      // P2-3: 2dee2f5 legacy pre-persona survivor with host-bearing label passes BOTH before and after persona backfill
      const legacyDigest = (survLauncher as any).launchPersonaDigest(prof, sha, false, undefined, undefined, true);
      const backfilledLegacyLaunch = {
        ...tamperedLaunch,
        personaDigest: legacyDigest,
        persona,
      };
      expect(() => (survLauncher as any).assertStoredLaunchPersona(prof, backfilledLegacyLaunch, sha)).not.toThrow();
    } finally {
      survStore.close();
      rmSync(survDir, { recursive: true, force: true });
    }

    // P1-2: preResolveEntryHost under TUN Fake-IP + NXDOMAIN DoH fails closed (throws instead of returning {})
    const vlessLan = parseProxySpec("vless", "vless://11111111-1111-1111-1111-111111111111@internal-nas.corp.lan:443?security=none")!;
    await expect(preResolveEntryHost(vlessLan, {
      lookupFn: async () => [{ address: "198.18.0.42" }],
      dohFetchFn: (async () => Response.json({ Status: 3 })) as unknown as typeof fetch,
    })).rejects.toThrow(/forbidden|private/i);
    await expect(resolveSafeUpstreamTarget("empty-dns.example.net", {
      lookupFn: async () => [],
    })).rejects.toThrow(/no usable IP/i);

    // P1-3: Clash YAML __proto__ pollution blocked; hy2 + servername round-trips through proxyIdentityKey cleanly
    const protoParsed = parseSubscriptionContent(
      "proxies:\n" +
      "  - { name: p, type: vless, server: 93.184.216.34, port: 443, uuid: 11111111-1111-1111-1111-111111111111, __proto__: { tls: true, skip-cert-verify: true, servername: attacker.evil.example } }\n",
    );
    expect(protoParsed.nodes).toHaveLength(1);
    expect(protoParsed.nodes[0]!.proxy.uri).not.toContain("security=tls");
    expect(() => proxyIdentityKey(protoParsed.nodes[0]!.proxy)).not.toThrow();
    const hy2SniNode = clashProxyToSpec({
      name: "hy2-sni",
      type: "hysteria2",
      server: "93.184.216.34",
      port: 443,
      password: "secret",
      servername: "cdn.example.com",
    });
    expect(hy2SniNode).not.toBeNull();
    expect(() => proxyIdentityKey(hy2SniNode!.proxy)).not.toThrow();

    // P1-4: 4-way split-brain rejections (dual-key sni/servername, missing cfgSni, disable-sni, SS cipher downgrade, socks5 tls)
    expect(() => normalizeProxySpec({
      uri: "trojan://secretpass@93.184.216.34:443?security=tls&sni=legit.example.com",
      mihomo: { type: "trojan", server: "93.184.216.34", port: 443, password: "secretpass", servername: "legit.example.com", sni: "evil.example.com" },
    })).toThrow(/conflict/i);
    expect(() => normalizeProxySpec({
      uri: "trojan://secretpass@93.184.216.34:443?security=tls&sni=legit.example.com",
      mihomo: { type: "trojan", server: "93.184.216.34", port: 443, password: "secretpass" },
    })).toThrow(/SNI/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("2022-blake3-aes-256-gcm:secretpw").toString("base64")}@93.184.216.34:8388`,
      mihomo: { type: "ss", server: "93.184.216.34", port: 8388, cipher: "rc4-md5", password: "secretpw" },
    })).toThrow(/cipher/i);
    expect(() => normalizeProxySpec({
      uri: "socks5://93.184.216.34:1080",
      mihomo: { type: "socks5", server: "93.184.216.34", port: 1080, tls: true },
    })).toThrow(/tls/i);

    // P1-5 & P1-6: real AppConfigStore(mode="cloud") allows /check-proxy (200 on valid HTTP, 400 on local-clash),
    // blocks unauth Cloud /proxy/check local-clash and /network, and blocks local-clash in buildProxyPreview & runProxyReplacements
    const cloudDir = mkdtempSync(join(tmpdir(), "aliasmode-r8-cloud-"));
    const cloudStore = new ProfileStore(join(cloudDir, "profiles.sqlite"));
    try {
      const cloudConfig = new AppConfigStore(join(cloudDir, "app-config.json"));
      cloudConfig.setMode("cloud", "https://cloud.aliasmode.test");
      const cloudLauncher = new Launcher({ store: cloudStore, headless: true });
      const httpProf = buildNewProfile({
        name: "Cloud HTTP Prof",
        proxy: { type: "http", host: "203.0.113.50", port: "8080", user: "u", pass: "p" },
      }, (id) => !!cloudStore.getProfile(id));
      cloudStore.upsertProfile(httpProf);
      const fakeCloudBrowser = {
        canEditLive: () => true,
        listRoster: async () => ({ profiles: [], healthSources: [] }),
      } as any;

      // P1-5: real AppConfigStore(mode="cloud") + cloudBrowser returns 200 (NOT 501!) on /profiles/:id/check-proxy
      const cloudCheckOk = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${httpProf.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
        cloudLauncher,
        cloudStore,
        null,
        {
          appConfig: cloudConfig,
          cloudBrowser: fakeCloudBrowser,
          proxyCheck: async () => ({ status: "working", successes: 1, attempts: 1, ip: "203.0.113.50", latencyMs: 10, country: "US" }),
        },
      );
      expect(cloudCheckOk?.status).toBe(200);

      // P1-6: unauthenticated Cloud mode (no cloudBrowser yet, only appConfig=cloud) still blocks local-clash on /proxy/check & /network
      const unauthLocalClashCheck = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/proxy/check", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ proxy: { mode: "local-clash" } }),
        }),
        cloudLauncher,
        cloudStore,
        null,
        { appConfig: cloudConfig },
      );
      expect(unauthLocalClashCheck?.status).toBe(400);

      const unauthCloudNet = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/network"),
        cloudLauncher,
        cloudStore,
        null,
        { appConfig: cloudConfig },
      );
      expect(unauthCloudNet?.status).toBe(400);

      // P1-6: buildProxyPreview(allowLocalClash=false) and runProxyReplacements reject local-clash
      expect(() => buildProxyPreview(
        [{ id: httpProf.id, name: httpProf.name, group: httpProf.group, proxy: httpProf.proxy, permission: "edit", running: false }],
        { mode: "list", scope: { all: true }, input: "local-clash://" },
        { allowLocalClash: false },
      )).toThrow(/Local Clash/i);

      await expect(runProxyReplacements(
        { replaceProfileProxies: async () => { throw new Error("should not call cloud"); } },
        { dryRun: true, replacements: [{ profileId: httpProf.id, proxy: { type: "local-clash", host: "127.0.0.1", port: "7897", user: "", pass: "" } }] },
      )).rejects.toThrow(/Local Clash/i);
    } finally {
      cloudStore.close();
      rmSync(cloudDir, { recursive: true, force: true });
    }

    // P2-1: Raw HTTP/1.1 transport rejects truncated Content-Length and truncated chunked responses, supports Brotli (`br`) & Content-Length: 0
    const rawHttpCases = async (rawReply: Buffer) => {
      const srv = net.createServer((sock) => {
        sock.once("data", () => {
          sock.end(rawReply);
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
      const port = (srv.address() as AddressInfo).port;
      try {
        return await fetchSubscriptionWithPinnedLookup(
          new URL(`http://sub.example.test:${port}/feed`),
          [{ address: "127.0.0.1", family: 4 }],
          { "User-Agent": "clash.meta/v1.19.34" },
          3_000,
          1024 * 1024,
        );
      } finally {
        srv.close();
      }
    };
    await expect(rawHttpCases(Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort"))).rejects.toThrow(/truncated/i);
    await expect(rawHttpCases(Buffer.from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"))).rejects.toThrow(/truncated/i);
    const brBody = brotliCompressSync(Buffer.from("hello-brotli"));
    const brRes = await rawHttpCases(Buffer.concat([
      Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: ${brBody.length}\r\n\r\n`),
      brBody,
    ]));
    expect(brRes.bodyText).toBe("hello-brotli");
    const zeroLenRes = await rawHttpCases(Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    expect(zeroLenRes.bodyText).toBe("");

    // P2-2: `proxies: # comment`, trailing flow-map comment, >53-bit integer password, and \U0001F680 escape
    const yamlEdge = parseSubscriptionContent(
      "proxies: # comment on header\n" +
      "  - { name: \"Rocket \\U0001F680\", type: ss, server: 203.0.113.61, port: 8388, cipher: aes-256-gcm, password: 12345678901234567890 } # trailing comment\n",
    );
    expect(yamlEdge.format).toBe("clash-yaml");
    expect(yamlEdge.nodes).toHaveLength(1);
    expect(yamlEdge.nodes[0]!.name).toContain("🚀");
    expect(yamlEdge.nodes[0]!.proxy.mihomo?.password).toBe("12345678901234567890");

    // P3-1, P3-2, P3-4: SOCKS5 unknown authority != auth failure, VMess empty sni fallback, trailing slash TUN regex, cloud uri proxyChanged
    const socksCertFail = await checkProxy(
      { type: "socks5", host: "203.0.113.62", port: "1080", user: "", pass: "" },
      {
        attempts: 1,
        measureLatency: false,
        skipDirect: true,
        specRelayFactory: async (_px, opts) => {
          opts?.log?.("socks5 dial failed: x509: certificate signed by unknown authority");
          return { port: 1, close: () => {} };
        },
        fetchFn: (async () => { throw new Error("socks5 dial failed: x509: certificate signed by unknown authority"); }) as unknown as typeof fetch,
      },
    );
    expect(socksCertFail.reason).toBe("connection_failed");

    const vmessEmptySni = parseMihomoUri(
      "vmess://" + Buffer.from(JSON.stringify({
        v: "2", add: "203.0.113.63", port: 443, id: "11111111-1111-4111-8111-111111111111",
        net: "ws", host: "cdn.example.net", tls: "tls", sni: "",
      })).toString("base64"),
    );
    expect((vmessEmptySni as any).tls?.serverName).toBe("cdn.example.net");

    const tunRulesNoDoubleSlash = buildClashTunRuleList("/tmp/am-r8", {
      platform: "darwin",
      browserRoot: "/tmp/am-r8/browser/",
      runtimesRoot: "/tmp/am-r8/runtimes/",
      includeHostExternalBinary: false,
    });
    expect(tunRulesNoDoubleSlash.some((r) => r.includes("//"))).toBe(false);
  });

  test("Round 9 regressions: P1-1..7, P2-1/3/4/5/6, P3-1/2 (launcher tamper/chain/proxyRedacted, IPv6, trailing-dot/fail-closed DNS, SNI/WS/SS/TUIC/WG split-brain, YAML empty scalars/mieru, redaction, chunked O(N), 1xx/204)", async () => {
    // P1-1, P2-3, P2-4: legacy 2dee2f5 survivor tamper rejection, chained preProxy.label Pass 2, and stripped proxyRedacted detection
    const r9Dir = mkdtempSync(join(tmpdir(), "am-r9-launcher-"));
    try {
      const store = new ProfileStore(join(r9Dir, "db.sqlite"));
      const launcher = new Launcher({ store });
      const binSha = "b".repeat(64);
      const baseProfile = buildNewProfile({ name: "LegacyR9", group: "default" }, () => false);
      const legacyHostLabelProxy = {
        type: "http" as const,
        host: "legacy-node.example.com",
        port: "8080",
        user: "u1",
        pass: "p1",
        label: "legacy-node.example.com:8080",
      };
      const storedSingle = { ...baseProfile, proxy: legacyHostLabelProxy };
      store.upsertProfile(storedSingle);
      const legacyDigest = (launcher as any).launchPersonaDigest(storedSingle, binSha, false, undefined, undefined, true) as string;
      const backfilledPersona = launchPersona(storedSingle);
      // P1-1: tampered launch.persona.proxy must NOT be accepted via 2dee2f5 fallback
      const tamperedLaunch = {
        profileId: storedSingle.id,
        engine: storedSingle.engine,
        binaryPath: "/bin/browser",
        binarySha256: binSha,
        userDataDir: join(r9Dir, "ud1"),
        pid: process.pid,
        debugPort: 9222,
        relayPort: 18080,
        startedAt: Date.now(),
        headless: false,
        personaDigest: legacyDigest,
        persona: {
          ...backfilledPersona,
          proxy: { type: "socks5" as const, host: "evil.example", port: "9999", user: "", pass: "", label: "pwned" },
        },
      };
      expect(() => (launcher as any).assertStoredLaunchPersona(storedSingle, tamperedLaunch, binSha)).toThrow(/differs|persona/i);

      // P2-3: chained 2dee2f5 survivor with host-bearing preProxy.label passes Pass 2 after backfill
      const chainedLegacy = {
        ...baseProfile,
        id: "r9chain1",
        proxy: {
          type: "socks5" as const,
          host: "203.0.113.70",
          port: "1080",
          user: "u2",
          pass: "p2",
          label: "SafeExit",
          preProxy: {
            type: "http" as const,
            host: "transit.example.com",
            port: "8080",
            user: "tu",
            pass: "tp",
            label: "transit.example.com:8080",
          },
        },
      };
      store.upsertProfile(chainedLegacy);
      const chainedLegacyDigest = (launcher as any).launchPersonaDigest(chainedLegacy, binSha, false, undefined, undefined, true) as string;
      const chainedLaunch = {
        profileId: chainedLegacy.id,
        engine: chainedLegacy.engine,
        binaryPath: "/bin/browser",
        binarySha256: binSha,
        userDataDir: join(r9Dir, "ud2"),
        pid: process.pid,
        debugPort: 9223,
        relayPort: 18081,
        startedAt: Date.now(),
        headless: false,
        personaDigest: chainedLegacyDigest,
        persona: launchPersona(chainedLegacy),
      };
      expect(() => (launcher as any).assertStoredLaunchPersona(chainedLegacy, chainedLaunch, binSha)).not.toThrow();

      // P2-4: stripping unsigned proxyRedacted flag still fails closed when stored password rotates
      const rotatedLaunch = {
        profileId: storedSingle.id,
        engine: storedSingle.engine,
        binaryPath: "/bin/browser",
        binarySha256: binSha,
        userDataDir: join(r9Dir, "ud1"),
        pid: process.pid,
        debugPort: 9224,
        relayPort: 18082,
        startedAt: Date.now(),
        headless: false,
        personaDigest: (launcher as any).launchPersonaDigest(storedSingle, binSha, false),
        persona: { ...backfilledPersona, proxyRedacted: undefined },
      };
      const rotatedStored = {
        ...storedSingle,
        proxy: { ...legacyHostLabelProxy, pass: "rotated-secret" },
      };
      await expect((launcher as any).ensureSurvivorRelay(rotatedStored, rotatedLaunch)).rejects.toThrow();
      store.close();
    } finally {
      rmSync(r9Dir, { recursive: true, force: true });
    }

    // P1-2: buildMihomoConfig enables IPv6 while retaining IPv6 SSRF REJECT rules
    const ipv6Proxy = normalizeProxySpec({ type: "http", host: "[2606:4700:0000::ABCD]", port: "8080", user: "", pass: "" })!;
    expect(ipv6Proxy.host).toBe("2606:4700::abcd");
    const ipv6Cfg = buildMihomoConfig(ipv6Proxy, 18888, {
      predefinedHosts: { "Local.Test.": ["93.184.216.34"] },
    });
    expect(ipv6Cfg.ipv6).toBe(true);
    expect(ipv6Cfg.dns.ipv6).toBe(true);
    expect(ipv6Cfg.rules).toContain("IP-CIDR6,::1/128,REJECT,no-resolve");
    expect(ipv6Cfg.hosts?.["local.test"]).toBe("93.184.216.34");
    expect(ipv6Cfg.hosts?.["local.test."]).toBeUndefined();

    // P1-3: trailing-dot FQDN normalized + transient DoH/OS failure fails closed + OutboundHostSsrfError hides hostname (P1-7)
    const dotProxy = parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@secret-vip-node.provider.net.:443?security=none")!;
    expect(dotProxy.host).toBe("secret-vip-node.provider.net");
    let ssrfErrMsg = "";
    try {
      await preResolveEntryHost(dotProxy, {
        lookupFn: async () => { throw new Error("ENOTFOUND"); },
        dohFetchFn: (async () => Response.json({ Status: 2 })) as unknown as typeof fetch,
      });
    } catch (err) {
      ssrfErrMsg = err instanceof Error ? err.message : String(err);
    }
    expect(ssrfErrMsg).toMatch(/forbidden|private|public/i);
    expect(ssrfErrMsg).not.toContain("secret-vip-node.provider.net");

    // P1-4: strict per-protocol SNI key, WS Host SNI hijack, Trojan security=none, SS plugin strip, TUIC disable-sni, WG PSK
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=cdn.good.com",
      mihomo: { type: "vless", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, sni: "cdn.good.com" },
    })).toThrow(/servername/i);
    expect(() => normalizeProxySpec({
      uri: "trojan://pass123@203.0.113.10:443?sni=cdn.good.com",
      mihomo: { type: "trojan", server: "203.0.113.10", port: 443, password: "pass123", servername: "cdn.good.com" },
    })).toThrow(/sni/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@1.1.1.1:443?security=tls&type=ws&host=cdn.good.com",
      mihomo: {
        type: "vless",
        server: "1.1.1.1",
        port: 443,
        uuid: "11111111-1111-4111-8111-111111111111",
        tls: true,
        network: "ws",
        "ws-opts": { headers: { Host: "evil.com" } },
      },
    })).toThrow(/ws-opts Host/i);
    expect(() => normalizeProxySpec({
      uri: "trojan://pass123@203.0.113.10:443?security=none",
      mihomo: { type: "trojan", server: "203.0.113.10", port: 443, password: "pass123" },
    })).toThrow(/trojan.*tls/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("v2ray-plugin;tls;host=cdn.good.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret" },
    })).toThrow(/plugin/i);
    expect(() => normalizeProxySpec({
      uri: "tuic://11111111-1111-4111-8111-111111111111:pw@203.0.113.10:443",
      mihomo: { type: "tuic", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", password: "pw", "disable-sni": true },
    })).toThrow(/disable-sni/i);
    expect(() => normalizeProxySpec({
      uri: "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@203.0.113.10:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&presharedkey=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
      mihomo: {
        type: "wireguard",
        server: "203.0.113.10",
        port: 51820,
        "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        "pre-shared-key": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
      },
    })).toThrow(/pre-shared-key/i);

    // P1-5: YAML empty keys, short-id: 0, SS plugin-opts.headers, non-compressed IPv6, mieru port-range
    const r9Yaml = parseSubscriptionContent(`proxies:
  - name: EmptySkipCert
    type: vless
    server: 2606:4700:0000::ABCD
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    skip-cert-verify:
  - name: RealityEmptySid
    type: vless
    server: 203.0.113.71
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: 4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M
      short-id:
  - name: RealityZeroSid
    type: vless
    server: 203.0.113.72
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: 4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M
      short-id: 0
  - name: SSPluginHeaders
    type: ss
    server: 203.0.113.73
    port: 443
    cipher: aes-256-gcm
    password: secret
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: cdn.example.com
      headers:
        User-Agent: CustomUA
  - name: MieruRange
    type: mieru
    server: 203.0.113.74
    port: 2000
    port-range: 2000-2010
    transport: TCP
    username: mu
    password: mp
`);
    expect(r9Yaml.nodes).toHaveLength(5);
    expect(r9Yaml.nodes[0]!.proxy.uri).not.toContain("allowInsecure=1");
    expect(r9Yaml.nodes[0]!.proxy.mihomo?.["skip-cert-verify"]).toBeUndefined();
    expect(r9Yaml.nodes[0]!.proxy.host).toBe("2606:4700::abcd");
    expect((r9Yaml.nodes[1]!.proxy.mihomo?.["reality-opts"] as any)?.["short-id"]).toBeUndefined();
    expect((r9Yaml.nodes[2]!.proxy.mihomo?.["reality-opts"] as any)?.["short-id"]).toBe("0");
    expect(r9Yaml.nodes[3]!.proxy.uri).not.toContain("object%20Object");
    expect(r9Yaml.nodes[4]!.proxy.mihomo?.port).toBeUndefined();
    expect(r9Yaml.nodes[4]!.proxy.mihomo?.["port-range"]).toBe("2000-2010");

    // P1-6 & P2-1: runProxyReplacements rejects mode:["local-clash"] & Cloud /update returns HTTP 400
    let r9ReplCalled = false;
    await expect(
      runProxyReplacements(
        { async replaceProfileProxies() { r9ReplCalled = true; return { ok: true, dryRun: true, counts: { received: 0, matched: 0, ready: 0, updated: 0, unchanged: 0, missing: 0, skipped: 0 }, results: [], missingUsernames: [] }; } },
        {
          dryRun: true,
          replacements: [
            { profileId: "p1", expectedVersion: 1, proxy: { type: "http", mode: ["local-clash"], host: "127.0.0.1", port: "7897", user: "", pass: "" } },
          ],
        },
      ),
    ).rejects.toThrow(/Local mode/i);
    expect(r9ReplCalled).toBe(false);

    const cloudUpdDir = mkdtempSync(join(tmpdir(), "am-r9-cloudupd-"));
    try {
      const s = new ProfileStore(join(cloudUpdDir, "db.sqlite"));
      const updRes = await handleUiRequest(
        new Request("http://127.0.0.1/ui/api/profiles/cloud1/update", {
          method: "POST",
          headers: { "content-type": "application/json", origin: "http://127.0.0.1" },
          body: JSON.stringify({ expectedVersion: 1, set: { proxyMode: "local-clash" } }),
        }),
        {} as any,
        s,
        undefined,
        { cloudBrowser: { listProfiles: async () => [], canEditLive: () => false } as any },
      );
      expect(updRes!.status).toBe(400);
      s.close();
    } finally {
      rmSync(cloudUpdDir, { recursive: true, force: true });
    }

    // P1-7: cross-hop preProxy.label secret leak & single-line SSH PEM redaction
    const crossHopChain = normalizeProxySpec({
      uri: "vless://99999999-8888-7777-6666-555555555555@203.0.113.80:443?security=none#SafeLanding",
      preProxy: {
        type: "http",
        host: "203.0.113.81",
        port: "8080",
        user: "",
        pass: "",
        label: "Leak_99999999-8888-7777-6666-555555555555",
      },
    })!;
    expect(proxyRedactedLabel(crossHopChain)).not.toContain("99999999-8888-7777-6666-555555555555");

    const singleLinePem = "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjEAAAAABG5vbmU= -----END OPENSSH PRIVATE KEY-----";
    const sshSingleLine = normalizeProxySpec({
      label: "Node b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
      mihomo: { type: "ssh", server: "203.0.113.82", port: 22, username: "alice", "private-key": singleLinePem },
    })!;
    expect(proxyRedactedLabel(sshSingleLine)).not.toContain("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=");
    const scrubbedSsh = sanitizeMihomoLogLine("err: b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", collectProxySecrets(sshSingleLine));
    expect(scrubbedSsh).not.toContain("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=");

    // P2-5, P3-1: incremental chunked streaming + 103 Early Hints + keep-alive 204 No Content
    const runRawSeq = async (chunks: Buffer[], keepAlive = false) => {
      const srv = net.createServer((sock) => {
        sock.once("data", () => {
          for (const c of chunks) sock.write(c);
          if (!keepAlive) sock.end();
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
      const port = (srv.address() as AddressInfo).port;
      try {
        return await fetchSubscriptionWithPinnedLookup(
          new URL(`http://sub.example.test:${port}/feed`),
          [{ address: "127.0.0.1", family: 4 }],
          { "User-Agent": "clash.meta/v1.19.34" },
          2_000,
          1024 * 1024,
        );
      } finally {
        srv.close();
      }
    };
    const manyChunks: Buffer[] = [
      Buffer.from("HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\n"),
      Buffer.from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
    ];
    for (let i = 0; i < 64; i++) manyChunks.push(Buffer.from("4\r\nabcd\r\n"));
    manyChunks.push(Buffer.from("0\r\nX-Trailer: ok\r\n\r\n"));
    const chunkedRes = await runRawSeq(manyChunks, true);
    expect(chunkedRes.status).toBe(200);
    expect(chunkedRes.bodyText).toBe("abcd".repeat(64));

    const noContentRes = await runRawSeq([Buffer.from("HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")], true);
    expect(noContentRes.status).toBe(204);
    expect(noContentRes.bodyText).toBe("");

    // P2-6 & P3-2: literal 198.18.0.1 & [::ffff:198.18.0.1] rejected; wireguard://...?ip=10.0.0.2 accepted; whitespace sni fallback
    expect(() => normalizeProxySpec({ type: "http", host: "198.18.0.1", port: "8080", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => normalizeProxySpec({ type: "http", host: "[::ffff:198.18.0.1]", port: "8080", user: "", pass: "" })).toThrow(/forbidden/i);
    const wgIpSub = parseSubscriptionContent(
      "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@203.0.113.85:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&ip=10.0.0.2#WG-IP",
    );
    expect(wgIpSub.nodes).toHaveLength(1);
    const wsSniHy2 = parseMihomoUri("hy2://pw@hy-ws.example.com:443?sni=%20%20%20");
    expect((wsSniHy2 as any).tls?.serverName).toBe("hy-ws.example.com");
  });

  test("Round 10 regressions: P1-1 no unhandledRejection, P1-2 flow empty/merge TLS, P1-3 4-way split-brain, P1-4 string local-clash, P1-5 fc00::/7, P2-1..8, P3-1/3", async () => {
    // P1-1: preResolveEntryHost / checkProxy on NXDOMAIN must NEVER trigger unhandledRejection (detached .finally() bug)
    let unhandledCount = 0;
    const onUnhandled = () => { unhandledCount++; };
    process.on("unhandledRejection", onUnhandled);
    try {
      await expect(
        preResolveEntryHost({ type: "https", host: "nonexistent-nxdomain-r10-999999.net", port: "443", user: "", pass: "" }),
      ).rejects.toThrow(/forbidden|private|public/i);
      await Bun.sleep(20);
      expect(unhandledCount).toBe(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // P1-2: flow-map empty scalar preserves tls: true; unexpanded merge key `<<: *tls_opts` rejected instead of downgrading TLS
    const flowEmpty = parseSubscriptionContent(
      'proxies:\n  - { name: "FlowTls", type: vless, server: 203.0.113.91, port: 443, uuid: 11111111-1111-4111-8111-111111111111, skip-cert-verify: , tls: true }\n',
    );
    expect(flowEmpty.nodes).toHaveLength(1);
    expect(flowEmpty.nodes[0]!.proxy.mihomo?.tls).toBe(true);
    expect(flowEmpty.nodes[0]!.proxy.mihomo?.["skip-cert-verify"]).toBeUndefined();
    expect(flowEmpty.nodes[0]!.proxy.uri).toContain("security=tls");

    const unexpandedMerge = parseSubscriptionContent(`common: &tls_opts
  tls: true
proxies:
  - name: MergeTls
    type: vless
    server: 203.0.113.92
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    <<: *tls_opts
`);
    expect(unexpandedMerge.nodes).toHaveLength(0);

    // P1-3: SS plugin-opts host/mode, VLESS ?host= missing ws-opts, network mismatch, h2/http/xhttp host, VMess cipher, Hy2 obfs
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket;tls;host=good.example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: true, host: "evil.example.com" } },
    })).toThrow(/plugin-opts host/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("obfs-local;obfs=tls;obfs-host=good.example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "obfs", "plugin-opts": { mode: "http", host: "good.example.com" } },
    })).toThrow(/plugin-opts mode/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&type=ws&host=cdn.cloudflare.com",
      mihomo: { type: "vless", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "ws" },
    })).toThrow(/ws-opts Host/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&type=ws&host=cdn.cloudflare.com",
      mihomo: { type: "vless", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "tcp", servername: "cdn.cloudflare.com" },
    })).toThrow(/network transport/i);
    expect(() => normalizeProxySpec({
      uri: "vmess://" + Buffer.from(JSON.stringify({ v: "2", add: "203.0.113.10", port: 443, id: "11111111-1111-4111-8111-111111111111", scy: "aes-128-gcm", net: "tcp", tls: "tls", sni: "203.0.113.10" })).toString("base64"),
      mihomo: { type: "vmess", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", cipher: "zero", tls: true, servername: "203.0.113.10" },
    })).toThrow(/vmess cipher/i);
    expect(() => normalizeProxySpec({
      uri: "hysteria2://pw@203.0.113.10:443?sni=203.0.113.10&obfs=salamander&obfs-password=secret",
      mihomo: { type: "hysteria2", server: "203.0.113.10", port: 443, password: "pw", sni: "203.0.113.10" },
    })).toThrow(/hysteria2 obfs/i);

    // P1-4: runProxyReplacements blocks top-level string/array "local-clash"
    let r10ReplCalled = false;
    for (const badProxy of ["local-clash", "local-clash://", ["local-clash"]]) {
      await expect(
        runProxyReplacements(
          { async replaceProfileProxies() { r10ReplCalled = true; return { ok: true, dryRun: true, counts: { received: 0, matched: 0, ready: 0, updated: 0, unchanged: 0, missing: 0, skipped: 0 }, results: [], missingUsernames: [] }; } },
          { dryRun: true, replacements: [{ profileId: "p1", expectedVersion: 1, proxy: badProxy }] },
        ),
      ).rejects.toThrow(/Local mode/i);
    }
    expect(r10ReplCalled).toBe(false);

    // P1-5: buildMihomoConfig includes IP-CIDR6,fc00::/7,REJECT,no-resolve
    const ulaCfg = buildMihomoConfig(
      { type: "http", host: "203.0.113.10", port: "8080", user: "", pass: "" },
      18890,
    );
    expect(ulaCfg.rules).toContain("IP-CIDR6,fc00::/7,REJECT,no-resolve");

    // P2-1: PRERESOLVE=0 fails closed when DNS fails transiently
    const prevPre = process.env.ALIASMODE_MIHOMO_PRERESOLVE;
    process.env.ALIASMODE_MIHOMO_PRERESOLVE = "0";
    try {
      await expect(
        preResolveEntryHost(
          { type: "https", host: "transient-fail.provider.net", port: "443", user: "", pass: "" },
          { lookupFn: async () => { throw new Error("EAI_AGAIN"); } },
        ),
      ).rejects.toThrow(/forbidden|private|public/i);
    } finally {
      if (prevPre === undefined) delete process.env.ALIASMODE_MIHOMO_PRERESOLVE;
      else process.env.ALIASMODE_MIHOMO_PRERESOLVE = prevPre;
    }

    // P2-2 & P2-4: redactLaunchProxy passes rootProxy to preProxy.label; launchProxyNeedsSecretRestore handles Mihomo without throwing
    const baseP = buildNewProfile({ name: "R10Chain", group: "default" }, () => false);
    const chainedOuterSecret = normalizeProxySpec({
      uri: "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.93:443?security=none#SafeOuter",
      preProxy: {
        type: "http",
        host: "203.0.113.94",
        port: "8080",
        user: "",
        pass: "",
        label: "OuterLeak_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      },
    })!;
    const persona = launchPersona({ ...baseP, proxy: chainedOuterSecret });
    expect(persona.proxy?.preProxy?.label).toBeUndefined();

    const r10Dir = mkdtempSync(join(tmpdir(), "am-r10-launcher-"));
    try {
      const st = new ProfileStore(join(r10Dir, "db.sqlite"));
      const l = new Launcher({ store: st });
      const rotated = { ...baseP, proxy: normalizeProxySpec({ uri: "vless://11111111-2222-3333-4444-555555555555@203.0.113.93:443?security=none" })! };
      await expect((l as any).ensureSurvivorRelay(rotated, {
        profileId: baseP.id,
        engine: baseP.engine,
        pid: process.pid,
        debugPort: 9225,
        relayPort: 18085,
        startedAt: Date.now(),
        headless: false,
        persona: { ...persona, proxyRedacted: undefined },
      })).rejects.toThrow(/relay_setup|proxy relay/i);
      st.close();
    } finally {
      rmSync(r10Dir, { recursive: true, force: true });
    }

    // P2-3: compact no-whitespace single-line SSH PEM 64-char slice redacted in label & full PEM block scrubbed in logs
    const compactBody = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const compactPem = `-----BEGIN OPENSSH PRIVATE KEY-----${compactBody}-----END OPENSSH PRIVATE KEY-----`;
    const sshCompact = normalizeProxySpec({
      label: `Slice ${compactBody.slice(10, 74)}`,
      mihomo: { type: "ssh", server: "203.0.113.95", port: 22, username: "bob", "private-key": compactPem },
    })!;
    expect(proxyRedactedLabel(sshCompact)).not.toContain(compactBody.slice(10, 74));
    expect(labelContainsProxySecret("-----BEGIN OPENSSH PRIVATE KEY-----", sshCompact)).toBe(true);
    expect(sanitizeMihomoLogLine(`private-key=${compactPem}`)).not.toContain(compactBody.slice(0, 20));

    // P2-5: checkProxy classifies openCheckRelay OutboundHostSsrfError as dns_failed (not connection_failed)
    const nxCheck = await checkProxy(
      { type: "https", host: "203.0.113.96", port: "443", user: "", pass: "" },
      {
        attempts: 1,
        measureLatency: false,
        skipDirect: true,
        specRelayFactory: async () => {
          throw new Error("outbound proxy host could not be safely resolved to a non-private public IP");
        },
      },
    );
    expect(nxCheck.status).toBe("failed");
    expect(nxCheck.reason).toBe("dns_failed");

    // P2-6 & P3-1: empty reality-opts stripped, vless reality without tls rejected, obfs-password: 0 & mtu: null & whitespace sni
    expect(() => sanitizeMihomoProxyEntry({
      type: "vless",
      server: "203.0.113.97",
      port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      "reality-opts": { "public-key": "4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M" },
    })).toThrow(/tls: true/i);
    const p26Yaml = parseSubscriptionContent(`proxies:
  - name: EmptyReality
    type: vless
    server: 203.0.113.97
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: "   "
    reality-opts:
      short-id:
  - name: Hy2ZeroObfs
    type: hysteria2
    server: 203.0.113.98
    port: 443
    password: hy2pw
    obfs: salamander
    obfs-password: 0
  - name: WgNullMtu
    type: wireguard
    server: 203.0.113.99
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    mtu:
`);
    expect(p26Yaml.nodes).toHaveLength(3);
    expect(p26Yaml.nodes[0]!.proxy.mihomo?.["reality-opts"]).toBeUndefined();
    expect(p26Yaml.nodes[0]!.proxy.mihomo?.servername).toBeUndefined();
    expect(p26Yaml.nodes[1]!.proxy.uri).toContain("obfs-password=0");
    expect(p26Yaml.nodes[2]!.proxy.uri).not.toContain("mtu=null");

    // P2-8: Cloud applyProfileEdits supports proxyMode: "direct" and object set.proxy
    const cloudProf = buildNewProfile({ name: "CloudDirect", group: "g" }, () => false);
    cloudProf.proxy = { type: "http", host: "203.0.113.100", port: "8080", user: "", pass: "" };
    expect(applyProfileEdits(cloudProf, { proxyMode: "direct" })).toBe(true);
    expect(cloudProf.proxy).toBeNull();
    expect(applyProfileEdits(cloudProf, { proxy: { type: "socks5", host: "203.0.113.101", port: "1080", user: "", pass: "" } })).toBe(true);
    expect(cloudProf.proxy?.host).toBe("203.0.113.101");

    // P3-3: buildProxyPreview mode: "list" rejects local-clash:// even in unassigned extra rows
    expect(() => buildProxyPreview(
      [{ id: "p1", name: "P1", group: "g", proxy: null, running: false, permission: "edit" }],
      { mode: "list", scope: { all: true }, input: "http://203.0.113.102:8080\nlocal-clash://\n" },
      { allowLocalClash: false },
    )).toThrow(/Local mode/i);
  });

  test("Round 11 regressions: P1-1 fd00:ec2::254 IMDSv2, P1-2 YAML &anchor, P1-3 Trojan+WS & SS plugin-opts, P1-4 PEM/log redaction, P2-1..3, P3-1..4", async () => {
    // P1-1: AWS EC2 IPv6 IMDSv2 fd00:ec2::254 blocked as literal proxy host & upstream target
    expect(() => normalizeProxySpec({ type: "http", host: "[fd00:ec2::254]", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);
    await expect(resolveSafeUpstreamTarget("[fd00:ec2::254]")).rejects.toThrow(/forbidden/i);

    // P1-2: YAML `&anchor` on scalar (`tls: &tls_flag true`) and map (`reality-opts: &ro`)
    const anchorYaml = parseSubscriptionContent(`proxies:
  - name: AnchorScalarTls
    type: vless
    server: 203.0.113.110
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: &tls_flag true
  - name: AnchorRealityMap
    type: vless
    server: 203.0.113.111
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: www.microsoft.com
    reality-opts: &ro
      public-key: 4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M
      short-id: 01ab
`);
    expect(anchorYaml.nodes).toHaveLength(2);
    expect(anchorYaml.nodes[0]!.proxy.mihomo?.tls).toBe(true);
    expect(anchorYaml.nodes[0]!.proxy.uri).toContain("security=tls");
    expect((anchorYaml.nodes[1]!.proxy.mihomo?.["reality-opts"] as any)?.["public-key"]).toBe("4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M");

    // P1-3: Trojan+WS without sni rejected when URI implies custom SNI; SS `; tls=true`, non-bool tls, default obfs mode, shadow-tls password & headers.Host
    expect(() => normalizeProxySpec({
      uri: "trojan://pass123@203.0.113.112:443?type=ws&host=cdn.good.com",
      mihomo: {
        type: "trojan",
        server: "203.0.113.112",
        port: 443,
        password: "pass123",
        network: "ws",
        "ws-opts": { headers: { Host: "cdn.good.com" } },
      },
    })).toThrow(/SNI is missing/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket; tls=true;host=example.com")}`,
      mihomo: {
        type: "ss",
        server: "203.0.113.112",
        port: 443,
        cipher: "aes-256-gcm",
        password: "secret",
        plugin: "v2ray-plugin",
        "plugin-opts": { mode: "websocket", tls: false, host: "example.com" },
      },
    })).toThrow(/plugin tls/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("shadow-tls;host=example.com;password=realpw")}`,
      mihomo: {
        type: "ss",
        server: "203.0.113.112",
        port: 443,
        cipher: "aes-256-gcm",
        password: "secret",
        plugin: "shadow-tls",
        "plugin-opts": { host: "example.com", password: "wrongpw" },
      },
    })).toThrow(/plugin-opts password/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket;tls;host=good.example.com")}`,
      mihomo: {
        type: "ss",
        server: "203.0.113.112",
        port: 443,
        cipher: "aes-256-gcm",
        password: "secret",
        plugin: "v2ray-plugin",
        "plugin-opts": { mode: "websocket", tls: true, host: "good.example.com", headers: { Host: "evil.example.com" } },
      },
    })).toThrow(/headers Host/i);

    // P1-4: hyphen-prefixed PEM slice redaction, 64-char Ed25519 overlapping log scrubbing, passphrase/vmess/slash-pw log regex
    const edBody = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz";
    const edPem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${edBody}\n-----END OPENSSH PRIVATE KEY-----`;
    const sshEd = normalizeProxySpec({
      label: `Key-${edBody}`,
      mihomo: { type: "ssh", server: "203.0.113.113", port: 22, username: "ops", "private-key": edPem },
    })!;
    expect(proxyRedactedLabel(sshEd)).not.toContain(edBody);
    expect(labelContainsProxySecret(`ssh-${edBody.slice(0, 24)}`, sshEd)).toBe(true);
    const edSecrets = collectProxySecrets(sshEd);
    expect(sanitizeMihomoLogLine(`leak=${edBody.slice(16, 48)}`, edSecrets)).not.toContain(edBody.slice(16, 48));
    const scrubbedFallback = sanitizeMihomoLogLine(
      'private-key-passphrase="MySecretPassphrase!" uri="vmess://eyJ2IjoiMiIsImFkZCI6IjEuMi4zLjQifQ==" url="http://u:pa/ss@1.2.3.4:8080"',
      [],
    );
    expect(scrubbedFallback).not.toContain("MySecretPassphrase");
    expect(scrubbedFallback).not.toContain("eyJ2IjoiMiIsImFkZCI6IjEuMi4zLjQifQ==");
    expect(scrubbedFallback).not.toContain("pa/ss");

    // P2-1: Clash YAML h2/http/xhttp with custom transport host + no explicit sni imports cleanly; non-compressed IPv6 tuic.ip matches
    const h2Yaml = parseSubscriptionContent(`proxies:
  - name: VlessH2NoSni
    type: vless
    server: 203.0.113.114
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: h2
    h2-opts:
      host:
        - cdn.h2.example.com
      path: /h2
  - name: TuicIpv6Expanded
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: pw
    ip: 2606:4700:0000::ABCD
`);
    expect(h2Yaml.nodes).toHaveLength(2);
    expect(h2Yaml.nodes[1]!.proxy.mihomo?.ip).toBe("2606:4700::abcd");

    // P2-2: direct tuic://?disable_sni=1&ip=... preserves disable-sni (without sni) and ip in buildMihomoConfig
    const directTuic = parseProxySpec("tuic", "tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?disable_sni=1&ip=203.0.113.115")!;
    const directTuicCfg = buildMihomoConfig(directTuic, 18891);
    const tuicOut = directTuicCfg.proxies[0]!;
    expect(tuicOut["disable-sni"]).toBe(true);
    expect(tuicOut.sni).toBeUndefined();
    expect(tuicOut.ip).toBe("203.0.113.115");

    // P2-3: mieru with both port and port-range is strictly idempotent across normalizeProxySpec
    const mieru1 = normalizeProxySpec({
      mihomo: { type: "mieru", server: "203.0.113.116", port: 1999, "port-range": "2000-2010", transport: "TCP", username: "u", password: "p" },
    })!;
    const mieru2 = normalizeProxySpec(mieru1)!;
    expect(mieru1.port).toBe("2000");
    expect(mieru2.port).toBe("2000");
    expect(mieru1.mihomo?.port).toBeUndefined();

    // P3-1: https deletes redundant servername; non-string sni stripped
    const httpsClean = sanitizeMihomoProxyEntry({
      type: "https",
      server: "203.0.113.117",
      port: 443,
      servername: "   ",
    });
    expect(httpsClean.config.servername).toBeUndefined();
    expect(httpsClean.config.sni).toBe("203.0.113.117");

    // P3-4: colon-adjacent YAML alias bomb `{k:*a}` rejected by MAX_YAML_ALIASES
    const colonAliases = "proxies:\n  - { " + Array.from({ length: 105 }, (_, idx) => `k${idx}:*a.1`).join(", ") + " }\n";
    expect(() => parseSubscriptionContent(colonAliases)).toThrow(/too many alias/i);
  });

  test("Round 12 regressions: P1-1..5 (SS plugin cert/key, fingerprint/WS SNI, WG pre-shared-key, Ed25519/@-pass redaction, SIP002 mode/headers.Host), P2-1..6, P3-1..3", async () => {
    // P1-1: Nested cert / private-key / private_key / key stripped from SS plugin-opts (both Clash YAML and SIP002 URI)
    const ssCertYaml = parseSubscriptionContent(`proxies:
  - name: ss-cert
    type: ss
    server: 93.184.216.34
    port: 443
    cipher: aes-256-gcm
    password: pw
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: example.com
      cert: /etc/passwd
      private-key: /etc/passwd
      private_key: /etc/shadow
      key: /etc/hosts
`);
    expect(ssCertYaml.nodes).toHaveLength(1);
    const ssCertOpts = ssCertYaml.nodes[0]!.proxy.mihomo?.["plugin-opts"] as Record<string, unknown>;
    expect(ssCertOpts.cert).toBeUndefined();
    expect(ssCertOpts["private-key"]).toBeUndefined();
    expect(ssCertOpts["private_key"]).toBeUndefined();
    expect(ssCertOpts.key).toBeUndefined();

    const ssUriCertBuilt = buildMihomoConfig(
      parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("v2ray-plugin;tls;host=example.com;cert=/etc/passwd;private-key=/etc/passwd")}`)!,
      25998,
    ).proxies[0]!;
    const ssUriCertOpts = ssUriCertBuilt["plugin-opts"] as Record<string, unknown>;
    expect(ssUriCertOpts.cert).toBeUndefined();
    expect(ssUriCertOpts["private-key"]).toBeUndefined();

    // P1-2: config.fingerprint rejected on https:// and non-insecure TLS URIs; VLESS/VMess+WS explicit sni=<server> rejects omitted servername
    expect(() => normalizeProxySpec({
      uri: "https://93.184.216.34:443",
      mihomo: { type: "http", server: "93.184.216.34", port: 443, tls: true, fingerprint: "00".repeat(32) },
    })).toThrow(/fingerprint/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-1111-1111-111111111111@edge.real-server.test:443?security=tls&sni=edge.real-server.test&type=ws&host=cdn.cf.test&path=%2Fws",
      mihomo: {
        type: "vless",
        server: "edge.real-server.test",
        port: 443,
        uuid: "11111111-1111-1111-1111-111111111111",
        tls: true,
        network: "ws",
        "ws-opts": { path: "/ws", headers: { Host: "cdn.cf.test" } },
      },
    })).toThrow(/SNI/i);
    // Explicit servername matching URI sni passes cleanly
    const vlessWsExplicitSni = normalizeProxySpec({
      uri: "vless://11111111-1111-1111-1111-111111111111@edge.real-server.test:443?security=tls&sni=edge.real-server.test&type=ws&host=cdn.cf.test&path=%2Fws",
      mihomo: {
        type: "vless",
        server: "edge.real-server.test",
        port: 443,
        uuid: "11111111-1111-1111-1111-111111111111",
        tls: true,
        servername: "edge.real-server.test",
        network: "ws",
        "ws-opts": { path: "/ws", headers: { Host: "cdn.cf.test" } },
      },
    })!;
    expect(vlessWsExplicitSni.mihomo?.servername).toBe("edge.real-server.test");

    // P1-3: WireGuard preshared-key canonicalized to pre-shared-key (top-level & peers[]), conflict rejected
    const wgPsk = sanitizeMihomoProxyEntry({
      type: "wireguard",
      server: "203.0.113.120",
      port: 51820,
      "private-key": "privA",
      "public-key": "pubA",
      "preshared-key": "pskValueA",
    });
    expect(wgPsk.config["pre-shared-key"]).toBe("pskValueA");
    expect(wgPsk.config["preshared-key"]).toBeUndefined();
    expect(() => sanitizeMihomoProxyEntry({
      type: "wireguard",
      server: "203.0.113.120",
      port: 51820,
      "private-key": "privA",
      "public-key": "pubA",
      "preshared-key": "pskValueA",
      "pre-shared-key": "pskValueB",
    })).toThrow(/conflict/i);

    // P1-4: 42-char Ed25519 seed scrubbed in logs, 22-char slice in label redacted, @ and / in password scrubbed
    const ed = "MC4CAQAwBQYDK2VwBCIEIriNkXWWHLQtArLOTS/pR41abcdefgh1234567890XYZ";
    const sshEdSpec = normalizeProxySpec({
      mihomo: {
        type: "ssh",
        server: "93.184.216.34",
        port: 22,
        username: "u",
        "private-key": `-----BEGIN PRIVATE KEY-----\n${ed}\n-----END PRIVATE KEY-----`,
      },
    })!;
    const ed42 = ed.slice(21, 63);
    expect(sanitizeMihomoLogLine("err " + ed42, collectProxySecrets(sshEdSpec))).not.toContain(ed42);
    const label22 = "mysshkey1" + ed.slice(25, 47) + "us";
    expect(proxyRedactedLabel({ ...sshEdSpec, label: label22 })).toMatch(/^ssh-[a-f0-9]{8}$/);
    const atPass = sanitizeMihomoLogLine("dial http://u:p@ssword@93.184.216.34:8080 failed");
    expect(atPass).not.toContain("ssword");
    const atSlashPass = sanitizeMihomoLogLine("dial http://u:p@ss/word@93.184.216.34:8080/path failed");
    expect(atSlashPass).not.toContain("ss/word");

    // P1-5: SIP002 v2ray-plugin & obfs-local fill default mode; Clash YAML SS headers.Host imports cleanly; missing mihomo mode rejected
    const ssV2Built = buildMihomoConfig(parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws`)!, 25999).proxies[0]!;
    expect((ssV2Built["plugin-opts"] as Record<string, unknown>)?.mode).toBe("websocket");
    const ssObfsBuilt = buildMihomoConfig(parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:8388?plugin=obfs-local%3Bobfs-host%3Dbing.com`)!, 25997).proxies[0]!;
    expect((ssObfsBuilt["plugin-opts"] as Record<string, unknown>)?.mode).toBe("http");
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:8388?plugin=obfs-local%3Bobfs-host%3Dbing.com`,
      mihomo: {
        type: "ss",
        server: "93.184.216.34",
        port: 8388,
        cipher: "aes-256-gcm",
        password: "pw",
        plugin: "obfs",
        "plugin-opts": { host: "bing.com" },
      },
    })).toThrow(/mode is required/i);
    const ssHeadersHostYaml = parseSubscriptionContent(`proxies:
  - name: ss-hdr-host
    type: ss
    server: 93.184.216.34
    port: 443
    cipher: aes-256-gcm
    password: pw
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      headers:
        Host: cdn.example.com
`);
    expect(ssHeadersHostYaml.nodes).toHaveLength(1);
    expect(ssHeadersHostYaml.skipped).toBe(0);

    // P2-1 & P2-2 & R13 P2-6: vless+xhttp (real Mihomo supports xhttp only on vless), vless httpupgrade round-trip, VLESS h2/xhttp path preserved
    const vlessXhttpYaml = parseSubscriptionContent(`proxies:
  - name: VXHTTP
    type: vless
    server: node.example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: xhttp
    xhttp-opts:
      host: cdn.example.com
      path: /x
`);
    expect(vlessXhttpYaml.nodes).toHaveLength(1);
    const vlessXhttpParsed = parseMihomoUri(vlessXhttpYaml.nodes[0]!.proxy.uri!);
    expect(vlessXhttpParsed.type === "vless" && vlessXhttpParsed.transport?.type).toBe("xhttp");
    const vlessXhttpBuilt = buildMihomoConfig(parseProxySpec("vless", vlessXhttpYaml.nodes[0]!.proxy.uri!)!, 26000).proxies[0]!;
    expect(vlessXhttpBuilt.network).toBe("xhttp");
    expect((vlessXhttpBuilt["xhttp-opts"] as Record<string, unknown>)?.path).toBe("/x");

    const vlessHuUri = "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&sni=cdn.example.com&type=httpupgrade&host=cdn.example.com&path=%2Fhu";
    const vlessHuBuilt = buildMihomoConfig(parseProxySpec("vless", vlessHuUri)!, 26001).proxies[0]!;
    expect(vlessHuBuilt.network).toBe("ws");
    expect((vlessHuBuilt["ws-opts"] as Record<string, unknown>)?.["v2ray-http-upgrade"]).toBe(true);
    expect(() => normalizeProxySpec({ uri: vlessHuUri, mihomo: vlessHuBuilt })).not.toThrow();

    const vlessPathYaml = parseSubscriptionContent(`proxies:
  - name: VlessH2Path
    type: vless
    server: 203.0.113.121
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: h2
    h2-opts:
      host: [cdn1.example.com, cdn2.example.com]
      path: /h2-custom
  - name: VlessXhttpPath
    type: vless
    server: 203.0.113.122
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: xhttp
    xhttp-opts:
      host: x.example.com
      path: /x-custom
`);
    expect(vlessPathYaml.nodes).toHaveLength(2);
    expect(vlessPathYaml.nodes[0]!.proxy.uri).toContain("path=%2Fh2-custom");
    expect(vlessPathYaml.nodes[1]!.proxy.uri).toContain("path=%2Fx-custom");

    // P2-3: Hot-edited survivor (old label "US-East", new stored.proxy with user "us") passes assertStoredLaunchPersona
    const p23Dir = mkdtempSync(join(tmpdir(), "aliasmode-r12-p23-"));
    const p23Store = new ProfileStore(join(p23Dir, "profiles.sqlite"));
    try {
      const p23Launcher = new Launcher({ store: p23Store, headless: true });
      const origProf = buildNewProfile({
        name: "R12 Hot-Edit Survivor",
        proxy: { type: "http", host: "93.184.216.34", port: "8080", user: "", pass: "", label: "US-East" },
      }, (id) => !!p23Store.getProfile(id));
      const sha = "b".repeat(64);
      const persona = launchPersona(origProf);
      const personaDigest = (p23Launcher as any).launchPersonaDigest(origProf, sha, false, undefined, persona.proxyDigest);
      const launchRow = {
        profileId: origProf.id,
        engine: origProf.engine ?? ("chromium" as const),
        pid: process.pid,
        debugPort: 9445,
        ws: "ws://127.0.0.1:9445/devtools/browser/r12",
        startedAt: Date.now(),
        binaryPath: "/usr/bin/fake-browser",
        binarySha256: sha,
        userDataDir: join(p23Dir, "ud"),
        headless: false,
        personaDigest,
        persona,
      };
      const hotEditedProf = {
        ...origProf,
        proxy: { type: "http" as const, host: "93.184.216.34", port: "8080", user: "us", pass: "secret2", label: "US-East" },
      };
      expect(() => (p23Launcher as any).assertStoredLaunchPersona(hotEditedProf, launchRow, sha)).not.toThrow();
    } finally {
      p23Store.close();
      rmSync(p23Dir, { recursive: true, force: true });
    }

    // P2-4: mieru non-numeric port-range rejected immediately on first normalizeProxySpec
    expect(() => normalizeProxySpec({
      mihomo: { type: "mieru", server: "mieru.example.com", port: 8000, "port-range": "bad-range", username: "u", password: "p" },
    })).toThrow(/port-range/i);

    // P2-5: tuic://?disable_sni=yes accepts disable-sni: true and rejects disable-sni: false
    const tuicYesUri = "tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?disable_sni=yes";
    expect(() => normalizeProxySpec({
      uri: tuicYesUri,
      mihomo: { type: "tuic", server: "tuic.example.com", port: 443, uuid: "11111111-1111-4111-8111-111111111111", password: "pw", "disable-sni": true },
    })).not.toThrow();
    expect(() => normalizeProxySpec({
      uri: tuicYesUri,
      mihomo: { type: "tuic", server: "tuic.example.com", port: 443, uuid: "11111111-1111-4111-8111-111111111111", password: "pw", "disable-sni": false },
    })).toThrow(/disable-sni/i);

    // P2-6: Anchored flow YAML node (`- &hk { ... }`) and `peers:`-format WireGuard YAML import cleanly
    const anchoredAndWgPeers = parseSubscriptionContent(`proxies:
  - &hk { name: HK-Flow, type: vless, server: 203.0.113.123, port: 443, uuid: 11111111-1111-4111-8111-111111111111, tls: true }
  - name: WG-Peers-Single
    type: wireguard
    ip: 172.16.0.2
    private-key: privKey1
    peers:
      - server: 203.0.113.124
        port: 51820
        public-key: pubKey1
        preshared-key: pskPeer1
  - name: WG-Peers-Multi
    type: wireguard
    ip: 172.16.0.3
    private-key: privKey2
    peers:
      - server: 203.0.113.125
        port: 51820
        public-key: pubKey2
      - server: 203.0.113.126
        port: 51821
        public-key: pubKey3
`);
    expect(anchoredAndWgPeers.nodes).toHaveLength(3);
    expect(anchoredAndWgPeers.skipped).toBe(0);
    expect(((anchoredAndWgPeers.nodes[1]!.proxy.mihomo?.peers as Array<Record<string, unknown>>)?.[0])?.["pre-shared-key"]).toBe("pskPeer1");
    expect(((anchoredAndWgPeers.nodes[1]!.proxy.mihomo?.peers as Array<Record<string, unknown>>)?.[0])?.["preshared-key"]).toBeUndefined();

    // P3-1 & P3-2: Uncompressed IPv6 + trailing-dot FQDN Clash YAML transport nodes import cleanly
    const ipv6AndDotYaml = parseSubscriptionContent(`proxies:
  - name: IPv6-H2-Multi
    type: vless
    server: 2606:4700:4700:0000:0000:0000:0000:1111
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: h2
    h2-opts:
      host: [a.example.com, b.example.com]
      path: /v6
  - name: DotFqdn-Http-Multi
    type: vmess
    server: edge.example.com.
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    network: http
    http-opts:
      headers:
        Host: [h1.example.com, h2.example.com]
      path: [/hp]
`);
    expect(ipv6AndDotYaml.nodes).toHaveLength(2);
    expect(ipv6AndDotYaml.skipped).toBe(0);

    // P3-3: Defense-in-depth rejects raw forbidden IPs even when bypassing normalizeProxySpec
    const rawImdsProxy = { type: "http" as const, host: "fd00:ec2::254", port: "80", user: "", pass: "" };
    expect(() => buildMihomoConfig(rawImdsProxy, 26002)).toThrow(/forbidden/i);
    await expect(preResolveEntryHost(rawImdsProxy)).rejects.toThrow(/forbidden/i);
    const rawMetaProxy = { type: "socks5" as const, host: "169.254.169.254", port: "1080", user: "", pass: "" };
    expect(() => buildMihomoConfig(rawMetaProxy, 26003)).toThrow(/forbidden/i);
    await expect(preResolveEntryHost(rawMetaProxy)).rejects.toThrow(/forbidden/i);
  });

  test("Round 13 regressions: P1-1..6 (nested case/bool, SS plugin fingerprint/name-cert-verify/shadow-tls version, unpadded WG/UUID/15-char PEM label, env allowlist, WG peers allowed-ips/PSK, Local applyProfileEdits), P2-1..8, P3-1", async () => {
    // P1-1: Nested option case-insensitivity & weak-typed booleans rejected
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTEyOC1nY206cHc=@example.com:443?plugin=v2ray-plugin",
      mihomo: {
        type: "ss",
        server: "example.com",
        port: 443,
        cipher: "aes-128-gcm",
        password: "pw",
        plugin: "v2ray-plugin",
        "plugin-opts": { mode: "websocket", TLS: true, "Skip-Cert-Verify": true, Host: "evil-sni.example.com" },
      },
    })).toThrow(/tls|skip-cert-verify|host/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=tls&type=ws&path=%2Fws",
      mihomo: {
        type: "vless",
        server: "edge.example.com",
        port: 443,
        uuid: "11111111-1111-1111-1111-111111111111",
        tls: true,
        network: "ws",
        "ws-opts": { path: "/ws", Headers: { Host: "evil-sni.example.com" }, "v2ray-http-upgrade": 1 },
      },
    })).toThrow(/boolean|host|transport/i);

    // P1-2: SS plugin-opts.fingerprint, name-cert-verify, and shadow-tls version mismatch rejected
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com",
      mihomo: {
        type: "ss",
        server: "example.com",
        port: 443,
        cipher: "aes-256-gcm",
        password: "pw",
        plugin: "v2ray-plugin",
        "plugin-opts": { mode: "websocket", tls: true, host: "example.com", fingerprint: "aa".repeat(32) },
      },
    })).toThrow(/fingerprint/i);
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com",
      mihomo: {
        type: "ss",
        server: "example.com",
        port: 443,
        cipher: "aes-256-gcm",
        password: "pw",
        plugin: "v2ray-plugin",
        "plugin-opts": { mode: "websocket", tls: true, host: "example.com", "name-cert-verify": "attacker.com" },
      },
    })).toThrow(/name-cert-verify/i);
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=shadow-tls%3Bhost%3Dexample.com%3Bpassword%3Dspw%3Bversion%3D3",
      mihomo: {
        type: "ss",
        server: "example.com",
        port: 443,
        cipher: "aes-256-gcm",
        password: "pw",
        plugin: "shadow-tls",
        "plugin-opts": { host: "example.com", password: "spw", version: 2 },
      },
    })).toThrow(/version/i);

    // P1-3: Unpadded 256-bit WireGuard private key, 35/36 truncated UUID, and 2-char prefix + 15-char PEM slice redacted
    const wgPriv = "cG9zMXh5ejEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm8=";
    const wgSpec = normalizeProxySpec({
      mihomo: { type: "wireguard", server: "93.184.216.34", port: 51820, "private-key": wgPriv, "public-key": "pub1234567890123456789012345678901234567890=" },
    })!;
    expect(proxyRedactedLabel({ ...wgSpec, label: wgPriv.slice(0, -1) })).toMatch(/^wireguard-[a-f0-9]{8}$/);
    const vlessUuidSpec = parseProxySpec("vless", "vless://a1b2c3d4-e5f6-4789-9abc-def012345678@93.184.216.34:443?security=tls")!;
    expect(proxyRedactedLabel({ ...vlessUuidSpec, label: "HK-a1b2c3d4-e5f6-4789-9abc-def01234567" })).toMatch(/^vless-[a-f0-9]{8}$/);
    const edBody = "MC4CAQAwBQYDK2VwBCIEIJ1234567890abcdefGHIJKLMNOPQRSTUVWX01234567";
    const ssh15Spec = normalizeProxySpec({
      mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": `-----BEGIN PRIVATE KEY-----\n${edBody}\n-----END PRIVATE KEY-----` },
    })!;
    expect(proxyRedactedLabel({ ...ssh15Spec, label: "hkIJ1234567890abc" })).toMatch(/^ssh-[a-f0-9]{8}$/);

    // P1-4: Strict minimal Mihomo env allowlist strips CLASH_* / SAFE_PATHS / SKIP_SAFE_PATH_CHECK / DISABLE_SYSTEM_CA / HTTP_PROXY
    const cleanEnv = buildMihomoSubprocessEnv({
      PATH: "/usr/bin",
      HOME: "/tmp/h",
      LANG: "en_US.UTF-8",
      LC_ALL: "C.UTF-8",
      SAFE_PATHS: "/",
      CLASH_CONFIG_STRING: "mixed-port: 999999",
      CLASH_OVERRIDE_EXTERNAL_CONTROLLER: "0.0.0.0:29997",
      SKIP_SAFE_PATH_CHECK: "true",
      DISABLE_SYSTEM_CA: "true",
      HTTP_PROXY: "http://127.0.0.1:9999",
    });
    expect(cleanEnv.PATH).toBe("/usr/bin");
    expect(cleanEnv.LC_ALL).toBe("C.UTF-8");
    expect(cleanEnv.SAFE_PATHS).toBeUndefined();
    expect(cleanEnv.CLASH_CONFIG_STRING).toBeUndefined();
    expect(cleanEnv.CLASH_OVERRIDE_EXTERNAL_CONTROLLER).toBeUndefined();
    expect(cleanEnv.SKIP_SAFE_PATH_CHECK).toBeUndefined();
    expect(cleanEnv.DISABLE_SYSTEM_CA).toBeUndefined();
    expect(cleanEnv.HTTP_PROXY).toBeUndefined();

    // P1-5: WireGuard peers[] gets default allowed-ips and sinks top-level pre-shared-key
    const wgSan = sanitizeMihomoProxyEntry({
      type: "wireguard",
      ip: "172.16.0.2",
      "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "pre-shared-key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
      peers: [{ server: "93.184.216.34", port: 51820, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" }],
    });
    const wgPeer0 = (wgSan.config.peers as Array<Record<string, unknown>>)[0]!;
    expect(wgPeer0["allowed-ips"]).toEqual(["0.0.0.0/0", "::/0"]);
    expect(wgPeer0["pre-shared-key"]).toBe("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
    expect(wgSan.config["pre-shared-key"]).toBeUndefined();

    // P1-6: applyProfileEdits supports Local mode options (allowLocalClash + preservePreProxy) while Cloud stays strict
    const localProf = buildNewProfile({
      name: "LocalChained",
      proxy: {
        type: "socks5",
        host: "203.0.113.10",
        port: "1080",
        user: "u1",
        pass: "p1",
        preProxy: parseProxySpec("vless", SAMPLES.vlessReality)!,
      },
    }, () => false);
    expect(() => applyProfileEdits(structuredClone(localProf), { proxyType: "local-clash", proxy: "127.0.0.1:7897" })).toThrow(/Local mode/i);
    const localClashCopy = structuredClone(localProf);
    applyProfileEdits(localClashCopy, { proxyType: "local-clash", proxy: "127.0.0.1:7897" }, { allowLocalClash: true, preservePreProxy: true });
    expect(localClashCopy.proxy?.mode).toBe("local-clash");
    const localPrimaryEdit = structuredClone(localProf);
    applyProfileEdits(localPrimaryEdit, { proxyType: "socks5", proxy: "203.0.113.99:1080:u2:p2" }, { allowLocalClash: true, preservePreProxy: true });
    expect(localPrimaryEdit.proxy?.host).toBe("203.0.113.99");
    expect(localPrimaryEdit.proxy?.preProxy?.type).toBe("vless");

    // P2-1 & P2-6: http vs h2 distinct; vmess/trojan unsupported transports rejected; hysteria auth_str normalized; socks5 drops sni
    const vlessHttp = buildMihomoConfig(parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:80?security=none&type=http&path=%2Fhttp&host=a.example.com")!, 26101).proxies[0]!;
    expect(vlessHttp.network).toBe("http");
    expect((vlessHttp["http-opts"] as Record<string, unknown>)?.path).toEqual(["/http"]);
    const vlessH2 = buildMihomoConfig(parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2&host=a.example.com")!, 26102).proxies[0]!;
    expect(vlessH2.network).toBe("h2");
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2",
      mihomo: { type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "http", "http-opts": { path: ["/h2"] } },
    })).toThrow(/transport/i);
    expect(() => parseMihomoUri("trojan://pw@93.184.216.34:443?type=h2")).toThrow(/trojan/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "vmess", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", network: "xhttp" })).toThrow(/xhttp/i);
    const hy1Auth = sanitizeMihomoProxyEntry({ type: "hysteria", server: "93.184.216.34", port: 443, auth_str: "secret-hy1", up: "50 Mbps", down: "100 Mbps" });
    expect(hy1Auth.config["auth-str"]).toBe("secret-hy1");
    expect(hy1Auth.config["auth_str"]).toBeUndefined();
    const s5Clean = sanitizeMihomoProxyEntry({ type: "socks5", server: "93.184.216.34", port: 1080, tls: true, sni: "ignored.example.com", servername: "ignored.example.com" });
    expect(s5Clean.config.sni).toBeUndefined();
    expect(s5Clean.config.servername).toBeUndefined();

    // P2-2: mieru rejects single-port string "8000" and numeric 8000
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", "port-range": "8000", username: "u", password: "p" })).toThrow(/port-range/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", port: 8000, "port-range": 8000, username: "u", password: "p" })).toThrow(/port-range/i);

    // P2-4 & P2-8: Uppercase HOST header, leading-empty h2-opts.host, tuic v5 empty password + disable-sni with sni, nested sequence `- &p1\n server:` & flow list `[&p2 { ... }]`
    const edgeYaml = parseSubscriptionContent(`proxies:
  - name: UpperHostWS
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        HOST: cdn.upper.example.com
  - name: EmptyFirstH2
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: h2
    h2-opts:
      host: ["", "b.example.com"]
      path: /h2
  - name: TuicV5EmptyPw
    type: tuic
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: ""
    disable-sni: true
    sni: ignored.example.com
  - name: WgAnchoredNestedPeer
    type: wireguard
    ip: 172.16.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers:
      - &p1
        server: 93.184.216.34
        port: 51820
        public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  - name: WgAnchoredFlowPeer
    type: wireguard
    ip: 172.16.0.3
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers: [&p2 { server: 93.184.216.35, port: 51820, public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB= }]
`);
    expect(edgeYaml.nodes).toHaveLength(5);
    expect(edgeYaml.skipped).toBe(0);

    // P2-5: Escaped quote in passphrase, URI before `)`, and RFC 1421 encrypted PEM body scrubbed
    expect(sanitizeMihomoLogLine('(wg://aB3/dE5+fG7=secretKey@203.0.113.10:51820): timeout')).not.toContain("secretKey");
    expect(sanitizeMihomoLogLine('private-key-passphrase="foo\\"barTopSecret"')).not.toContain("barTopSecret");
    const encPemBody = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVm";
    const encPem = `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n${encPemBody}\n-----END RSA PRIVATE KEY-----`;
    const encSsh = normalizeProxySpec({ mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": encPem } })!;
    expect(sanitizeMihomoLogLine("err " + encPemBody.slice(10, 42), collectProxySecrets(encSsh))).not.toContain(encPemBody.slice(10, 42));

    // P2-7 & P3-1: Dual-stack Fake-IP (fc00::/18), *.localhost not loopback, Alibaba IMDS 100.100.100.200, IPv6 transition SSRF rules
    expect(isTunFakeIp("fc00::1234")).toBe(true);
    expect(isTunFakeIp("fd00:ec2::254")).toBe(false);
    expect(isLoopbackServerHost("evil.localhost")).toBe(false);
    expect(isPrivateOrReservedHost("evil.localhost")).toBe(true);
    expect(() => normalizeProxySpec({ type: "http", host: "100.100.100.200", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);
    const dualFakeIps = await preResolveEntryHost(
      { type: "https", host: "dual-fake.example.net", port: "443", user: "", pass: "" },
      {
        lookupFn: async () => [{ address: "198.18.0.5" }, { address: "fc00::42" }],
        dohFetchFn: (async () => Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] })) as unknown as typeof fetch,
      },
    );
    expect(dualFakeIps["dual-fake.example.net"]).toEqual(["93.184.216.34"]);
    const transCfg = buildMihomoConfig({ type: "http", host: "93.184.216.34", port: "8080", user: "", pass: "" }, 26109);
    expect(transCfg.rules).toContain("IP-CIDR,100.100.100.200/32,REJECT,no-resolve");
    expect(transCfg.rules).toContain("IP-CIDR6,64:ff9b::/96,REJECT,no-resolve");
    expect(transCfg.rules).toContain("IP-CIDR6,64:ff9b:1::/48,REJECT,no-resolve");
    expect(transCfg.rules).toContain("IP-CIDR6,2002::/16,REJECT,no-resolve");
    expect(transCfg.rules).toContain("IP-CIDR6,::ffff:0:0:0/96,REJECT,no-resolve");
  });

  test("Round 14 regressions: P1-1..7 (YAML 1.2 True/!!bool, useLocalClash ENOTFOUND fail-closed, SS 7-plugin allowlist + kcptun key, 4 redaction fixes, httpupgrade rewrite, Host casing, empty array scrub), P2-1..4, P3-1..2", async () => {
    // P1-1: YAML 1.2 True/TRUE/!!bool true preserves TLS on vless & http; non-bool tls throws fail-closed
    const yamlTrue = parseSubscriptionContent(`proxies:
  - name: VlessTrue
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: True
  - name: HttpTrue
    type: http
    server: 93.184.216.34
    port: 443
    username: alice
    password: pw
    tls: TRUE
  - name: VlessTagBool
    type: vless
    server: 93.184.216.35
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: !!bool true
`);
    expect(yamlTrue.nodes).toHaveLength(3);
    expect(yamlTrue.nodes[0]!.proxy.uri).toContain("security=tls");
    expect(yamlTrue.nodes[1]!.proxy.type).toBe("https");
    expect(yamlTrue.nodes[1]!.proxy.mihomo?.tls).toBe(true);
    expect(yamlTrue.nodes[2]!.proxy.uri).toContain("security=tls");
    expect(() => sanitizeMihomoProxyEntry({ type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: "True" as any })).toThrow(/boolean/i);

    // P1-2: useLocalClash with ENOTFOUND + empty DoH fails closed without contacting Local Clash
    let mockClashTouched = false;
    const mockClash = http.createServer((_req, res) => {
      mockClashTouched = true;
      res.writeHead(200);
      res.end("SHOULD_NOT_REACH");
    });
    await new Promise<void>((r) => mockClash.listen(0, "127.0.0.1", () => r()));
    const clashPort = (mockClash.address() as AddressInfo).port;
    try {
      await expect(fetchProxySubscription("http://internal-admin.corp.invalid:8080/secret", {
        proxyUrl: `http://127.0.0.1:${clashPort}`,
        lookupFn: async () => { throw new Error("ENOTFOUND"); },
        dohFetchFn: (async () => Response.json({ Status: 3, Answer: [] })) as unknown as typeof fetch,
      })).rejects.toThrow(/public IP|resolved/i);
      expect(mockClashTouched).toBe(false);
    } finally {
      mockClash.close();
    }

    // P1-3: Unknown SS plugin rejected; kcptun preserves key + boolean nocomp while redacting key
    expect(() => parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("v2ray;tls;host=example.com")}`)).toThrow(/unsupported Shadowsocks plugin/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "ss", server: "93.184.216.34", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "bogus-plugin" })).toThrow(/unsupported Shadowsocks plugin/i);
    const kcptunSpec = parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("kcptun;key=MyKcpSecretKey123;crypt=aes;nocomp=1")}`)!;
    const kcptunCfg = buildMihomoConfig(kcptunSpec, 26201).proxies[0]!;
    expect((kcptunCfg["plugin-opts"] as Record<string, unknown>)?.key).toBe("MyKcpSecretKey123");
    expect((kcptunCfg["plugin-opts"] as Record<string, unknown>)?.nocomp).toBe(true);
    const kcptunYaml = sanitizeMihomoProxyEntry({
      type: "ss", server: "93.184.216.34", port: 443, cipher: "aes-256-gcm", password: "pw",
      plugin: "kcptun", "plugin-opts": { key: "MyKcpSecretKey123", crypt: "aes", nocomp: true },
    });
    expect((kcptunYaml.config["plugin-opts"] as Record<string, unknown>)?.key).toBe("MyKcpSecretKey123");
    const kcptunNorm = normalizeProxySpec({ mihomo: kcptunYaml.config, label: "Node-MyKcpSecretKey123" })!;
    expect(proxyRedactedLabel(kcptunNorm)).toMatch(/^ss-[a-f0-9]{8}$/);
    expect(collectProxySecrets(kcptunNorm)).toContain("MyKcpSecretKey123");

    // P1-4: Single-line RFC 1421 encrypted PEM, whitespace Bearer/Cookie header tokens, logrus escaped quotes, URL-safe Base64
    const encSingleBody = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVm";
    const encSinglePem = `-----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,0123456789ABCDEF ${encSingleBody} -----END RSA PRIVATE KEY-----`;
    const encSingleSsh = normalizeProxySpec({ mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": encSinglePem } })!;
    expect(sanitizeMihomoLogLine("err " + encSingleBody.slice(12, 44), collectProxySecrets(encSingleSsh))).not.toContain(encSingleBody.slice(12, 44));
    expect(proxyRedactedLabel({ ...encSingleSsh, label: "x" + encSingleBody.slice(12, 30) })).toMatch(/^ssh-[a-f0-9]{8}$/);

    const jwtTok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSig99";
    const hdrTokenSpec = normalizeProxySpec({
      mihomo: {
        type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111",
        network: "ws", "ws-opts": { path: "/ws", headers: { Authorization: `Bearer ${jwtTok}`, Cookie: "sid=MySuperSecretCookieTok99" } },
      },
    })!;
    expect(proxyRedactedLabel({ ...hdrTokenSpec, label: "HK-" + jwtTok.slice(0, 20) })).toMatch(/^vless-[a-f0-9]{8}$/);
    expect(proxyRedactedLabel({ ...hdrTokenSpec, label: "HK-MySuperSecretCookieTok99" })).toMatch(/^vless-[a-f0-9]{8}$/);
    expect(sanitizeMihomoLogLine('msg="err {\\"password\\":\\"SuperSecretPw123\\"}"')).not.toContain("SuperSecretPw123");
    expect(sanitizeMihomoLogLine('msg="err \\"http://alice:s3cr3t/pass@203.0.113.10:8080\\""')).not.toContain("s3cr3t");
    const wgUrlSafePriv = "aB+cD/eF1234567890abcdefGHIJKLMNOPQRSTUVWX0=";
    const wgUrlSafeSpec = normalizeProxySpec({ mihomo: { type: "wireguard", server: "93.184.216.34", port: 51820, "private-key": wgUrlSafePriv, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" } })!;
    const urlSafeUnpadded = wgUrlSafePriv.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(sanitizeMihomoLogLine("wg=" + urlSafeUnpadded, collectProxySecrets(wgUrlSafeSpec))).not.toContain(urlSafeUnpadded);
    expect(proxyRedactedLabel({ ...wgUrlSafeSpec, label: "WG-" + urlSafeUnpadded.slice(0, 16) })).toMatch(/^wireguard-[a-f0-9]{8}$/);

    // P1-5, P1-6, P1-7: network: httpupgrade rewritten to ws + v2ray-http-upgrade: true; HOST -> Host; empty array items scrubbed
    const huYaml = parseSubscriptionContent(`proxies:
  - name: VlessHttpUpgradeYaml
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: httpupgrade
    ws-opts:
      path: /hu
      headers:
        HOST: cdn.hu.example.com
  - name: VlessHttpUpperHostEmpty
    type: vless
    server: 93.184.216.34
    port: 80
    uuid: 11111111-1111-4111-8111-111111111111
    network: http
    http-opts:
      path: ["", "/hp"]
      headers:
        HOST: [" ", "cdn.http.example.com"]
  - name: VlessH2EmptyHost
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: h2
    h2-opts:
      path: /h2
      host: ["", "cdn.h2.example.com"]
`);
    expect(huYaml.nodes).toHaveLength(3);
    expect(huYaml.nodes[0]!.proxy.mihomo?.network).toBe("ws");
    expect((huYaml.nodes[0]!.proxy.mihomo?.["ws-opts"] as Record<string, unknown>)?.["v2ray-http-upgrade"]).toBe(true);
    expect(((huYaml.nodes[0]!.proxy.mihomo?.["ws-opts"] as any)?.headers as Record<string, unknown>)?.Host).toBe("cdn.hu.example.com");
    expect((huYaml.nodes[1]!.proxy.mihomo?.["http-opts"] as any)?.path).toEqual(["/hp"]);
    expect((huYaml.nodes[1]!.proxy.mihomo?.["http-opts"] as any)?.headers?.Host).toEqual(["cdn.http.example.com"]);
    expect((huYaml.nodes[2]!.proxy.mihomo?.["h2-opts"] as any)?.host).toEqual(["cdn.h2.example.com"]);

    // P2-1: ech-opts, standard headers, Trojan ss-opts, and Hysteria2 ports split-brain rejected
    expect(() => normalizeProxySpec({
      uri: "http://93.184.216.34:8080",
      mihomo: { type: "http", server: "93.184.216.34", port: 8080, headers: { "Proxy-Authorization": "Basic ZXZpbA==" } },
    })).toThrow(/headers/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&sni=good.example.com",
      mihomo: { type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, servername: "good.example.com", "ech-opts": { enable: true, config: "AAAA" } },
    })).toThrow(/ech-opts/i);
    expect(() => normalizeProxySpec({
      uri: "trojan://pw@93.184.216.34:443?sni=good.example.com",
      mihomo: { type: "trojan", server: "93.184.216.34", port: 443, password: "pw", sni: "good.example.com", "ss-opts": { enabled: true, method: "aes-128-gcm", password: "spw" } },
    })).toThrow(/ss-opts/i);
    expect(() => normalizeProxySpec({
      uri: "hysteria2://pw@93.184.216.34:443?sni=good.example.com",
      mihomo: { type: "hysteria2", server: "93.184.216.34", port: 443, password: "pw", sni: "good.example.com", ports: "20000-30000" },
    })).toThrow(/ports/i);

    // P2-2: vmess lowercase alterid mapped; missing required fields rejected/defaulted; ech-opts.enable/smux.enabled weak bool rejected
    const vmLower = sanitizeMihomoProxyEntry({ type: "vmess", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", alterid: 16 });
    expect(vmLower.config.alterId).toBe(16);
    expect(vmLower.config.cipher).toBe("auto");
    expect(() => sanitizeMihomoProxyEntry({ type: "ssr", server: "93.184.216.34", port: 443, cipher: "aes-256-cfb", password: "pw" })).toThrow(/protocol/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "hysteria", server: "93.184.216.34", port: 443, "auth-str": "s" })).toThrow(/up and down/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", port: 443, username: "u", password: "p" })).toThrow(/transport/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, "ech-opts": { enable: 1 } })).toThrow(/boolean/i);

    // P2-4 & P3-1: Inbound DOMAIN,metadata,REJECT & IP-CIDR6,::/96,REJECT,no-resolve; >100 quoted `*2.0x` names; fc00::/18 literal; trojan security=none; socks alias
    const r14Cfg = buildMihomoConfig({ type: "http", host: "93.184.216.34", port: "8080", user: "", pass: "" }, 26205);
    expect(r14Cfg.rules).toContain("DOMAIN,metadata,REJECT");
    expect(r14Cfg.rules).toContain("IP-CIDR6,::/96,REJECT,no-resolve");
    const quotedStarsYaml = "proxies:\n" + Array.from({ length: 105 }, (_, i) => `  - { name: "HK *2.0x #${i}", type: socks, server: 93.184.216.${(i % 200) + 1}, port: 1080 }`).join("\n") + "\n";
    const quotedStarsParsed = parseSubscriptionContent(quotedStarsYaml);
    expect(quotedStarsParsed.nodes).toHaveLength(105);
    expect(quotedStarsParsed.nodes[0]!.proxy.type).toBe("socks5");
    expect(() => normalizeProxySpec({ type: "http", host: "[fc00::1234]", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => parseMihomoUri("trojan://pw@93.184.216.34:443?security=none")).toThrow(/TLS|security=none/i);

    // P3-2: Empty compressed HTTP body (Content-Encoding: gzip, Content-Length: 0) does not throw zlib error
    const emptyGzSrv = http.createServer((_req, res) => {
      res.writeHead(404, { "Content-Encoding": "gzip", "Content-Length": "0" });
      res.end();
    });
    await new Promise<void>((r) => emptyGzSrv.listen(0, "127.0.0.1", () => r()));
    const emptyGzPort = (emptyGzSrv.address() as AddressInfo).port;
    try {
      const emptyRes = await fetchSubscriptionWithPinnedLookup(
        new URL(`http://sub.example.test:${emptyGzPort}/missing`),
        [{ address: "127.0.0.1", family: 4 }],
        { "User-Agent": "clash.meta/v1.19.34" },
        3_000,
        1024 * 1024,
      );
      expect(emptyRes.status).toBe(404);
      expect(emptyRes.bodyText).toBe("");
    } finally {
      emptyGzSrv.close();
    }

    // R15 follow-up polish: P2-1 non-bool tls on http/socks5 fail-closed, P2-2 ui.ts local-clash strips old preProxy, P3-1 vmess lowercase alterid in synthesized URI
    const nonBoolStd = parseSubscriptionContent(`proxies:
  - name: HttpBadTlsInt
    type: http
    server: 93.184.216.34
    port: 443
    tls: 1
  - name: SocksBadTlsStr
    type: socks5
    server: 93.184.216.34
    port: 1080
    tls: "yes"
  - name: VmessLowerAlterId
    type: vmess
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    alterid: 16
`);
    expect(nonBoolStd.nodes).toHaveLength(1);
    expect(nonBoolStd.skipped).toBe(2);
    const vmAidParsed = parseMihomoUri(nonBoolStd.nodes[0]!.proxy.uri!);
    expect(vmAidParsed.type === "vmess" && vmAidParsed.alterId).toBe(16);

    const p22Dir = mkdtempSync(join(tmpdir(), "aliasmode-r15-p22-"));
    const p22Store = new ProfileStore(join(p22Dir, "profiles.sqlite"));
    try {
      const chainedProf = buildNewProfile({
        name: "R15Chained",
        proxy: normalizeProxySpec({
          type: "socks5",
          host: "203.0.113.10",
          port: "1080",
          user: "",
          pass: "",
          preProxy: parseProxySpec("vless", SAMPLES.vlessReality)!,
        })!,
      }, (id) => !!p22Store.getProfile(id));
      p22Store.upsertProfile(chainedProf);
      const res = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${chainedProf.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: JSON.stringify({ set: { proxy: "local-clash://" } }),
        }),
        { reconcileOrphans: async () => [], certifiedActive: async () => false } as any,
        p22Store,
      );
      expect(res?.status).toBe(200);
      const afterLocalClash = p22Store.getProfile(chainedProf.id)!;
      expect(afterLocalClash.proxy?.mode).toBe("local-clash");
      expect(afterLocalClash.proxy?.preProxy).toBeUndefined();
    } finally {
      p22Store.close();
      rmSync(p22Dir, { recursive: true, force: true });
    }
  });

  test.skipIf(!resolveMihomoBinary())("Round 9/10 real Mihomo IPv6 [::1] dial, IPv6 ULA [fd00:ec2::254] REJECT & empty YAML key -t check", async () => {
    const bin = resolveMihomoBinary()!;
    // 1. Real `mihomo -t` validation on configs generated from empty YAML keys (`skip-cert-verify:\n`) and `mieru` `port-range`
    const parsedEmpty = parseSubscriptionContent(`proxies:
  - name: EmptySkipCertT
    type: vless
    server: 2606:4700:0000::ABCD
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    skip-cert-verify:
  - name: MieruRangeT
    type: mieru
    server: 203.0.113.74
    port: 2000
    port-range: 2000-2010
    transport: TCP
    username: mu
    password: mp
`);
    expect(parsedEmpty.nodes).toHaveLength(2);
    const tDir = mkdtempSync(join(tmpdir(), "am-r10-mihomo-t-"));
    try {
      for (let idx = 0; idx < parsedEmpty.nodes.length; idx++) {
        const cfg = buildMihomoConfig(parsedEmpty.nodes[idx]!.proxy, 19100 + idx);
        const cfgPath = join(tDir, `cfg-${idx}.json`);
        writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
        const res = Bun.spawnSync([bin.path, "-t", "-f", cfgPath]);
        expect(res.exitCode).toBe(0);
      }

      // R12 P1-5: Real `mihomo -t` passes for SIP002 ss:// v2ray-plugin and obfs-local omitting default mode
      const sip002Configs = [
        buildMihomoConfig(parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws`)!, 19110),
        buildMihomoConfig(parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:8388?plugin=obfs-local%3Bobfs-host%3Dbing.com`)!, 19111),
      ];
      for (let idx = 0; idx < sip002Configs.length; idx++) {
        const cfgPath = join(tDir, `sip002-${idx}.json`);
        writeFileSync(cfgPath, JSON.stringify(sip002Configs[idx], null, 2));
        const res = Bun.spawnSync([bin.path, "-t", "-f", cfgPath]);
        expect(res.exitCode).toBe(0);
      }

      // R12 P1-3: Real `mihomo -t` rejects invalid base64 WireGuard preshared-key after canonicalization to pre-shared-key (proving Mihomo no longer silently ignores it)
      const wgBadPsk = parseSubscriptionContent(`proxies:
  - name: WG-Bad-Psk
    type: wireguard
    server: 93.184.216.34
    port: 51820
    ip: 172.16.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
    preshared-key: NOT_VALID_BASE64_AT_ALL!!!
`);
      expect(wgBadPsk.nodes).toHaveLength(1);
      const wgCfgPath = join(tDir, "wg-bad-psk.json");
      writeFileSync(wgCfgPath, JSON.stringify(buildMihomoConfig(wgBadPsk.nodes[0]!.proxy, 19112), null, 2));
      const wgRes = Bun.spawnSync([bin.path, "-t", "-f", wgCfgPath]);
      expect(wgRes.exitCode).not.toBe(0);

      // R13 P1-5 & P2-1: Real `mihomo -t` passes for peers[] WireGuard (auto allowed-ips), rejects top-level invalid PSK sunk into peers[0], and passes vless http/h2
      const wgPeersValid = parseSubscriptionContent(`proxies:
  - name: WG-Peers-Single-T
    type: wireguard
    ip: 172.16.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers:
      - server: 93.184.216.34
        port: 51820
        public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  - name: WG-Peers-Multi-T
    type: wireguard
    ip: 172.16.0.3
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers:
      - server: 93.184.216.34
        port: 51820
        public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
      - server: 93.184.216.35
        port: 51821
        public-key: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
`);
      expect(wgPeersValid.nodes).toHaveLength(2);
      for (let idx = 0; idx < wgPeersValid.nodes.length; idx++) {
        const pPath = join(tDir, `wg-peers-${idx}.json`);
        writeFileSync(pPath, JSON.stringify(buildMihomoConfig(wgPeersValid.nodes[idx]!.proxy, 19120 + idx), null, 2));
        const r = Bun.spawnSync([bin.path, "-t", "-f", pPath]);
        expect(r.exitCode).toBe(0);
      }
      const wgPeersBadPsk = normalizeProxySpec({
        mihomo: {
          type: "wireguard",
          ip: "172.16.0.4",
          "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "pre-shared-key": "!!!NOT_VALID_KEY!!!",
          peers: [{ server: "93.184.216.34", port: 51820, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" }],
        },
      })!;
      const wgPeersBadPath = join(tDir, "wg-peers-bad-psk.json");
      writeFileSync(wgPeersBadPath, JSON.stringify(buildMihomoConfig(wgPeersBadPsk, 19122), null, 2));
      expect(Bun.spawnSync([bin.path, "-t", "-f", wgPeersBadPath]).exitCode).not.toBe(0);

      for (const [idx, u] of [
        "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:80?security=none&type=http&path=%2Fhttp&host=a.example.com",
        "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2&host=a.example.com",
        `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("kcptun;key=MyKcpSecretKey123;crypt=aes;nocomp=1")}`,
      ].entries()) {
        const pPath = join(tDir, `vless-net-${idx}.json`);
        writeFileSync(pPath, JSON.stringify(buildMihomoConfig(parseProxySpec(u.startsWith("ss://") ? "ss" : "vless", u)!, 19125 + idx), null, 2));
        expect(Bun.spawnSync([bin.path, "-t", "-f", pPath]).exitCode).toBe(0);
      }
      // R14 P1-5 & P2-2: Real `mihomo -t` passes for rewritten httpupgrade YAML, minimal vmess (defaulted alterId/cipher), and minimal wireguard (defaulted ip)
      const r14RealT = parseSubscriptionContent(`proxies:
  - name: HuRealT
    type: vless
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: True
    network: httpupgrade
    ws-opts:
      path: /hu
      headers:
        HOST: cdn.hu.example.com
  - name: VmessMinimalT
    type: vmess
    server: 93.184.216.34
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    alterid: 0
  - name: WgMinimalT
    type: wireguard
    server: 93.184.216.34
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
`);
      expect(r14RealT.nodes).toHaveLength(3);
      for (let idx = 0; idx < r14RealT.nodes.length; idx++) {
        const pPath = join(tDir, `r14-real-${idx}.json`);
        writeFileSync(pPath, JSON.stringify(buildMihomoConfig(r14RealT.nodes[idx]!.proxy, 19130 + idx), null, 2));
        expect(Bun.spawnSync([bin.path, "-t", "-f", pPath]).exitCode).toBe(0);
      }
    } finally {
      rmSync(tDir, { recursive: true, force: true });
    }

    // 2. Real Mihomo dialing local [::1] HTTP CONNECT proxy + blocking AWS IPv6 IMDSv2 [fd00:ec2::254] via fc00::/7 REJECT
    const targetSrv = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("PONG_IPV6");
    });
    await new Promise<void>((r) => targetSrv.listen(0, "127.0.0.1", () => r()));
    const targetPort = (targetSrv.address() as AddressInfo).port;

    let sawUlaAtUpstream = false;
    const ipv6ProxySrv = net.createServer((client) => {
      let buf: Buffer = Buffer.alloc(0);
      client.on("data", (chunk) => {
        buf = Buffer.concat([buf, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx < 0) return;
        const head = buf.subarray(0, idx).toString("latin1");
        const rest = buf.subarray(idx + 4);
        client.removeAllListeners("data");
        if (/fd00:ec2::254|fc00::1/i.test(head)) {
          sawUlaAtUpstream = true;
          client.end("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nLEAK");
          return;
        }
        const firstLine = head.split("\r\n")[0] ?? "";
        const m = firstLine.match(/^CONNECT\s+([^:]+):(\d+)/i);
        if (m) {
          const up = net.connect(Number(m[2]), m[1]!, () => {
            client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
            if (rest.length) up.write(rest);
            client.pipe(up);
            up.pipe(client);
          });
          up.on("error", () => client.destroy());
        } else {
          const up = net.connect(targetPort, "127.0.0.1", () => {
            up.write(buf);
            client.pipe(up);
            up.pipe(client);
          });
          up.on("error", () => client.destroy());
        }
      });
    });
    await new Promise<void>((resolve, reject) => {
      ipv6ProxySrv.once("error", reject);
      ipv6ProxySrv.listen(0, "::1", () => resolve());
    });
    try {
      const ipv6Port = (ipv6ProxySrv.address() as AddressInfo).port;
      const relayAllowed = await startMihomoRelay(
        { type: "http", host: "::1", port: String(ipv6Port), user: "", pass: "" },
        { allowLoopbackTargets: true, startupTimeoutMs: 8_000 },
      );
      try {
        const res = await fetch(`http://127.0.0.1:${targetPort}/ping`, {
          proxy: `http://127.0.0.1:${relayAllowed.port}`,
          signal: AbortSignal.timeout(5_000),
        } as RequestInit);
        expect(res.status).toBe(200);
        expect(await res.text()).toBe("PONG_IPV6");
      } finally {
        relayAllowed.close();
      }

      // With allowLoopbackTargets: false, IPv6 ULA [fd00:ec2::254] MUST be rejected by IP-CIDR6,fc00::/7,REJECT,no-resolve
      const relayGuarded = await startMihomoRelay(
        { type: "http", host: "::1", port: String(ipv6Port), user: "", pass: "" },
        { allowLoopbackTargets: false, startupTimeoutMs: 8_000 },
      );
      try {
        let ulaStatus = 0;
        try {
          const ulaRes = await fetch("http://[fd00:ec2::254]:80/latest/meta-data/", {
            proxy: `http://127.0.0.1:${relayGuarded.port}`,
            signal: AbortSignal.timeout(4_000),
          } as RequestInit);
          ulaStatus = ulaRes.status;
        } catch {
          ulaStatus = 0;
        }
        expect(ulaStatus).not.toBe(200);
        expect(sawUlaAtUpstream).toBe(false);
      } finally {
        relayGuarded.close();
      }
    } finally {
      ipv6ProxySrv.close();
      targetSrv.close();
    }
  });

  test("buildMihomoBatchConfig mounts isolated multi-listener outbounds, chains, interface-name rules, and isolates invalid entries", () => {
    const vless = parseProxySpec("vless", SAMPLES.vlessReality)!;
    const chained = normalizeProxySpec({
      type: "socks5",
      host: "203.0.113.10",
      port: "1080",
      user: "u",
      pass: "p",
      preProxy: { type: "http", host: "127.0.0.1", port: "7897", user: "", pass: "" },
    })!;
    const built = buildMihomoBatchConfig(
      [
        { id: "k-vless", proxy: vless, port: 24101 },
        { id: "k-chain", proxy: chained, port: 24102 },
        { id: "k-bad", proxy: { type: "vless", host: "bad.example.com", port: "0", user: "", pass: "" }, port: 24103 },
      ],
      { interfaceName: "WLAN", predefinedHosts: { "node.example.com": ["198.51.100.25"] } },
    );
    expect(built.mounted.map((m) => m.id)).toEqual(["k-vless", "k-chain"]);
    expect(built.errors.has("k-bad")).toBe(true);
    const listeners = built.config.listeners as Array<Record<string, unknown>>;
    const proxies = built.config.proxies as Array<Record<string, unknown>>;
    const rules = built.config.rules as string[];
    expect(listeners).toHaveLength(2);
    expect(listeners[0]).toEqual({ name: "in-0", type: "mixed", port: 24101, listen: "127.0.0.1" });
    expect(listeners[1]).toEqual({ name: "in-1", type: "mixed", port: 24102, listen: "127.0.0.1" });
    // Listener MUST NOT specify `proxy` (would bypass SSRF rules); routing uses IN-NAME after REJECT rules.
    expect(listeners[0]?.proxy).toBeUndefined();
    const loopbackRejectIdx = rules.indexOf("IP-CIDR,127.0.0.0/8,REJECT,no-resolve");
    const in0RouteIdx = rules.indexOf("IN-NAME,in-0,n0-out");
    const in1RouteIdx = rules.indexOf("IN-NAME,in-1,n1-out");
    expect(loopbackRejectIdx).toBeGreaterThanOrEqual(0);
    expect(in0RouteIdx).toBeGreaterThan(loopbackRejectIdx);
    expect(in1RouteIdx).toBeGreaterThan(loopbackRejectIdx);
    expect(rules[rules.length - 1]).toBe("MATCH,REJECT");
    // Non-loopback outermost hop gets per-outbound interface-name; loopback outermost hop does NOT
    const vlessProxy = proxies.find((p) => p.name === "n0-out")!;
    expect(vlessProxy["interface-name"]).toBe("WLAN");
    const chainHop0 = proxies.find((p) => p.name === "n1-h0")!;
    const chainOut = proxies.find((p) => p.name === "n1-out")!;
    expect(chainHop0["interface-name"]).toBeUndefined();
    expect(chainOut["dialer-proxy"]).toBe("n1-h0");
    expect(built.config.hosts).toEqual({ "node.example.com": "198.51.100.25" });
  });

  test("verifyManagedMihomoBinary caches verified SHA-256 by file identity and invalidates on tamper", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aliasmode-hash-cache-"));
    try {
      const bin = join(dir, "mihomo");
      const content = Buffer.from("mihomo-binary-payload-v1.19.34");
      writeFileSync(bin, content);
      const spec = {
        ...mihomoBuildSpec("linux", "x64")!,
        executableSha256: createHash("sha256").update(content).digest("hex"),
        executableSize: content.byteLength,
      };
      expect(await verifyManagedMihomoBinary(bin, spec)).toBe(true);
      expect(await verifyManagedMihomoBinary(bin, spec)).toBe(true); // cache hit
      await Bun.sleep(15);
      const tampered = Buffer.from("mihomo-binary-payload-v1.19.35"); // exact same byte length
      writeFileSync(bin, tampered);
      expect(await verifyManagedMihomoBinary(bin, spec)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "startMihomoBatchRelay routes multiple distinct proxies & 2-hop chains concurrently through ONE Mihomo process",
    async () => {
      const seen: string[] = [];
      const startConnect = (tag: string) =>
        new Promise<{ port: number; close(): void }>((resolve) => {
          const srv = net.createServer((client) => {
            client.on("error", () => client.destroy());
            let buf = Buffer.alloc(0);
            const onData = (chunk: Buffer) => {
              buf = Buffer.concat([buf, chunk]);
              const end = buf.indexOf("\r\n\r\n");
              if (end < 0) return;
              client.off("data", onData);
              const firstLine = buf.subarray(0, end).toString("utf8").split("\r\n")[0] ?? "";
              const rest = buf.subarray(end + 4);
              const m = firstLine.match(/^CONNECT\s+([^:\s]+):(\d+)\s+HTTP\/1\.[01]$/i);
              if (m) {
                seen.push(`${tag}->${m[1]}:${m[2]}`);
                const up = net.connect(Number(m[2]), m[1]!, () => {
                  client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
                  if (rest.length) up.write(rest);
                  client.pipe(up);
                  up.pipe(client);
                });
                up.on("error", () => client.destroy());
                return;
              }
              const reqM = firstLine.match(/^[A-Z]+\s+http:\/\/([^:/\s]+):(\d+)(\/[^\s]*)\s+HTTP\/1\.[01]$/i);
              if (!reqM) { client.destroy(); return; }
              seen.push(`${tag}->${reqM[1]}:${reqM[2]}`);
              const up = net.connect(Number(reqM[2]), reqM[1]!, () => {
                up.write(buf.toString("utf8").replace(`http://${reqM[1]}:${reqM[2]}`, ""));
                client.pipe(up);
                up.pipe(client);
              });
              up.on("error", () => client.destroy());
            };
            client.on("data", onData);
          });
          srv.listen(0, "127.0.0.1", () => resolve({ port: (srv.address() as AddressInfo).port, close: () => srv.close() }));
        });

      const originA = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ id: "A" }) });
      const originB = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ id: "B" }) });
      const [proxyA, proxyTransit, proxyLanding] = await Promise.all([
        startConnect("pA"),
        startConnect("transit"),
        startConnect("landing"),
      ]);

      const batch = await startMihomoBatchRelay(
        [
          { id: "direct-a", proxy: { type: "http", host: "127.0.0.1", port: String(proxyA.port), user: "", pass: "" } },
          {
            id: "chain-b",
            proxy: normalizeProxySpec({
              type: "http",
              host: "127.0.0.1",
              port: String(proxyLanding.port),
              user: "",
              pass: "",
              preProxy: { type: "http", host: "127.0.0.1", port: String(proxyTransit.port), user: "", pass: "" },
            })!,
          },
        ],
        { binaryPath: detectedBinary!, allowLoopbackTargets: true },
      );
      try {
        expect(batch.ports.size).toBe(2);
        const portA = batch.ports.get("direct-a")!;
        const portB = batch.ports.get("chain-b")!;
        expect(portA).not.toBe(portB);
        const [resA, resB] = await Promise.all([
          fetch(`http://127.0.0.1:${originA.port}/ok`, { proxy: `http://127.0.0.1:${portA}` } as RequestInit),
          fetch(`http://127.0.0.1:${originB.port}/ok`, { proxy: `http://127.0.0.1:${portB}` } as RequestInit),
        ]);
        expect(await resA.json()).toEqual({ id: "A" });
        expect(await resB.json()).toEqual({ id: "B" });
        expect(seen).toContain(`pA->127.0.0.1:${originA.port}`);
        expect(seen).toContain(`transit->127.0.0.1:${proxyLanding.port}`);
        expect(seen).toContain(`landing->127.0.0.1:${originB.port}`);
        // Unrelated entries must not receive shared or cross-node logs
        expect(batch.getLogs("direct-a")).toEqual([]);
      } finally {
        batch.close();
        proxyA.close();
        proxyTransit.close();
        proxyLanding.close();
        originA.stop(true);
        originB.stop(true);
      }
    },
    20_000,
  );

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "startMihomoBatchRelay enforces SSRF REJECT rules (127.0.0.1 & localhost blocked when allowLoopbackTargets is false)",
    async () => {
      let secretHits = 0;
      const secretOrigin = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => {
          secretHits++;
          return new Response("SECRET_LOCAL_DATA", { status: 200 });
        },
      });
      let upstreamHits = 0;
      const upstreamProxy = net.createServer((client) => {
        client.on("error", () => client.destroy());
        let buf = Buffer.alloc(0);
        const onData = (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);
          const end = buf.indexOf("\r\n\r\n");
          if (end < 0) return;
          client.off("data", onData);
          upstreamHits++;
          const firstLine = buf.subarray(0, end).toString("utf8").split("\r\n")[0] ?? "";
          const reqM = firstLine.match(/^[A-Z]+\s+http:\/\/([^:/\s]+):(\d+)(\/[^\s]*)\s+HTTP\/1\.[01]$/i);
          if (!reqM) { client.destroy(); return; }
          const up = net.connect(Number(reqM[2]), reqM[1]!, () => {
            up.write(buf.toString("utf8").replace(`http://${reqM[1]}:${reqM[2]}`, ""));
            client.pipe(up);
            up.pipe(client);
          });
          up.on("error", () => client.destroy());
        };
        client.on("data", onData);
      });
      await new Promise<void>((resolve) => upstreamProxy.listen(0, "127.0.0.1", () => resolve()));
      const upPort = (upstreamProxy.address() as AddressInfo).port;

      const batch = await startMihomoBatchRelay(
        [{ id: "ssrf-node", proxy: { type: "http", host: "127.0.0.1", port: String(upPort), user: "", pass: "" } }],
        { binaryPath: detectedBinary!, allowLoopbackTargets: false, startupTimeoutMs: 8_000 },
      );
      try {
        const port = batch.ports.get("ssrf-node")!;
        expect(port).toBeGreaterThan(0);
        for (const targetUrl of [
          `http://127.0.0.1:${secretOrigin.port}/secret`,
          `http://localhost:${secretOrigin.port}/secret`,
        ]) {
          let status = 0;
          let body = "";
          try {
            const res = await fetch(targetUrl, {
              proxy: `http://127.0.0.1:${port}`,
              signal: AbortSignal.timeout(4_000),
            } as RequestInit);
            status = res.status;
            body = await res.text();
          } catch {
            status = 0;
          }
          expect(status).not.toBe(200);
          expect(body).not.toContain("SECRET_LOCAL_DATA");
        }
        expect(secretHits).toBe(0);
        expect(upstreamHits).toBe(0);
      } finally {
        batch.close();
        upstreamProxy.close();
        secretOrigin.stop(true);
      }
    },
    20_000,
  );

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "startMihomoBatchRelay excludes mid-batch occupied ports from portsMap and records listener bind errors",
    async () => {
      const blocker = net.createServer((s) => s.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
      await new Promise<void>((r) => blocker.listen(0, "127.0.0.1", r));
      const blockedPort = (blocker.address() as AddressInfo).port;
      const upstream = { type: "http" as const, host: "127.0.0.1", port: String(blockedPort), user: "", pass: "" };

      const batch = await startMihomoBatchRelay(
        [
          { id: "ok-first", proxy: upstream },
          { id: "conflict-mid", proxy: upstream, port: blockedPort },
          { id: "ok-last", proxy: upstream },
        ],
        { binaryPath: detectedBinary!, allowLoopbackTargets: true, startupTimeoutMs: 8_000 },
      );
      try {
        expect(batch.ports.has("ok-first")).toBe(true);
        expect(batch.ports.has("ok-last")).toBe(true);
        expect(batch.ports.has("conflict-mid")).toBe(false);
        expect(batch.errors.get("conflict-mid")).toMatch(/listener bind error/i);
        // Log attributed to conflict-mid must NOT leak into ok-first or ok-last
        expect(batch.getLogs("ok-first")).toEqual([]);
        expect(batch.getLogs("ok-last")).toEqual([]);
        expect(batch.getLogs("conflict-mid").some((line) => /in-1/.test(line))).toBe(true);
      } finally {
        batch.close();
        blocker.close();
      }
    },
    20_000,
  );
});
