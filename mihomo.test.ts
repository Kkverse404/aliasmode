import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import net, { type AddressInfo } from "node:net";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync, brotliCompressSync } from "node:zlib";
import { AppConfigStore } from "./app-config.ts";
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
import { checkProxy } from "./proxy-check.ts";
import { applyProfileEdits } from "./profile-edits.ts";
import {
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

      const networkCsrf = await handleUiRequest(
        new Request("http://127.0.0.1:50400/ui/api/network", {
          method: "POST",
          headers: { Origin: "null", "Content-Type": "application/json" },
          body: "{}",
        }),
        {} as any,
        store,
      );
      expect(networkCsrf?.status).toBe(403);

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


  test("applies local profile edits and preserves a per-profile Mihomo chain", () => {
    const profile = buildNewProfile({
      name: "Local profile",
      proxy: parseProxySpec("socks5", "socks5://user:pass@203.0.113.10:1080")!,
    }, () => false);
    const preProxy = parseProxySpec("vless", SAMPLES.vlessReality)!;
    expect(applyProfileEdits(profile, { proxy: "203.0.113.20:1080:new-user:new-pass", proxyType: "socks5" }, { preservePreProxy: true })).toBe(true);
    profile.proxy = normalizeProxySpec({ ...profile.proxy!, preProxy })!;
    expect(applyProfileEdits(profile, { name: "Renamed" }, { preservePreProxy: true })).toBe(false);
    expect(profile.name).toBe("Renamed");
    expect(profile.proxy?.host).toBe("203.0.113.20");
    expect(profile.proxy?.preProxy?.type).toBe("vless");
  });

  test("builds redacted local network settings and TUN bypass rules", () => {
    const settings = readLocalNetworkSettings(join(tmpdir(), "aliasmode-missing-settings.json"));
    expect(settings.routeNodesViaMihomo).toBe(true);
    expect(normalizeLocalClashUrl("127.0.0.1:7897")).toBe("http://127.0.0.1:7897");
    expect(redactLocalNetworkSettings({ localClashUrl: "http://user:secret@127.0.0.1:7897", routeNodesViaMihomo: true })).toEqual({
      localClashUrl: "http://127.0.0.1:7897",
      routeNodesViaMihomo: true,
    });
    const rules = buildClashTunRuleList("/tmp/aliasmode-state", { platform: "linux", includeHostExternalBinary: false });
    expect(rules.some((rule) => rule.includes("IN-TYPE,TUN") && rule.includes("mihomo"))).toBe(true);
    expect(rules.some((rule) => rule.includes("chrome"))).toBe(true);
    expect(rules.some((rule) => rule.includes("firefox"))).toBe(true);
  });
});
