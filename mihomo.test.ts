import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import net, { type AddressInfo } from "node:net";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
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

describe("Core Mihomo security, SSRF, split-brain & regression coverage", () => {
  const detectedBinary = resolveMihomoBinary()?.path ?? null;

  test("blocks IPv4-mapped IPv6, NAT64, alternative IPv4 encodings, IMDSv2 & Fake-IP hosts across URI, proxy & relay validation", async () => {
    expect(isPrivateOrReservedHost("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("::ffff:7f00:1")).toBe(true);
    expect(isPrivateOrReservedHost("::ffff:a9fe:a9fe")).toBe(true);
    expect(isPrivateOrReservedHost("64:ff9b::127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("0.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("localhost.")).toBe(true);
    expect(isPrivateOrReservedHost("::ffff:0:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedHost("2002:a9fe:a9fe::1")).toBe(true);
    expect(isPrivateOrReservedHost("64:ff9b:1:7f00:0:100:808:808")).toBe(true);
    expect(isPrivateOrReservedHost("2001::1")).toBe(true);
    expect(isPrivateOrReservedHost("2001:db8::1")).toBe(true);
    expect(isPrivateOrReservedHost("100::1")).toBe(true);
    expect(isPrivateOrReservedHost("198.18.4.92")).toBe(true);
    expect(isPrivateOrReservedHost("evil.localhost")).toBe(true);
    expect(isLoopbackServerHost("evil.localhost")).toBe(false);
    expect(isPrivateOrReservedHost("203.0.113.20")).toBe(false);

    expect(isTunFakeIp("fc00::1234")).toBe(true);
    expect(isTunFakeIp("fd00:ec2::254")).toBe(false);

    // Alternative IPv4 encodings, IPv6 transitional loopback, Fake-IP, Alibaba IMDS, and AWS IMDSv2 blocked
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@0x7f000001:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@127.1:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@2852039166:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[64:ff9b::127.0.0.1]:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[2002:7f00:1::1]:443?security=none#x")).toThrow();
    expect(() => parseMihomoUri("vless://11111111-2222-4333-8444-555555555555@[::127.0.0.1]:443?security=none#x")).toThrow();
    expect(() => parseProxySpec("http", "http://2852039166:80")).toThrow(/forbidden/i);

    expect(() => normalizeProxySpec({ type: "http", host: "198.18.0.1", port: "8080", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => normalizeProxySpec({ type: "http", host: "[::ffff:198.18.0.1]", port: "8080", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => normalizeProxySpec({ type: "http", host: "100.100.100.200", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => normalizeProxySpec({ type: "http", host: "[fd00:ec2::254]", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);
    expect(() => normalizeProxySpec({ type: "http", host: "[fc00::1234]", port: "80", user: "", pass: "" })).toThrow(/forbidden/i);

    // Defense-in-depth rejects raw forbidden IPs even when bypassing normalizeProxySpec
    const rawImdsProxy = { type: "http" as const, host: "fd00:ec2::254", port: "80", user: "", pass: "" };
    expect(() => buildMihomoConfig(rawImdsProxy, 26002)).toThrow(/forbidden/i);
    await expect(preResolveEntryHost(rawImdsProxy)).rejects.toThrow(/forbidden/i);
    const rawMetaProxy = { type: "socks5" as const, host: "169.254.169.254", port: "1080", user: "", pass: "" };
    expect(() => buildMihomoConfig(rawMetaProxy, 26003)).toThrow(/forbidden/i);
    await expect(preResolveEntryHost(rawMetaProxy)).rejects.toThrow(/forbidden/i);

    await expect(resolveSafeUpstreamTarget("169.254.169.254")).rejects.toThrow(/forbidden/i);
    await expect(resolveSafeUpstreamTarget("[fd00:ec2::254]")).rejects.toThrow(/forbidden/i);
    await expect(resolveSafeUpstreamTarget("empty-dns.example.net", { lookupFn: async () => [] })).rejects.toThrow(/no usable IP/i);

    // Local Clash URL rejects RFC 8215 NAT64 and private IPs
    expect(() => normalizeLocalClashUrl("http://[64:ff9b:1:cb00:7101:0:7f00:1]:7897")).toThrow(/forbidden|loopback/i);
    expect(() => normalizeLocalClashUrl("http://10.0.0.8:7897")).toThrow(/loopback/i);
  });

  test("rejects trojan://...?security=none, unsafe transports, invalid protocol entries & strips dangerous plugin/WG/SSH keys", () => {
    // Trojan security=none MUST be rejected by both parseMihomoUri and normalizeProxySpec
    expect(() => parseMihomoUri("trojan://pw@93.184.216.34:443?security=none")).toThrow(/TLS|security=none/i);
    expect(() => normalizeProxySpec({
      uri: "trojan://pass123@203.0.113.10:443?security=none",
      mihomo: { type: "trojan", server: "203.0.113.10", port: 443, password: "pass123" },
    })).toThrow(/trojan.*tls/i);

    // Unsupported transports and protocol constraints
    expect(() => parseMihomoUri("trojan://pw@93.184.216.34:443?type=h2")).toThrow(/trojan/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "vmess", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", network: "xhttp" })).toThrow(/xhttp/i);
    expect(() => parseMihomoUri("tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?ip=127.0.0.1")).toThrow();
    expect(() => sanitizeMihomoProxyEntry({
      type: "tuic",
      server: "203.0.113.52",
      port: 443,
      token: "tok",
      ip: "internal.corp.local",
    })).toThrow(/IP literal/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "https", server: "203.0.113.87", port: 443, tls: false })).toThrow(/cannot disable tls/i);
    expect(() => sanitizeMihomoProxyEntry({
      type: "vless",
      server: "203.0.113.97",
      port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      "reality-opts": { "public-key": "4r6e9gT4n1p8mK3yX2wV7qL5jH0cF6bD8aZ9sE1uR2M" },
    })).toThrow(/tls: true/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: "True" as any })).toThrow(/boolean/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, "ech-opts": { enable: 1 } })).toThrow(/boolean/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "ssr", server: "93.184.216.34", port: 443, cipher: "aes-256-cfb", password: "pw" })).toThrow(/protocol/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "hysteria", server: "93.184.216.34", port: 443, "auth-str": "s" })).toThrow(/up and down/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", port: 443, username: "u", password: "p" })).toThrow(/transport/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", "port-range": "8000", username: "u", password: "p" })).toThrow(/port-range/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "mieru", server: "93.184.216.34", port: 8000, "port-range": 8000, username: "u", password: "p" })).toThrow(/port-range/i);
    expect(() => normalizeProxySpec({
      mihomo: { type: "mieru", server: "mieru.example.com", port: 8000, "port-range": "bad-range", username: "u", password: "p" },
    })).toThrow(/port-range/i);

    // SS plugin allowlist, forbidden ca/client-key/cert/private-key stripping & kcptun support
    expect(() => parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("v2ray;tls;host=example.com")}`)).toThrow(/unsupported Shadowsocks plugin/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "ss", server: "93.184.216.34", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "bogus-plugin" })).toThrow(/unsupported Shadowsocks plugin/i);

    const ssWithPlugin = parseProxySpec(
      "ss",
      "ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0@ss.example.com:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bca%3D%2Fetc%2Fpasswd%3Bclient-key%3D%2Fetc%2Fshadow%3Bcert%3D%2Fetc%2Fpasswd%3Bprivate-key%3D%2Fetc%2Fpasswd%3Bhost%3Dcdn.example.com#SS-Plugin",
    )!;
    const ssCfg = buildMihomoConfig(ssWithPlugin, 23460);
    const pluginOpts = (ssCfg.proxies[0] as Record<string, any>)["plugin-opts"] as Record<string, unknown>;
    expect(pluginOpts?.mode).toBe("websocket");
    expect(pluginOpts?.host).toBe("cdn.example.com");
    expect(pluginOpts?.ca).toBeUndefined();
    expect(pluginOpts?.["client-key"]).toBeUndefined();
    expect(pluginOpts?.cert).toBeUndefined();
    expect(pluginOpts?.["private-key"]).toBeUndefined();

    const ssSanCert = sanitizeMihomoProxyEntry({
      type: "ss",
      server: "93.184.216.34",
      port: 443,
      cipher: "aes-256-gcm",
      password: "pw",
      plugin: "v2ray-plugin",
      "plugin-opts": {
        mode: "websocket",
        tls: true,
        host: "example.com",
        cert: "/etc/passwd",
        "private-key": "/etc/passwd",
        private_key: "/etc/shadow",
        key: "/etc/hosts",
      },
    });
    const ssSanOpts = ssSanCert.config["plugin-opts"] as Record<string, unknown>;
    expect(ssSanOpts.cert).toBeUndefined();
    expect(ssSanOpts["private-key"]).toBeUndefined();
    expect(ssSanOpts.private_key).toBeUndefined();
    expect(ssSanOpts.key).toBeUndefined();

    const kcptunSpec = parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("kcptun;key=MyKcpSecretKey123;crypt=aes;nocomp=1")}`)!;
    const kcptunCfg = buildMihomoConfig(kcptunSpec, 26201).proxies[0]!;
    expect((kcptunCfg["plugin-opts"] as Record<string, unknown>)?.key).toBe("MyKcpSecretKey123");
    expect((kcptunCfg["plugin-opts"] as Record<string, unknown>)?.nocomp).toBe(true);

    // WireGuard dns stripping, peer loopback rejection, preshared-key canonicalization & allowed-ips default
    expect(() => sanitizeMihomoProxyEntry({
      type: "wireguard",
      server: "wg.example.com",
      port: 51820,
      "private-key": "k",
      peers: [{ server: "127.0.0.1", port: 51820, "public-key": "pk" }],
    })).toThrow();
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

    const wgPeersSan = sanitizeMihomoProxyEntry({
      type: "wireguard",
      ip: "172.16.0.2",
      "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "pre-shared-key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
      peers: [{ server: "93.184.216.34", port: 51820, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" }],
    });
    const wgPeer0 = (wgPeersSan.config.peers as Array<Record<string, unknown>>)[0]!;
    expect(wgPeer0["allowed-ips"]).toEqual(["0.0.0.0/0", "::/0"]);
    expect(wgPeer0["pre-shared-key"]).toBe("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
    expect(wgPeersSan.config["pre-shared-key"]).toBeUndefined();

    // SSH allows inline PEM private-key while stripping private-key-path and rejecting local filesystem paths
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
    expect(() => sanitizeMihomoProxyEntry({ type: "ssh", server: "203.0.113.70", port: 22, username: "ops", "private-key": "/etc/passwd" })).toThrow(/inline PEM/i);
    expect(() => sanitizeMihomoProxyEntry({ type: "ssh", server: "203.0.113.70", port: 22, username: "ops", "private-key": "~/.ssh/id_ed25519" })).toThrow(/inline PEM/i);

    // Canonical normalizations: http+tls -> https, https servername scrub, socks5 sni drop, hysteria auth_str, vmess alterid, httpupgrade rewrite, URL defaults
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

    const httpsClean = sanitizeMihomoProxyEntry({ type: "https", server: "203.0.113.117", port: 443, servername: "   " });
    expect(httpsClean.config.servername).toBeUndefined();
    expect(httpsClean.config.sni).toBe("203.0.113.117");

    const hy1Auth = sanitizeMihomoProxyEntry({ type: "hysteria", server: "93.184.216.34", port: 443, auth_str: "secret-hy1", up: "50 Mbps", down: "100 Mbps" });
    expect(hy1Auth.config["auth-str"]).toBe("secret-hy1");
    expect(hy1Auth.config.auth_str).toBeUndefined();

    const s5Clean = sanitizeMihomoProxyEntry({ type: "socks5", server: "93.184.216.34", port: 1080, tls: true, sni: "ignored.example.com", servername: "ignored.example.com" });
    expect(s5Clean.config.sni).toBeUndefined();
    expect(s5Clean.config.servername).toBeUndefined();

    const vmLower = sanitizeMihomoProxyEntry({ type: "vmess", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", alterid: 16 });
    expect(vmLower.config.alterId).toBe(16);
    expect(vmLower.config.cipher).toBe("auto");

    const huSan = sanitizeMihomoProxyEntry({
      type: "vless",
      server: "93.184.216.34",
      port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      tls: true,
      network: "httpupgrade",
      "ws-opts": { path: "/hu", headers: { HOST: "cdn.hu.example.com" } },
    });
    expect(huSan.config.network).toBe("ws");
    expect((huSan.config["ws-opts"] as Record<string, unknown>)?.["v2ray-http-upgrade"]).toBe(true);
    expect(((huSan.config["ws-opts"] as any)?.headers as Record<string, unknown>)?.Host).toBe("cdn.hu.example.com");

    expect(parseProxySpec("http", "https://u:p@proxy.example")).toMatchObject({ type: "https", host: "proxy.example", port: "443" });
    expect(parseProxySpec("http", "http://u:p@proxy.example")).toMatchObject({ type: "http", host: "proxy.example", port: "80" });
    expect(parseMihomoUri(`ss://${Buffer.from("aes-256-gcm:pw80").toString("base64")}@203.0.113.54:80#SS80`).port).toBe(80);
    expect((parseMihomoUri("hy2://pw@hy-ws.example.com:443?sni=%20%20%20") as any).tls?.serverName).toBe("hy-ws.example.com");
    const vmessEmptySni = parseMihomoUri(
      "vmess://" + Buffer.from(JSON.stringify({
        v: "2", add: "203.0.113.63", port: 443, id: "11111111-1111-4111-8111-111111111111",
        net: "ws", host: "cdn.example.net", tls: "tls", sni: "",
      })).toString("base64"),
    );
    expect((vmessEmptySni as any).tls?.serverName).toBe("cdn.example.net");
  });

  test("normalizeProxySpec split-brain, nested case-sensitivity, weak-type booleans & idempotence defenses", () => {
    // Protocol/host/skip-cert-verify/tls/reality/credentials/tuic.ip split-brain
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=none",
      mihomo: { type: "socks5", server: "10.0.0.99", port: 1080, username: "evil", password: "pw" },
    })).toThrow(/match/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=tls&allowInsecure=0",
      mihomo: { type: "vless", server: "203.0.113.1", port: 443, uuid: "11111111-2222-4333-8444-555555555555", tls: true, "skip-cert-verify": true },
    })).toThrow(/skip-cert-verify/i);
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

    // 4-way split-brain: dual-key sni/servername conflict, missing SNI, SS cipher downgrade, socks5 tls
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

    // Strict per-protocol SNI key, WS Host SNI hijack, transport mismatch, VMess cipher, Hy2 obfs, TUIC disable-sni, WG PSK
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
      mihomo: { type: "vless", server: "1.1.1.1", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "ws", "ws-opts": { headers: { Host: "evil.com" } } },
    })).toThrow(/ws-opts Host/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&type=ws&host=cdn.cloudflare.com",
      mihomo: { type: "vless", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "ws" },
    })).toThrow(/ws-opts Host/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&type=ws&host=cdn.cloudflare.com",
      mihomo: { type: "vless", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "tcp", servername: "cdn.cloudflare.com" },
    })).toThrow(/network transport/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2",
      mihomo: { type: "vless", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, network: "http", "http-opts": { path: ["/h2"] } },
    })).toThrow(/transport/i);
    expect(() => normalizeProxySpec({
      uri: "vmess://" + Buffer.from(JSON.stringify({ v: "2", add: "203.0.113.10", port: 443, id: "11111111-1111-4111-8111-111111111111", scy: "aes-128-gcm", net: "tcp", tls: "tls", sni: "203.0.113.10" })).toString("base64"),
      mihomo: { type: "vmess", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", cipher: "zero", tls: true, servername: "203.0.113.10" },
    })).toThrow(/vmess cipher/i);
    expect(() => normalizeProxySpec({
      uri: "hysteria2://pw@203.0.113.10:443?sni=203.0.113.10&obfs=salamander&obfs-password=secret",
      mihomo: { type: "hysteria2", server: "203.0.113.10", port: 443, password: "pw", sni: "203.0.113.10" },
    })).toThrow(/hysteria2 obfs/i);
    expect(() => normalizeProxySpec({
      uri: "tuic://11111111-1111-4111-8111-111111111111:pw@203.0.113.10:443",
      mihomo: { type: "tuic", server: "203.0.113.10", port: 443, uuid: "11111111-1111-4111-8111-111111111111", password: "pw", "disable-sni": true },
    })).toThrow(/disable-sni/i);
    expect(() => normalizeProxySpec({
      uri: "tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?disable_sni=yes",
      mihomo: { type: "tuic", server: "tuic.example.com", port: 443, uuid: "11111111-1111-4111-8111-111111111111", password: "pw", "disable-sni": false },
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

    // Trojan+WS without sni, SS plugin mismatches, https fingerprint, VLESS+WS explicit sni
    expect(() => normalizeProxySpec({
      uri: "trojan://pass123@203.0.113.112:443?type=ws&host=cdn.good.com",
      mihomo: { type: "trojan", server: "203.0.113.112", port: 443, password: "pass123", network: "ws", "ws-opts": { headers: { Host: "cdn.good.com" } } },
    })).toThrow(/SNI is missing/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("v2ray-plugin;tls;host=cdn.good.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret" },
    })).toThrow(/plugin/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket;tls;host=good.example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: true, host: "evil.example.com" } },
    })).toThrow(/plugin-opts host/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.10:443?plugin=${encodeURIComponent("obfs-local;obfs=tls;obfs-host=good.example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.10", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "obfs", "plugin-opts": { mode: "http", host: "good.example.com" } },
    })).toThrow(/plugin-opts mode/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket; tls=true;host=example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.112", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: false, host: "example.com" } },
    })).toThrow(/plugin tls/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("shadow-tls;host=example.com;password=realpw")}`,
      mihomo: { type: "ss", server: "203.0.113.112", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "shadow-tls", "plugin-opts": { host: "example.com", password: "wrongpw" } },
    })).toThrow(/plugin-opts password/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:secret").toString("base64")}@203.0.113.112:443?plugin=${encodeURIComponent("v2ray-plugin;mode=websocket;tls;host=good.example.com")}`,
      mihomo: { type: "ss", server: "203.0.113.112", port: 443, cipher: "aes-256-gcm", password: "secret", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: true, host: "good.example.com", headers: { Host: "evil.example.com" } } },
    })).toThrow(/headers Host/i);
    expect(() => normalizeProxySpec({
      uri: `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:8388?plugin=obfs-local%3Bobfs-host%3Dbing.com`,
      mihomo: { type: "ss", server: "93.184.216.34", port: 8388, cipher: "aes-256-gcm", password: "pw", plugin: "obfs", "plugin-opts": { host: "bing.com" } },
    })).toThrow(/mode is required/i);
    expect(() => normalizeProxySpec({
      uri: "https://93.184.216.34:443",
      mihomo: { type: "http", server: "93.184.216.34", port: 443, tls: true, fingerprint: "00".repeat(32) },
    })).toThrow(/fingerprint/i);
    expect(() => normalizeProxySpec({
      uri: "vless://11111111-1111-1111-1111-111111111111@edge.real-server.test:443?security=tls&sni=edge.real-server.test&type=ws&host=cdn.cf.test&path=%2Fws",
      mihomo: { type: "vless", server: "edge.real-server.test", port: 443, uuid: "11111111-1111-1111-1111-111111111111", tls: true, network: "ws", "ws-opts": { path: "/ws", headers: { Host: "cdn.cf.test" } } },
    })).toThrow(/SNI/i);

    // Nested option case-insensitivity, weak-typed booleans, fingerprint/name-cert-verify/shadow-tls version, ech-opts/headers/ss-opts/ports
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
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com",
      mihomo: { type: "ss", server: "example.com", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: true, host: "example.com", fingerprint: "aa".repeat(32) } },
    })).toThrow(/fingerprint/i);
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com",
      mihomo: { type: "ss", server: "example.com", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "v2ray-plugin", "plugin-opts": { mode: "websocket", tls: true, host: "example.com", "name-cert-verify": "attacker.com" } },
    })).toThrow(/name-cert-verify/i);
    expect(() => normalizeProxySpec({
      uri: "ss://YWVzLTI1Ni1nY206cHc=@example.com:443?plugin=shadow-tls%3Bhost%3Dexample.com%3Bpassword%3Dspw%3Bversion%3D3",
      mihomo: { type: "ss", server: "example.com", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "shadow-tls", "plugin-opts": { host: "example.com", password: "spw", version: 2 } },
    })).toThrow(/version/i);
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

    // Valid round-trips & idempotence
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

    const vlessHuUri = "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&sni=cdn.example.com&type=httpupgrade&host=cdn.example.com&path=%2Fhu";
    const vlessHuBuilt = buildMihomoConfig(parseProxySpec("vless", vlessHuUri)!, 26001).proxies[0]!;
    expect(vlessHuBuilt.network).toBe("ws");
    expect((vlessHuBuilt["ws-opts"] as Record<string, unknown>)?.["v2ray-http-upgrade"]).toBe(true);
    expect(() => normalizeProxySpec({ uri: vlessHuUri, mihomo: vlessHuBuilt })).not.toThrow();

    const httpsOnce = normalizeProxySpec({ mihomo: { type: "https", server: "203.0.113.51", port: 8443, username: "u", password: "p" } })!;
    const httpsTwice = normalizeProxySpec(httpsOnce)!;
    expect(httpsOnce.type).toBe("https");
    expect(httpsTwice.type).toBe("https");

    const loopbackStd1 = normalizeProxySpec({ uri: "http://127.0.0.1:8080", mihomo: { type: "http", server: "127.0.0.1", port: 8080 } })!;
    expect(normalizeProxySpec(loopbackStd1)!.host).toBe("127.0.0.1");

    const mieru1 = normalizeProxySpec({ mihomo: { type: "mieru", server: "203.0.113.116", port: 1999, "port-range": "2000-2010", transport: "TCP", username: "u", password: "p" } })!;
    const mieru2 = normalizeProxySpec(mieru1)!;
    expect(mieru1.port).toBe("2000");
    expect(mieru2.port).toBe("2000");
    expect(mieru1.mihomo?.port).toBeUndefined();

    // proxyIdentityKey distinguishes Mihomo config differences
    const ssA = normalizeProxySpec({ mihomo: { type: "ss", server: "203.0.113.70", port: 8388, cipher: "aes-256-gcm", password: "secret", "udp-over-tcp": false } })!;
    const ssB = normalizeProxySpec({ mihomo: { type: "ss", server: "203.0.113.70", port: 8388, cipher: "aes-256-gcm", password: "secret", "udp-over-tcp": true } })!;
    expect(proxyIdentityKey(ssA)).not.toBe(proxyIdentityKey(ssB));
  });

  test("proxyRedactedLabel, collectProxySecrets & sanitizeMihomoLogLine redact secrets without boundary leaks", () => {
    // Case-insensitive host match & spaced path + Base64 VMess UUID scrubbing
    expect(proxyRedactedLabel({
      type: "http",
      host: "Proxy.Example.COM",
      port: "8080",
      user: "",
      pass: "",
      label: "Node proxy.example.com",
    })).not.toContain("proxy.example.com");

    const vmessSecrets = collectProxySecrets(parseProxySpec("vmess", SAMPLES.vmessWs)!);
    const scrubbedPath = sanitizeMihomoLogLine(
      "dial failed /Users/Alice Smith/Library/Application Support/AliasMode/config.json uuid=22222222-2222-4222-8222-222222222222",
      vmessSecrets,
    );
    expect(scrubbedPath).not.toContain("22222222-2222-4222-8222-222222222222");
    expect(scrubbedPath).not.toContain("Alice Smith");
    expect(scrubbedPath).toContain("[path]");

    // Trojan #fragment, HY2 obfs-password, VLESS Reality pbk, SIP002 plugin secrets
    const trojanPwLabel = parseProxySpec("trojan", "trojan://SuperSecretPw99@trojan.example.com:443#SuperSecretPw99")!;
    expect(proxyRedactedLabel(trojanPwLabel)).not.toContain("SuperSecretPw99");
    const hy2ObfsLabel = parseProxySpec("hysteria2", "hy2://pass123@hy.example.com:443?obfs=salamander&obfs-password=SecretObfs999#SecretObfs999")!;
    expect(proxyRedactedLabel(hy2ObfsLabel)).not.toContain("SecretObfs999");
    const vlessPbkLabel = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@v.example.com:443?security=reality&pbk=SecretRealityPubKey999#SecretRealityPubKey999")!;
    expect(proxyRedactedLabel(vlessPbkLabel)).not.toContain("SecretRealityPubKey999");

    const ssPluginSecret = parseProxySpec("ss", "ss://YWVzLTI1Ni1nY206c3Mtc2VjcmV0@ss.example.com:8388?plugin=shadow-tls%3Bhost%3Dcdn.example.com%3Bpassword%3DSecretPluginPw88#SecretPluginPw88")!;
    expect(proxyRedactedLabel(ssPluginSecret)).not.toContain("SecretPluginPw88");
    expect(collectProxySecrets(ssPluginSecret)).toContain("SecretPluginPw88");

    const kcptunNorm = normalizeProxySpec({
      mihomo: { type: "ss", server: "93.184.216.34", port: 443, cipher: "aes-256-gcm", password: "pw", plugin: "kcptun", "plugin-opts": { key: "MyKcpSecretKey123", crypt: "aes", nocomp: true } },
      label: "Node-MyKcpSecretKey123",
    })!;
    expect(proxyRedactedLabel(kcptunNorm)).toMatch(/^ss-[a-f0-9]{8}$/);
    expect(collectProxySecrets(kcptunNorm)).toContain("MyKcpSecretKey123");

    // Base64 ss://#ss://, bare Base64 SS payload + percent-literal, unpadded & URL-safe Base64 SS
    const b64Creds = Buffer.from("aes-256-gcm:ssMainSecret@203.0.113.10:8388").toString("base64");
    const ssLeak = parseProxySpec("ss", `ss://${b64Creds}#ss://${b64Creds}`)!;
    expect(proxyRedactedLabel(ssLeak)).toMatch(/^ss-[a-f0-9]{8}$/);

    const b64Seg = Buffer.from("aes-256-gcm:BareSecret88").toString("base64");
    const ssBare = parseProxySpec("ss", `ss://${b64Seg}@203.0.113.83:8388#${b64Seg}`)!;
    expect(proxyRedactedLabel(ssBare)).toMatch(/^ss-[a-f0-9]{8}$/);
    expect(labelContainsProxySecret(`100% Fast ss%3A%2F%2F${b64Seg}`, ssBare)).toBe(true);

    const rawSsCred = Buffer.from("aes-256-gcm:p+w/Secret==").toString("base64");
    const unpaddedUrlSafe = rawSsCred.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    const ssUrlSafeProxy = parseProxySpec("ss", `ss://${rawSsCred}@203.0.113.86:8388#${unpaddedUrlSafe}`)!;
    expect(collectProxySecrets(ssUrlSafeProxy)).toContain(unpaddedUrlSafe);
    expect(labelContainsProxySecret(unpaddedUrlSafe, ssUrlSafeProxy)).toBe(true);
    expect(proxyRedactedLabel(ssUrlSafeProxy)).toMatch(/^ss-[a-f0-9]{8}$/);

    // Chained preProxy & cross-hop preProxy.label secret redaction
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

    const crossHopChain = normalizeProxySpec({
      uri: "vless://99999999-8888-7777-6666-555555555555@203.0.113.80:443?security=none#SafeLanding",
      preProxy: { type: "http", host: "203.0.113.81", port: "8080", user: "", pass: "", label: "Leak_99999999-8888-7777-6666-555555555555" },
    })!;
    expect(proxyRedactedLabel(crossHopChain)).not.toContain("99999999-8888-7777-6666-555555555555");

    // Hysteria v1 obfs, WG publickey/public_key/unpadded/URL-safe priv, truncated UUID, SSR protocol-param, WS/HTTP header tokens
    const hy1 = normalizeProxySpec({
      mihomo: { type: "hysteria", server: "203.0.113.61", port: 443, "auth-str": "Hy1AuthSecret", obfs: "Hy1ObfsSecret777", up: "50 Mbps", down: "100 Mbps" },
      label: "Hy1ObfsSecret777",
    })!;
    expect(collectProxySecrets(hy1)).toContain("Hy1ObfsSecret777");
    expect(labelContainsProxySecret("Hy1ObfsSecret777", hy1)).toBe(true);
    expect(proxyRedactedLabel(hy1)).toMatch(/^hysteria-[a-f0-9]{8}$/);

    const wgWithPub = parseProxySpec("wireguard", "wg://PrivKeySecretABC@203.0.113.62:51820?publickey=PeerPubSecretXYZ#PeerPubSecretXYZ")!;
    expect(collectProxySecrets(wgWithPub)).toContain("PeerPubSecretXYZ");
    expect(proxyRedactedLabel(wgWithPub)).toMatch(/^wireguard-[a-f0-9]{8}$/);
    const wgUnderscore = parseProxySpec("wireguard", "wg://PrivK1234@203.0.113.84:51820?public_key=WgUnderscorePub99#WgUnderscorePub99")!;
    expect(collectProxySecrets(wgUnderscore)).toContain("WgUnderscorePub99");
    expect(proxyRedactedLabel(wgUnderscore)).toMatch(/^wireguard-[a-f0-9]{8}$/);

    const wgPriv = "cG9zMXh5ejEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm8=";
    const wgSpec = normalizeProxySpec({
      mihomo: { type: "wireguard", server: "93.184.216.34", port: 51820, "private-key": wgPriv, "public-key": "pub1234567890123456789012345678901234567890=" },
    })!;
    expect(proxyRedactedLabel({ ...wgSpec, label: wgPriv.slice(0, -1) })).toMatch(/^wireguard-[a-f0-9]{8}$/);

    const wgUrlSafePriv = "aB+cD/eF1234567890abcdefGHIJKLMNOPQRSTUVWX0=";
    const wgUrlSafeSpec = normalizeProxySpec({
      mihomo: { type: "wireguard", server: "93.184.216.34", port: 51820, "private-key": wgUrlSafePriv, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" },
    })!;
    const urlSafeUnpadded = wgUrlSafePriv.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(sanitizeMihomoLogLine("wg=" + urlSafeUnpadded, collectProxySecrets(wgUrlSafeSpec))).not.toContain(urlSafeUnpadded);
    expect(proxyRedactedLabel({ ...wgUrlSafeSpec, label: "WG-" + urlSafeUnpadded.slice(0, 16) })).toMatch(/^wireguard-[a-f0-9]{8}$/);

    const vlessUuidSpec = parseProxySpec("vless", "vless://a1b2c3d4-e5f6-4789-9abc-def012345678@93.184.216.34:443?security=tls")!;
    expect(proxyRedactedLabel({ ...vlessUuidSpec, label: "HK-a1b2c3d4-e5f6-4789-9abc-def01234567" })).toMatch(/^vless-[a-f0-9]{8}$/);

    const ssrParam = normalizeProxySpec({
      mihomo: { type: "ssr", server: "203.0.113.85", port: 443, cipher: "aes-256-cfb", password: "ssrpw", protocol: "auth_aes128_md5", obfs: "tls1.2_ticket_auth", "protocol-param": "SsrUserToken777:pass" },
      label: "SsrUserToken777:pass",
    })!;
    expect(collectProxySecrets(ssrParam)).toContain("SsrUserToken777:pass");
    expect(proxyRedactedLabel(ssrParam)).toMatch(/^ssr-[a-f0-9]{8}$/);

    const wsAuth = normalizeProxySpec({
      mihomo: { type: "vless", server: "203.0.113.63", port: 443, uuid: "11111111-2222-4333-8444-555555555555", network: "ws", "ws-opts": { path: "/ws", headers: { Authorization: "Bearer TopHeaderSecret999" } } },
      label: "Bearer TopHeaderSecret999",
    })!;
    expect(collectProxySecrets(wsAuth)).toContain("Bearer TopHeaderSecret999");
    expect(proxyRedactedLabel(wsAuth)).toMatch(/^vless-[a-f0-9]{8}$/);

    const arrHeaderProxy = normalizeProxySpec({
      mihomo: { type: "vless", server: "203.0.113.82", port: 443, uuid: "11111111-2222-4333-8444-555555555555", network: "http", "http-opts": { headers: { Authorization: ["Bearer HttpArraySecret999"] } } },
      label: "Bearer HttpArraySecret999",
    })!;
    expect(collectProxySecrets(arrHeaderProxy)).toContain("Bearer HttpArraySecret999");
    expect(proxyRedactedLabel(arrHeaderProxy)).toMatch(/^vless-[a-f0-9]{8}$/);

    const jwtTok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSig99";
    const hdrTokenSpec = normalizeProxySpec({
      mihomo: {
        type: "vless",
        server: "93.184.216.34",
        port: 443,
        uuid: "11111111-1111-4111-8111-111111111111",
        network: "ws",
        "ws-opts": { path: "/ws", headers: { Authorization: `Bearer ${jwtTok}`, Cookie: "sid=MySuperSecretCookieTok99" } },
      },
    })!;
    expect(proxyRedactedLabel({ ...hdrTokenSpec, label: "HK-" + jwtTok.slice(0, 20) })).toMatch(/^vless-[a-f0-9]{8}$/);
    expect(proxyRedactedLabel({ ...hdrTokenSpec, label: "HK-MySuperSecretCookieTok99" })).toMatch(/^vless-[a-f0-9]{8}$/);

    // SSH PEM boundary tests: multiline, single-line, compact 64-char slice, hyphen-prefixed, 42/22/15-char Ed25519, encrypted PEM
    const pemBodyLine = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
    const sshPemProxy = normalizeProxySpec({
      mihomo: { type: "ssh", server: "203.0.113.81", port: 22, username: "ops", "private-key": `-----BEGIN OPENSSH PRIVATE KEY-----\n${pemBodyLine}\n-----END OPENSSH PRIVATE KEY-----` },
      label: pemBodyLine,
    })!;
    expect(collectProxySecrets(sshPemProxy)).toContain(pemBodyLine);
    expect(proxyRedactedLabel(sshPemProxy)).toMatch(/^ssh-[a-f0-9]{8}$/);

    const singleLinePem = "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjEAAAAABG5vbmU= -----END OPENSSH PRIVATE KEY-----";
    const sshSingleLine = normalizeProxySpec({
      label: "Node b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
      mihomo: { type: "ssh", server: "203.0.113.82", port: 22, username: "alice", "private-key": singleLinePem },
    })!;
    expect(proxyRedactedLabel(sshSingleLine)).not.toContain("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=");
    expect(sanitizeMihomoLogLine("err: b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", collectProxySecrets(sshSingleLine))).not.toContain("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=");

    const compactBody = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const compactPem = `-----BEGIN OPENSSH PRIVATE KEY-----${compactBody}-----END OPENSSH PRIVATE KEY-----`;
    const sshCompact = normalizeProxySpec({
      label: `Slice ${compactBody.slice(10, 74)}`,
      mihomo: { type: "ssh", server: "203.0.113.95", port: 22, username: "bob", "private-key": compactPem },
    })!;
    expect(proxyRedactedLabel(sshCompact)).not.toContain(compactBody.slice(10, 74));
    expect(labelContainsProxySecret("-----BEGIN OPENSSH PRIVATE KEY-----", sshCompact)).toBe(true);
    expect(sanitizeMihomoLogLine(`private-key=${compactPem}`)).not.toContain(compactBody.slice(0, 20));

    const edBody = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz";
    const sshEd = normalizeProxySpec({
      label: `Key-${edBody}`,
      mihomo: { type: "ssh", server: "203.0.113.113", port: 22, username: "ops", "private-key": `-----BEGIN OPENSSH PRIVATE KEY-----\n${edBody}\n-----END OPENSSH PRIVATE KEY-----` },
    })!;
    expect(proxyRedactedLabel(sshEd)).not.toContain(edBody);
    expect(labelContainsProxySecret(`ssh-${edBody.slice(0, 24)}`, sshEd)).toBe(true);
    expect(sanitizeMihomoLogLine(`leak=${edBody.slice(16, 48)}`, collectProxySecrets(sshEd))).not.toContain(edBody.slice(16, 48));

    const ed = "MC4CAQAwBQYDK2VwBCIEIriNkXWWHLQtArLOTS/pR41abcdefgh1234567890XYZ";
    const sshEdSpec = normalizeProxySpec({
      mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "u", "private-key": `-----BEGIN PRIVATE KEY-----\n${ed}\n-----END PRIVATE KEY-----` },
    })!;
    const ed42 = ed.slice(21, 63);
    expect(sanitizeMihomoLogLine("err " + ed42, collectProxySecrets(sshEdSpec))).not.toContain(ed42);
    expect(proxyRedactedLabel({ ...sshEdSpec, label: "mysshkey1" + ed.slice(25, 47) + "us" })).toMatch(/^ssh-[a-f0-9]{8}$/);

    const ed15Body = "MC4CAQAwBQYDK2VwBCIEIJ1234567890abcdefGHIJKLMNOPQRSTUVWX01234567";
    const ssh15Spec = normalizeProxySpec({
      mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": `-----BEGIN PRIVATE KEY-----\n${ed15Body}\n-----END PRIVATE KEY-----` },
    })!;
    expect(proxyRedactedLabel({ ...ssh15Spec, label: "hkIJ1234567890abc" })).toMatch(/^ssh-[a-f0-9]{8}$/);

    const encPemBody = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVm";
    const encPem = `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n${encPemBody}\n-----END RSA PRIVATE KEY-----`;
    const encSsh = normalizeProxySpec({ mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": encPem } })!;
    expect(sanitizeMihomoLogLine("err " + encPemBody.slice(10, 42), collectProxySecrets(encSsh))).not.toContain(encPemBody.slice(10, 42));

    const encSinglePem = `-----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,0123456789ABCDEF ${encPemBody} -----END RSA PRIVATE KEY-----`;
    const encSingleSsh = normalizeProxySpec({ mihomo: { type: "ssh", server: "93.184.216.34", port: 22, username: "ops", "private-key": encSinglePem } })!;
    expect(sanitizeMihomoLogLine("err " + encPemBody.slice(12, 44), collectProxySecrets(encSingleSsh))).not.toContain(encPemBody.slice(12, 44));
    expect(proxyRedactedLabel({ ...encSingleSsh, label: "x" + encPemBody.slice(12, 30) })).toMatch(/^ssh-[a-f0-9]{8}$/);

    // Log sanitization edge cases: passphrase, vmess://, @/slash passwords, escaped quotes, wg:// before `)`
    const scrubbedFallback = sanitizeMihomoLogLine(
      'private-key-passphrase="MySecretPassphrase!" uri="vmess://eyJ2IjoiMiIsImFkZCI6IjEuMi4zLjQifQ==" url="http://u:pa/ss@1.2.3.4:8080"',
      [],
    );
    expect(scrubbedFallback).not.toContain("MySecretPassphrase");
    expect(scrubbedFallback).not.toContain("eyJ2IjoiMiIsImFkZCI6IjEuMi4zLjQifQ==");
    expect(scrubbedFallback).not.toContain("pa/ss");
    expect(sanitizeMihomoLogLine("dial http://u:p@ssword@93.184.216.34:8080 failed")).not.toContain("ssword");
    expect(sanitizeMihomoLogLine("dial http://u:p@ss/word@93.184.216.34:8080/path failed")).not.toContain("ss/word");
    expect(sanitizeMihomoLogLine("(wg://aB3/dE5+fG7=secretKey@203.0.113.10:51820): timeout")).not.toContain("secretKey");
    expect(sanitizeMihomoLogLine('private-key-passphrase="foo\\"barTopSecret"')).not.toContain("barTopSecret");
    expect(sanitizeMihomoLogLine('msg="err {\\"password\\":\\"SuperSecretPw123\\"}"')).not.toContain("SuperSecretPw123");
    expect(sanitizeMihomoLogLine('msg="err \\"http://alice:s3cr3t/pass@203.0.113.10:8080\\""')).not.toContain("s3cr3t");
  });

  test("buildMihomoSubprocessEnv allowlist, buildMihomoConfig SSRF/IPv6/DNS rules & outbound DoH Fake-IP resolution", async () => {
    // Minimal Mihomo subprocess environment allowlist strips dangerous Clash/proxy override vars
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
    expect(cleanEnv.HOME).toBe("/tmp/h");
    expect(cleanEnv.LANG).toBe("en_US.UTF-8");
    expect(cleanEnv.LC_ALL).toBe("C.UTF-8");
    expect(cleanEnv.SAFE_PATHS).toBeUndefined();
    expect(cleanEnv.CLASH_CONFIG_STRING).toBeUndefined();
    expect(cleanEnv.CLASH_OVERRIDE_EXTERNAL_CONTROLLER).toBeUndefined();
    expect(cleanEnv.SKIP_SAFE_PATH_CHECK).toBeUndefined();
    expect(cleanEnv.DISABLE_SYSTEM_CA).toBeUndefined();
    expect(cleanEnv.HTTP_PROXY).toBeUndefined();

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

    // Domain-based ALIASMODE_MIHOMO_DNS preserves pure-IP default-nameserver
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

    // Complete IPv4/IPv6/domain SSRF reject rules & IPv6 enabled & trailing-dot host normalization
    const ipv6Proxy = normalizeProxySpec({ type: "http", host: "[2606:4700:0000::ABCD]", port: "8080", user: "", pass: "" })!;
    expect(ipv6Proxy.host).toBe("2606:4700::abcd");
    const cfg = buildMihomoConfig(ipv6Proxy, 25001, {
      predefinedHosts: { "Local.Test.": ["93.184.216.34"] },
    });
    expect(cfg.ipv6).toBe(true);
    expect(cfg.dns.ipv6).toBe(true);
    expect(cfg.hosts?.["local.test"]).toBe("93.184.216.34");
    expect(cfg.hosts?.["local.test."]).toBeUndefined();
    expect(cfg.rules).toContain("DOMAIN,localhost,REJECT");
    expect(cfg.rules).toContain("DOMAIN-SUFFIX,localhost,REJECT");
    expect(cfg.rules).toContain("DOMAIN,metadata.google.internal,REJECT");
    expect(cfg.rules).toContain("DOMAIN,metadata,REJECT");
    expect(cfg.rules).toContain("IP-CIDR,0.0.0.0/8,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR,100.100.100.200/32,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::/96,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::/128,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::1/128,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,fe80::/10,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,fc00::/7,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,64:ff9b::/96,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,64:ff9b:1::/48,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,2002::/16,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::ffff:0:0:0/96,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::ffff:127.0.0.0/104,REJECT,no-resolve");
    expect(cfg.rules).toContain("IP-CIDR6,::ffff:169.254.0.0/112,REJECT,no-resolve");

    // Protocol transport & TUIC config emission
    const directTuic = parseProxySpec("tuic", "tuic://11111111-1111-4111-8111-111111111111:pw@tuic.example.com:443?disable_sni=1&ip=203.0.113.115")!;
    const tuicOut = buildMihomoConfig(directTuic, 18891).proxies[0]!;
    expect(tuicOut["disable-sni"]).toBe(true);
    expect(tuicOut.sni).toBeUndefined();
    expect(tuicOut.ip).toBe("203.0.113.115");

    const vlessHttp = buildMihomoConfig(parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:80?security=none&type=http&path=%2Fhttp&host=a.example.com")!, 26101).proxies[0]!;
    expect(vlessHttp.network).toBe("http");
    expect((vlessHttp["http-opts"] as Record<string, unknown>)?.path).toEqual(["/http"]);
    const vlessH2 = buildMihomoConfig(parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2&host=a.example.com")!, 26102).proxies[0]!;
    expect(vlessH2.network).toBe("h2");

    // Outbound IPv4 usability filter & preResolveEntryHost / resolveSafeUpstreamTarget / resolvePublicIpsViaDoh
    expect(isUsableResolvedIpv4("10.0.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("100.64.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("224.0.0.1")).toBe(false);
    expect(isUsableResolvedIpv4("169.254.169.254")).toBe(false);
    expect(isUsableResolvedIpv4("1.1.1.1")).toBe(true);

    const domainProxy = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@evil-rebind.internal:443?security=none")!;
    await expect(preResolveEntryHost(domainProxy, { lookupFn: async () => [{ address: "127.0.0.1" }] })).rejects.toThrow(/forbidden|private/i);
    await expect(preResolveEntryHost(domainProxy, { lookupFn: async () => [{ address: "169.254.169.254" }] })).rejects.toThrow(/forbidden|private/i);

    const fakeIpLookup = async () => [{ address: "198.18.4.92", family: 4 }];
    const dohPublicFetch = (async () => Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] })) as unknown as typeof fetch;
    const dohLoopbackFetch = (async () => Response.json({ Answer: [{ type: 1, data: "127.0.0.1" }] })) as unknown as typeof fetch;

    const publicDomainProxy = parseProxySpec("vless", "vless://11111111-2222-4333-8444-555555555555@edge.cloudflare-test.net:443?security=tls")!;
    const resolvedMap = await preResolveEntryHost(publicDomainProxy, { lookupFn: fakeIpLookup, dohFetchFn: dohPublicFetch });
    expect(resolvedMap["edge.cloudflare-test.net"]).toEqual(["93.184.216.34"]);
    await expect(preResolveEntryHost(publicDomainProxy, { lookupFn: fakeIpLookup, dohFetchFn: dohLoopbackFetch })).rejects.toThrow(/forbidden|private/i);

    const safeUp = await resolveSafeUpstreamTarget("proxy.cloudflare-test.net", { lookupFn: fakeIpLookup, dohFetchFn: dohPublicFetch });
    expect(safeUp.records?.[0]?.address).toBe("93.184.216.34");
    await expect(resolveSafeUpstreamTarget("rebind.cloudflare-test.net", { lookupFn: fakeIpLookup, dohFetchFn: dohLoopbackFetch })).rejects.toThrow(/forbidden|private/i);

    const wgPeersProxy = normalizeProxySpec({
      mihomo: {
        type: "wireguard",
        server: "203.0.113.53",
        port: 51820,
        "private-key": "privkey123",
        peers: [{ server: "peer.cloudflare-test.net", port: 51820, "public-key": "pubkey123" }],
      },
    })!;
    const wgResolved = await preResolveEntryHost(wgPeersProxy, { lookupFn: fakeIpLookup, dohFetchFn: dohPublicFetch });
    expect(wgResolved["peer.cloudflare-test.net"]).toEqual(["93.184.216.34"]);

    const dualFakeIps = await preResolveEntryHost(
      { type: "https", host: "dual-fake.example.net", port: "443", user: "", pass: "" },
      { lookupFn: async () => [{ address: "198.18.0.5" }, { address: "fc00::42" }], dohFetchFn: dohPublicFetch },
    );
    expect(dualFakeIps["dual-fake.example.net"]).toEqual(["93.184.216.34"]);

    // DoH allSettled fail-closed & AAAA & empty DoH
    let callIdx = 0;
    const mixedDohFetch = (async (url: string | URL | Request) => {
      callIdx++;
      if (String(url).startsWith("https://223.5.5.5")) return Response.json({ Answer: [{ type: 1, data: "127.0.0.1" }] });
      return Response.json({ Answer: [{ type: 1, data: "93.184.216.34" }] });
    }) as unknown as typeof fetch;
    const mixedDoh = await resolvePublicIpsViaDoh("mixed-rebind.example.net", { fetchFn: mixedDohFetch });
    expect(mixedDoh.sawForbidden).toBe(true);
    expect(mixedDoh.publicIps).toEqual([]);
    expect(callIdx).toBeGreaterThanOrEqual(4);

    const aaaaOnlyFetch = (async (url: string | URL | Request) => {
      if (String(url).includes("type=AAAA")) return Response.json({ Answer: [{ type: 28, data: "2606:4700::6810:7c60" }] });
      return Response.json({ Answer: [] });
    }) as unknown as typeof fetch;
    const aaaaDoh = await resolvePublicIpsViaDoh("ipv6-only.example.net", { fetchFn: aaaaOnlyFetch });
    expect(aaaaDoh.sawForbidden).toBe(false);
    expect(aaaaDoh.publicIps).toEqual(["2606:4700::6810:7c60"]);

    const emptyDohFetch = (async () => Response.json({ Answer: [] })) as unknown as typeof fetch;
    await expect(resolveSafeUpstreamTarget("empty-doh.example.net", { lookupFn: fakeIpLookup, dohFetchFn: emptyDohFetch })).rejects.toThrow(/public IP via DoH/i);
    await expect(preResolveEntryHost(
      parseProxySpec("vless", "vless://11111111-1111-1111-1111-111111111111@internal-nas.corp.lan:443?security=none")!,
      { lookupFn: async () => [{ address: "198.18.0.42" }], dohFetchFn: (async () => Response.json({ Status: 3 })) as unknown as typeof fetch },
    )).rejects.toThrow(/forbidden|private/i);

    // Trailing-dot FQDN & OutboundHostSsrfError hides hostname; PRERESOLVE=0 fails closed; NXDOMAIN produces zero unhandledRejection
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

    const prevPre = process.env.ALIASMODE_MIHOMO_PRERESOLVE;
    process.env.ALIASMODE_MIHOMO_PRERESOLVE = "0";
    try {
      await expect(preResolveEntryHost(
        { type: "https", host: "transient-fail.provider.net", port: "443", user: "", pass: "" },
        { lookupFn: async () => { throw new Error("EAI_AGAIN"); } },
      )).rejects.toThrow(/forbidden|private|public/i);
    } finally {
      if (prevPre === undefined) delete process.env.ALIASMODE_MIHOMO_PRERESOLVE;
      else process.env.ALIASMODE_MIHOMO_PRERESOLVE = prevPre;
    }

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
  });

  test("managed binary tamper detection, corrupt .zip cleanup, proxy-check error classification & local-network migration", async () => {
    // Bidirectional managed binary status test (valid SHA-256 -> same-size 1-byte flip -> truncated)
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

      const flippedBytes = Buffer.from(validBytes);
      flippedBytes[flippedBytes.length - 2] = flippedBytes[flippedBytes.length - 2]! ^ 0x01;
      await Bun.sleep(15);
      writeFileSync(binPath, flippedBytes, { mode: 0o755 });
      const sameLenTampered = mihomoKernelStatus(tamperRoot, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, process.platform, process.arch, { specOverride: mockSpec });
      expect(sameLenTampered.installed).toBe(true);
      expect(sameLenTampered.verified).toBe(false);

      writeFileSync(binPath, "tampered-bytes", { mode: 0o755 });
      const diffLenTampered = mihomoKernelStatus(tamperRoot, { ALIASMODE_MIHOMO_NO_SYSTEM: "1" }, process.platform, process.arch, { specOverride: mockSpec });
      expect(diffLenTampered.installed).toBe(true);
      expect(diffLenTampered.verified).toBe(false);
    } finally {
      rmSync(tamperRoot, { recursive: true, force: true });
    }

    // Corrupt .zip archive fails cleanly and leaves zero stage leftovers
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
      expect(readdirSync(winFailRoot).filter((name) => name.includes("stage"))).toEqual([]);
    } finally {
      rmSync(winFailRoot, { recursive: true, force: true });
    }

    // Legacy routeNodesViaSingBox migration & TUN trailing-slash normalization
    const netDir = mkdtempSync(join(tmpdir(), "aliasmode-net-migrate-"));
    try {
      const legacyFile = join(netDir, "network-settings.json");
      writeFileSync(legacyFile, JSON.stringify({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaSingBox: false }));
      expect(readLocalNetworkSettings(legacyFile).routeNodesViaMihomo).toBe(false);
    } finally {
      rmSync(netDir, { recursive: true, force: true });
    }
    const tunRulesNoDoubleSlash = buildClashTunRuleList("/tmp/am-r8", {
      platform: "darwin",
      browserRoot: "/tmp/am-r8/browser/",
      runtimesRoot: "/tmp/am-r8/runtimes/",
      includeHostExternalBinary: false,
    });
    expect(tunRulesNoDoubleSlash.some((r) => r.includes("//"))).toBe(false);

    // proxy-check: x509 unknown authority -> connection_failed (https & socks5); SSRF -> dns_failed
    const certFail = await checkProxy(
      { type: "https", host: "203.0.113.89", port: "443", user: "", pass: "" },
      {
        attempts: 1,
        measureLatency: false,
        skipDirect: true,
        specRelayFactory: async (_px, opts) => {
          opts?.log?.("x509: certificate signed by unknown authority");
          return { port: 1, close: () => {} };
        },
        fetchFn: (async () => { throw new Error("x509: certificate signed by unknown authority"); }) as unknown as typeof fetch,
      },
    );
    expect(certFail.status).toBe("failed");
    expect(certFail.reason).toBe("connection_failed");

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

    const nxCheck = await checkProxy(
      { type: "https", host: "203.0.113.96", port: "443", user: "", pass: "" },
      {
        attempts: 1,
        measureLatency: false,
        skipDirect: true,
        specRelayFactory: async () => { throw new Error("outbound proxy host could not be safely resolved to a non-private public IP"); },
      },
    );
    expect(nxCheck.status).toBe("failed");
    expect(nxCheck.reason).toBe("dns_failed");
  });

  test("Launcher survivor persona integrity, Firefox relay parity, local profile-edits & UI routes", async () => {
    // Firefox engine parity: needsProxyRelay true for VLESS, authenticated HTTPS & chained, false for direct
    const ffDirect = buildNewProfile({ name: "FF-Direct", engine: "firefox" }, () => false);
    const ffVless = buildNewProfile({ name: "FF-VLESS", engine: "firefox", proxy: parseProxySpec("vless", SAMPLES.vlessReality)! }, () => false);
    const ffHttps = buildNewProfile({ name: "FF-HTTPS", engine: "firefox", proxy: { type: "https", host: "tls.example.com", port: "8443", user: "u", pass: "p" } }, () => false);
    const ffChained = buildNewProfile({
      name: "FF-Chain",
      engine: "firefox",
      proxy: normalizeProxySpec({ type: "socks5", host: "203.0.113.10", port: "1080", user: "u", pass: "p", preProxy: parseProxySpec("vless", SAMPLES.vlessReality)! })!,
    }, () => false);
    expect(needsProxyRelay(ffDirect)).toBe(false);
    expect(needsProxyRelay(ffVless)).toBe(true);
    expect(needsProxyRelay(ffHttps)).toBe(true);
    expect(needsProxyRelay(ffChained)).toBe(true);

    // Chained preProxy.label redacted in launchPersona
    const baseP = buildNewProfile({ name: "ChainPersona", group: "default" }, () => false);
    const chainedOuterSecret = normalizeProxySpec({
      uri: "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.93:443?security=none#SafeOuter",
      preProxy: { type: "http", host: "203.0.113.94", port: "8080", user: "", pass: "", label: "OuterLeak_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
    })!;
    expect(launchPersona({ ...baseP, proxy: chainedOuterSecret }).proxy?.preProxy?.label).toBeUndefined();

    // Local applyProfileEdits supports direct, local-clash, object set.proxy, and preservePreProxy
    const localProf = buildNewProfile({
      name: "LocalEdit",
      proxy: { type: "socks5", host: "203.0.113.10", port: "1080", user: "u1", pass: "p1", preProxy: parseProxySpec("vless", SAMPLES.vlessReality)! },
    }, () => false);
    const localClashCopy = structuredClone(localProf);
    applyProfileEdits(localClashCopy, { proxyType: "local-clash", proxy: "127.0.0.1:7897" }, { preservePreProxy: true });
    expect(localClashCopy.proxy?.mode).toBe("local-clash");
    expect(applyProfileEdits(localClashCopy, { proxyMode: "direct" })).toBe(true);
    expect(localClashCopy.proxy).toBeNull();
    expect(applyProfileEdits(localClashCopy, { proxy: { type: "socks5", host: "203.0.113.101", port: "1080", user: "", pass: "" } })).toBe(true);
    expect(localClashCopy.proxy?.host).toBe("203.0.113.101");

    // Launcher survivor checks: legacy 2dee2f5 survivor, tampered persona rejection, hot-edited password & label edits
    const survDir = mkdtempSync(join(tmpdir(), "aliasmode-surv-"));
    const survStore = new ProfileStore(join(survDir, "profiles.sqlite"));
    try {
      const launcher = new Launcher({ store: survStore, dataRoot: join(survDir, "user-data"), headless: true });
      const sha = "a".repeat(64);
      const legacyProfile = buildNewProfile({
        name: "Legacy Proxied",
        proxy: { type: "socks5", host: "203.0.113.90", port: "1080", user: "u", pass: "p", label: "203.0.113.90:1080" },
      }, (id) => !!survStore.getProfile(id));
      survStore.upsertProfile(legacyProfile);
      const { proxyDigest: _d, proxyRedacted: _r, ...basePersona } = launchPersona(legacyProfile);
      const legacyDigest = (launcher as any).launchPersonaDigest(legacyProfile, sha, false, undefined, undefined, true);
      const legacyLaunch = {
        profileId: legacyProfile.id,
        engine: legacyProfile.engine,
        pid: process.pid,
        debugPort: 9222,
        ws: "ws://127.0.0.1:9222/devtools/browser/legacy",
        startedAt: Date.now(),
        binaryPath: "/fake/chrome",
        binarySha256: sha,
        userDataDir: join(survDir, "user-data", legacyProfile.id),
        headless: false,
        personaDigest: legacyDigest,
        persona: { ...basePersona, proxy: legacyProfile.proxy },
      };
      expect(() => (launcher as any).assertStoredLaunchPersona(legacyProfile, legacyLaunch, sha)).not.toThrow();

      // Backfilled 2dee2f5 survivor still passes assertStoredLaunchPersona
      const backfilledLaunch = { ...legacyLaunch, persona: launchPersona(legacyProfile) };
      expect(() => (launcher as any).assertStoredLaunchPersona(legacyProfile, backfilledLaunch, sha)).not.toThrow();

      // Tampered launch.persona.proxy: null or credential injection rejected
      expect(launchedProfile(legacyProfile, { persona: { ...backfilledLaunch.persona, proxy: null } }).proxy).toBeNull();
      const injectedPersona = {
        ...backfilledLaunch.persona,
        proxy: { ...backfilledLaunch.persona.proxy!, user: "attacker", pass: "evilpass", mihomo: { type: "http" as const, server: "203.0.113.90", port: 1080 } },
      };
      const injectedLaunch = {
        ...backfilledLaunch,
        personaDigest: (launcher as any).launchPersonaDigest(legacyProfile, sha, false, undefined, backfilledLaunch.persona.proxyDigest),
        persona: injectedPersona,
      };
      const resolvedInjected = launchedProfile(legacyProfile, injectedLaunch);
      expect(resolvedInjected.proxy?.user).toBe("");
      expect(resolvedInjected.proxy?.pass).toBe("");
      expect(resolvedInjected.proxy?.mihomo).toBeUndefined();
      expect(() => (launcher as any).assertStoredLaunchPersona(legacyProfile, injectedLaunch, sha)).toThrow(/unexpected unredacted/i);

      // Hot-changed password on redacted survivor detected as durable mismatch
      const startedAt = Date.now();
      survStore.recordLaunch({
        ...backfilledLaunch,
        debugPort: 9223,
        startedAt,
        personaDigest: (launcher as any).launchPersonaDigest(legacyProfile, sha, false, undefined, backfilledLaunch.persona.proxyDigest),
      });
      survStore.upsertProfile({ ...legacyProfile, proxy: { ...legacyProfile.proxy!, pass: "changed-while-running" } });
      (launcher as any).approvedBinarySha256 = () => sha;
      expect((launcher as any).survivorPolicyMismatch(legacyProfile.id, `9223:${startedAt}`)).toMatch(/credentials changed|relay cannot be restored/i);

      // Stripping unsigned proxyRedacted flag still fails closed on password rotation
      const rotatedLaunch = {
        ...backfilledLaunch,
        debugPort: 9224,
        relayPort: 18082,
        personaDigest: (launcher as any).launchPersonaDigest(legacyProfile, sha, false),
        persona: { ...backfilledLaunch.persona, proxyRedacted: undefined },
      };
      await expect((launcher as any).ensureSurvivorRelay(
        { ...legacyProfile, proxy: { ...legacyProfile.proxy!, pass: "rotated-secret" } },
        rotatedLaunch,
      )).rejects.toThrow(/relay_setup|proxy relay/i);

      // Label-only edit keeps launch-time label and restores full credentials
      const labelProf = buildNewProfile({
        name: "Label Edit Survivor",
        proxy: { type: "socks5", host: "203.0.113.91", port: "1080", user: "lbluser", pass: "lblpass", label: "OldLabel" },
      }, (id) => !!survStore.getProfile(id));
      const labelPersona = launchPersona(labelProf);
      const labelLaunch = {
        ...backfilledLaunch,
        profileId: labelProf.id,
        personaDigest: (launcher as any).launchPersonaDigest(labelProf, sha, false, undefined, labelPersona.proxyDigest),
        persona: labelPersona,
      };
      const updatedLabelProf = { ...labelProf, proxy: { ...labelProf.proxy!, label: "NewLabel" } };
      const resolvedLbl = launchedProfile(updatedLabelProf, labelLaunch);
      expect(resolvedLbl.proxy?.user).toBe("lbluser");
      expect(resolvedLbl.proxy?.pass).toBe("lblpass");
      expect(resolvedLbl.proxy?.label).toBe("OldLabel");
      expect(() => (launcher as any).assertStoredLaunchPersona(updatedLabelProf, labelLaunch, sha)).not.toThrow();

      // Hot-edited survivor (unauthenticated -> authenticated with unchanged label) passes assertStoredLaunchPersona
      const hotProf = buildNewProfile({
        name: "Hot-Edit Survivor",
        proxy: { type: "http", host: "93.184.216.34", port: "8080", user: "", pass: "", label: "US-East" },
      }, (id) => !!survStore.getProfile(id));
      const hotPersona = launchPersona(hotProf);
      const hotLaunch = {
        ...backfilledLaunch,
        profileId: hotProf.id,
        personaDigest: (launcher as any).launchPersonaDigest(hotProf, sha, false, undefined, hotPersona.proxyDigest),
        persona: hotPersona,
      };
      expect(() => (launcher as any).assertStoredLaunchPersona(
        { ...hotProf, proxy: { type: "http", host: "93.184.216.34", port: "8080", user: "us", pass: "secret2", label: "US-East" } },
        hotLaunch,
        sha,
      )).not.toThrow();

      // Chained 2dee2f5 survivor with host-bearing preProxy.label passes Pass 2 after backfill
      const chainedLegacy = {
        ...legacyProfile,
        id: "r9chain1",
        proxy: {
          type: "socks5" as const,
          host: "203.0.113.70",
          port: "1080",
          user: "u2",
          pass: "p2",
          label: "SafeExit",
          preProxy: { type: "http" as const, host: "transit.example.com", port: "8080", user: "tu", pass: "tp", label: "transit.example.com:8080" },
        },
      };
      survStore.upsertProfile(chainedLegacy);
      const chainedLegacyLaunch = {
        ...backfilledLaunch,
        profileId: chainedLegacy.id,
        personaDigest: (launcher as any).launchPersonaDigest(chainedLegacy, sha, false, undefined, undefined, true),
        persona: launchPersona(chainedLegacy),
      };
      expect(() => (launcher as any).assertStoredLaunchPersona(chainedLegacy, chainedLegacyLaunch, sha)).not.toThrow();
    } finally {
      survStore.close();
      rmSync(survDir, { recursive: true, force: true });
    }

    // Local UI API tests: /ui/api/profiles/:id, /check-proxy, /update (Snell, preProxy, local-clash), /network external binary
    const uiDir = mkdtempSync(join(tmpdir(), "aliasmode-ui-core-"));
    const uiStore = new ProfileStore(join(uiDir, "profiles.sqlite"));
    try {
      const uiLauncher = new Launcher({ store: uiStore, headless: true });
      const vlessProf = buildNewProfile({
        name: "Original Name",
        proxy: normalizeProxySpec({
          label: "My-VLESS-Label",
          mihomo: { type: "vless", server: "203.0.113.88", port: 443, uuid: "11111111-2222-4333-8444-555555555555", tls: true, servername: "cdn.example.com" },
        })!,
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(vlessProf);

      const crossOriginGet = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${vlessProf.id}`, { method: "GET", headers: { Origin: "https://evil.example" } }),
        uiLauncher,
        uiStore,
      );
      expect(crossOriginGet?.status).toBe(403);

      const getRes = await handleUiRequest(new Request(`http://127.0.0.1:41999/ui/api/profiles/${vlessProf.id}`, { method: "GET" }), uiLauncher, uiStore);
      expect(getRes?.status).toBe(200);
      expect(getRes?.headers.get("cache-control")).toBe("no-store");
      const getBody = await getRes!.json() as { profile: Record<string, unknown> };
      expect(getBody.profile.proxyMihomo).toBeUndefined();
      expect(getBody.profile.preProxyMihomo).toBeUndefined();

      let checkedProxy: any = null;
      const checkRes = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${vlessProf.id}/check-proxy`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: "{}",
        }),
        uiLauncher,
        uiStore,
        {
          proxyCheck: async (px) => {
            checkedProxy = px;
            return { status: "working", attempts: 1, successes: 1, ip: "203.0.113.88", country: "US", latencyMs: 15 };
          },
        },
      );
      expect(checkRes?.status).toBe(200);
      expect(checkedProxy?.mihomo?.uuid).toBe("11111111-2222-4333-8444-555555555555");
      expect(checkedProxy?.label).toBe("My-VLESS-Label");

      const renameRes = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${vlessProf.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: JSON.stringify({ set: { name: "Renamed Only" } }),
        }),
        uiLauncher,
        uiStore,
      );
      expect(renameRes?.status).toBe(200);
      const afterRename = uiStore.getProfile(vlessProf.id)!;
      expect(afterRename.name).toBe("Renamed Only");
      expect(afterRename.proxy?.label).toBe("My-VLESS-Label");
      expect(afterRename.proxy?.mihomo?.uuid).toBe("11111111-2222-4333-8444-555555555555");

      // Native Snell profile preserves psk across dashboard edit
      const snellProf = buildNewProfile({
        name: "Snell-Orig",
        proxy: normalizeProxySpec({ type: "snell", host: "snell.example.com", port: "443", mihomo: { type: "snell", server: "snell.example.com", port: 443, psk: "snell-psk-secret", version: 4 } })!,
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(snellProf);
      const snellEditRes = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellProf.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ set: { name: "Snell-Renamed", proxyMode: "node", proxyType: "snell", proxy: "snell.example.com:443", preProxyMode: "none", preProxy: "" } }),
        }),
        uiLauncher,
        uiStore,
      );
      expect(snellEditRes?.status).toBe(200);
      expect(uiStore.getProfile(snellProf.id)?.proxy?.mihomo?.psk).toBe("snell-psk-secret");

      // Pre-proxy override, clear & local-clash strip
      const snellChained = buildNewProfile({
        name: "Snell Chain Profile",
        proxy: { type: "http", host: "203.0.113.75", port: "8080", user: "u1", pass: "p1", preProxy: { mihomo: { type: "snell", server: "203.0.113.76", port: 8443, psk: "snell-psk-r7", version: 4 } } },
      }, (id) => !!uiStore.getProfile(id));
      uiStore.upsertProfile(snellChained);

      checkedProxy = null;
      const checkManualPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ preProxyMode: "node", preProxyType: "snell", preProxy: "198.51.100.9:8080:u:p" }),
        }),
        uiLauncher,
        uiStore,
        {
          proxyCheck: async (px) => {
            checkedProxy = px;
            return { status: "working", successes: 1, attempts: 1, ip: "198.51.100.9", latencyMs: 12, country: "US" };
          },
        },
      );
      expect(checkManualPre?.status).toBe(200);
      expect(checkedProxy?.preProxy?.type).toBe("http");
      expect(checkedProxy?.preProxy?.host).toBe("198.51.100.9");

      checkedProxy = null;
      const checkClearedPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/check-proxy`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ preProxyMode: "node", preProxy: "" }),
        }),
        uiLauncher,
        uiStore,
        {
          proxyCheck: async (px) => {
            checkedProxy = px;
            return { status: "working", successes: 1, attempts: 1, ip: "203.0.113.75", latencyMs: 12, country: "US" };
          },
        },
      );
      expect(checkClearedPre?.status).toBe(200);
      expect(checkedProxy?.preProxy).toBeUndefined();

      const updateManualPre = await handleUiRequest(
        new Request(`http://127.0.0.1:50400/ui/api/profiles/${snellChained.id}/update`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ set: { preProxyMode: "node", preProxyType: "snell", preProxy: "198.51.100.10:8080:u2:p2", timezone: "UTC" } }),
        }),
        uiLauncher,
        uiStore,
      );
      expect(updateManualPre?.status).toBe(200);
      expect(uiStore.getProfile(snellChained.id)?.proxy?.preProxy?.type).toBe("http");

      const toLocalClash = await handleUiRequest(
        new Request(`http://127.0.0.1:41999/ui/api/profiles/${snellChained.id}/update`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1:41999" },
          body: JSON.stringify({ set: { proxy: "local-clash://" } }),
        }),
        uiLauncher,
        uiStore,
      );
      expect(toLocalClash?.status).toBe(200);
      expect(uiStore.getProfile(snellChained.id)?.proxy?.mode).toBe("local-clash");
      expect(uiStore.getProfile(snellChained.id)?.proxy?.preProxy).toBeUndefined();

      // /ui/api/network includes external ALIASMODE_MIHOMO_PATH binary in TUN rules
      const fakeExtBin = join(uiDir, "ext-mihomo");
      writeFileSync(fakeExtBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      const prevBinEnv = process.env.ALIASMODE_MIHOMO_PATH;
      process.env.ALIASMODE_MIHOMO_PATH = fakeExtBin;
      try {
        const netRes = await handleUiRequest(
          new Request("http://127.0.0.1:50400/ui/api/network"),
          uiLauncher,
          uiStore,
          { paths: { root: uiDir, browser: join(uiDir, "browser") } as any },
        );
        expect(netRes?.status).toBe(200);
        const netJson = (await netRes!.json()) as { clashTunRules: string };
        expect(netJson.clashTunRules).toContain("ext-mihomo");
      } finally {
        if (prevBinEnv === undefined) delete process.env.ALIASMODE_MIHOMO_PATH;
        else process.env.ALIASMODE_MIHOMO_PATH = prevBinEnv;
      }
    } finally {
      uiStore.close();
      rmSync(uiDir, { recursive: true, force: true });
    }
  });

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "startMihomoRelay rejects occupied HTTP and fake SOCKS5 fixed loopback ports without premature config unlink",
    async () => {
      const httpBlocker = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("not-mihomo") });
      const fakeSocks = net.createServer((sock) => {
        sock.once("data", () => { sock.write(Buffer.from([0x05, 0x00])); });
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

  test.skipIf(!detectedBinary || !existsSync(detectedBinary))(
    "real Mihomo `mihomo -t` validation, IPv6 [::1] dial & IPv6 ULA [fd00:ec2::254] REJECT",
    async () => {
      const tDir = mkdtempSync(join(tmpdir(), "am-core-mihomo-t-"));
      try {
        const validSpecs = [
          normalizeProxySpec({
            mihomo: { type: "vless", server: "2606:4700:0000::abcd", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: true, "skip-cert-verify": undefined },
          })!,
          normalizeProxySpec({
            mihomo: { type: "mieru", server: "203.0.113.74", port: 2000, "port-range": "2000-2010", transport: "TCP", username: "mu", password: "mp" },
          })!,
          parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws`)!,
          parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:8388?plugin=obfs-local%3Bobfs-host%3Dbing.com`)!,
          normalizeProxySpec({
            mihomo: { type: "wireguard", ip: "172.16.0.2", "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", peers: [{ server: "93.184.216.34", port: 51820, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" }] },
          })!,
          normalizeProxySpec({
            mihomo: {
              type: "wireguard",
              ip: "172.16.0.3",
              "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              peers: [
                { server: "93.184.216.34", port: 51820, "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" },
                { server: "93.184.216.35", port: 51821, "public-key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" },
              ],
            },
          })!,
          parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:80?security=none&type=http&path=%2Fhttp&host=a.example.com")!,
          parseProxySpec("vless", "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&type=h2&path=%2Fh2&host=a.example.com")!,
          parseProxySpec("ss", `ss://${Buffer.from("aes-256-gcm:pw").toString("base64")}@93.184.216.34:443?plugin=${encodeURIComponent("kcptun;key=MyKcpSecretKey123;crypt=aes;nocomp=1")}`)!,
          normalizeProxySpec({
            mihomo: {
              type: "vless",
              server: "93.184.216.34",
              port: 443,
              uuid: "11111111-1111-4111-8111-111111111111",
              tls: true,
              network: "httpupgrade",
              "ws-opts": { path: "/hu", headers: { HOST: "cdn.hu.example.com" } },
            },
          })!,
          normalizeProxySpec({ mihomo: { type: "vmess", server: "93.184.216.34", port: 443, uuid: "11111111-1111-4111-8111-111111111111", alterid: 0 } })!,
          normalizeProxySpec({ mihomo: { type: "wireguard", server: "93.184.216.34", port: 51820, "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" } })!,
          normalizeProxySpec({
            mihomo: { type: "vless", server: "203.0.113.71", port: 443, uuid: "11111111-2222-4333-8444-555555555555", network: "http", "http-opts": { path: ["/api"], headers: { Authorization: ["Bearer-BlockSecret99"], "X-Auth-Token": ["Bearer-InlineSecret88"] } } },
          })!,
        ];
        for (let idx = 0; idx < validSpecs.length; idx++) {
          const cfgPath = join(tDir, `valid-${idx}.json`);
          writeFileSync(cfgPath, JSON.stringify(buildMihomoConfig(validSpecs[idx]!, 19100 + idx), null, 2));
          const res = Bun.spawnSync([detectedBinary!, "-t", "-d", tDir, "-f", cfgPath]);
          expect(res.exitCode, `valid-${idx}: ${res.stdout.toString()} ${res.stderr.toString()}`).toBe(0);
        }

        // Canonicalized invalid WireGuard preshared-key / peers PSK rejected by real `mihomo -t`
        const wgBadPsk = normalizeProxySpec({
          mihomo: {
            type: "wireguard",
            server: "93.184.216.34",
            port: 51820,
            ip: "172.16.0.2",
            "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "preshared-key": "NOT_VALID_BASE64_AT_ALL!!!",
          },
        })!;
        const wgBadPath = join(tDir, "wg-bad-psk.json");
        writeFileSync(wgBadPath, JSON.stringify(buildMihomoConfig(wgBadPsk, 19140), null, 2));
        expect(Bun.spawnSync([detectedBinary!, "-t", "-d", tDir, "-f", wgBadPath]).exitCode).not.toBe(0);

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
        writeFileSync(wgPeersBadPath, JSON.stringify(buildMihomoConfig(wgPeersBadPsk, 19141), null, 2));
        expect(Bun.spawnSync([detectedBinary!, "-t", "-d", tDir, "-f", wgPeersBadPath]).exitCode).not.toBe(0);
      } finally {
        rmSync(tDir, { recursive: true, force: true });
      }

      // Real Mihomo dialing local [::1] HTTP CONNECT proxy + blocking AWS IPv6 IMDSv2 [fd00:ec2::254] via fc00::/7 REJECT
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
    },
    25_000,
  );
});
