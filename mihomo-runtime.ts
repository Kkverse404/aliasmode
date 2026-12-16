/**
 * Managed Mihomo (Clash Meta) sidecar runtime and isolated loopback relay lifecycle.
 *
 * GPL-3.0 Isolation:
 *   Mihomo is GPL-3.0 third-party software and is NEVER committed or bundled into
 *   Apache-2.0 AliasMode installers. AliasMode locates an existing verified binary or
 *   downloads a pinned MetaCubeX/mihomo release asset on demand, verifies BOTH the
 *   archive SHA-256 and unpacked executable SHA-256, and re-hashes the managed binary
 *   before every spawn.
 *
 * Concurrency & Leak Safety:
 *   - Each active relay runs in its own 0700 ephemeral directory under
 *     `<tmpdir>/aliasmode-mihomo-runs/run-<pid>-<hex>` with an `owner.pid` marker and
 *     `store-selected: false` / `store-fake-ip: false` (zero `cache.db` contention).
 *   - `sweepStaleMihomoRuns()` ONLY scans `aliasmode-mihomo-runs/run-<pid>-*` and ONLY
 *     removes directories whose owner PID is confirmed dead (`ESRCH`), never touching
 *     live sibling processes or unrelated temp directories.
 *   - Plaintext `config.json` (0600) is unlinked immediately after Mihomo finishes booting
 *     and passes readiness verification.
 *   - Stdout/stderr are line-buffered and scrubbed with `collectProxySecrets` + regex
 *     redaction before forwarding to logs.
 */

import net from "node:net";
import { lookup as dnsLookup } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { dlopen, FFIType, ptr, read } from "bun:ffi";
import {
  chmodSync,
  closeSync,
  existsSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { renameWhenUnlocked, windowsSystemTool } from "./browser-install.ts";
import { buildMihomoConfig, flattenProxyChain } from "./mihomo-config.ts";
import {
  decodeBase64Flexible,
  isForbiddenRemoteServerHost,
  isLoopbackServerHost,
  isPrivateOrReservedHost,
  isTunFakeIp,
} from "./mihomo-uri.ts";
import { extractZipTo } from "./unzip.ts";
import type { ProxyRelay, RelayOptions } from "./proxy-relay.ts";
import type { ProxySpec } from "./types.ts";

const execFileAsync = promisify(execFile);

export const MIHOMO_VERSION = "v1.19.34";
const RELEASE_BASE = `https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}`;
const MAX_GUNZIP_BYTES = 128 * 1024 * 1024;
const RUNS_SUBDIR_NAME = "aliasmode-mihomo-runs";
const RUN_DIR_RE = /^run-(\d+)-[a-f0-9]+$/i;
const MAX_PORT_BIND_RETRIES = 3;

export interface MihomoBuildSpec {
  version: string;
  dir: string;
  archiveKind: "gz" | "zip";
  url: string;
  archiveSha256: string;
  size: number;
  executable: string;
  executableSha256: string;
  executableSize: number;
}

export const MIHOMO_BUILD_SPECS: Record<string, MihomoBuildSpec> = {
  "win32-x64": {
    version: MIHOMO_VERSION,
    dir: `mihomo-${MIHOMO_VERSION}`,
    archiveKind: "zip",
    url: `${RELEASE_BASE}/mihomo-windows-amd64-compatible-${MIHOMO_VERSION}.zip`,
    archiveSha256: "cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79",
    size: 22_417_383,
    executable: "mihomo.exe",
    executableSha256: "5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147",
    executableSize: 61_192_704,
  },
  "darwin-arm64": {
    version: MIHOMO_VERSION,
    dir: `mihomo-${MIHOMO_VERSION}`,
    archiveKind: "gz",
    url: `${RELEASE_BASE}/mihomo-darwin-arm64-${MIHOMO_VERSION}.gz`,
    archiveSha256: "1a7a20eca63fbbaec90137717465bfde488d0db2a3a79b8fadebf9b2545b6e4c",
    size: 20_649_699,
    executable: "mihomo",
    executableSha256: "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34",
    executableSize: 56_698_738,
  },
  "darwin-x64": {
    version: MIHOMO_VERSION,
    dir: `mihomo-${MIHOMO_VERSION}`,
    archiveKind: "gz",
    url: `${RELEASE_BASE}/mihomo-darwin-amd64-compatible-${MIHOMO_VERSION}.gz`,
    archiveSha256: "703bceaa494732fa456f47e6ac2f06bf0bc5593d4c927d5f61e10f1a31039c37",
    size: 22_213_898,
    executable: "mihomo",
    executableSha256: "3be524b2d34da2caaaac35dec0de3aa8c793add9994a4140dbac048543f7202d",
    executableSize: 60_839_648,
  },
  "linux-x64": {
    version: MIHOMO_VERSION,
    dir: `mihomo-${MIHOMO_VERSION}`,
    archiveKind: "gz",
    url: `${RELEASE_BASE}/mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz`,
    archiveSha256: "2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06",
    size: 22_766_457,
    executable: "mihomo",
    executableSha256: "5b6644c487e5dffae86b0e0e9bb5cec445579a3a9d03977c09576fee2aeefc01",
    executableSize: 61_948_030,
  },
};

export function mihomoBuildSpec(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): MihomoBuildSpec | null {
  return MIHOMO_BUILD_SPECS[`${platform}-${arch}`] ?? null;
}

let configuredRuntimeRoot: string | null = null;

/** Configure the directory where downloaded Mihomo binaries live (usually `paths.browser`). */
export function setMihomoRuntimeRoot(root: string | null): void {
  configuredRuntimeRoot = root ? resolve(root) : null;
}

export function defaultMihomoRuntimeRoot(): string {
  if (configuredRuntimeRoot) return configuredRuntimeRoot;
  const stateRoot = process.env.ALIASMODE_STATE_ROOT;
  return stateRoot ? resolve(stateRoot, "browser") : resolve("browser");
}

export interface MihomoKernelStatus {
  installed: boolean;
  version: string;
  path: string | null;
  source: "env" | "managed" | "path" | null;
  supported: boolean;
  installing: boolean;
  verified: boolean;
}

const KNOWN_MACOS_MIHOMO_PATHS = [
  "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
  "/Applications/Mihomo Party.app/Contents/Resources/sidecar/mihomo",
];

function findInPath(name: string): string | null {
  try {
    return Bun.which(name) ?? null;
  } catch {
    return null;
  }
}

function isExecutableFile(candidate: string, platform: NodeJS.Platform): boolean {
  const st = statSync(candidate, { throwIfNoEntry: false });
  if (!st || !st.isFile()) return false;
  if (platform === "win32" || process.platform === "win32") return true;
  return (st.mode & 0o111) !== 0;
}

export function resolveMihomoBinary(
  runtimeRoot = defaultMihomoRuntimeRoot(),
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): { path: string; source: "env" | "managed" | "path" } | null {
  const envPath = env.ALIASMODE_MIHOMO_PATH?.trim();
  if (envPath) {
    const resolvedEnv = resolve(envPath);
    if (isExecutableFile(resolvedEnv, platform)) return { path: resolvedEnv, source: "env" };
  }

  const spec = mihomoBuildSpec(platform, arch);
  if (spec) {
    const managed = join(resolve(runtimeRoot), spec.dir, spec.executable);
    if (isExecutableFile(managed, platform)) return { path: managed, source: "managed" };
  }

  if (env.ALIASMODE_MIHOMO_NO_SYSTEM !== "1") {
    const onPath = findInPath(platform === "win32" ? "mihomo.exe" : "mihomo");
    if (onPath && isExecutableFile(onPath, platform)) return { path: onPath, source: "path" };
    if (platform === "darwin") {
      for (const candidate of KNOWN_MACOS_MIHOMO_PATHS) {
        if (isExecutableFile(candidate, platform)) return { path: candidate, source: "path" };
      }
    }
  }
  return null;
}

const installingByRoot = new Map<string, Promise<string>>();
interface VerifiedBinaryStamp {
  sha256: string;
  size: number;
  mtimeMs: number;
  ctimeMs: number;
  ino: number;
  dev: number;
}
const verifiedManagedHashes = new Map<string, VerifiedBinaryStamp>();
const externalBinaryChecks = new Map<string, { mtimeMs: number; size: number; version: string }>();

function matchesBinaryStamp(cached: VerifiedBinaryStamp | undefined, st: NonNullable<ReturnType<typeof statSync>>, expectedSha256: string): boolean {
  return Boolean(
    cached
    && cached.sha256 === expectedSha256
    && cached.size === st.size
    && cached.mtimeMs === st.mtimeMs
    && cached.ctimeMs === st.ctimeMs
    && cached.ino === st.ino
    && cached.dev === st.dev,
  );
}

async function fastSha256File(filePath: string): Promise<string> {
  const bytes = await Bun.file(filePath).bytes();
  return new Bun.CryptoHasher("sha256").update(bytes).digest("hex");
}

function fastSha256FileSync(filePath: string): string {
  return new Bun.CryptoHasher("sha256").update(readFileSync(filePath)).digest("hex");
}

/**
 * Verify the managed Mihomo executable against its pinned SHA-256.
 * Uses native `Bun.CryptoHasher` and caches verified results by full file identity
 * `(dev, ino, size, mtimeMs, ctimeMs)` so repeated spawns never re-hash 61MB unless
 * the file changes on disk.
 */
export async function verifyManagedMihomoBinary(
  executablePath: string,
  spec: MihomoBuildSpec,
  hashFile?: (path: string) => Promise<string>,
): Promise<boolean> {
  const st = statSync(executablePath, { throwIfNoEntry: false });
  if (!st || !st.isFile() || st.size !== spec.executableSize) {
    verifiedManagedHashes.delete(executablePath);
    return false;
  }
  if (!hashFile) {
    const cached = verifiedManagedHashes.get(executablePath);
    if (matchesBinaryStamp(cached, st, spec.executableSha256)) {
      return true;
    }
  }
  const actual = await (hashFile ?? fastSha256File)(executablePath);
  if (actual !== spec.executableSha256) {
    verifiedManagedHashes.delete(executablePath);
    return false;
  }
  const after = statSync(executablePath, { throwIfNoEntry: false });
  if (
    after
    && after.isFile()
    && after.size === st.size
    && after.mtimeMs === st.mtimeMs
    && after.ctimeMs === st.ctimeMs
    && after.ino === st.ino
    && after.dev === st.dev
  ) {
    verifiedManagedHashes.set(executablePath, {
      sha256: actual,
      size: st.size,
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs,
      ino: st.ino,
      dev: st.dev,
    });
  } else {
    verifiedManagedHashes.delete(executablePath);
  }
  return true;
}

const MIHOMO_ENV_ALLOWLIST = new Set([
  "PATH",
  "HOME",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "TMPDIR",
  "TEMP",
  "TMP",
  "SYSTEMROOT",
  "WINDIR",
  "TZ",
  "LANG",
]);

/** Build a strict minimal environment allowlist for Mihomo subprocesses (blocks CLASH_*, SAFE_PATHS, SKIP_SAFE_PATH_CHECK, DISABLE_SYSTEM_CA, HTTP_PROXY, etc.; R13 P1-4 fix). */
export function buildMihomoSubprocessEnv(sourceEnv: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(sourceEnv)) {
    if (typeof v !== "string") continue;
    const upper = k.toUpperCase();
    if (MIHOMO_ENV_ALLOWLIST.has(upper) || upper.startsWith("LC_")) {
      out[k] = v;
    }
  }
  return out;
}

/** Verify an external (`env`/`path`) binary is actually Mihomo / Clash Meta before spawning. */
export async function verifyExternalMihomoBinary(
  executablePath: string,
  platform: NodeJS.Platform = process.platform,
): Promise<{ version: string }> {
  if (!isExecutableFile(executablePath, platform)) {
    throw new Error("Configured Mihomo binary is missing or not executable");
  }
  const st = statSync(executablePath);
  const cached = externalBinaryChecks.get(executablePath);
  if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
    return { version: cached.version };
  }
  const { stdout, stderr } = await execFileAsync(executablePath, ["-v"], {
    timeout: 2_500,
    env: buildMihomoSubprocessEnv(),
  }).catch(() => {
    throw new Error("Configured Mihomo binary failed version probe (-v)");
  });
  const banner = `${stdout}\n${stderr}`;
  if (!/mihomo|clash\.?meta/i.test(banner)) {
    throw new Error("Configured binary does not appear to be Mihomo / Clash Meta");
  }
  const versionMatch = banner.match(/\b(v\d+\.\d+\.\d+(?:-[\w.]+)?)\b/i);
  const version = versionMatch?.[1] ?? "external";
  externalBinaryChecks.set(executablePath, { mtimeMs: st.mtimeMs, size: st.size, version });
  return { version };
}

function sha256FileSync(filePath: string): string {
  return fastSha256FileSync(filePath);
}

export function mihomoKernelStatus(
  runtimeRoot = defaultMihomoRuntimeRoot(),
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  options: { redactPath?: boolean; specOverride?: MihomoBuildSpec } = {},
): MihomoKernelStatus {
  const spec = options.specOverride ?? mihomoBuildSpec(platform, arch);
  const found = options.specOverride
    ? (() => {
        const managed = join(resolve(runtimeRoot), options.specOverride.dir, options.specOverride.executable);
        return isExecutableFile(managed, platform) ? { path: managed, source: "managed" as const } : null;
      })()
    : resolveMihomoBinary(runtimeRoot, env, platform, arch);
  let verified = false;
  let version = spec?.version ?? MIHOMO_VERSION;
  if (found?.source === "managed" && spec) {
    // Fast size gate + SHA-256 verification cached by full file identity (dev, ino, size, mtimeMs, ctimeMs).
    const st = statSync(found.path, { throwIfNoEntry: false });
    if (st && st.isFile() && st.size === spec.executableSize) {
      const cached = verifiedManagedHashes.get(found.path);
      if (matchesBinaryStamp(cached, st, spec.executableSha256)) {
        verified = true;
      } else {
        try {
          const actual = sha256FileSync(found.path);
          if (actual === spec.executableSha256) {
            verifiedManagedHashes.set(found.path, {
              sha256: actual,
              size: st.size,
              mtimeMs: st.mtimeMs,
              ctimeMs: st.ctimeMs,
              ino: st.ino,
              dev: st.dev,
            });
            verified = true;
          } else {
            verifiedManagedHashes.delete(found.path);
            verified = false;
          }
        } catch {
          verifiedManagedHashes.delete(found.path);
          verified = false;
        }
      }
    } else {
      verifiedManagedHashes.delete(found.path);
      verified = false;
    }
  } else if (found) {
    verified = false;
    const st = statSync(found.path, { throwIfNoEntry: false });
    const cached = externalBinaryChecks.get(found.path);
    version = st && cached && st.size === cached.size && st.mtimeMs === cached.mtimeMs
      ? cached.version
      : "external";
  }
  return {
    installed: !!found,
    version,
    path: options.redactPath ? null : (found?.path ?? null),
    source: found?.source ?? null,
    supported: !!spec,
    installing: installingByRoot.has(resolve(runtimeRoot)),
    verified,
  };
}

export interface EnsureMihomoDeps {
  download?: (url: string, output: string) => Promise<void>;
  extract?: (archive: string, directory: string, spec: MihomoBuildSpec) => Promise<void>;
  hashFile?: (path: string) => Promise<string>;
  /** When true, ignore external PATH/app binaries and ensure the SHA-256 verified managed binary is installed (P2-1 fix). */
  forceManaged?: boolean;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | null)?.code;
    return code === "EPERM";
  }
}

const INSTALL_LOCK_EMPTY_GRACE_MS = 5_000;

function releaseOwnedInstallLock(lockPath: string): void {
  try {
    if (readFileSync(lockPath, "utf8").trim() === String(process.pid)) {
      unlinkSync(lockPath);
    }
  } catch {}
}

async function acquireInstallLock(lockPath: string, timeoutMs = 30_000): Promise<() => void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const tmpLock = `${lockPath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    try {
      // Populate PID before atomically linking into lockPath so peers never observe a 0-byte lock file (P1-4 fix).
      writeFileSync(tmpLock, `${process.pid}\n`, { encoding: "utf8", mode: 0o600 });
      try {
        linkSync(tmpLock, lockPath);
        try { unlinkSync(tmpLock); } catch {}
        return () => releaseOwnedInstallLock(lockPath);
      } catch (linkErr) {
        try { unlinkSync(tmpLock); } catch {}
        const linkCode = (linkErr as NodeJS.ErrnoException | null)?.code;
        if (linkCode === "EXDEV" || linkCode === "EPERM" || linkCode === "ENOTSUP" || linkCode === "ENOSYS") {
          const fd = openSync(lockPath, "wx", 0o600);
          try {
            writeFileSync(fd, `${process.pid}\n`, "utf8");
          } finally {
            closeSync(fd);
          }
          return () => releaseOwnedInstallLock(lockPath);
        }
        throw linkErr;
      }
    } catch (error) {
      try { unlinkSync(tmpLock); } catch {}
      const code = (error as NodeJS.ErrnoException | null)?.code;
      if (code !== "EEXIST") throw error;
      // Recover stale lock only when owner PID is confirmed dead, or an unparseable/empty lock exceeds the grace period.
      // Serialize stale recovery via a short-lived `.recover` lock and re-verify inode/mtime before atomic renameSync
      // so concurrent peers can never steal a freshly acquired live lock (R8 P2-5 fix).
      const recoverLock = `${lockPath}.recover`;
      let recoverFd: number | null = null;
      try {
        try {
          recoverFd = openSync(recoverLock, "wx", 0o600);
        } catch (recErr) {
          const recCode = (recErr as NodeJS.ErrnoException | null)?.code;
          if (recCode === "EEXIST") {
            const rst = statSync(recoverLock, { throwIfNoEntry: false });
            if (rst && Date.now() - rst.mtimeMs >= 5_000) {
              const rst2 = statSync(recoverLock, { throwIfNoEntry: false });
              if (rst2 && rst2.ino === rst.ino && rst2.mtimeMs === rst.mtimeMs) {
                const staleRecover = `${recoverLock}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
                try {
                  renameSync(recoverLock, staleRecover);
                  rmSync(staleRecover, { force: true });
                } catch {}
              }
            }
          }
          await Bun.sleep(100);
          continue;
        }
        const st1 = statSync(lockPath, { throwIfNoEntry: false });
        if (!st1) continue;
        const raw = readFileSync(lockPath, "utf8").trim();
        const ownerPid = Number.parseInt(raw, 10);
        const isStale = (Number.isInteger(ownerPid) && ownerPid > 0)
          ? !isProcessAlive(ownerPid)
          : Date.now() - st1.mtimeMs >= INSTALL_LOCK_EMPTY_GRACE_MS;
        if (isStale) {
          const st2 = statSync(lockPath, { throwIfNoEntry: false });
          if (st2 && st2.ino === st1.ino && st2.mtimeMs === st1.mtimeMs) {
            const staleTmp = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
            try {
              renameSync(lockPath, staleTmp);
              rmSync(staleTmp, { force: true });
            } catch {}
            continue;
          }
        }
      } catch {} finally {
        if (recoverFd !== null) {
          try { closeSync(recoverFd); } catch {}
          try { rmSync(recoverLock, { force: true }); } catch {}
        }
      }
      await Bun.sleep(100);
    }
  }
  throw new Error("Timed out waiting for concurrent Mihomo installation lock");
}

async function curlDownload(url: string, output: string, platform: NodeJS.Platform): Promise<void> {
  const child = Bun.spawn([
    platform === "win32" ? windowsSystemTool("curl.exe") : "curl",
    "--fail", "--location", "--silent", "--show-error",
    "--continue-at", "-", "--connect-timeout", "30",
    "--output", output, url,
  ], { stdout: "ignore", stderr: "pipe" });
  const code = await child.exited;
  if (code === 33) rmSync(output, { force: true });
  if (code !== 0) {
    const stderr = await new Response(child.stderr).text().catch(() => "");
    throw new Error(`Mihomo download failed (curl ${code})${stderr ? `: ${stderr.trim()}` : ""}`);
  }
}

function findExtractedExecutable(root: string, expectedName: string, depth = 0): string | null {
  if (depth > 3) return null;
  const direct = join(root, expectedName);
  if (existsSync(direct) && statSync(direct).isFile()) return direct;
  const entries = readdirSync(root, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(root, entry.name);
    if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (expectedName.endsWith(".exe") ? lower.endsWith(".exe") && lower.includes("mihomo") : lower.startsWith("mihomo")) {
        return full;
      }
    } else if (entry.isDirectory()) {
      const nested = findExtractedExecutable(full, expectedName, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

async function defaultExtractMihomoArchive(
  archive: string,
  directory: string,
  spec: MihomoBuildSpec,
): Promise<void> {
  mkdirSync(directory, { recursive: true });
  if (spec.archiveKind === "gz") {
    const compressed = readFileSync(archive);
    const decompressed = gunzipSync(compressed, { maxOutputLength: MAX_GUNZIP_BYTES });
    const outPath = join(directory, spec.executable);
    writeFileSync(outPath, decompressed, { mode: 0o755 });
    return;
  }
  await extractZipTo(readFileSync(archive), directory);
  const found = findExtractedExecutable(directory, spec.executable);
  if (!found) {
    throw new Error("Mihomo zip archive did not contain an executable");
  }
  const extractedSize = statSync(found, { throwIfNoEntry: false })?.size ?? 0;
  if (extractedSize > MAX_GUNZIP_BYTES) {
    throw new Error("Mihomo extracted executable exceeds maximum safe size");
  }
  const dest = join(directory, spec.executable);
  if (resolve(found) !== resolve(dest)) {
    await renameWhenUnlocked(found, dest);
  }
}

/** Ensure a verified Mihomo executable exists locally, downloading on demand if absent. */
export async function ensureMihomoBinary(
  runtimeRoot = defaultMihomoRuntimeRoot(),
  deps: EnsureMihomoDeps = {},
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  const customHashFile = deps.hashFile;
  const hashFile = customHashFile ?? fastSha256File;
  const spec = mihomoBuildSpec(platform, arch);
  const existing = resolveMihomoBinary(
    runtimeRoot,
    deps.forceManaged ? { ...env, ALIASMODE_MIHOMO_NO_SYSTEM: "1", ALIASMODE_MIHOMO_PATH: "" } : env,
    platform,
    arch,
  );
  if (existing) {
    if (existing.source === "managed" && spec) {
      const valid = await verifyManagedMihomoBinary(existing.path, spec, customHashFile);
      if (valid) return existing.path;
      // Do NOT unlink corrupted binary outside the install lock — handle recovery atomically inside acquireInstallLock (P1-4 fix).
    } else if (!deps.forceManaged) {
      await verifyExternalMihomoBinary(existing.path, platform);
      return existing.path;
    }
  }

  if (!spec) {
    throw new Error(`Mihomo auto-download is unsupported on ${platform} ${arch}; set ALIASMODE_MIHOMO_PATH`);
  }

  const key = resolve(runtimeRoot);
  const inflight = installingByRoot.get(key);
  if (inflight) return inflight;

  const promise = (async () => {
    mkdirSync(key, { recursive: true });
    const releaseLock = await acquireInstallLock(join(key, `.${spec.dir}.install.lock`));
    const targetDir = join(key, spec.dir);
    const executablePath = join(targetDir, spec.executable);
    const uniqueTag = `${process.pid}-${randomBytes(4).toString("hex")}`;
    const partial = join(key, `.${spec.dir}.${spec.archiveSha256.slice(0, 12)}.${uniqueTag}.part`);
    const stageDir = join(key, `.${spec.dir}-stage-${uniqueTag}`);
    const archivePath = join(stageDir, spec.archiveKind === "gz" ? "mihomo.gz" : "mihomo.zip");
    const extractedDir = join(stageDir, "extracted");

    try {
      if (existsSync(executablePath)) {
        if (await verifyManagedMihomoBinary(executablePath, spec, customHashFile)) {
          return executablePath;
        }
        rmSync(executablePath, { force: true });
      }

      await (deps.download ?? ((url, out) => curlDownload(url, out, platform)))(spec.url, partial);
      const actualArchiveHash = await hashFile(partial);
      if (actualArchiveHash !== spec.archiveSha256) {
        rmSync(partial, { force: true });
        throw new Error(`Mihomo archive SHA-256 mismatch (expected ${spec.archiveSha256}, got ${actualArchiveHash})`);
      }

      mkdirSync(extractedDir, { recursive: true });
      await renameWhenUnlocked(partial, archivePath);
      await (deps.extract ?? defaultExtractMihomoArchive)(archivePath, extractedDir, spec);

      const stagedExe = join(extractedDir, spec.executable);
      if (!existsSync(stagedExe)) {
        throw new Error("Mihomo archive did not contain the expected executable");
      }
      if (platform !== "win32") {
        chmodSync(stagedExe, 0o755);
      }

      if (!deps.extract) {
        const exeHash = await hashFile(stagedExe);
        if (exeHash !== spec.executableSha256) {
          throw new Error(`Mihomo executable SHA-256 mismatch (expected ${spec.executableSha256}, got ${exeHash})`);
        }
      }

      mkdirSync(targetDir, { recursive: true });
      rmSync(executablePath, { force: true });
      await renameWhenUnlocked(stagedExe, executablePath);
      if (!deps.extract) {
        const st = statSync(executablePath, { throwIfNoEntry: false });
        if (st) {
          verifiedManagedHashes.set(executablePath, {
            sha256: spec.executableSha256,
            size: st.size,
            mtimeMs: st.mtimeMs,
            ctimeMs: st.ctimeMs,
            ino: st.ino,
            dev: st.dev,
          });
        }
      }
      return executablePath;
    } finally {
      rmSync(partial, { force: true });
      rmSync(stageDir, { recursive: true, force: true });
      releaseLock();
    }
  })().finally(() => {
    installingByRoot.delete(key);
  });

  installingByRoot.set(key, promise);
  return promise;
}

// ---------------------------------------------------------------------------
// Cross-platform host TUN & physical interface detection (macOS / Linux / Windows)
// ---------------------------------------------------------------------------

export interface HostTunDetection {
  tunActive: boolean;
  physicalInterface?: string;
}

const TUN_CACHE_TTL_MS = 60_000;
let cachedHostTun: { value: HostTunDetection; expiresAt: number } | null = null;
let inflightHostTun: Promise<HostTunDetection> | null = null;

export function invalidateHostTunCache(): void {
  cachedHostTun = null;
}

function isVirtualTunInterface(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return /^(utun|tun|tap|wg|tailscale|clash|mihomo|sing|meta|wintun|ppp|ipsec)/i.test(lower);
}

/** Interfaces that must never be selected as a physical egress NIC (TUNs + loopback + container/bridge/VM vNICs; P2-6 fix). */
function isNonPhysicalInterface(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return isVirtualTunInterface(lower)
    || /^(lo\d*|docker\d*|br-|bridge\d*|vmnet\d*|virbr\d*|veth|podman|cni\d*|flannel|kube-|link#)/i.test(lower);
}

async function detectMacOsPhysicalInterface(): Promise<HostTunDetection> {
  try {
    // Check both a public IP route (catches Clash Verge / Mihomo auto-route split-TUN 0.0.0.0/1 + 128.0.0.0/1)
    // and the default route (provides the underlying physical egress NIC such as en0) (P1-5 fix).
    const [publicRouteRes, defaultRouteRes] = await Promise.all([
      execFileAsync("/sbin/route", ["-n", "get", "1.1.1.1"], { timeout: 1_500 }).catch(() => ({ stdout: "" })),
      execFileAsync("/sbin/route", ["-n", "get", "default"], { timeout: 1_500 }).catch(() => ({ stdout: "" })),
    ]);
    const publicIface = publicRouteRes.stdout.match(/interface:\s+(\S+)/)?.[1]?.trim() ?? "";
    const defaultIface = defaultRouteRes.stdout.match(/interface:\s+(\S+)/)?.[1]?.trim() ?? "";
    const tunActive = isVirtualTunInterface(publicIface) || isVirtualTunInterface(defaultIface);
    if (defaultIface && !isNonPhysicalInterface(defaultIface)) {
      return { tunActive, physicalInterface: defaultIface };
    }
    if (!tunActive && publicIface && !isNonPhysicalInterface(publicIface)) {
      return { tunActive: false, physicalInterface: publicIface };
    }
    const { stdout: netstatOut } = await execFileAsync("/usr/sbin/netstat", ["-rn", "-f", "inet"], { timeout: 1_500 });
    for (const line of netstatOut.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts[0] === "default" && parts.length >= 4) {
        const candidate = parts[3]!;
        if (candidate && !isNonPhysicalInterface(candidate)) {
          return { tunActive, physicalInterface: candidate };
        }
      }
    }
    return { tunActive };
  } catch {
    return { tunActive: false };
  }
}

async function detectLinuxPhysicalInterface(): Promise<HostTunDetection> {
  // Prefer absolute system paths over PATH lookup (P3-1 fix).
  const ipBin = existsSync("/sbin/ip") ? "/sbin/ip" : existsSync("/usr/sbin/ip") ? "/usr/sbin/ip" : "ip";
  try {
    // Query route to 1.1.1.1 to catch policy-routing / split-route TUNs (P1-5 fix).
    const [probeRes, defaultRes] = await Promise.all([
      execFileAsync(ipBin, ["-4", "route", "get", "1.1.1.1"], { timeout: 1_500 }).catch(() => ({ stdout: "" })),
      execFileAsync(ipBin, ["-4", "route", "show", "default"], { timeout: 1_500 }),
    ]);
    const probeIface = probeRes.stdout.match(/\bdev\s+(\S+)/)?.[1]?.trim() ?? "";
    let tunActive = Boolean(probeIface && isVirtualTunInterface(probeIface));
    let physical: string | undefined;

    const lines = defaultRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    for (const line of lines) {
      if (/\blinkdown\b/i.test(line)) continue;
      const m = line.match(/\bdev\s+(\S+)/);
      const iface = m?.[1]?.trim();
      if (!iface) continue;
      if (isVirtualTunInterface(iface)) tunActive = true;
      else if (!physical && !isNonPhysicalInterface(iface)) physical = iface;
    }
    // When Linux TUN replaces the default route completely, inspect all IPv4 routes / UP interfaces for a physical NIC (P1-8 / P1-5 fix).
    if (tunActive && !physical) {
      const { stdout: allRoutes } = await execFileAsync(ipBin, ["-4", "route", "show"], { timeout: 1_500 }).catch(() => ({ stdout: "" }));
      for (const line of allRoutes.split(/\r?\n/)) {
        if (/\blinkdown\b/i.test(line)) continue;
        const m = line.match(/\bdev\s+(\S+)/);
        const iface = m?.[1]?.trim();
        if (iface && !isNonPhysicalInterface(iface)) {
          physical = iface;
          break;
        }
      }
    }
    if (tunActive && !physical) {
      const { stdout: addrs } = await execFileAsync(ipBin, ["-o", "-4", "addr", "show", "up"], { timeout: 1_500 }).catch(() => ({ stdout: "" }));
      for (const line of addrs.split(/\r?\n/)) {
        const parts = line.trim().split(/\s+/);
        const iface = parts[1]?.trim();
        if (iface && !isNonPhysicalInterface(iface)) {
          physical = iface;
          break;
        }
      }
    }
    return { tunActive, ...(physical ? { physicalInterface: physical } : {}) };
  } catch {
    try {
      const procRoute = readFileSync("/proc/net/route", "utf8");
      let tunActive = false;
      let physical: string | undefined;
      let fallbackPhysical: string | undefined;
      for (const line of procRoute.split(/\r?\n/).slice(1)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 3) continue;
        const iface = parts[0]!;
        if (parts[1] === "00000000") {
          if (isVirtualTunInterface(iface)) tunActive = true;
          else if (!physical && !isNonPhysicalInterface(iface)) physical = iface;
        } else if (!fallbackPhysical && !isNonPhysicalInterface(iface)) {
          fallbackPhysical = iface;
        }
      }
      const chosen = physical ?? (tunActive ? fallbackPhysical : undefined);
      return { tunActive, ...(chosen ? { physicalInterface: chosen } : {}) };
    } catch {
      return { tunActive: false };
    }
  }
}

let windowsIpHlpApi: {
  GetBestInterface: (destAddr: number, bestIfIndexPtr: ReturnType<typeof ptr>) => number;
  GetAdaptersAddresses: (
    family: number,
    flags: number,
    reserved: null,
    addressesPtr: ReturnType<typeof ptr>,
    sizePtr: ReturnType<typeof ptr>,
  ) => number;
} | null | undefined;

function getWindowsIpHlpApi() {
  if (windowsIpHlpApi !== undefined) return windowsIpHlpApi;
  if (process.platform !== "win32" || process.arch !== "x64") {
    windowsIpHlpApi = null;
    return null;
  }
  try {
    const lib = dlopen("iphlpapi.dll", {
      GetBestInterface: { args: [FFIType.u32, FFIType.ptr], returns: FFIType.u32 },
      GetAdaptersAddresses: {
        args: [FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.ptr, FFIType.ptr],
        returns: FFIType.u32,
      },
    });
    windowsIpHlpApi = lib.symbols as unknown as NonNullable<typeof windowsIpHlpApi>;
  } catch {
    windowsIpHlpApi = null;
  }
  return windowsIpHlpApi;
}

function readUtf16ZFromPtr(addr: number | bigint, maxChars = 512): string {
  const n = Number(addr);
  if (!n) return "";
  const units: number[] = [];
  for (let i = 0; i < maxChars; i++) {
    const ch = read.u16(n as any, i * 2);
    if (ch === 0) break;
    units.push(ch);
  }
  return String.fromCharCode(...units);
}

/**
 * Native Windows TUN & physical NIC detection via `iphlpapi.dll` (`GetBestInterface` + `GetAdaptersAddresses`).
 * Runs in <1 ms instead of spawning PowerShell (which frequently hits the 4 s timeout).
 * Returns null if FFI is unavailable so callers can safely fall back to PowerShell.
 */
function detectWindowsPhysicalInterfaceNative(): HostTunDetection | null {
  const api = getWindowsIpHlpApi();
  if (!api) return null;
  try {
    const bestIdx = new Uint32Array(1);
    // 1.1.1.1 in network byte order = 0x01010101
    const bestRet = api.GetBestInterface(0x01010101, ptr(bestIdx));
    const probeIfIndex = bestRet === 0 ? bestIdx[0]! : 0;

    // AF_INET = 2; flags = SKIP_ANYCAST(2) | SKIP_MULTICAST(4) | SKIP_DNS_SERVER(8) | INCLUDE_GATEWAYS(0x80)
    const sizeBuf = new Uint32Array([65_536]);
    let buf = new Uint8Array(sizeBuf[0]!);
    let ret = api.GetAdaptersAddresses(2, 0x008e, null, ptr(buf), ptr(sizeBuf));
    if (ret === 111 /* ERROR_BUFFER_OVERFLOW */ && sizeBuf[0]! > 0 && sizeBuf[0]! <= 4 * 1024 * 1024) {
      buf = new Uint8Array(sizeBuf[0]!);
      ret = api.GetAdaptersAddresses(2, 0x008e, null, ptr(buf), ptr(sizeBuf));
    }
    if (ret !== 0) return null;

    interface WinAdapter {
      ifIndex: number;
      name: string;
      desc: string;
      ifType: number;
      operStatus: number;
      hasUnicast: boolean;
      hasGw: boolean;
    }
    const adapters: WinAdapter[] = [];
    const bufBase = BigInt(ptr(buf));
    const bufEnd = bufBase + BigInt(buf.byteLength);
    let cur: number | bigint = ptr(buf);
    let guard = 0;
    while (cur && guard++ < 256) {
      const curAddr = BigInt(cur);
      // IP_ADAPTER_ADDRESSES_LH fields read up to FirstGatewayAddress (offset 208, 8 bytes -> 216 bytes).
      if (curAddr < bufBase || curAddr + 216n > bufEnd) break;
      const structLen = read.u32(cur as any, 0);
      if (structLen < 216 || curAddr + BigInt(structLen) > bufEnd) break;
      const ifIndex = read.u32(cur as any, 4);
      const next = read.ptr(cur as any, 8);
      const firstUnicast = read.ptr(cur as any, 24);
      const descPtr = read.ptr(cur as any, 64);
      const namePtr = read.ptr(cur as any, 72);
      const ifType = read.u32(cur as any, 100);
      const operStatus = read.u32(cur as any, 104);
      const firstGw = read.ptr(cur as any, 208);
      adapters.push({
        ifIndex,
        name: readUtf16ZFromPtr(namePtr).trim(),
        desc: readUtf16ZFromPtr(descPtr).trim(),
        ifType,
        operStatus,
        hasUnicast: Boolean(firstUnicast),
        hasGw: Boolean(firstGw),
      });
      cur = next;
    }
    // Keep `buf` rooted until after all native pointer reads finish (prevents JSC GC UAF).
    void buf.byteLength;
    if (adapters.length === 0) return null;

    const classify = (a: WinAdapter) => {
      const combined = `${a.name} ${a.desc}`;
      const isTun = /wintun|clash|mihomo|sing-box|wireguard|tailscale|vpn|tap-windows|meta tunnel/i.test(combined);
      const isVirtual = a.ifType === 24 /* loopback */
        || a.ifType === 131 /* tunnel */
        || /hyper-v|vethernet|vmware|virtualbox|loopback|teredo|isatap|wi-fi direct|virtual adapter|bluetooth|pseudo|miniport/i.test(combined);
      const isUp = a.operStatus === 1;
      const isPhysicalType = a.ifType === 6 /* ethernet */ || a.ifType === 71 /* wifi */;
      return { isTun, isVirtual, isUp, isPhysicalType };
    };

    let tunActive = false;
    const probe = probeIfIndex ? adapters.find((a) => a.ifIndex === probeIfIndex) : undefined;
    if (probe && classify(probe).isTun) {
      tunActive = true;
    }
    for (const a of adapters) {
      const c = classify(a);
      if (c.isUp && c.isTun && a.hasGw) {
        tunActive = true;
      }
    }

    let physical: string | undefined;
    if (probe) {
      const c = classify(probe);
      if (probe.name && c.isUp && !c.isTun && !c.isVirtual) {
        physical = probe.name;
      }
    }
    if (!physical) {
      const gwCandidates = adapters.filter((a) => {
        const c = classify(a);
        return Boolean(a.name) && c.isUp && !c.isTun && !c.isVirtual && a.hasGw;
      });
      gwCandidates.sort((a, b) => Number(classify(b).isPhysicalType) - Number(classify(a).isPhysicalType));
      physical = gwCandidates[0]?.name;
    }
    if (!physical && tunActive) {
      const upCandidates = adapters.filter((a) => {
        const c = classify(a);
        return Boolean(a.name) && c.isUp && !c.isTun && !c.isVirtual && a.hasUnicast;
      });
      upCandidates.sort((a, b) => Number(classify(b).isPhysicalType) - Number(classify(a).isPhysicalType));
      physical = upCandidates[0]?.name;
    }

    return { tunActive, ...(physical ? { physicalInterface: physical } : {}) };
  } catch {
    return null;
  }
}

async function detectWindowsPhysicalInterface(): Promise<HostTunDetection> {
  const nativeResult = detectWindowsPhysicalInterfaceNative();
  if (nativeResult) return nativeResult;
  try {
    const ps = windowsSystemTool("WindowsPowerShell\\v1.0\\powershell.exe");
    const script = [
      "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object ifIndex,Name,InterfaceDescription,Status,Virtual;",
      "$m = @{}; foreach ($x in $a) { $m[$x.ifIndex] = $x };",
      "$probe = Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Select-Object -First 1;",
      "if ($probe -and $m[$probe.ifIndex]) { $px = $m[$probe.ifIndex]; \"PROBE|$($px.Name)|$($px.InterfaceDescription)|$($px.Status)|$($px.Virtual)\" };",
      "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric };",
      "$r | ForEach-Object { $x = $m[$_.ifIndex]; if ($x) { \"DEFAULT|$($x.Name)|$($x.InterfaceDescription)|$($x.Status)|$($x.Virtual)\" } };",
      "$a | Where-Object { $_.Status -eq 'Up' -and -not $_.Virtual } | ForEach-Object { \"UP|$($_.Name)|$($_.InterfaceDescription)|$($_.Status)|$($_.Virtual)\" }",
    ].join(" ");
    const { stdout } = await execFileAsync(ps, ["-NoProfile", "-NonInteractive", "-Command", script], { timeout: 4_000 });
    const lines = stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    let tunActive = false;
    let physical: string | undefined;
    let fallbackUp: string | undefined;
    for (const line of lines) {
      const [kind = "", name = "", desc = "", status = "", virtualFlag = ""] = line.split("|");
      const combined = `${name} ${desc}`;
      const isTun = /wintun|clash|mihomo|sing-box|wireguard|tailscale|vpn|tap-windows/i.test(combined);
      const isVirtual = virtualFlag.toLowerCase() === "true" || /hyper-v|vethernet|vmware|virtualbox|loopback|teredo|isatap/i.test(combined);
      const isUp = !status || status.toLowerCase() === "up";
      if (isTun && (kind === "PROBE" || kind === "DEFAULT")) {
        tunActive = true;
      } else if (kind === "DEFAULT" && !physical && name.trim() && isUp && !isVirtual && !isTun) {
        physical = name.trim();
      } else if (kind === "UP" && !fallbackUp && name.trim() && isUp && !isVirtual && !isTun) {
        fallbackUp = name.trim();
      }
    }
    const chosen = physical ?? (tunActive ? fallbackUp : undefined);
    return { tunActive, ...(chosen ? { physicalInterface: chosen } : {}) };
  } catch {
    return { tunActive: false };
  }
}

/** Asynchronously detect host TUN state & physical egress interface (cached 15s). */
export async function detectHostTunBypass(
  platform: NodeJS.Platform = process.platform,
): Promise<HostTunDetection> {
  if (process.env.NODE_ENV === "test" && process.env.ALIASMODE_ENABLE_MIHOMO_TUN_DETECT_IN_TESTS !== "1") {
    return { tunActive: false };
  }
  const now = Date.now();
  if (cachedHostTun && cachedHostTun.expiresAt > now) return cachedHostTun.value;
  if (inflightHostTun) return inflightHostTun;
  inflightHostTun = (async () => {
    const result = platform === "darwin"
      ? await detectMacOsPhysicalInterface()
      : platform === "linux"
        ? await detectLinuxPhysicalInterface()
        : platform === "win32"
          ? await detectWindowsPhysicalInterface()
          : { tunActive: false };
    cachedHostTun = { value: result, expiresAt: Date.now() + TUN_CACHE_TTL_MS };
    return result;
  })().finally(() => {
    inflightHostTun = null;
  });
  return inflightHostTun;
}

// ---------------------------------------------------------------------------
// Loopback port allocation & DoH entry-hop pre-resolution
// ---------------------------------------------------------------------------

const LOOPBACK_PORT_MIN = 20_000;
const LOOPBACK_PORT_MAX = 32_000;
const reservedLoopbackPorts = new Set<number>();
let loopbackPortCursor = LOOPBACK_PORT_MIN + (process.pid % 4_000);

function tryBindLoopbackPort(port: number): Promise<number | null> {
  return new Promise((resolvePort) => {
    const server = net.createServer();
    server.unref();
    server.once("error", () => resolvePort(null));
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      const bound = typeof addr === "object" && addr ? addr.port : 0;
      server.close((err) => resolvePort(err || !bound ? null : bound));
    });
  });
}

async function allocateLoopbackPort(): Promise<number> {
  const span = LOOPBACK_PORT_MAX - LOOPBACK_PORT_MIN;
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = LOOPBACK_PORT_MIN + ((loopbackPortCursor++ - LOOPBACK_PORT_MIN) % span);
    if (reservedLoopbackPorts.has(candidate)) continue;
    reservedLoopbackPorts.add(candidate);
    const bound = await tryBindLoopbackPort(candidate);
    if (bound !== null) return bound;
    reservedLoopbackPorts.delete(candidate);
  }
  const fallback = await tryBindLoopbackPort(0);
  if (fallback === null) throw new Error("failed to allocate loopback port for Mihomo");
  reservedLoopbackPorts.add(fallback);
  return fallback;
}

/**
 * Verify a loopback port speaks SOCKS5 no-auth (Mihomo mixed-port replies exact `0x05 0x00`
 * to a `[0x05, 0x01, 0x00]` greeting). Unlike a loose HTTP probe, plain HTTP servers never
 * return `0x05 0x00`, and timeouts/silent EOFs strictly return `false` (P1-3 fix).
 */
function probeMihomoLoopbackPort(port: number, timeoutMs = 250): Promise<boolean> {
  return new Promise((resolveReady) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    let settled = false;
    let buf = Buffer.alloc(0);
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolveReady(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    socket.once("connect", () => {
      if (socket.localPort === port) {
        clearTimeout(timer);
        finish(false);
        return;
      }
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
    });
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
      if (buf.length >= 2) {
        clearTimeout(timer);
        finish(buf[0] === 0x05 && buf[1] === 0x00);
      }
    });
    socket.once("end", () => {
      clearTimeout(timer);
      finish(buf.length >= 2 && buf[0] === 0x05 && buf[1] === 0x00);
    });
    socket.once("error", () => { clearTimeout(timer); finish(false); });
  });
}

const DOH_JSON_RESOLVERS = [
  "https://223.5.5.5/resolve",
  "https://223.6.6.6/resolve",
  "https://1.12.12.12/resolve",
  "https://1.1.1.1/dns-query",
] as const;

const DOH_CACHE_TTL_MS = 10 * 60_000;
const dohHostCache = new Map<string, { ips: string[]; expiresAt: number }>();
const dohInFlight = new Map<string, Promise<string[]>>();

export function isUsableResolvedIpv4(ip: string): boolean {
  const clean = ip.trim();
  return net.isIP(clean) === 4 && !isForbiddenRemoteServerHost(clean) && !isPrivateOrReservedHost(clean);
}

export function isUsableResolvedIp(ip: string): boolean {
  const clean = ip.trim();
  const fam = net.isIP(clean);
  return (fam === 4 || fam === 6) && !isForbiddenRemoteServerHost(clean) && !isPrivateOrReservedHost(clean);
}

class OutboundHostSsrfError extends Error {
  constructor(reason = "outbound proxy host resolved to a forbidden or private IP address") {
    super(reason);
    this.name = "OutboundHostSsrfError";
  }
}

function isSyntheticTestHost(clean: string, allowLoopbackTargets = false): boolean {
  if (clean === "localhost") return true;
  if (process.env.NODE_ENV !== "test" && !allowLoopbackTargets) return false;
  return clean.endsWith(".test")
    || clean.endsWith(".example")
    || clean.endsWith(".example.com")
    || clean.endsWith(".invalid");
}

/**
 * Resolve a hostname via pure-IP DoH (bypasses host TUN Fake-IP DNS 198.18.0.0/15; P0-1 / P1-2 fix).
 * Queries both A and AAAA across all resolvers with `Promise.allSettled` so any forbidden/private IP
 * from any resolver immediately fails closed.
 */
export async function resolvePublicIpsViaDoh(
  host: string,
  options: { fetchFn?: typeof fetch; timeoutMs?: number } = {},
): Promise<{ publicIps: string[]; sawForbidden: boolean }> {
  const clean = host.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!clean || net.isIP(clean) !== 0) return { publicIps: [], sawForbidden: false };
  const now = Date.now();
  if (!options.fetchFn) {
    const cached = dohHostCache.get(clean);
    if (cached && cached.expiresAt > now) return { publicIps: cached.ips, sawForbidden: false };
  }
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 2_000;
  let sawForbidden = false;
  const ipv4Set = new Set<string>();
  const ipv6Set = new Set<string>();

  const queries = DOH_JSON_RESOLVERS.flatMap((endpoint) =>
    (["A", "AAAA"] as const).map(async (qtype) => {
      const url = `${endpoint}?name=${encodeURIComponent(clean)}&type=${qtype}`;
      const res = await fetchFn(url, {
        headers: { Accept: "application/dns-json" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) return;
      const data = (await res.json()) as { Answer?: Array<{ type?: number; data?: string }> };
      const allIps = (data.Answer ?? [])
        .filter((ans) => (ans.type === 1 || ans.type === 28) && typeof ans.data === "string")
        .map((ans) => ans.data!.trim())
        .filter((ip) => net.isIP(ip) !== 0);
      if (allIps.some((ip) => isForbiddenRemoteServerHost(ip) || isPrivateOrReservedHost(ip))) {
        sawForbidden = true;
        return;
      }
      for (const ip of allIps) {
        if (!isUsableResolvedIp(ip)) continue;
        if (net.isIP(ip) === 4) ipv4Set.add(ip);
        else ipv6Set.add(ip);
      }
    }),
  );

  await Promise.allSettled(queries);
  if (sawForbidden) {
    return { publicIps: [], sawForbidden: true };
  }
  const ips = [...ipv4Set, ...ipv6Set];
  if (ips.length && !options.fetchFn) {
    dohHostCache.set(clean, { ips, expiresAt: Date.now() + DOH_CACHE_TTL_MS });
  }
  return { publicIps: ips, sawForbidden: false };
}

async function resolveProxyHostIps(
  host: string,
  options: {
    allowPreResolve?: boolean;
    allowLoopbackTargets?: boolean;
    lookupFn?: (hostname: string) => Promise<Array<{ address: string }>>;
    dohFetchFn?: typeof fetch;
  } = {},
): Promise<string[]> {
  const clean = host.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!clean || isSyntheticTestHost(clean, options.allowLoopbackTargets) || net.isIP(clean) !== 0) {
    return [];
  }
  const allowPreResolve = options.allowPreResolve !== false;
  const now = Date.now();
  if (allowPreResolve && !options.lookupFn && !options.dohFetchFn) {
    const cached = dohHostCache.get(clean);
    if (cached && cached.expiresAt > now) return cached.ips;
    const existing = dohInFlight.get(clean);
    if (existing) return existing;
  }

  const lookup = (async (): Promise<string[]> => {
    let dohChecked = false;
    let dohResult: { publicIps: string[]; sawForbidden: boolean } | null = null;

    // 1. Primary path: pure-IP DoH (immune to host TUN Fake-IP 198.18.0.0/15).
    if (allowPreResolve && !options.lookupFn) {
      dohResult = await resolvePublicIpsViaDoh(clean, { fetchFn: options.dohFetchFn });
      dohChecked = true;
      if (dohResult.sawForbidden) throw new OutboundHostSsrfError();
      if (dohResult.publicIps.length) return dohResult.publicIps;
    }

    // 2. Fallback / explicit OS DNS check: ignore Clash/Mihomo TUN Fake-IP (198.18.0.0/15) and verify via pure-IP DoH instead (P0-1 / R8 P1-2 fix).
    try {
      const records = options.lookupFn
        ? await options.lookupFn(clean)
        : await dnsLookup(clean, { all: true });
      const nonFake = records.filter((rec) => !isTunFakeIp(rec.address));
      for (const rec of nonFake) {
        if (isForbiddenRemoteServerHost(rec.address) || isPrivateOrReservedHost(rec.address)) {
          throw new OutboundHostSsrfError();
        }
      }
      if (records.length > 0 && nonFake.length === 0) {
        // Host OS returned only TUN Fake-IPs: verify real public IP via pure-IP DoH and fail closed if unresolvable (R8 P1-2 fix).
        const doh = dohChecked && dohResult
          ? dohResult
          : await resolvePublicIpsViaDoh(clean, { fetchFn: options.dohFetchFn });
        if (doh.sawForbidden) throw new OutboundHostSsrfError();
        if (!doh.publicIps.length) {
          throw new OutboundHostSsrfError("outbound proxy host could not be safely resolved to a non-private public IP");
        }
        return doh.publicIps;
      }
      const usable = [...new Set(nonFake.map((r) => r.address.trim()).filter(isUsableResolvedIp))];
      if (usable.length) {
        if (allowPreResolve && !options.lookupFn && !options.dohFetchFn) {
          dohHostCache.set(clean, { ips: usable, expiresAt: Date.now() + DOH_CACHE_TTL_MS });
        }
        return usable;
      }
    } catch (error) {
      if (error instanceof OutboundHostSsrfError) throw error;
    }
    throw new OutboundHostSsrfError("outbound proxy host could not be safely resolved to a non-private public IP");
  })();

  if (allowPreResolve && !options.lookupFn && !options.dohFetchFn) {
    dohInFlight.set(clean, lookup);
    // Use two-arg .then(cleanup, cleanup) instead of detached .finally() so rejected lookups never crash Bun with unhandledRejection (R10 P1-1 fix).
    const cleanupInFlight = () => { dohInFlight.delete(clean); };
    void lookup.then(cleanupInFlight, cleanupInFlight);
  }
  return lookup;
}

/**
 * Pre-resolve ONLY the outermost non-loopback entry hop (including WireGuard `peers[].server`)
 * so inner landing hostnames in chained proxies are never leaked to external DoH resolvers,
 * while failing closed on any forbidden/loopback/metadata/private IP (P1-3 / P1-4 / P0-1 fix).
 */
export async function preResolveEntryHost(
  proxy: ProxySpec,
  options: {
    allowLoopbackTargets?: boolean;
    lookupFn?: (hostname: string) => Promise<Array<{ address: string }>>;
    dohFetchFn?: typeof fetch;
  } = {},
): Promise<Record<string, string[]>> {
  const hops = flattenProxyChain(proxy);
  const entry = hops[0];
  if (!entry || options.allowLoopbackTargets) return {};
  const allowPreResolve = !(
    process.env.ALIASMODE_MIHOMO_PRERESOLVE === "0"
    || process.env.ALIASMODE_SINGBOX_PRERESOLVE === "0"
    || process.env.ALIASMODE_MIHOMO_DNS?.trim()
    || process.env.ALIASMODE_SINGBOX_DNS?.trim()
  );

  const hostsToCheck = new Set<string>();
  const addHost = (raw: unknown) => {
    if (typeof raw !== "string") return;
    const h = raw.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
    if (!h || isLoopbackServerHost(h)) return;
    // Defense-in-depth: reject forbidden literal IPs (e.g. fd00:ec2::254, 169.254.169.254, 198.18.0.1) even if caller bypassed normalizeProxySpec (R12 P3-3 fix).
    if (isForbiddenRemoteServerHost(h)) {
      throw new OutboundHostSsrfError();
    }
    if (net.isIP(h) !== 0) return;
    hostsToCheck.add(h);
  };
  addHost(entry.host);
  if (entry.type === "wireguard" && Array.isArray(entry.mihomo?.peers)) {
    for (const peer of entry.mihomo.peers) {
      if (peer && typeof peer === "object" && !Array.isArray(peer)) {
        addHost((peer as Record<string, unknown>).server);
      }
    }
  }

  const out: Record<string, string[]> = {};
  for (const host of hostsToCheck) {
    const ips = await resolveProxyHostIps(host, {
      allowPreResolve,
      allowLoopbackTargets: options.allowLoopbackTargets,
      lookupFn: options.lookupFn,
      dohFetchFn: options.dohFetchFn,
    });
    if (ips.length) out[host] = ips;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Secret extraction & log/path redaction (P1-6 fix)
// ---------------------------------------------------------------------------

const PEM_BOUNDARY_LINE_RE = /^-----+(?:BEGIN|END)\b/i;
const HAS_PEM_BOUNDARY_RE = /-----+(?:BEGIN|END)[^-]+-----+/i;
const PEM_BOUNDARY_STRIP_RE = /-----+(?:BEGIN|END)[^-]+-----+/gi;

export function collectProxySecrets(proxy: ProxySpec): string[] {
  const secrets = new Set<string>();
  const addHighEntropyVariants = (tok: string) => {
    const cleanTok = tok.trim();
    if (cleanTok.length < 12) return;
    secrets.add(cleanTok);
    const unpadded = cleanTok.replace(/=+$/, "");
    if (unpadded.length >= 12) {
      secrets.add(unpadded);
      secrets.add(unpadded.replace(/\+/g, "-").replace(/\//g, "_"));
      secrets.add(unpadded.replace(/-/g, "+").replace(/_/g, "/"));
    }
  };
  const addScalar = (raw: string) => {
    const trimmed = raw.trim();
    if (trimmed.length >= 3) secrets.add(trimmed);
    if (!HAS_PEM_BOUNDARY_RE.test(trimmed)) {
      if (!trimmed.includes("\n") && !trimmed.includes("\r") && !/\s/.test(trimmed)) {
        addHighEntropyVariants(trimmed);
      } else {
        // Split whitespace/semicolon header tokens (`Bearer <jwt>`, `sid=<tok>`) so sub-tokens are scrubbed (R14 P1-4 fix).
        for (const piece of trimmed.split(/[\s;]+/)) {
          addHighEntropyVariants(piece);
          const eq = piece.indexOf("=");
          if (eq > 0) addHighEntropyVariants(piece.slice(eq + 1));
        }
      }
    }
    // Split multiline AND single-line (spaced or compact) PEM private keys with precise RFC 1421 header stripping so single-line encrypted PEM bodies stay intact (R12 P1-4 / R13 P2-5 / R14 P1-4 fix).
    if (trimmed.includes("\n") || trimmed.includes("\r") || HAS_PEM_BOUNDARY_RE.test(trimmed)) {
      const stripped = trimmed
        .replace(PEM_BOUNDARY_STRIP_RE, "\n")
        .replace(/\bProc-Type:\s*\d+\s*,\s*ENCRYPTED\b/gi, "\n")
        .replace(/\bDEK-Info:\s*[A-Za-z0-9-]+,\s*[0-9A-Fa-f]+\b/gi, "\n");
      const pemCompact = stripped.replace(/\s+/g, "");
      if (pemCompact.length >= 16) {
        secrets.add(pemCompact);
        for (let offset = 0; offset + 16 <= pemCompact.length; offset += 4) {
          secrets.add(pemCompact.slice(offset, offset + 16));
        }
        secrets.add(pemCompact.slice(-16));
      }
      for (const token of stripped.split(/\s+/)) {
        const part = token.trim();
        if (part.length < 4 || PEM_BOUNDARY_LINE_RE.test(part)) continue;
        secrets.add(part);
        if (part.length >= 16) {
          for (let offset = 0; offset + 16 <= part.length; offset += 4) {
            secrets.add(part.slice(offset, offset + 16));
          }
          secrets.add(part.slice(-16));
        }
      }
    }
  };
  const add = (val: unknown) => {
    if (typeof val === "string") addScalar(val);
    else if (typeof val === "number" && Number.isFinite(val)) addScalar(String(val));
    else if (Array.isArray(val)) {
      for (const item of val) add(item);
    }
  };
  for (const hop of flattenProxyChain(proxy)) {
    add(hop.pass);
    add(hop.user);
    if (hop.host && !isLoopbackServerHost(hop.host) && hop.host.length >= 4) add(hop.host);
    if (hop.uri) {
      add(hop.uri);
      // Base64 VMess JSON payload: extract `id` + raw/unpadded/URL-safe base64 payload segments (P2-2 fix)
      const addBase64Variants = (rawSeg: string) => {
        const trimmed = rawSeg.trim();
        if (trimmed.length < 6) return;
        add(trimmed);
        const unpadded = trimmed.replace(/=+$/, "");
        if (unpadded.length >= 6) {
          add(unpadded);
          add(unpadded.replace(/\+/g, "-").replace(/\//g, "_"));
          add(unpadded.replace(/-/g, "+").replace(/_/g, "/"));
        }
      };
      if (/^vmess:\/\//i.test(hop.uri) && !hop.uri.slice(8).includes("@")) {
        try {
          const b64 = hop.uri.slice(8).split("#")[0] ?? "";
          addBase64Variants(b64);
          const parsed = JSON.parse(decodeBase64Flexible(b64)) as Record<string, unknown>;
          add(parsed.id);
        } catch {}
      }
      // Shadowsocks SIP002 or legacy base64 password + raw/unpadded/URL-safe base64 credential segment
      if (/^(?:ss|shadowsocks):\/\//i.test(hop.uri)) {
        try {
          const body = hop.uri.replace(/^(?:ss|shadowsocks):\/\//i, "").split("#")[0]!.split("?")[0]!;
          if (body.includes("@")) {
            const rawInfo = body.slice(0, body.lastIndexOf("@"));
            addBase64Variants(rawInfo);
            const decodedRaw = decodeURIComponent(rawInfo);
            addBase64Variants(decodedRaw);
            const decoded = decodedRaw.includes(":") ? decodedRaw : decodeBase64Flexible(decodedRaw);
            const idx = decoded.indexOf(":");
            if (idx > 0) add(decoded.slice(idx + 1));
          } else {
            addBase64Variants(body);
            const decoded = decodeBase64Flexible(body);
            const creds = decoded.slice(0, decoded.lastIndexOf("@"));
            const idx = creds.indexOf(":");
            if (idx > 0) add(creds.slice(idx + 1));
          }
        } catch {}
      }
      try {
        const u = new URL(hop.uri.replace(/^hy2:\/\//i, "hysteria2://").replace(/^wg:\/\//i, "wireguard://"));
        if (u.username) add(decodeURIComponent(u.username));
        if (u.password) add(decodeURIComponent(u.password));
        for (const qk of ["obfs-password", "presharedkey", "pre_shared_key", "publickey", "public_key", "pubkey", "peer_public_key", "psk", "pbk", "sid", "password", "token", "key", "secret"]) {
          add(u.searchParams.get(qk));
        }
        // Extract secrets embedded in SIP002 ?plugin=... semicolon parameters (P3-1 / P1-1 fix).
        const pluginParam = u.searchParams.get("plugin");
        if (pluginParam) {
          for (const part of pluginParam.split(";")) {
            const eq = part.indexOf("=");
            if (eq <= 0) continue;
            const pk = part.slice(0, eq).trim().toLowerCase();
            if (pk === "password" || pk === "passwd" || pk === "psk" || pk === "token" || pk === "auth" || pk === "obfs-password" || pk === "key" || pk === "secret") {
              add(part.slice(eq + 1));
            }
          }
        }
      } catch {}
    }
    if (hop.mihomo) {
      const SECRET_MIHOMO_KEYS = new Set([
        "password", "uuid", "private-key", "pre-shared-key", "preshared-key",
        "public-key", "peer-public-key", "public_key", "pubkey", "short-id",
        "token", "psk", "auth-str", "auth_str", "username", "obfs-password",
        "private-key-passphrase", "protocol-param", "obfs-param",
      ]);
      const HEADER_SECRET_RE = /(?:auth|token|cookie|key|secret|pass)/i;
      const walkMihomo = (node: unknown, depth = 0, parentKey = "") => {
        if (depth > 6 || !node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          for (const item of node) walkMihomo(item, depth + 1, parentKey);
          return;
        }
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          const kl = k.toLowerCase();
          if (SECRET_MIHOMO_KEYS.has(kl)) add(v);
          else if (hop.type === "hysteria" && kl === "obfs") add(v);
          else if ((parentKey === "peers" && kl === "server") || (hop.type === "tuic" && kl === "ip")) add(v);
          else if (parentKey === "plugin-opts" && (kl === "key" || kl === "passwd" || kl === "auth" || kl === "secret")) add(v);
          else if (parentKey === "headers" && HEADER_SECRET_RE.test(kl)) add(v);
          else if (v && typeof v === "object") walkMihomo(v, depth + 1, kl);
        }
      };
      walkMihomo(hop.mihomo);
    }
  }
  return [...secrets].sort((a, b) => b.length - a.length);
}

export function sanitizeMihomoLogLine(line: string, secrets: readonly string[] = []): string {
  let out = line;
  const longBase64Secrets = secrets.filter((s) => s.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(s));
  if (longBase64Secrets.length) {
    out = out.replace(/[A-Za-z0-9+/=_-]{16,}/g, (tok) => {
      for (const sec of longBase64Secrets) {
        if (sec.includes(tok)) return "[redacted]";
        for (let off = 0; off + 16 <= tok.length; off += 1) {
          if (sec.includes(tok.slice(off, off + 16))) return "[redacted]";
        }
      }
      return tok;
    });
  }
  for (const secret of secrets) {
    if (secret) out = out.split(secret).join("[redacted]");
  }
  out = out
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi, "[redacted-pem]")
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*/gi, "[redacted-pem]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s"'<>\/\\]+@/gi, "$1[redacted]@")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s"'<>\\]+@(?=(?:\[[^\]]+\]|[A-Za-z0-9.-]+)(?::\d+)?(?:[/?#\s"'<>\\)\]},;]|$))/gi, "$1[redacted]@")
    .replace(/\b((?:vmess|ss|shadowsocks):\/\/)[A-Za-z0-9+/_=-]{8,}/gi, "$1[redacted]")
    .replace(/((?:\\?["'])?(?:password|passwd|uuid|private[-_]?key(?:[-_]?passphrase)?|preshared[-_]?key|pre[-_]?shared[-_]?key|obfs[-_]?password|auth[-_]?str|token|psk|short[-_]?id|username)(?:\\?["'])?\s*[:=]\s*)(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\\]"']+)/gi, "$1[redacted]")
    .replace(/\b(dial\s+(?:tcp|udp)\s+)(?:\[[^\]]+\]|[^\s:]+):\d+/gi, "$1[redacted]")
    .replace(/(?:\/(?:Users|home|var|tmp|private|opt|etc|Applications|Library|Volumes|mnt|media|run|root)\/[^\r\n"'<>]*)/g, "[path]")
    .replace(/[A-Za-z]:\\[^\r\n"'<>]*/g, "[path]");
  return out.trim();
}

// ---------------------------------------------------------------------------
// Active relay tracking, PID-aware stale run sweep & Windows-safe cleanup
// ---------------------------------------------------------------------------

interface ActiveRelayHandle {
  tempDir: string;
  close(syncExit?: boolean): void;
}

const activeRelays = new Set<ActiveRelayHandle>();
let exitHooksInstalled = false;
let staleSweepRan = false;

export function mihomoRunsBaseDir(rootTmp: string = tmpdir()): string {
  return join(rootTmp, RUNS_SUBDIR_NAME);
}

/**
 * Sweep ONLY orphaned `run-<pid>-<hex>` directories inside `aliasmode-mihomo-runs/`
 * whose owner PID is confirmed dead (`ESRCH`). Never deletes directories owned by
 * live processes or unrelated temp directories (P0-1 fix).
 */
export function sweepStaleMihomoRuns(runsDir: string = mihomoRunsBaseDir()): number {
  if (!existsSync(runsDir)) return 0;
  const activeDirs = new Set([...activeRelays].map((r) => resolve(r.tempDir)));
  let removed = 0;
  try {
    for (const entry of readdirSync(runsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const match = entry.name.match(RUN_DIR_RE);
      if (!match) continue;
      const full = resolve(runsDir, entry.name);
      if (activeDirs.has(full)) continue;

      let ownerPid = Number.parseInt(match[1]!, 10);
      const pidFile = join(full, "owner.pid");
      try {
        const raw = readFileSync(pidFile, "utf8").trim();
        const parsed = Number.parseInt(raw, 10);
        if (Number.isInteger(parsed) && parsed > 0) ownerPid = parsed;
      } catch {}

      if (ownerPid === process.pid || isProcessAlive(ownerPid)) continue;
      // Also guard against a still-running Mihomo child process even if its launcher PID exited (P2-7 fix).
      try {
        const childPid = Number.parseInt(readFileSync(join(full, "mihomo.pid"), "utf8").trim(), 10);
        if (Number.isInteger(childPid) && childPid > 0 && isProcessAlive(childPid)) continue;
      } catch {}
      try {
        rmSync(full, { recursive: true, force: true });
        removed++;
      } catch {}
    }
  } catch {}
  return removed;
}

function installExitHooks(): void {
  if (exitHooksInstalled) return;
  exitHooksInstalled = true;
  process.once("exit", () => closeAllMihomoRelays(true));
}

function killProcessTree(
  child: ReturnType<typeof Bun.spawn>,
  syncExit: boolean,
  exitPromise?: Promise<unknown>,
): void {
  const pid = child.pid;
  try { child.kill("SIGTERM"); } catch {}
  if (process.platform === "win32" && pid) {
    // Mihomo is a standalone Go binary without subprocesses; `child.kill()` calls TerminateProcess directly
    // without spawning `taskkill.exe`. Fall back to `taskkill.exe` only on syncExit or if the process survives.
    if (syncExit) {
      try {
        if (child.exitCode === null) {
          const taskkill = windowsSystemTool("taskkill.exe");
          execFileSync(taskkill, ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", timeout: 1_500 });
        }
      } catch {}
      return;
    }
    const fallbackTimer = setTimeout(() => {
      if (child.exitCode === null && isProcessAlive(pid)) {
        try {
          const taskkill = windowsSystemTool("taskkill.exe");
          Bun.spawn([taskkill, "/PID", String(pid), "/T", "/F"], { stdout: "ignore", stderr: "ignore" });
        } catch {}
      }
    }, 600);
    fallbackTimer.unref?.();
    void exitPromise?.finally(() => clearTimeout(fallbackTimer));
    return;
  }
  if (syncExit) {
    try { child.kill("SIGKILL"); } catch {}
    return;
  }
  // POSIX async close: escalate SIGTERM -> SIGKILL after 1.5s if child refuses to exit (P1-3 fix).
  const killTimer = setTimeout(() => {
    try { child.kill("SIGKILL"); } catch {}
  }, 1_500);
  killTimer.unref?.();
  void exitPromise?.finally(() => clearTimeout(killTimer));
}

/**
 * Remove a temporary Mihomo instance directory safely after the child exits.
 * On Windows, `rmSync` immediately after `child.kill()` races with open file
 * handles and fails with EBUSY; waiting for `exitPromise` + retrying prevents
 * temp dirs from leaking on disk.
 */
export function cleanupTempDirAfterExit(
  tempDir: string,
  exitPromise: Promise<unknown>,
  retryDelaysMs: readonly number[] = [250, 800],
): Promise<boolean> {
  const tryRemove = (): boolean => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
      return !existsSync(tempDir);
    } catch {
      return false;
    }
  };
  return Promise.race([
    exitPromise.catch(() => {}),
    new Promise<void>((r) => {
      const t = setTimeout(r, 2_000);
      t.unref?.();
    }),
  ]).then(async () => {
    if (tryRemove()) return true;
    for (const delay of retryDelaysMs) {
      await new Promise<void>((r) => {
        const t = setTimeout(r, delay);
        t.unref?.();
      });
      if (tryRemove()) return true;
    }
    return !existsSync(tempDir);
  });
}

/** Terminate every live Mihomo sidecar child process and remove temp instance dirs. */
export function closeAllMihomoRelays(syncExit = false): void {
  for (const relay of [...activeRelays]) {
    try { relay.close(syncExit); } catch {}
  }
  activeRelays.clear();
}

export interface MihomoRelayOptions extends RelayOptions {
  runtimeRoot?: string;
  binaryPath?: string;
  startupTimeoutMs?: number;
  interfaceName?: string;
  allowLoopbackTargets?: boolean;
  /** When false, fail fast if Mihomo is not already installed instead of triggering a network download. */
  allowInstall?: boolean;
}

/**
 * Start a managed, isolated Mihomo sidecar for `proxy` (supports all Mihomo protocols
 * and multi-hop `preProxy` chains), exposing a local loopback HTTP+SOCKS5 port.
 */
export async function startMihomoRelay(
  proxy: ProxySpec,
  opts: MihomoRelayOptions = {},
): Promise<ProxyRelay> {
  const log = opts.log ?? (() => {});
  if (!staleSweepRan) {
    staleSweepRan = true;
    sweepStaleMihomoRuns();
  }

  const runtimeRoot = opts.runtimeRoot ?? defaultMihomoRuntimeRoot();
  let binaryPath: string;
  if (opts.binaryPath) {
    await verifyExternalMihomoBinary(opts.binaryPath);
    binaryPath = opts.binaryPath;
  } else {
    const resolved = resolveMihomoBinary(runtimeRoot);
    if (resolved && resolved.source !== "managed") {
      await verifyExternalMihomoBinary(resolved.path);
      binaryPath = resolved.path;
    } else if (opts.allowInstall === false) {
      const spec = mihomoBuildSpec();
      if (!resolved || !spec || !(await verifyManagedMihomoBinary(resolved.path, spec))) {
        throw new Error("Mihomo kernel is not installed");
      }
      binaryPath = resolved.path;
    } else {
      binaryPath = await ensureMihomoBinary(runtimeRoot);
    }
  }

  const hops = flattenProxyChain(proxy);
  const outermostIsLoopback = hops.length > 0 && isLoopbackServerHost(hops[0]!.host);
  const [predefinedHosts, tunDetect] = await Promise.all([
    preResolveEntryHost(proxy, { allowLoopbackTargets: opts.allowLoopbackTargets }),
    opts.interfaceName || outermostIsLoopback
      ? Promise.resolve<HostTunDetection>({ tunActive: false, physicalInterface: opts.interfaceName })
      : detectHostTunBypass(),
  ]);

  const fixedPort = opts.port && opts.port > 0 ? opts.port : 0;
  const maxAttempts = fixedPort > 0 ? 1 : MAX_PORT_BIND_RETRIES;
  const secrets = collectProxySecrets(proxy);
  const runsBase = mihomoRunsBaseDir();
  mkdirSync(runsBase, { recursive: true });
  if (process.platform !== "win32") {
    try { chmodSync(runsBase, 0o700); } catch {}
  }

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    // Validate & build config BEFORE reserving a port or touching disk (P1-4 fix).
    const baseConfig = buildMihomoConfig(proxy, fixedPort > 0 ? fixedPort : 1080, {
      predefinedHosts,
      interfaceName: opts.interfaceName ?? (tunDetect.tunActive ? tunDetect.physicalInterface : undefined),
      allowLoopbackTargets: opts.allowLoopbackTargets,
    });
    let ownedPort = false;
    let port: number;
    if (fixedPort > 0) {
      port = fixedPort;
      if (!reservedLoopbackPorts.has(port)) {
        reservedLoopbackPorts.add(port);
        ownedPort = true;
      }
    } else {
      port = await allocateLoopbackPort();
      ownedPort = true;
    }
    const config = { ...baseConfig, "mixed-port": port };

    let tempDir = "";
    let configPath = "";
    let child: ReturnType<typeof Bun.spawn<"ignore", "pipe", "pipe">> | undefined;
    try {
      tempDir = join(runsBase, `run-${process.pid}-${randomBytes(6).toString("hex")}`);
      mkdirSync(tempDir, { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") {
        try { chmodSync(tempDir, 0o700); } catch {}
      }
      writeFileSync(join(tempDir, "owner.pid"), `${process.pid}\n`, { encoding: "utf8", mode: 0o600 });
      configPath = join(tempDir, "config.json");
      writeFileSync(configPath, JSON.stringify(config, null, 2), { encoding: "utf8", mode: 0o600 });

      // Spawn Mihomo with a strict minimal env allowlist (blocks CLASH_OVERRIDE_EXTERNAL_CONTROLLER*, CLASH_CONFIG_STRING, SAFE_PATHS, SKIP_SAFE_PATH_CHECK, DISABLE_SYSTEM_CA, HTTP_PROXY, etc.; R13 P1-4 fix).
      child = Bun.spawn([binaryPath, "-d", tempDir, "-f", configPath], {
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        env: buildMihomoSubprocessEnv(),
      });
      if (child.pid) {
        writeFileSync(join(tempDir, "mihomo.pid"), `${child.pid}\n`, { encoding: "utf8", mode: 0o600 });
      }
    } catch (spawnErr) {
      if (child) killProcessTree(child, true);
      if (ownedPort) reservedLoopbackPorts.delete(port);
      if (tempDir) {
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
      }
      throw spawnErr;
    }

    const stderrLines: string[] = [];
    let bindError: string | null = null;
    let wasBindError = false;
    let listeningReady = false;
    let notifySignal: (() => void) | null = null;
    const signalReadyEvent = () => {
      const fn = notifySignal;
      notifySignal = null;
      fn?.();
    };
    const listeningPortPattern = new RegExp(`Mixed\\([^)]*\\)\\s+proxy\\s+listening\\s+at:\\s*(?:127\\.0\\.0\\.1|\\[::1\\]|localhost):${port}\\b`, "i");
    const collectStream = async (stream: ReadableStream<Uint8Array> | null) => {
      if (!stream) return;
      const reader = stream.getReader();
      const decoder = new TextDecoder();
      let pending = "";
      const emitLine = (rawLine: string) => {
        // Only classify bind errors during startup before listeningReady is confirmed (P3-1 fix).
        if (!listeningReady && !wasBindError && /start\s+mixed\([^)]*\)\s+server\s+error|address already in use|bind:\s+/i.test(rawLine)) {
          wasBindError = true;
          bindError = sanitizeMihomoLogLine(rawLine, secrets);
          signalReadyEvent();
        }
        if (!listeningReady && listeningPortPattern.test(rawLine)) {
          listeningReady = true;
          signalReadyEvent();
        }
        // Suppress routine `level=info` lines (including traffic logs) while always forwarding warnings/errors/fatal.
        if (/\blevel=info\b/i.test(rawLine) && !wasBindError) return;
        const clean = sanitizeMihomoLogLine(rawLine, secrets);
        if (!clean) return;
        stderrLines.push(clean);
        if (stderrLines.length > 20) stderrLines.shift();
        log(`mihomo: ${clean}`);
      };
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          pending += decoder.decode(value, { stream: true });
          let nl = pending.indexOf("\n");
          while (nl >= 0) {
            emitLine(pending.slice(0, nl));
            pending = pending.slice(nl + 1);
            nl = pending.indexOf("\n");
          }
          if (pending.length > 8_192) {
            emitLine(pending);
            pending = "";
          }
        }
        pending += decoder.decode();
        if (pending.trim()) emitLine(pending);
      } catch {} finally {
        reader.releaseLock();
      }
    };
    const stderrDone = collectStream(child.stderr);
    const stdoutDone = collectStream(child.stdout);

    let exited = false;
    let exitCode: number | null = null;
    const exitPromise = child.exited.then((code) => {
      exited = true;
      exitCode = code;
      signalReadyEvent();
      return code;
    });

    let closed = false;
    const close = (syncExit = false) => {
      if (closed) return;
      closed = true;
      // Synchronously unlink plaintext config.json immediately on close/failure (P3-1 fix).
      if (configPath) {
        try { unlinkSync(configPath); } catch {}
      }
      activeRelays.delete(handle);
      if (ownedPort) reservedLoopbackPorts.delete(port);
      killProcessTree(child, syncExit, exitPromise);
      if (syncExit) {
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
        return;
      }
      void cleanupTempDirAfterExit(tempDir, exitPromise);
    };
    const handle: ActiveRelayHandle = { tempDir, close };
    installExitHooks();
    activeRelays.add(handle);

    const waitNextTick = (ms: number) =>
      new Promise<void>((resolveWait) => {
        if (listeningReady || wasBindError || exited) {
          resolveWait();
          return;
        }
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          if (notifySignal === finish) notifySignal = null;
          resolveWait();
        };
        notifySignal = finish;
        const timer = setTimeout(finish, ms);
      });

    const deadline = Date.now() + (opts.startupTimeoutMs ?? 8_000);
    try {
      while (Date.now() < deadline) {
        if (wasBindError) {
          throw new Error(`Mihomo failed to bind 127.0.0.1:${port}: ${bindError ?? "address already in use"}`);
        }
        if (exited) {
          // Briefly drain stdout/stderr so fast-crash diagnostics are captured (P3-2 fix).
          await Promise.race([Promise.all([stderrDone, stdoutDone]), Bun.sleep(150)]);
          const detail = stderrLines.join(" | ").trim().slice(0, 400);
          throw new Error(`Mihomo exited prematurely (code ${exitCode})${detail ? `: ${detail}` : ""}`);
        }
        // Require THIS child instance to confirm listening on `port` before SOCKS5 probing or unlinking config.json (P1-4 fix).
        if (listeningReady && await probeMihomoLoopbackPort(port) && !wasBindError && !exited && child.exitCode === null) {
          try { unlinkSync(configPath); } catch {}
          return { port, close };
        }
        await Promise.race([waitNextTick(15), exitPromise]);
      }
      const detail = stderrLines.join(" | ").trim().slice(0, 400);
      throw new Error(`Mihomo did not listen on 127.0.0.1:${port} in time${detail ? `: ${detail}` : ""}`);
    } catch (error) {
      close();
      lastError = error;
      if (attempt < maxAttempts && wasBindError) {
        continue;
      }
      throw error;
    }
  }
  throw lastError instanceof Error ? lastError : new Error("Mihomo relay failed to start");
}

// ---------------------------------------------------------------------------
// Pooled single-instance multi-listener Mihomo batch relay (100x faster checks)
// ---------------------------------------------------------------------------

export interface MihomoBatchEntry {
  id: string;
  proxy: ProxySpec;
  /** Optional explicit loopback port override (primarily for tests / fixed bindings). */
  port?: number;
}

export interface MihomoBatchRelayOptions extends Omit<MihomoRelayOptions, "port"> {
  /** Maximum concurrent entry-host DNS/DoH pre-resolutions (default 16). */
  preResolveConcurrency?: number;
}

export interface MihomoBatchRelay {
  /** Loopback mixed (HTTP+SOCKS5) port dedicated to each mounted entry id. */
  ports: ReadonlyMap<string, number>;
  /** Entries that failed validation, pre-resolution, or listener binding. */
  errors: ReadonlyMap<string, string>;
  /** Sanitized warning/error logs strictly attributed to this mounted entry id. */
  getLogs(entryId: string): readonly string[];
  /** Terminate the single shared Mihomo instance and release all reserved ports & temp dirs. */
  close(syncExit?: boolean): void;
}

export interface MihomoBatchConfigBuildResult {
  config: Record<string, unknown>;
  mounted: Array<{ id: string; port: number; outboundName: string; listenerIndex: number; listenerName: string }>;
  errors: Map<string, string>;
}

/**
 * Build a single Mihomo multi-listener configuration mounting many independent proxies / chains
 * behind isolated `127.0.0.1:<port>` mixed listeners routed via `IN-NAME,in-<i>,n<i>-out`
 * strictly AFTER all SSRF `REJECT` rules.
 */
export function buildMihomoBatchConfig(
  entries: ReadonlyArray<{ id: string; proxy: ProxySpec; port: number }>,
  options: {
    predefinedHosts?: Record<string, string[]>;
    interfaceName?: string;
    allowLoopbackTargets?: boolean;
  } = {},
): MihomoBatchConfigBuildResult {
  const bypassDisabled = process.env.ALIASMODE_MIHOMO_AUTO_DETECT_INTERFACE === "0"
    || process.env.ALIASMODE_SINGBOX_AUTO_DETECT_INTERFACE === "0";
  const interfaceName = !bypassDisabled && options.interfaceName?.trim()
    ? options.interfaceName.trim()
    : undefined;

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

  const listeners: Array<Record<string, unknown>> = [];
  const proxies: Array<Record<string, unknown>> = [];
  const mounted: Array<{ id: string; port: number; outboundName: string; listenerIndex: number; listenerName: string }> = [];
  const errors = new Map<string, string>();
  let baseDns: Record<string, unknown> | undefined;
  let ssrfRejectRules: string[] | undefined;

  for (let i = 0; i < entries.length; i++) {
    const item = entries[i]!;
    try {
      const single = buildMihomoConfig(item.proxy, item.port, {
        allowLoopbackTargets: options.allowLoopbackTargets,
      });
      if (!baseDns) baseDns = single.dns;
      if (!ssrfRejectRules) {
        ssrfRejectRules = single.rules.filter((rule) => rule !== "MATCH,proxy");
      }
      const hops = flattenProxyChain(item.proxy);
      const outermostIsLoopback = hops.length > 0 && isLoopbackServerHost(hops[0]!.host);
      const renamedHops: Array<Record<string, unknown>> = [];
      for (let h = 0; h < single.proxies.length; h++) {
        const rawHop = { ...single.proxies[h]! };
        const isFinal = h === single.proxies.length - 1;
        const name = isFinal ? `n${i}-out` : `n${i}-h${h}`;
        rawHop.name = name;
        if (h > 0) {
          rawHop["dialer-proxy"] = `n${i}-h${h - 1}`;
        } else {
          delete rawHop["dialer-proxy"];
          if (interfaceName && !outermostIsLoopback) {
            rawHop["interface-name"] = interfaceName;
          }
        }
        renamedHops.push(rawHop);
      }
      const outboundName = `n${i}-out`;
      const listenerName = `in-${i}`;
      proxies.push(...renamedHops);
      // Do NOT set `proxy` on the listener: in Mihomo, `listeners[].proxy` bypasses the
      // entire `rules:` engine (disabling SSRF REJECT guards for loopback/link-local/ULA).
      // Instead, route each listener after SSRF reject rules via `IN-NAME,in-<i>,n<i>-out`.
      listeners.push({
        name: listenerName,
        type: "mixed",
        port: item.port,
        listen: "127.0.0.1",
      });
      mounted.push({ id: item.id, port: item.port, outboundName, listenerIndex: i, listenerName });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      errors.set(item.id, msg || "invalid proxy configuration");
    }
  }

  const rules: string[] = [
    ...(ssrfRejectRules ?? []),
    ...mounted.map((m) => `IN-NAME,${m.listenerName},${m.outboundName}`),
    "MATCH,REJECT",
  ];

  const config: Record<string, unknown> = {
    "bind-address": "127.0.0.1",
    "allow-lan": false,
    mode: "rule",
    "log-level": "warning",
    "find-process-mode": "off",
    ipv6: true,
    profile: {
      "store-selected": false,
      "store-fake-ip": false,
    },
    ...(Object.keys(hosts).length ? { hosts } : {}),
    ...(baseDns ? { dns: baseDns } : {}),
    listeners,
    proxies,
    rules,
  };
  return { config, mounted, errors };
}

/**
 * Start a SINGLE managed Mihomo instance serving an entire batch of proxy entries
 * on dedicated loopback `127.0.0.1:<port>` listeners. Eliminates per-node Mihomo
 * process spawning, repeated binary hashing, and `taskkill` overhead (~100x faster).
 */
export async function startMihomoBatchRelay(
  entries: readonly MihomoBatchEntry[],
  opts: MihomoBatchRelayOptions = {},
): Promise<MihomoBatchRelay> {
  const emptyRelay = (errors = new Map<string, string>()): MihomoBatchRelay => ({
    ports: new Map(),
    errors,
    getLogs: () => [],
    close: () => {},
  });
  if (entries.length === 0) return emptyRelay();

  const log = opts.log ?? (() => {});
  if (!staleSweepRan) {
    staleSweepRan = true;
    sweepStaleMihomoRuns();
  }

  const runtimeRoot = opts.runtimeRoot ?? defaultMihomoRuntimeRoot();
  let binaryPath: string;
  if (opts.binaryPath) {
    await verifyExternalMihomoBinary(opts.binaryPath);
    binaryPath = opts.binaryPath;
  } else {
    const resolved = resolveMihomoBinary(runtimeRoot);
    if (resolved && resolved.source !== "managed") {
      await verifyExternalMihomoBinary(resolved.path);
      binaryPath = resolved.path;
    } else if (opts.allowInstall === false) {
      const spec = mihomoBuildSpec();
      if (!resolved || !spec || !(await verifyManagedMihomoBinary(resolved.path, spec))) {
        throw new Error("Mihomo kernel is not installed");
      }
      binaryPath = resolved.path;
    } else {
      binaryPath = await ensureMihomoBinary(runtimeRoot);
    }
  }

  // Detect host TUN once and pre-resolve all unique outermost entry hosts in parallel.
  const allLoopback = entries.every((e) => {
    try {
      const hops = flattenProxyChain(e.proxy);
      return hops.length > 0 && isLoopbackServerHost(hops[0]!.host);
    } catch {
      return false;
    }
  });

  const preResolveErrors = new Map<string, string>();
  const predefinedHosts: Record<string, string[]> = {};
  const validEntries: MihomoBatchEntry[] = [];

  const [tunDetect] = await Promise.all([
    opts.interfaceName || allLoopback
      ? Promise.resolve<HostTunDetection>({ tunActive: false, physicalInterface: opts.interfaceName })
      : detectHostTunBypass(),
    (async () => {
      const concurrency = Math.max(1, Math.min(opts.preResolveConcurrency ?? 16, entries.length));
      let cursor = 0;
      const results = new Array<{ entry: MihomoBatchEntry; hosts?: Record<string, string[]>; error?: string }>(entries.length);
      await Promise.all(Array.from({ length: concurrency }, async () => {
        while (cursor < entries.length) {
          const idx = cursor++;
          const entry = entries[idx]!;
          try {
            const resolvedHosts = await preResolveEntryHost(entry.proxy, {
              allowLoopbackTargets: opts.allowLoopbackTargets,
            });
            results[idx] = { entry, hosts: resolvedHosts };
          } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            results[idx] = { entry, error: msg || "dns resolve failed" };
          }
        }
      }));
      for (const r of results) {
        if (!r) continue;
        if (r.error) {
          preResolveErrors.set(r.entry.id, r.error);
        } else {
          validEntries.push(r.entry);
          if (r.hosts) {
            for (const [h, ips] of Object.entries(r.hosts)) {
              if (!predefinedHosts[h] && ips.length) predefinedHosts[h] = ips;
            }
          }
        }
      }
    })(),
  ]);

  if (validEntries.length === 0) {
    return emptyRelay(preResolveErrors);
  }

  const allocatedPorts: number[] = [];
  const releaseAllocatedPorts = (portsToRelease: readonly number[]) => {
    for (const p of portsToRelease) reservedLoopbackPorts.delete(p);
  };

  try {
    // Allocate loopback ports concurrently in bounded batches (respecting optional explicit ports).
    const portConcurrency = Math.min(16, validEntries.length);
    let pCursor = 0;
    const portsByIdx = new Array<number>(validEntries.length);
    await Promise.all(Array.from({ length: portConcurrency }, async () => {
      while (pCursor < validEntries.length) {
        const idx = pCursor++;
        const explicitPort = validEntries[idx]?.port;
        if (typeof explicitPort === "number" && Number.isInteger(explicitPort) && explicitPort >= 1 && explicitPort <= 65535) {
          portsByIdx[idx] = explicitPort;
        } else {
          const port = await allocateLoopbackPort();
          portsByIdx[idx] = port;
          allocatedPorts.push(port);
        }
      }
    }));

    const entriesWithPorts = validEntries.map((entry, idx) => ({
      id: entry.id,
      proxy: entry.proxy,
      port: portsByIdx[idx]!,
    }));

    const built = buildMihomoBatchConfig(entriesWithPorts, {
      predefinedHosts,
      interfaceName: opts.interfaceName ?? (tunDetect.tunActive ? tunDetect.physicalInterface : undefined),
      allowLoopbackTargets: opts.allowLoopbackTargets,
    });

    for (const [id, err] of built.errors) {
      preResolveErrors.set(id, err);
    }
    const mountedPortSet = new Set(built.mounted.map((m) => m.port));
    for (const p of allocatedPorts) {
      if (!mountedPortSet.has(p)) reservedLoopbackPorts.delete(p);
    }

    if (built.mounted.length === 0) {
      return emptyRelay(preResolveErrors);
    }

    // Collect deduplicated secrets for log scrubbing across all mounted entries.
    const secretSet = new Set<string>();
    const mountedIdSet = new Set(built.mounted.map((m) => m.id));
    for (const entry of validEntries) {
      if (!mountedIdSet.has(entry.id)) continue;
      for (const s of collectProxySecrets(entry.proxy)) secretSet.add(s);
    }
    const secrets = [...secretSet].sort((a, b) => b.length - a.length);

    const runsBase = mihomoRunsBaseDir();
    mkdirSync(runsBase, { recursive: true });
    if (process.platform !== "win32") {
      try { chmodSync(runsBase, 0o700); } catch {}
    }

    let tempDir = "";
    let configPath = "";
    let child: ReturnType<typeof Bun.spawn<"ignore", "pipe", "pipe">> | undefined;
    const mountedPorts = built.mounted.map((m) => m.port);
    try {
      tempDir = join(runsBase, `run-${process.pid}-${randomBytes(6).toString("hex")}`);
      mkdirSync(tempDir, { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") {
        try { chmodSync(tempDir, 0o700); } catch {}
      }
      writeFileSync(join(tempDir, "owner.pid"), `${process.pid}\n`, { encoding: "utf8", mode: 0o600 });
      configPath = join(tempDir, "config.json");
      writeFileSync(configPath, JSON.stringify(built.config), { encoding: "utf8", mode: 0o600 });

      child = Bun.spawn([binaryPath, "-d", tempDir, "-f", configPath], {
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        env: buildMihomoSubprocessEnv(),
      });
      if (child.pid) {
        writeFileSync(join(tempDir, "mihomo.pid"), `${child.pid}\n`, { encoding: "utf8", mode: 0o600 });
      }
    } catch (spawnErr) {
      if (child) killProcessTree(child, true);
      releaseAllocatedPorts(mountedPorts);
      if (tempDir) {
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
      }
      throw spawnErr;
    }

    const sharedLogs: string[] = [];
    const logsByEntryId = new Map<string, string[]>();
    const indexToMounted = new Map(built.mounted.map((m) => [m.listenerIndex, m]));
    const failedEntryIds = new Set<string>();

    const collectStream = async (stream: ReadableStream<Uint8Array> | null) => {
      if (!stream) return;
      const reader = stream.getReader();
      const decoder = new TextDecoder();
      let pending = "";
      const emitLine = (rawLine: string) => {
        if (/\blevel=info\b/i.test(rawLine)) return;
        const clean = sanitizeMihomoLogLine(rawLine, secrets);
        if (!clean) return;
        // Detect individual listener bind failures (Mihomo logs error without exiting).
        const listenErr = clean.match(/\bListener\s+in-(\d+)\s+listen\s+err:\s*(.*)$/i);
        if (listenErr) {
          const idx = Number(listenErr[1]);
          const failed = indexToMounted.get(idx);
          if (failed) {
            failedEntryIds.add(failed.id);
            const reason = listenErr[2]?.replace(/"$/, "").trim() || "bind failed";
            preResolveErrors.set(failed.id, `listener bind error: ${reason}`);
            reservedLoopbackPorts.delete(failed.port);
          }
        }
        // Attribute logs across final outbound (`n<i>-out`), chain hops (`n<i>-h<h>`), and listener (`in-<i>`).
        const attr = clean.match(/\b(?:n(\d+)-(?:out|h\d+)|in-(\d+))\b/);
        const attrIdx = attr ? Number(attr[1] ?? attr[2]) : -1;
        const owner = attrIdx >= 0 ? indexToMounted.get(attrIdx) : undefined;
        if (owner) {
          let bucket = logsByEntryId.get(owner.id);
          if (!bucket) {
            bucket = [];
            logsByEntryId.set(owner.id, bucket);
          }
          bucket.push(clean);
          if (bucket.length > 16) bucket.shift();
        } else {
          sharedLogs.push(clean);
          if (sharedLogs.length > 30) sharedLogs.shift();
        }
        log(`mihomo-batch: ${clean}`);
      };
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          pending += decoder.decode(value, { stream: true });
          let nl = pending.indexOf("\n");
          while (nl >= 0) {
            emitLine(pending.slice(0, nl));
            pending = pending.slice(nl + 1);
            nl = pending.indexOf("\n");
          }
          if (pending.length > 8_192) {
            emitLine(pending);
            pending = "";
          }
        }
        pending += decoder.decode();
        if (pending.trim()) emitLine(pending);
      } catch {} finally {
        reader.releaseLock();
      }
    };
    const stderrDone = collectStream(child.stderr);
    const stdoutDone = collectStream(child.stdout);

    let exited = false;
    let exitCode: number | null = null;
    const exitPromise = child.exited.then((code) => {
      exited = true;
      exitCode = code;
      return code;
    });

    let closed = false;
    const close = (syncExit = false) => {
      if (closed) return;
      closed = true;
      if (configPath) {
        try { unlinkSync(configPath); } catch {}
      }
      activeRelays.delete(handle);
      releaseAllocatedPorts(mountedPorts);
      killProcessTree(child!, syncExit, exitPromise);
      if (syncExit) {
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
        return;
      }
      void cleanupTempDirAfterExit(tempDir, exitPromise);
    };
    const handle: ActiveRelayHandle = { tempDir, close };
    installExitHooks();
    activeRelays.add(handle);

    const readyEntryIds = new Set<string>();
    let booted = false;
    const deadline = Date.now() + (opts.startupTimeoutMs ?? 10_000);
    try {
      while (Date.now() < deadline) {
        if (exited) {
          await Promise.race([Promise.all([stderrDone, stdoutDone]), Bun.sleep(150)]);
          const detail = sharedLogs.join(" | ").trim().slice(0, 400);
          throw new Error(`Mihomo batch exited prematurely (code ${exitCode})${detail ? `: ${detail}` : ""}`);
        }
        const activeEntries = built.mounted.filter((m) => !failedEntryIds.has(m.id));
        if (activeEntries.length === 0) {
          throw new Error("Mihomo batch could not bind any loopback listener ports");
        }
        // Phase 1: wait for a single sentinel listener (last active port) before fanning out.
        // Probing 64-100 unready ports simultaneously on Windows triggers ~200ms SYN timeouts per wave.
        if (!booted) {
          const sentinel = activeEntries[activeEntries.length - 1]!;
          if (await probeMihomoLoopbackPort(sentinel.port, 150)) {
            readyEntryIds.add(sentinel.id);
            booted = true;
          } else {
            await Promise.race([Bun.sleep(10), exitPromise]);
            continue;
          }
        }
        // Phase 2: Mihomo is booted — concurrently verify EVERY remaining active listener port.
        const pendingEntries = activeEntries.filter((m) => !readyEntryIds.has(m.id));
        if (pendingEntries.length > 0) {
          await Promise.all(pendingEntries.map(async (m) => {
            if (await probeMihomoLoopbackPort(m.port, 200)) {
              readyEntryIds.add(m.id);
            }
          }));
        }
        const remaining = built.mounted.filter((m) => !failedEntryIds.has(m.id) && !readyEntryIds.has(m.id));
        if (remaining.length === 0 && !exited && child.exitCode === null) {
          // Brief yield so any in-flight `Listener in-<i> listen err:` stderr chunk is processed
          // before we commit `portsMap` (prevents returning a port occupied by another SOCKS5 process).
          await Promise.race([Bun.sleep(10), exitPromise]);
          if (exited || child.exitCode !== null) continue;
          try { unlinkSync(configPath); } catch {}
          const portsMap = new Map<string, number>();
          for (const m of built.mounted) {
            if (!failedEntryIds.has(m.id) && readyEntryIds.has(m.id)) {
              portsMap.set(m.id, m.port);
            }
          }
          if (portsMap.size === 0) {
            throw new Error("Mihomo batch could not bind any loopback listener ports");
          }
          return {
            ports: portsMap,
            errors: preResolveErrors,
            getLogs(entryId: string) {
              // Strictly per-entry logs only — never fall back to sharedLogs (prevents cross-node contamination).
              return logsByEntryId.get(entryId) ?? [];
            },
            close,
          };
        }
        await Promise.race([Bun.sleep(10), exitPromise]);
      }
      const detail = sharedLogs.join(" | ").trim().slice(0, 400);
      throw new Error(`Mihomo batch did not listen on loopback ports in time${detail ? `: ${detail}` : ""}`);
    } catch (error) {
      close();
      throw error;
    }
  } catch (error) {
    releaseAllocatedPorts(allocatedPorts);
    throw error;
  }
}
