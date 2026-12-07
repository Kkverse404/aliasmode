import { expect, test } from "bun:test";
import {
  dispatchReadSessionWorker,
  lifecycleAdmissionOptionsFromEnv,
  runCompiledSidecarSmoke,
  runCloakpitImportCommand,
} from "./cli.ts";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import net from "node:net";
import { statePaths } from "./paths.ts";
import { applySourceRuntime, type SourceRuntime } from "./source-runtime.ts";

async function removeTemporaryRoot(path: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      rmSync(path, { recursive: true, force: true });
      return;
    } catch (error) {
      // Antivirus on Windows runners can hold a fresh temporary file for several seconds.
      if ((error as { code?: string }).code !== "EBUSY" || attempt === 50) throw error;
      Bun.gc(true);
      await Bun.sleep(200);
    }
  }
}

async function freeLoopbackPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (!address || typeof address === "string") throw new Error("test loopback port is unavailable");
  return address.port;
}

test("migration-only command dispatches directly and reports required restrictions", async () => {
  const root = mkdtempSync(join(tmpdir(), "aliasmode-cli-import-"));
  const calls: unknown[][] = [];
  const result = await runCloakpitImportCommand([
    "--source", "C:\\Cloakpit",
    "--state-root", root,
    "--cloakpit-profile-root", "D:\\LegacyProfiles",
  ], async (...args) => {
    calls.push(args);
    return { status: "migrated", profileCount: 2 };
  });
  expect(calls).toEqual([["C:\\Cloakpit", statePaths(root), { profileRoot: "D:\\LegacyProfiles" }]]);
  expect(result.ok).toBe(true);
  expect(result.message).toContain("DPAPI");
  expect(result.message).toContain("persona fields are preserved");
  expect(result.message).toContain("runtime or browser differences");
});

test("internal migration command exits before normal startup creates state", async () => {
  const parent = mkdtempSync(join(tmpdir(), "aliasmode-cli-import-main-"));
  const destination = join(parent, "destination");
  const child = Bun.spawn([
    process.execPath,
    join(import.meta.dir, "cli.ts"),
    "__import-cloakpit",
    "--source", join(parent, "missing"),
    "--state-root", destination,
  ], { stdout: "pipe", stderr: "pipe" });
  const [stdout, exitCode] = await Promise.all([new Response(child.stdout).text(), child.exited]);
  expect(exitCode).toBe(1);
  expect(JSON.parse(stdout)).toMatchObject({ ok: false });
  expect(existsSync(destination)).toBe(false);
});

test("source start reports when Node is unavailable", async () => {
  const parent = mkdtempSync(join(tmpdir(), "aliasmode-cli-source-node-"));
  const stateRoot = join(parent, "state");
  const child = Bun.spawn([
    process.execPath,
    join(import.meta.dir, "cli.ts"),
    "start",
    "--state-root", stateRoot,
  ], {
    stdout: "ignore",
    stderr: "pipe",
    env: { ...process.env, PATH: "", ALIASMODE_PLAYWRIGHT_RUNTIME: "" },
  });
  const [stderr, exitCode] = await Promise.all([
    new Response(child.stderr).text(),
    child.exited,
  ]);
  expect(exitCode).toBe(1);
  expect(stderr).toContain("source Playwright runtime requires Node.js 18 or newer on PATH");
  expect(stderr).toContain("bun cli.ts setup");
  expect(existsSync(stateRoot)).toBe(false);
  await removeTemporaryRoot(parent);
});

test("source start loads a managed runtime from its custom state root before verification", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "aliasmode-cli-source-runtime-"));
  const root = join(cwd, "custom-state");
  mkdirSync(root);
  const node = Bun.which("node");
  if (!node) throw new Error("test Node runtime is unavailable");
  const runtime: SourceRuntime = {
    version: 1,
    node: resolve(node),
    chromium: { path: join(root, "managed-chromium"), sha256: "a".repeat(64) },
    firefox: { path: join(root, "managed-firefox"), sha256: "b".repeat(64) },
  };
  writeFileSync(join(root, "browser-runtime.json"), JSON.stringify(runtime));
  const applied: NodeJS.ProcessEnv = { PATH: "" };
  applySourceRuntime(root, applied);
  expect(applied.PATH).toStartWith(dirname(runtime.node));
  expect(applied.CLOAKBROWSER_BINARY_SHA256).toBe(runtime.chromium.sha256);
  expect(applied.ALIASMODE_FIREFOX_BINARY_SHA256).toBe(runtime.firefox.sha256);

  const port = await freeLoopbackPort();
  const env: NodeJS.ProcessEnv = { ...process.env, PATH: "", ALIASMODE_PLAYWRIGHT_RUNTIME: "" };
  delete env.CLOAKBROWSER_BINARY_PATH;
  delete env.CLOAKBROWSER_BINARY_SHA256;
  delete env.ALIASMODE_FIREFOX_BINARY_PATH;
  delete env.ALIASMODE_FIREFOX_BINARY_SHA256;
  const child = Bun.spawn([
    process.execPath,
    "--no-env-file",
    join(import.meta.dir, "cli.ts"),
    "start",
    "--port", String(port),
    "--state-root", root,
  ], { cwd, stdout: "pipe", stderr: "ignore", env });
  const output = new Response(child.stdout).text();
  let logs = "";
  try {
    let health: Response | undefined;
    for (let attempt = 0; attempt < 50; attempt++) {
      try {
        health = await fetch(`http://127.0.0.1:${port}/ui/api/health`);
        if (health.ok) break;
      } catch {}
      if (await Promise.race([child.exited.then(() => true), Bun.sleep(100).then(() => false)])) break;
    }
    expect(health?.ok).toBe(true);
  } finally {
    child.kill();
    await child.exited;
    logs = await output;
    await removeTemporaryRoot(cwd);
  }
  expect(logs).toContain("local mode:");
});

test("source start always recovers local profiles and serves the loopback dashboard", async () => {
  const stateRoot = mkdtempSync(join(tmpdir(), "aliasmode-cli-source-start-"));
  const port = await freeLoopbackPort();
  const child = Bun.spawn([
    process.execPath,
    "--no-env-file",
    join(import.meta.dir, "cli.ts"),
    "start",
    "--port", String(port),
    "--state-root", stateRoot,
  ], {
    cwd: stateRoot,
    stdout: "pipe",
    stderr: "ignore",
    env: {
      ...process.env,
      HUB_URL: "",
      ALIASMODE_CLOUD_URL: "http://127.0.0.1:1",
      ALIASMODE_SUPABASE_URL: "http://127.0.0.1:1",
      ALIASMODE_SUPABASE_ANON_KEY: "source-start-fixture",
      CLOAKBROWSER_BINARY_PATH: process.execPath,
      CLOAKBROWSER_BINARY_SHA256: "0".repeat(64),
    },
  });
  const output = new Response(child.stdout).text();
  try {
    let health: Response | undefined;
    for (let attempt = 0; attempt < 50; attempt++) {
      try { health = await fetch(`http://127.0.0.1:${port}/ui/api/health`); if (health.ok) break; } catch {}
      if (await Promise.race([child.exited.then(() => true), Bun.sleep(100).then(() => false)])) break;
    }
    expect(health?.ok).toBe(true);
    expect(await health?.json()).toMatchObject({ ok: true });
  } finally {
    child.kill();
    await child.exited;
    await removeTemporaryRoot(stateRoot);
  }
  const logs = await output;
  expect(logs).toContain("local mode:");
  expect(logs).toContain("startup: verifying surviving local browsers");
});

test("compiled sidecar smoke restores before navigation and capture", async () => {
  const events: string[] = [];
  await runCompiledSidecarSmoke("http://127.0.0.1:9222", {
    async writeSession(endpoint, bundle) {
      events.push(`write:${endpoint}`);
      expect(JSON.parse(bundle)).toEqual({
        cookies: [{
          name: "aliasmode_smoke",
          value: "live",
          domain: ".x.com",
          path: "/",
          expires: -1,
          httpOnly: false,
          secure: true,
          sameSite: "Lax",
        }],
        origins: [{
          origin: "https://web.telegram.org",
          localStorage: [{ name: "aliasmode_smoke", value: "live" }],
        }],
      });
    },
    async assertAlive(endpoint) {
      events.push(`alive:${endpoint}`);
    },
    async webSocketEndpoint(endpoint) {
      events.push(`resolve:${endpoint}`);
      return "ws://127.0.0.1:9222/devtools/browser/current";
    },
    async navigate(endpoint) {
      events.push(`navigate:${endpoint}`);
    },
    async readSession(endpoint) {
      events.push(`read:${endpoint}`);
      return JSON.stringify({ cookies: [{ name: "aliasmode_smoke", value: "live" }] });
    },
  });
  expect(events).toEqual([
    "write:http://127.0.0.1:9222",
    "alive:http://127.0.0.1:9222",
    "write:http://127.0.0.1:9222",
    "alive:http://127.0.0.1:9222",
    "resolve:http://127.0.0.1:9222",
    "write:ws://127.0.0.1:9222/devtools/browser/current",
    "alive:http://127.0.0.1:9222",
    "navigate:http://127.0.0.1:9222",
    "alive:http://127.0.0.1:9222",
    "read:http://127.0.0.1:9222",
    "alive:http://127.0.0.1:9222",
  ]);
});

test("CLI dispatches the session worker before normal command parsing", async () => {
  const events: string[] = [];
  expect(await dispatchReadSessionWorker(["list"], {
    async readSession() { throw new Error("must not run"); },
    async write(value) { events.push(value); },
    exit(code) { events.push(`exit:${code}`); },
  })).toBe(false);
  expect(events).toEqual([]);

  expect(await dispatchReadSessionWorker(["--read-session-worker", "ws://capture"], {
    async readSession(ws) {
      expect(ws).toBe("ws://capture");
      return "captured bundle";
    },
    async write(value) { events.push(value); },
    exit(code) { events.push(`exit:${code}`); },
  })).toBe(true);
  expect(events).toEqual([
    JSON.stringify({ ok: true, bundle: "captured bundle" }),
    "exit:0",
  ]);
});

test("CLI startup initializes only local mode", () => {
  const source = readFileSync(join(import.meta.dir, "cli.ts"), "utf8");
  expect(source).not.toContain("configuredMode.mode === \"cloud\"");
  expect(source).toContain("new AppConfigStore(paths.config)");
});

test("lifecycle admission env config is optional and parses positive integers", () => {
  expect(lifecycleAdmissionOptionsFromEnv({})).toEqual({});
  expect(lifecycleAdmissionOptionsFromEnv({
    ALIASMODE_LIFECYCLE_CAP: "6",
    ALIASMODE_LIFECYCLE_WAIT_MS: "180000",
  })).toEqual({ limit: 6, queueWaitMs: 180_000 });
});

test("invalid lifecycle admission env config fails startup validation", () => {
  for (const [name, value] of [
    ["ALIASMODE_LIFECYCLE_CAP", "0"],
    ["ALIASMODE_LIFECYCLE_CAP", "4.5"],
    ["ALIASMODE_LIFECYCLE_CAP", "NaN"],
    ["ALIASMODE_LIFECYCLE_WAIT_MS", "Infinity"],
    ["ALIASMODE_LIFECYCLE_WAIT_MS", ""],
  ] as const) {
    expect(() => lifecycleAdmissionOptionsFromEnv({ [name]: value })).toThrow(`${name} must be a positive integer`);
  }
});
