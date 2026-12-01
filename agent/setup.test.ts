import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { configureClients, defaultAntigravityPluginDir, type CommandRunner } from "./setup.ts";

test("setup uses each client's supported MCP registration command", async () => {
  const calls: Array<[string, string[]]> = [];
  const inputs: Array<[string, string[], string | undefined]> = [];
  const run: CommandRunner = async (command, args, input) => {
    calls.push([command, args]);
    inputs.push([command, args, input]);
    return { found: true, code: 0 };
  };
  const helper = "C:\\Program Files\\AliasMode\\aliasmode-mcp.exe";
  const command = "C:\\Program Files\\AliasMode\\playwright\\node\\node.exe";
  const host = "C:\\Program Files\\AliasMode\\playwright\\agent\\mcp-host.mjs";
  const result = await configureClients({ helper, command, args: [host], run });

  expect(result.clients).toEqual([
    { client: "claude", status: "configured", restartRequired: true },
    { client: "codex", status: "configured", restartRequired: true },
    { client: "openclaw", status: "configured", restartRequired: true },
    { client: "hermes", status: "configured", restartRequired: true },
  ]);
  expect(calls).toContainEqual([
    "claude",
    ["mcp", "remove", "aliasmode", "--scope", "user"],
  ]);
  expect(calls).toContainEqual(["codex", ["mcp", "remove", "aliasmode"]]);
  expect(calls).toContainEqual(["openclaw", ["mcp", "unset", "aliasmode"]]);
  expect(calls).toContainEqual(["hermes", ["mcp", "remove", "aliasmode"]]);
  expect(calls).toContainEqual([
    "claude",
    ["mcp", "add", "--scope", "user", "aliasmode", "--", command, host],
  ]);
  expect(calls).toContainEqual([
    "codex",
    ["mcp", "add", "aliasmode", "--", command, host],
  ]);
  expect(calls).toContainEqual([
    "openclaw",
    ["mcp", "add", "aliasmode", "--command", command, "--arg", host],
  ]);
  expect(calls).toContainEqual([
    "hermes",
    ["mcp", "add", "aliasmode", "--command", command, "--args", host],
  ]);
  expect(inputs).toContainEqual([
    "hermes",
    ["mcp", "remove", "aliasmode"],
    "y\n",
  ]);
  expect(inputs).toContainEqual([
    "hermes",
    ["mcp", "add", "aliasmode", "--command", command, "--args", host],
    "y\n",
  ]);
  expect(inputs.filter(([client]) => client !== "hermes").every(([, , input]) => input === undefined)).toBe(true);
  expect(result.generic.mcpServers.aliasmode).toEqual({ command, args: [host] });
});

test("setup reports a detected client registration failure", async () => {
  const run: CommandRunner = async (_command, args) => ({
    found: true,
    code: args[1] === "add" ? 1 : 0,
  });
  const result = await configureClients({
    helper: "C:\\AliasMode\\aliasmode-mcp.exe",
    clients: ["claude"],
    run,
  });
  expect(result.clients).toEqual([{
    client: "claude",
    status: "failed",
    restartRequired: false,
    reason: "registration_failed",
  }]);
});

test("setup is repeatable and reports clients that are not installed", async () => {
  const calls: string[] = [];
  const run: CommandRunner = async (command, args) => {
    calls.push(`${command} ${args.join(" ")}`);
    if (command === "codex") return { found: false, code: 1 };
    return { found: true, code: 0 };
  };
  const options = {
    helper: "C:\\AliasMode\\aliasmode-mcp.exe",
    clients: ["claude", "codex"] as const,
    run,
  };

  const first = await configureClients({ ...options, clients: [...options.clients] });
  const firstCalls = [...calls];
  calls.length = 0;
  const second = await configureClients({ ...options, clients: [...options.clients] });

  expect(second).toEqual(first);
  expect(first.mcp).toEqual({ command: options.helper, args: ["serve"] });
  expect(calls).toEqual(firstCalls);
  expect(first.clients[1]).toEqual({
    client: "codex",
    status: "not_installed",
    restartRequired: false,
    reason: "command_not_found",
  });
  expect(calls.some((call) => call.startsWith("codex mcp add"))).toBe(false);
});

test("setup registers Antigravity via dedicated native plugin bundle without touching shared mcp_config.json", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aliasmode-ag-setup-"));
  try {
    // 1. Missing ~/.gemini/config root -> not_installed
    const missingPluginDir = defaultAntigravityPluginDir(join(dir, "missing"));
    expect(missingPluginDir).toBe(join(dir, "missing", ".gemini", "config", "plugins", "aliasmode"));
    const rMissing = await configureClients({
      helper: "C:\\AliasMode\\aliasmode-mcp.exe",
      clients: ["antigravity"],
      antigravityPluginDir: missingPluginDir,
    });
    expect(rMissing.clients).toEqual([{
      client: "antigravity",
      status: "not_installed",
      restartRequired: false,
      reason: "command_not_found",
    }]);

    // 2. Creates standalone plugin bundle (plugin.json + mcp_config.json) and leaves global mcp_config.json untouched!
    const home = join(dir, "user-home");
    const cfgDir = join(home, ".gemini", "config");
    mkdirSync(cfgDir, { recursive: true });
    const sharedMcpConfig = join(cfgDir, "mcp_config.json");
    const sharedOriginal = JSON.stringify({
      mcpServers: { otherTool: { command: "npx", args: ["-y", "other"], env: { API_KEY: "top-secret" } } },
    });
    writeFileSync(sharedMcpConfig, sharedOriginal, "utf8");
    const pluginDir = defaultAntigravityPluginDir(home);

    const rMaitian = await configureClients({
      helper: "C:\\AliasMode\\aliasmode-mcp.exe",
      clients: ["antigravity"],
      profile: "maitian",
      antigravityPluginDir: pluginDir,
    });
    expect(rMaitian.clients).toEqual([{ client: "antigravity", status: "configured", restartRequired: true }]);
    // Global mcp_config.json is NEVER modified
    expect(readFileSync(sharedMcpConfig, "utf8")).toBe(sharedOriginal);
    const pluginManifest = JSON.parse(readFileSync(join(pluginDir, "plugin.json"), "utf8"));
    expect(pluginManifest.name).toBe("aliasmode");
    const pluginMcp = JSON.parse(readFileSync(join(pluginDir, "mcp_config.json"), "utf8"));
    expect(pluginMcp.mcpServers.aliasmode).toEqual({
      command: "C:\\AliasMode\\aliasmode-mcp.exe",
      args: ["serve", "--profile", "maitian"],
    });

    // 3. Re-running with full profile preserves user customizations (e.g. env, disabled) and locks POSIX mode / Windows NTFS ACL
    const mcpFile = join(pluginDir, "mcp_config.json");
    const manifestFile = join(pluginDir, "plugin.json");
    writeFileSync(mcpFile, JSON.stringify({
      mcpServers: {
        aliasmode: { command: "old", args: ["serve"], env: { CUSTOM_FLAG: "keep-me" }, timeout: 45 },
      },
    }), "utf8");
    writeFileSync(manifestFile, JSON.stringify({
      name: "aliasmode",
      managedBy: "aliasmode-setup",
      disabled: true,
    }), "utf8");
    const rFull = await configureClients({
      helper: "C:\\AliasMode\\aliasmode-mcp.exe",
      clients: ["antigravity"],
      profile: "full",
      antigravityPluginDir: pluginDir,
    });
    expect(rFull.clients[0]?.status).toBe("configured");
    expect(JSON.parse(readFileSync(mcpFile, "utf8")).mcpServers.aliasmode).toEqual({
      command: "C:\\AliasMode\\aliasmode-mcp.exe",
      args: ["serve"],
      env: { CUSTOM_FLAG: "keep-me" },
      timeout: 45,
    });
    expect(JSON.parse(readFileSync(manifestFile, "utf8")).disabled).toBe(true);
    expect(readdirSync(pluginDir).filter((f) => f.endsWith(".tmp") || f.endsWith(".lock"))).toEqual([]);
    if (process.platform !== "win32") {
      expect(statSync(mcpFile).mode & 0o077).toBe(0);
    } else {
      const sysRoot = process.env.SystemRoot || "C:\\Windows";
      const acl = spawnSync(join(sysRoot, "System32", "icacls.exe"), [mcpFile], {
        encoding: "utf8",
        windowsHide: true,
      });
      expect(acl.status).toBe(0);
      const lines = (acl.stdout || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /:(\([A-Z,]+\))+/.test(line));
      expect(lines.length).toBe(2);
      for (const line of lines) {
        expect(line).not.toContain("(I)");
        expect(line).not.toMatch(/BUILTIN\\Users|Everyone|Authenticated Users/i);
      }
      expect(lines.some((line) => /SYSTEM:\(F\)/i.test(line))).toBe(true);
    }

    // 4. Active live-PID lockfile (outside pluginDir) blocks concurrent setup cleanly; dead-PID crashed lockfile is auto-reclaimed
    const pluginsRoot = join(cfgDir, "plugins");
    const lockFile = `${pluginDir}.aliasmode.lock`;
    writeFileSync(lockFile, JSON.stringify({ pid: process.pid, token: "live", createdAt: Date.now() }), "utf8");
    try {
      const rLocked = await configureClients({
        helper: "C:\\AliasMode\\aliasmode-mcp.exe",
        clients: ["antigravity"],
        antigravityPluginDir: pluginDir,
      });
      expect(rLocked.clients[0]).toEqual({
        client: "antigravity",
        status: "failed",
        restartRequired: false,
        reason: "registration_failed",
      });
    } finally {
      rmSync(lockFile, { force: true });
    }

    writeFileSync(lockFile, JSON.stringify({ pid: 99999999, token: "crashed", createdAt: Date.now() - 5000 }), "utf8");
    const rRecovered = await configureClients({
      helper: "C:\\AliasMode\\aliasmode-mcp.exe",
      clients: ["antigravity"],
      profile: "maitian",
      antigravityPluginDir: pluginDir,
    });
    expect(rRecovered.clients[0]?.status).toBe("configured");
    expect(JSON.parse(readFileSync(mcpFile, "utf8")).mcpServers.aliasmode.args).toEqual(["serve", "--profile", "maitian"]);
    expect(readdirSync(pluginDir).filter((f) => f.endsWith(".tmp") || f.endsWith(".lock"))).toEqual([]);
    expect(readdirSync(pluginsRoot).filter((f) => f.endsWith(".lock"))).toEqual([]);
    expect(readdirSync(cfgDir).filter((f) => f.startsWith(".aliasmode-plugin-stage-"))).toEqual([]);

    // 5. Foreign (non-aliasmode-managed) plugin directory with same name is rejected WITHOUT modifying its files
    const foreignHome = join(dir, "foreign-home");
    const foreignPluginDir = defaultAntigravityPluginDir(foreignHome);
    mkdirSync(foreignPluginDir, { recursive: true });
    const foreignManifest = JSON.stringify({ name: "aliasmode", author: "someone-else" });
    writeFileSync(join(foreignPluginDir, "plugin.json"), foreignManifest, "utf8");
    const rForeign = await configureClients({
      helper: "C:\\AliasMode\\aliasmode-mcp.exe",
      clients: ["antigravity"],
      antigravityPluginDir: foreignPluginDir,
    });
    expect(rForeign.clients[0]).toEqual({
      client: "antigravity",
      status: "failed",
      restartRequired: false,
      reason: "registration_failed",
    });
    expect(readFileSync(join(foreignPluginDir, "plugin.json"), "utf8")).toBe(foreignManifest);

    // 6. Symlink file inside plugin directory is rejected fail-closed
    const decoyTarget = join(dir, "outside.json");
    writeFileSync(decoyTarget, '{"untouched":true}', "utf8");
    rmSync(mcpFile, { force: true });
    let symlinkCreated = false;
    try {
      symlinkSync(decoyTarget, mcpFile);
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may disallow file symlinks
    }
    if (symlinkCreated) {
      const rSym = await configureClients({
        helper: "C:\\AliasMode\\aliasmode-mcp.exe",
        clients: ["antigravity"],
        antigravityPluginDir: pluginDir,
      });
      expect(rSym.clients[0]?.status).toBe("failed");
      expect(readFileSync(decoyTarget, "utf8")).toBe('{"untouched":true}');
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
