import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import spawn from "cross-spawn";

export type SetupClient = "claude" | "codex" | "openclaw" | "hermes" | "antigravity";

export interface CommandResult {
  found: boolean;
  code: number;
}

export type CommandRunner = (command: string, args: string[], input?: string) => Promise<CommandResult>;

const CLI_CLIENTS: Record<Exclude<SetupClient, "antigravity">, {
  command: string;
  remove: string[];
  add: (command: string, args: string[]) => string[];
  input?: string;
}> = {
  claude: {
    command: "claude",
    remove: ["mcp", "remove", "aliasmode", "--scope", "user"],
    add: (command, args) => ["mcp", "add", "--scope", "user", "aliasmode", "--", command, ...args],
  },
  codex: {
    command: "codex",
    remove: ["mcp", "remove", "aliasmode"],
    add: (command, args) => ["mcp", "add", "aliasmode", "--", command, ...args],
  },
  openclaw: {
    command: "openclaw",
    remove: ["mcp", "unset", "aliasmode"],
    add: (command, args) => [
      "mcp", "add", "aliasmode", "--command", command,
      ...args.flatMap((arg) => ["--arg", arg]),
    ],
  },
  hermes: {
    command: "hermes",
    remove: ["mcp", "remove", "aliasmode"],
    add: (command, args) => ["mcp", "add", "aliasmode", "--command", command, "--args", ...args],
    input: "y\n",
  },
};

/**
 * Antigravity 2.0 auto-discovers standalone plugin bundles under
 * `~/.gemini/config/plugins/<name>/` (`plugin.json` + `mcp_config.json`).
 * Installing AliasMode as its own dedicated plugin avoids reading or mutating
 * the user's shared `~/.gemini/config/mcp_config.json` (zero concurrent-save
 * overwrite risk and zero exposure to other MCP servers' credentials).
 */
export function defaultAntigravityPluginDir(home = homedir()): string {
  return join(home, ".gemini", "config", "plugins", "aliasmode");
}

function assertNotSymlink(targetPath: string): void {
  try {
    if (lstatSync(targetPath).isSymbolicLink()) {
      throw new Error(`refusing symlink path: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }
}

function restrictWindowsFileAcl(filePath: string): void {
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const whoami = spawnSync(join(sysRoot, "System32", "whoami.exe"), ["/user"], {
    encoding: "utf8",
    windowsHide: true,
  });
  const sidMatch = whoami.status === 0 ? /\b(S-1-\d+(?:-\d+)+)\b/.exec(whoami.stdout || "") : null;
  if (!sidMatch) {
    throw new Error("failed to resolve current Windows user SID");
  }
  const icacls = spawnSync(
    join(sysRoot, "System32", "icacls.exe"),
    [filePath, "/inheritance:r", "/grant:r", `*${sidMatch[1]}:(F)`, "*S-1-5-18:(F)"],
    { encoding: "utf8", windowsHide: true },
  );
  if (icacls.status !== 0) {
    throw new Error(`icacls failed: ${icacls.stderr || icacls.stdout || icacls.status}`);
  }
}

function writeAtomicRestrictedJson(filePath: string, payload: unknown): void {
  assertNotSymlink(filePath);
  const content = `${JSON.stringify(payload, null, 2)}\n`;
  const tmp = `${filePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(tmp, "", { encoding: "utf8", mode: 0o600, flag: "wx" });
    if (process.platform === "win32") {
      restrictWindowsFileAcl(tmp);
    } else {
      chmodSync(tmp, 0o600);
    }
    const writeFd = openSync(tmp, "r+");
    try {
      const buf = Buffer.from(content, "utf8");
      let offset = 0;
      while (offset < buf.length) {
        offset += writeSync(writeFd, buf, offset, buf.length - offset);
      }
    } finally {
      closeSync(writeFd);
    }
    renameSync(tmp, filePath);
  } catch (err) {
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

const STALE_LOCK_GRACE_MS = 60_000;

function isStaleLockFile(lockPath: string): boolean {
  let raw = "";
  let mtimeMs = 0;
  try {
    const st = statSync(lockPath);
    mtimeMs = st.mtimeMs;
    raw = readFileSync(lockPath, "utf8").trim();
  } catch {
    return false;
  }
  if (!raw) {
    return Date.now() - mtimeMs > STALE_LOCK_GRACE_MS;
  }
  try {
    const parsed = JSON.parse(raw) as { pid?: unknown };
    if (typeof parsed?.pid === "number" && Number.isSafeInteger(parsed.pid) && parsed.pid > 0) {
      return !isProcessAlive(parsed.pid);
    }
  } catch {
    const legacyPid = Number(raw);
    if (Number.isSafeInteger(legacyPid) && legacyPid > 0) {
      return !isProcessAlive(legacyPid);
    }
  }
  return Date.now() - mtimeMs > STALE_LOCK_GRACE_MS;
}

function acquireExclusiveLock(lockPath: string): () => void {
  const payload = `${JSON.stringify({ pid: process.pid, token: randomBytes(8).toString("hex"), createdAt: Date.now() })}\n`;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(lockPath, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
      return () => {
        try {
          if (readFileSync(lockPath, "utf8") === payload) {
            unlinkSync(lockPath);
          }
        } catch {}
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST" || attempt > 0) throw err;
      if (!isStaleLockFile(lockPath)) throw err;
      try { unlinkSync(lockPath); } catch {}
    }
  }
  throw new Error("failed to acquire plugin lock");
}

const ALIASMODE_PLUGIN_OWNER = "aliasmode-setup";

function readExistingJsonObject(filePath: string): Record<string, unknown> | null {
  assertNotSymlink(filePath);
  if (!existsSync(filePath)) return null;
  const raw = readFileSync(filePath, "utf8").trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`invalid JSON object in ${filePath}`);
  }
  return parsed as Record<string, unknown>;
}

function configureAntigravityPlugin(
  pluginDir: string,
  command: string,
  args: string[],
): { status: "configured" | "not_installed" | "failed"; restartRequired: boolean; reason?: "command_not_found" | "registration_failed" } {
  const pluginsRoot = dirname(pluginDir);
  const configRoot = dirname(pluginsRoot);
  if (!existsSync(configRoot)) {
    return { status: "not_installed", restartRequired: false, reason: "command_not_found" };
  }
  let releaseLock: (() => void) | null = null;
  let stageDir: string | null = null;
  try {
    assertNotSymlink(configRoot);
    assertNotSymlink(pluginsRoot);
    assertNotSymlink(pluginDir);
    mkdirSync(pluginsRoot, { recursive: true });
    // Keep the lock outside pluginDir so first-time install commits pluginDir atomically via sibling rename.
    releaseLock = acquireExclusiveLock(`${pluginDir}.aliasmode.lock`);
    // Reclaim any orphaned staging directory left by a previously interrupted first install.
    for (const entry of readdirSync(configRoot)) {
      if (entry.startsWith(".aliasmode-plugin-stage-")) {
        try { rmSync(join(configRoot, entry), { recursive: true, force: true }); } catch {}
      }
    }

    if (!existsSync(pluginDir)) {
      // First install: stage both files outside plugins/ so Antigravity never discovers a partial bundle, then commit atomically.
      stageDir = join(configRoot, `.aliasmode-plugin-stage-${process.pid}-${randomBytes(6).toString("hex")}`);
      mkdirSync(stageDir, { mode: 0o700 });
      writeAtomicRestrictedJson(join(stageDir, "mcp_config.json"), {
        mcpServers: {
          aliasmode: { command, args },
        },
      });
      writeAtomicRestrictedJson(join(stageDir, "plugin.json"), {
        name: "aliasmode",
        displayName: "AliasMode",
        description: "AliasMode browser profiles and Maitian Ops Center MCP integration.",
        managedBy: ALIASMODE_PLUGIN_OWNER,
      });
      renameSync(stageDir, pluginDir);
      stageDir = null;
      return { status: "configured", restartRequired: true };
    }

    const manifestPath = join(pluginDir, "plugin.json");
    const mcpPath = join(pluginDir, "mcp_config.json");
    const existingManifest = readExistingJsonObject(manifestPath);
    // Refuse to overwrite any existing directory not owned by aliasmode-setup.
    if (!existingManifest || existingManifest.managedBy !== ALIASMODE_PLUGIN_OWNER) {
      return { status: "failed", restartRequired: false, reason: "registration_failed" };
    }

    const existingMcpDoc = readExistingJsonObject(mcpPath) ?? {};
    if (
      existingMcpDoc.mcpServers !== undefined
      && (!existingMcpDoc.mcpServers || typeof existingMcpDoc.mcpServers !== "object" || Array.isArray(existingMcpDoc.mcpServers))
    ) {
      return { status: "failed", restartRequired: false, reason: "registration_failed" };
    }
    const existingServers = (existingMcpDoc.mcpServers as Record<string, unknown> | undefined) ?? {};
    if (
      existingServers.aliasmode !== undefined
      && (!existingServers.aliasmode || typeof existingServers.aliasmode !== "object" || Array.isArray(existingServers.aliasmode))
    ) {
      return { status: "failed", restartRequired: false, reason: "registration_failed" };
    }
    const existingAliasmode = (existingServers.aliasmode as Record<string, unknown> | undefined) ?? {};

    writeAtomicRestrictedJson(mcpPath, {
      ...existingMcpDoc,
      mcpServers: {
        ...existingServers,
        aliasmode: { ...existingAliasmode, command, args },
      },
    });
    writeAtomicRestrictedJson(manifestPath, {
      ...existingManifest,
      name: "aliasmode",
      displayName: "AliasMode",
      description: "AliasMode browser profiles and Maitian Ops Center MCP integration.",
      managedBy: ALIASMODE_PLUGIN_OWNER,
    });
    return { status: "configured", restartRequired: true };
  } catch {
    return { status: "failed", restartRequired: false, reason: "registration_failed" };
  } finally {
    if (stageDir) {
      try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
    }
    releaseLock?.();
  }
}

export const defaultCommandRunner: CommandRunner = async (command, args, input) => {
  return await new Promise((resolve) => {
    const child = spawn(command, args, {
      windowsHide: true,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      shell: false,
    });
    if (input !== undefined) child.stdin?.end(input);
    child.stdout?.on("data", () => {});
    child.stderr?.on("data", () => {});
    child.once("error", (error: NodeJS.ErrnoException) => {
      resolve({ found: error.code !== "ENOENT", code: 1 });
    });
    child.once("exit", (code) => resolve({ found: true, code: code ?? 1 }));
  });
};

export async function configureClients(options: {
  helper: string;
  command?: string;
  args?: string[];
  profile?: "full" | "maitian";
  clients?: SetupClient[];
  run?: CommandRunner;
  antigravityPluginDir?: string;
}) {
  const run = options.run ?? defaultCommandRunner;
  const command = options.command ?? options.helper;
  const commandArgs = options.args ?? (options.profile === "maitian" ? ["serve", "--profile", "maitian"] : ["serve"]);
  const clients = options.clients ?? (Object.keys(CLI_CLIENTS) as SetupClient[]);
  const statuses: Array<{
    client: SetupClient;
    status: "configured" | "not_installed" | "failed";
    restartRequired: boolean;
    reason?: "command_not_found" | "registration_failed";
  }> = [];

  for (const client of clients) {
    if (client === "antigravity") {
      const res = configureAntigravityPlugin(
        options.antigravityPluginDir ?? defaultAntigravityPluginDir(),
        command,
        commandArgs,
      );
      statuses.push({ client, ...res });
      continue;
    }
    const config = CLI_CLIENTS[client];
    const detected = await run(config.command, ["--version"]);
    if (!detected.found) {
      statuses.push({
        client,
        status: "not_installed",
        restartRequired: false,
        reason: "command_not_found",
      });
      continue;
    }
    await run(config.command, config.remove, config.input);
    const added = await run(config.command, config.add(command, commandArgs), config.input);
    statuses.push({
      client,
      status: added.code === 0 ? "configured" : "failed",
      restartRequired: added.code === 0,
      ...(added.code === 0 ? {} : { reason: "registration_failed" as const }),
    });
  }

  return {
    helper: options.helper,
    mcp: { command, args: commandArgs },
    clients: statuses,
    generic: {
      mcpServers: {
        aliasmode: {
          command,
          args: commandArgs,
        },
      },
    },
  };
}
