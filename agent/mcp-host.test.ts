import { expect, test } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAliasModeMcp, sanitizeEnvironment } from "./mcp-host.mjs";

class FakeRuntime {
  events: string[] = [];
  calls: Array<{ method: string; params: Record<string, unknown> }> = [];
  closed = false;

  async call(method: string, params: Record<string, unknown> = {}): Promise<any> {
    this.events.push(`${method}:${params.profileId ?? ""}`);
    this.calls.push({ method, params: structuredClone(params) });
    if (method === "profiles.list") return { profiles: [] };
    if (method === "profiles.create") return { id: "created-profile", temporary: params.temporary === true };
    if (method === "profiles.update") return { profileId: params.profileId, updated: true };
    if (method === "profiles.newIdentity") return { profileId: params.profileId, reopened: true };
    if (method === "profiles.replaceProxies") {
      return {
        ok: true,
        dryRun: params.dryRun !== false,
        counts: { received: 1, matched: 1, ready: 1, updated: 0, unchanged: 0, missing: 0, skipped: 0 },
        results: [{ index: 0, status: "ready", profileId: "profile-1", currentVersion: 4 }],
        missingUsernames: [],
      };
    }
    if (method === "browser.open") {
      const ownedByConnection = params.profileId !== "existing";
      return {
        profileId: params.profileId,
        ws: "ws://127.0.0.1:9333/devtools/browser/test",
        port: 9333,
        headless: params.headless === true,
        alreadyOpen: !ownedByConnection,
        ownedByConnection,
      };
    }
    if (method === "browser.status") {
      return {
        profileId: params.profileId,
        running: true,
        ws: "ws://127.0.0.1:9333/devtools/browser/test",
        port: 9333,
        headless: false,
      };
    }
    if (method === "browser.close") return { profileId: params.profileId, closed: true, deleted: false };
    if (method.startsWith("scripts.")) return { ok: true };
    throw new Error(`unexpected runtime method ${method}`);
  }

  close() {
    this.closed = true;
    this.events.push("runtime.close:");
  }
}

class FirefoxRuntime extends FakeRuntime {
  override async call(method: string, params: Record<string, unknown> = {}) {
    this.events.push(`${method}:${params.profileId ?? ""}`);
    this.calls.push({ method, params: structuredClone(params) });
    if (method === "browser.open") return {
      profileId: params.profileId, engine: "firefox", capabilities: ["firefox-native", "mcp"],
      headless: false, alreadyOpen: false, ownedByConnection: true,
    };
    if (method === "browser.status") return {
      profileId: params.profileId, running: true, engine: "firefox", capabilities: ["firefox-native", "mcp"], headless: false,
    };
    if (method === "firefox.tools.list") return {
      tools: [
        { name: "browser_snapshot", description: "native snapshot", inputSchema: { type: "object" } },
        { name: "browser_pdf_save", description: "PDF", inputSchema: { type: "object" } },
        { name: "browser_install", description: "install", inputSchema: { type: "object" } },
        { name: "browser_close", description: "close", inputSchema: { type: "object" } },
      ],
    };
    if (method === "firefox.tools.call") return { content: [{ type: "text", text: "native snapshot" }] };
    if (method === "browser.close") return { profileId: params.profileId, closed: true, deleted: false, engine: "firefox" };
    return await super.call(method, params);
  }
}

class FakePlaywright {
  events: string[] = [];
  tools = [{
    name: "browser_snapshot",
    description: "snapshot",
    inputSchema: { type: "object", properties: {} },
    annotations: {
      title: "Browser snapshot",
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  }];
  failNextAttach = false;

  async initialize() {
    this.events.push("initialize");
  }

  async attach(endpoint: string) {
    this.events.push(`attach:${endpoint}`);
    if (this.failNextAttach) {
      this.failNextAttach = false;
      throw new Error("attach failed");
    }
  }

  listTools() {
    return this.tools;
  }

  async callTool(name: string) {
    this.events.push(`call:${name}`);
    return { content: [{ type: "text", text: "snapshot" }] };
  }

  async detach() {
    this.events.push("detach");
  }
}

test("MCP host preserves Windows environment keys case-insensitively", () => {
  const env: Record<string, string> = {
    APPDATA: "appdata",
    Path: "system path",
    TEMP: "temp",
    ALIASMODE_LIVE_PROXY_PASS: "secret",
    GITHUB_TOKEN: "secret",
  };
  sanitizeEnvironment(env);
  expect(env).toEqual({ APPDATA: "appdata", Path: "system path", TEMP: "temp" });
});

test("MCP lifecycle tools include directory annotations", async () => {
  const host = await createAliasModeMcp({
    discovered: { client: new FakeRuntime() },
    playwright: new FakePlaywright(),
  });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const tools = (await client.listTools()).tools;
  const annotated = tools.filter((tool) => tool.name.startsWith("aliasmode_") || tool.name === "browser_close");
  for (const tool of annotated) {
    expect(typeof tool.annotations?.title).toBe("string");
    expect(typeof tool.annotations?.readOnlyHint).toBe("boolean");
    expect(typeof tool.annotations?.destructiveHint).toBe("boolean");
    expect(typeof tool.annotations?.openWorldHint).toBe("boolean");
  }
  expect(tools.find((tool) => tool.name === "aliasmode_profiles_list")?.annotations).toMatchObject({
    readOnlyHint: false,
    destructiveHint: false,
    openWorldHint: false,
  });
  expect(tools.find((tool) => tool.name === "aliasmode_profile_delete")?.annotations?.destructiveHint).toBe(true);
  expect(tools.find((tool) => tool.name === "aliasmode_profile_new_identity")?.annotations?.destructiveHint).toBe(true);
  expect(tools.find((tool) => tool.name === "aliasmode_profiles_replace_proxies")?.annotations?.destructiveHint).toBe(true);
  expect(tools.find((tool) => tool.name === "aliasmode_browser_open")?.annotations).toMatchObject({
    destructiveHint: true,
    openWorldHint: true,
  });
  expect(tools.find((tool) => tool.name === "aliasmode_browser_select")?.annotations?.destructiveHint).toBe(true);
  expect(tools.find((tool) => tool.name === "aliasmode_browser_status")?.annotations).toMatchObject({
    readOnlyHint: false,
    destructiveHint: true,
  });
  expect(tools.find((tool) => tool.name === "aliasmode_browser_close")?.annotations?.destructiveHint).toBe(true);
  expect(tools.find((tool) => tool.name === "browser_close")?.annotations?.destructiveHint).toBe(true);

  await client.close();
  await host.close();
});

test("MCP answers initialize without the app and reports why a tool call could not reach it", async () => {
  const host = await createAliasModeMcp({
    runtime: { descriptorPath: join(tmpdir(), "aliasmode-missing", "agent-runtime.json"), desktopExecutable: join(tmpdir(), "aliasmode-missing.exe") },
    playwright: new FakePlaywright(),
  });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  expect((await client.listTools()).tools.some((tool) => tool.name === "aliasmode_profiles_list")).toBe(true);
  const listed = await client.callTool({ name: "aliasmode_profiles_list", arguments: {} });
  expect(listed.isError).toBe(true);
  expect(JSON.stringify(listed.content)).toContain("AliasMode is not installed at the expected path");

  await client.close();
  await host.close();
});

test("MCP profile creation forwards the selected browser engine", async () => {
  const runtime = new FakeRuntime();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright: new FakePlaywright() });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const tool = (await client.listTools()).tools.find((tool) => tool.name === "aliasmode_profile_create");
  expect(tool?.inputSchema).toMatchObject({
    additionalProperties: false,
    properties: {
      engine: { type: "string", enum: ["chromium", "firefox"] },
      chromiumRuntime: { type: "string", enum: ["aliasmode", "cloakbrowser"] },
    },
  });
  expect(tool?.description).toContain("Without engine, Windows creates an AliasMode Chromium profile, and macOS and Linux create an AliasMode Firefox profile.");
  const created = await client.callTool({ name: "aliasmode_profile_create", arguments: { name: "Firefox", engine: "firefox" } });
  expect(created.isError).not.toBe(true);
  expect(runtime.calls.at(-1)).toEqual({
    method: "profiles.create",
    params: { input: { name: "Firefox", engine: "firefox" }, temporary: false },
  });
  // An explicit CloakBrowser request reaches the runtime unchanged.
  await client.callTool({ name: "aliasmode_profile_create", arguments: { name: "Cloak", chromiumRuntime: "cloakbrowser" } });
  expect(runtime.calls.at(-1)).toEqual({
    method: "profiles.create",
    params: { input: { name: "Cloak", chromiumRuntime: "cloakbrowser" }, temporary: false },
  });

  await client.close();
  await host.close();
});

test("MCP profile update forwards versioned edits without returning credentials", async () => {
  const runtime = new FakeRuntime();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright: new FakePlaywright() });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const tool = (await client.listTools()).tools.find((tool) => tool.name === "aliasmode_profile_update");
  expect(tool?.annotations?.destructiveHint).toBe(true);
  expect(tool?.inputSchema).toMatchObject({
    required: ["profileId"], additionalProperties: false,
    properties: {
      expectedVersion: { type: "integer", minimum: 0 },
      proxyFrom: { type: "string" },
      set: { type: "object", additionalProperties: false, properties: { password: { type: "string" }, extensions: { type: "array" } } },
    },
  });
  const args = { profileId: "profile1", expectedVersion: 7, set: { username: "matched-user", password: "private-password", twofa: "private-totp" } };
  const result = await client.callTool({ name: "aliasmode_profile_update", arguments: args });
  expect(result.isError).not.toBe(true);
  expect(runtime.calls.at(-1)).toEqual({ method: "profiles.update", params: args });
  expect(result.structuredContent).toEqual({ profileId: "profile1", updated: true });
  expect(JSON.stringify(result)).not.toContain("private-password");
  expect(JSON.stringify(result)).not.toContain("private-totp");

  await client.close();
  await host.close();
});

test("MCP host exposes strict proxy replacement input and forwards safe results", async () => {
  const runtime = new FakeRuntime();
  const host = await createAliasModeMcp({
    discovered: { client: runtime },
    playwright: new FakePlaywright(),
  });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const listed = await client.listTools();
  const tool = listed.tools.find((candidate) => candidate.name === "aliasmode_profiles_replace_proxies");
  expect(tool?.inputSchema).toMatchObject({
    type: "object",
    properties: {
      dryRun: { type: "boolean", default: true },
      replacements: { type: "array", minItems: 1 },
      csv: { type: "string", minLength: 1 },
    },
    additionalProperties: false,
  });
  expect((tool?.inputSchema as { oneOf?: unknown[] }).oneOf).toHaveLength(2);

  const replacement = {
    username: "exact-user",
    proxy: { type: "socks5", host: "proxy.test", port: "1080", user: "proxy-user", pass: "private-pass" },
  };
  const structured = await client.callTool({
    name: "aliasmode_profiles_replace_proxies",
    arguments: { dryRun: true, replacements: [replacement] },
  });
  expect(structured.isError).not.toBe(true);
  expect(runtime.calls.at(-1)).toEqual({
    method: "profiles.replaceProxies",
    params: { dryRun: true, replacements: [replacement] },
  });
  expect(JSON.stringify(structured)).not.toContain("private-pass");
  expect(structured.structuredContent).toMatchObject({
    dryRun: true,
    counts: { ready: 1 },
    results: [{ index: 0, status: "ready", profileId: "profile-1", currentVersion: 4 }],
  });

  const csv = "username,type,host,port,user,pass\nexact-user,http,proxy.test,8080,user,private-csv-pass";
  await client.callTool({ name: "aliasmode_profiles_replace_proxies", arguments: { csv } });
  expect(runtime.calls.at(-1)).toEqual({ method: "profiles.replaceProxies", params: { csv } });

  await client.close();
  await host.close();
});

test("MCP host exposes Playwright tools before selection and uses safe close", async () => {
  const runtime = new FakeRuntime();
  const playwright = new FakePlaywright();
  const host = await createAliasModeMcp({
    discovered: { client: runtime },
    playwright,
  });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([
    host.server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  const initial = await client.listTools();
  expect(initial.tools.some((tool) => tool.name === "browser_snapshot")).toBe(true);
  expect(initial.tools.some((tool) => tool.name === "browser_install")).toBe(false);
  expect(initial.tools.some((tool) => tool.name === "browser_close")).toBe(true);

  const opened = await client.callTool({
    name: "aliasmode_browser_open",
    arguments: { profileId: "profile1", headless: true },
  });
  expect(opened.isError).not.toBe(true);
  expect((await client.listTools()).tools.some((tool) => tool.name === "browser_snapshot")).toBe(true);

  const snapshot = await client.callTool({ name: "browser_snapshot", arguments: {} });
  expect(snapshot.content).toEqual([{ type: "text", text: "snapshot" }]);

  const closed = await client.callTool({ name: "browser_close", arguments: {} });
  expect(closed.isError).not.toBe(true);
  expect(playwright.events).toEqual([
    "initialize",
    "attach:ws://127.0.0.1:9333/devtools/browser/test",
    "call:browser_snapshot",
    "detach",
  ]);
  expect(runtime.events).toContain("browser.close:profile1");
  expect((await client.listTools()).tools.some((tool) => tool.name === "browser_snapshot")).toBe(true);

  await client.close();
  await host.close();
  expect(runtime.closed).toBe(true);
});

test("MCP host relays Firefox native tools without transport, PDF, or lifecycle tools", async () => {
  const runtime = new FirefoxRuntime();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright: new FakePlaywright() });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const opened = await client.callTool({ name: "aliasmode_browser_open", arguments: { profileId: "firefox" } });
  expect(opened.isError).not.toBe(true);
  expect(JSON.stringify(opened)).toContain('"engine":"firefox"');
  expect(JSON.stringify(opened)).not.toContain('"port"');
  expect(JSON.stringify(opened)).not.toContain('"ws"');
  const tools = (await client.listTools()).tools.map((tool) => tool.name);
  expect(tools).toContain("browser_snapshot");
  expect(tools).not.toContain("browser_pdf_save");
  expect(tools).not.toContain("browser_install");
  const snapshot = await client.callTool({ name: "browser_snapshot", arguments: {} });
  expect(snapshot.content).toEqual([{ type: "text", text: "native snapshot" }]);
  expect(runtime.calls.some((call) => call.method === "firefox.tools.call" && call.params.name === "browser_snapshot")).toBe(true);

  await client.close();
  await host.close();
});

test("MCP shutdown closes owned browsers but preserves pre-existing browsers", async () => {
  const runtime = new FakeRuntime();
  const host = await createAliasModeMcp({
    discovered: { client: runtime },
    playwright: new FakePlaywright(),
  });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  await client.callTool({
    name: "aliasmode_browser_open",
    arguments: { profileId: "existing" },
  });
  await client.callTool({
    name: "aliasmode_browser_open",
    arguments: { profileId: "owned" },
  });
  await client.close();
  await host.close();

  expect(runtime.events).toContain("browser.close:owned");
  expect(runtime.events).not.toContain("browser.close:existing");
  expect(runtime.events.at(-1)).toBe("runtime.close:");
});

test("a failed profile switch clears the stale selection", async () => {
  const runtime = new FakeRuntime();
  const playwright = new FakePlaywright();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  await client.callTool({
    name: "aliasmode_browser_open",
    arguments: { profileId: "profile1" },
  });
  playwright.failNextAttach = true;
  const switched = await client.callTool({
    name: "aliasmode_browser_select",
    arguments: { profileId: "profile2" },
  });
  expect(switched.isError).toBe(true);
  expect((await client.listTools()).tools.some((tool) => tool.name === "browser_snapshot")).toBe(true);
  const status = await client.callTool({ name: "aliasmode_browser_status", arguments: {} });
  expect(status.isError).toBe(true);

  await client.close();
  await host.close();
});

test("browser actions require one selected profile", async () => {
  const runtime = new FakeRuntime();
  const playwright = new FakePlaywright();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const result = await client.callTool({ name: "browser_snapshot", arguments: {} });
  expect(result.isError).toBe(true);
  expect((result.content as Array<{ text?: string }>)[0]).toMatchObject({ text: "select an open AliasMode browser first" });

  await client.close();
  await host.close();
});

test("external MCP hides and blocks browser_run_code, truncates 40K+ outputs, and supports maitian tool tier", async () => {
  class ExtendedRuntime extends FakeRuntime {
    override async call(method: string, params: Record<string, unknown> = {}) {
      if (method === "profiles.list") {
        // Large workspace (>40K chars) must preserve tail profile IDs intact without truncation
        return {
          profiles: Array.from({ length: 450 }, (_, i) => ({
            id: `prof-${String(i).padStart(4, "0")}`,
            name: `Workspace Profile Number ${i} — ${"long-description-".repeat(3)}`,
            group: "default",
            running: false,
          })),
        };
      }
      if (method.startsWith("maitian.")) {
        this.calls.push({ method, params: structuredClone(params) });
        return { ok: true, method, huge: "x".repeat(45_000) };
      }
      return super.call(method, params);
    }
  }
  class ExtendedPlaywright extends FakePlaywright {
    constructor() {
      super();
      this.tools = [
        ...this.tools,
        { name: "browser_run_code", description: "run arbitrary code", inputSchema: { type: "object", properties: {} }, annotations: { title: "run", readOnlyHint: false, destructiveHint: true, openWorldHint: true } },
        { name: "browser_install", description: "install", inputSchema: { type: "object", properties: {} }, annotations: { title: "install", readOnlyHint: false, destructiveHint: true, openWorldHint: true } },
      ];
    }
    override async callTool(name: string) {
      this.events.push(`call:${name}`);
      return { content: [{ type: "text", text: "A".repeat(45_000) }] };
    }
  }

  // 1. Full profile blocks browser_run_code / browser_install AND truncates oversized Playwright output at 40K
  const rtFull = new ExtendedRuntime();
  const pwFull = new ExtendedPlaywright();
  const hostFull = await createAliasModeMcp({ discovered: { client: rtFull }, playwright: pwFull, profile: "full" });
  const clientFull = new Client({ name: "test-full", version: "1" }, { capabilities: {} });
  const [st1, ct1] = InMemoryTransport.createLinkedPair();
  await Promise.all([hostFull.server.connect(st1), clientFull.connect(ct1)]);

  const fullTools = (await clientFull.listTools()).tools.map((t) => t.name);
  expect(fullTools).not.toContain("browser_run_code");
  expect(fullTools).not.toContain("browser_install");
  expect(fullTools).toContain("maitian_matrix_overview");
  expect(fullTools).toContain("maitian_fill_draft");
  expect(fullTools).toContain("aliasmode_profile_delete");

  await clientFull.callTool({ name: "aliasmode_browser_open", arguments: { profileId: "profile1" } });
  const blockedRunCode = await clientFull.callTool({ name: "browser_run_code", arguments: { code: "process.exit(1)" } });
  expect(blockedRunCode.isError).toBe(true);
  expect(pwFull.events).not.toContain("call:browser_run_code");

  const hugeSnap = await clientFull.callTool({ name: "browser_snapshot", arguments: {} });
  const snapText = String((hugeSnap.content as Array<{ text?: string }>)[0]?.text ?? "");
  expect(snapText.length).toBeLessThan(41_000);
  expect(snapText).toContain("[Output truncated at 40000 chars]");

  // Large aliasmode_profiles_list (>40K) preserves tail profiles intact so browser selection never breaks
  const largeList = await clientFull.callTool({ name: "aliasmode_profiles_list", arguments: {} });
  expect(largeList.isError).not.toBe(true);
  const parsedList = JSON.parse(String((largeList.content as Array<{ text?: string }>)[0]?.text ?? ""));
  expect(parsedList.profiles).toHaveLength(450);
  expect(parsedList.profiles[449].id).toBe("prof-0449");

  await clientFull.close();
  await hostFull.close();

  // 2. Maitian slim profile exposes all 8 maitian_* tools + minimal browser inspection tools, hiding destructive profile tools
  const rtSlim = new ExtendedRuntime();
  const hostSlim = await createAliasModeMcp({ discovered: { client: rtSlim }, playwright: new ExtendedPlaywright(), profile: "maitian" });
  const clientSlim = new Client({ name: "test-slim", version: "1" }, { capabilities: {} });
  const [st2, ct2] = InMemoryTransport.createLinkedPair();
  await Promise.all([hostSlim.server.connect(st2), clientSlim.connect(ct2)]);

  const slimTools = (await clientSlim.listTools()).tools.map((t) => t.name);
  for (const name of [
    "maitian_matrix_overview",
    "maitian_account_analytics",
    "maitian_episode_detail",
    "maitian_scan_episodes",
    "maitian_collect",
    "maitian_sync_episode",
    "maitian_cleanup_browsers",
    "maitian_fill_draft",
  ]) {
    expect(slimTools).toContain(name);
  }
  expect(slimTools).not.toContain("aliasmode_profile_delete");
  expect(slimTools).not.toContain("aliasmode_profile_create");

  const rejectedDelete = await clientSlim.callTool({ name: "aliasmode_profile_delete", arguments: { profileId: "p1" } });
  expect(rejectedDelete.isError).toBe(true);

  const overview = await clientSlim.callTool({ name: "maitian_matrix_overview", arguments: {} });
  expect(overview.isError).not.toBe(true);
  expect(rtSlim.calls.some((c) => c.method === "maitian.matrix")).toBe(true);
  const overviewText = String((overview.content as Array<{ text?: string }>)[0]?.text ?? "");
  expect(overviewText).toContain("[Output truncated at 40000 chars]");
  expect(JSON.parse(overviewText)).toMatchObject({ truncated: true });
  expect(overview.structuredContent).toMatchObject({ truncated: true });

  await clientSlim.close();
  await hostSlim.close();
});

test("MCP host re-checks protected Maitian profile busy state on attach and before page actions even when protection starts mid-session", async () => {
  let becameProtectedAndBusy = false;
  class DynamicProtectedRuntime extends FakeRuntime {
    override async call(method: string, params: Record<string, unknown> = {}) {
      if (method === "browser.open") {
        // Initially NOT yet bound to Maitian when opened!
        return {
          profileId: params.profileId,
          ws: "ws://127.0.0.1:9333/devtools/browser/dynamic",
          port: 9333,
          headless: false,
          alreadyOpen: false,
          ownedByConnection: true,
        };
      }
      if (method === "browser.status") {
        if (params.forAttach && becameProtectedAndBusy) throw new Error("麦田运营中心正在该环境执行「自动发布」，已避让以防冲突");
        return {
          profileId: params.profileId,
          running: true,
          ...(becameProtectedAndBusy ? { protectedByMaitian: true, busy: true } : { ws: "ws://127.0.0.1:9333/devtools/browser/dynamic", port: 9333 }),
          headless: false,
        };
      }
      return super.call(method, params);
    }
  }

  const runtime = new DynamicProtectedRuntime();
  const pw = new FakePlaywright();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright: pw, profile: "maitian" });
  const client = new Client({ name: "test-protected", version: "1" }, { capabilities: {} });
  const [st, ct] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(st), client.connect(ct)]);

  // 1. Open unprotected profile and snapshot succeeds
  expect((await client.callTool({ name: "aliasmode_browser_open", arguments: { profileId: "prof-ops" } })).isError).not.toBe(true);
  expect((await client.callTool({ name: "browser_snapshot", arguments: {} })).isError).not.toBe(true);

  // 2. Profile gets bound to Maitian & enters busy mode mid-session -> next page action detaches & blocks BEFORE calling Playwright!
  becameProtectedAndBusy = true;
  const blockedSnap = await client.callTool({ name: "browser_snapshot", arguments: {} });
  expect(blockedSnap.isError).toBe(true);
  expect(String((blockedSnap.content as Array<{ text?: string }>)[0]?.text ?? "")).toContain("已避让以防冲突");
  expect(pw.events.filter((e) => e === "call:browser_snapshot")).toHaveLength(1);
  expect(pw.events).toContain("detach");

  // 3. Re-selecting via aliasmode_browser_select while busy is also blocked
  const blockedSelect = await client.callTool({ name: "aliasmode_browser_select", arguments: { profileId: "prof-ops" } });
  expect(blockedSelect.isError).toBe(true);

  await client.close();
  await host.close();
});

test("all MCP tool schemas avoid empty enum strings for strict LLM clients", async () => {
  const runtime = new FakeRuntime();
  const playwright = new FakePlaywright();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright });
  const client = new Client({ name: "schema-test", version: "1.0.0" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const { tools } = await client.listTools();
  expect(tools.length).toBeGreaterThan(0);

  const violations: string[] = [];
  const walk = (node: unknown, path: string) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach((item, index) => walk(item, `${path}[${index}]`));
      return;
    }
    const record = node as Record<string, unknown>;
    if ("enum" in record) {
      if (!Array.isArray(record.enum) || record.enum.length === 0) {
        violations.push(`${path}.enum must be a non-empty array`);
      } else {
        record.enum.forEach((value, index) => {
          if (typeof value === "string" && value.length === 0) {
            violations.push(`${path}.enum[${index}] cannot be an empty string`);
          }
        });
      }
    }
    for (const [key, value] of Object.entries(record)) {
      if (key !== "enum") walk(value, `${path}.${key}`);
    }
  };

  for (const tool of tools) {
    walk(tool.inputSchema, `${tool.name}.inputSchema`);
  }
  expect(violations).toEqual([]);

  const poolList = tools.find((tool) => tool.name === "aliasmode_proxy_pool_list");
  expect((poolList?.inputSchema as any)?.properties?.status?.enum).toEqual([
    "working",
    "unstable",
    "failed",
    "unavailable",
    "unchecked",
  ]);

  await client.close();
  await host.close();
});

test("MCP host lists and runs library scripts through the runtime", async () => {
  const runtime = new FakeRuntime();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright: new FakePlaywright() });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  const tools = (await client.listTools()).tools;
  const script = (name: string) => tools.find((tool) => tool.name === name);
  expect(script("aliasmode_scripts_list")?.annotations?.readOnlyHint).toBe(true);
  expect(script("aliasmode_scripts_run")?.annotations?.readOnlyHint).toBe(false);
  expect(script("aliasmode_scripts_stop")?.annotations?.readOnlyHint).toBe(false);
  expect(script("aliasmode_scripts_run")?.inputSchema).toMatchObject({ required: ["scriptId", "profileIds"] });
  const args = { scriptId: "s1", profileIds: ["p1"], inputs: { a: 1 }, headless: true, useCredentials: true };
  await client.callTool({ name: "aliasmode_scripts_run", arguments: args });
  expect(runtime.calls.at(-1)).toEqual({ method: "scripts.run", params: args });
  const save = { scriptId: "s1", source: "export default async () => {};" };
  await client.callTool({ name: "aliasmode_scripts_save", arguments: save });
  expect(runtime.calls.at(-1)).toEqual({ method: "scripts.save", params: save });
  await client.callTool({ name: "aliasmode_scripts_get", arguments: { scriptId: "s1" } });
  expect(runtime.calls.at(-1)).toEqual({ method: "scripts.get", params: { scriptId: "s1" } });
  expect(script("aliasmode_scripts_get")?.annotations?.readOnlyHint).toBe(true);
  expect(script("aliasmode_scripts_save")?.annotations?.readOnlyHint).toBe(false);
  await client.callTool({ name: "aliasmode_scripts_log", arguments: { runId: "r1", offset: 5 } });
  expect(runtime.calls.at(-1)).toEqual({ method: "scripts.log", params: { runId: "r1", offset: 5 } });
  for (const name of ["list", "status", "stop"]) {
    await client.callTool({ name: `aliasmode_scripts_${name}`, arguments: {} });
    expect(runtime.calls.at(-1)?.method).toBe(`scripts.${name}`);
  }

  expect(script("aliasmode_schedules_list")?.annotations?.readOnlyHint).toBe(true);
  for (const name of ["aliasmode_schedules_save", "aliasmode_schedules_delete", "aliasmode_scripts_on_open"]) {
    expect(script(name)?.annotations?.readOnlyHint).toBe(false);
  }
  const calls: [string, Record<string, unknown>, string][] = [
    ["aliasmode_schedules_list", {}, "schedules.list"],
    ["aliasmode_schedules_save", { scriptId: "s1", profileIds: ["p1"], dailyAt: "09:00", useCredentials: true }, "schedules.save"],
    ["aliasmode_schedules_delete", { scheduleId: "j1" }, "schedules.delete"],
    ["aliasmode_scripts_on_open", { profileId: "p1", scriptId: "s1" }, "scripts.onOpen"],
  ];
  for (const [name, params, method] of calls) {
    await client.callTool({ name, arguments: params });
    expect(runtime.calls.at(-1)).toEqual({ method, params });
  }

  await client.close();
  await host.close();
});

test("a new identity of the selected browser selects the browser that opens again", async () => {
  const runtime = new FakeRuntime();
  const playwright = new FakePlaywright();
  const host = await createAliasModeMcp({ discovered: { client: runtime }, playwright });
  const client = new Client({ name: "test", version: "1" }, { capabilities: {} });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([host.server.connect(serverTransport), client.connect(clientTransport)]);

  await client.callTool({ name: "aliasmode_browser_open", arguments: { profileId: "profile1" } });
  const reset = await client.callTool({ name: "aliasmode_profile_new_identity", arguments: { profileId: "profile1" } });
  expect(reset.isError).not.toBe(true);
  expect(reset.structuredContent).toEqual({ profileId: "profile1", reopened: true });
  expect(runtime.calls.find((call) => call.method === "profiles.newIdentity")?.params).toEqual({ profileId: "profile1" });
  // Detached before the old browser closes, attached to the one that opened again.
  expect(playwright.events).toEqual([
    "initialize",
    "attach:ws://127.0.0.1:9333/devtools/browser/test",
    "detach",
    "attach:ws://127.0.0.1:9333/devtools/browser/test",
  ]);
  expect((await client.callTool({ name: "browser_snapshot", arguments: {} })).isError).not.toBe(true);

  // A refusal leaves the open browser selected.
  const call = runtime.call.bind(runtime);
  runtime.call = async (method: string, params: Record<string, unknown> = {}) => {
    if (method === "profiles.newIdentity") throw new Error("profile is open on another device; close it there first");
    return call(method, params);
  };
  const refused = await client.callTool({ name: "aliasmode_profile_new_identity", arguments: { profileId: "profile1" } });
  expect(refused.isError).toBe(true);
  expect(playwright.events.filter((event) => event === "detach")).toHaveLength(1);
  expect((await client.callTool({ name: "browser_snapshot", arguments: {} })).isError).not.toBe(true);

  await client.close();
  await host.close();
});
