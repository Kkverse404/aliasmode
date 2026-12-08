import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createAliasModeMcp } from "./agent/mcp-host.mjs";
import { AGENT_CONTROL_PROTOCOL, AgentControlSession, type AgentControlDeps } from "./agent-control.ts";
import { AppConfigStore } from "./app-config.ts";
import { buildNewProfile } from "./create.ts";
import { encodePortableProfile } from "./portable-profile.ts";
import { normalizeProxySpec, parseProxySpec } from "./proxy.ts";
import { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import { ProfileStore } from "./store.ts";

const VLESS_SECRET = "vless://11111111-2222-4333-8444-555555555555@secret-edge.example.com:443?encryption=none&security=tls&sni=secret-edge.example.com#US-Node-1";
const UNNAMED_TROJAN = "trojan://supersecretpw@hidden-origin.example.com:443?security=tls";
const SOCKS_LANDING = "socks5://resuser:respass@203.0.113.55:1080";

async function createMcpHarness(overrides: Partial<AgentControlDeps> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-mcp-"));
  const store = new ProfileStore(join(dir, "profiles.db"));
  const admission = new LifecycleAdmissionController();
  const launcher = {
    reconcileOrphans: async () => [],
    certifiedActive: async () => false,
  } as any;

  const session = new AgentControlSession({
    launcher,
    store,
    admission,
    timezoneFetch: async () => ({
      json: async () => ({ timezone: "America/Los_Angeles", country_code: "US", ip: "203.0.113.55" }),
    }),
    ...overrides,
  });

  let nextId = 1;
  const runtimeClient = {
    call: async (method: string, params: Record<string, unknown> = {}) => {
      const response = await session.enqueue(
        JSON.stringify({ protocol: AGENT_CONTROL_PROTOCOL, id: nextId++, method, params }),
      );
      if (!response.ok) throw new Error(response.error?.message || "agent call failed");
      return response.result;
    },
    close: () => {},
  };

  const playwright = {
    initialize: async () => {},
    listTools: () => [],
    attach: async () => {},
    detach: async () => {},
    callTool: async () => ({ content: [] }),
  };

  const mcp = await createAliasModeMcp({ discovered: { client: runtimeClient }, playwright });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await mcp.server.connect(serverTransport);
  const client = new Client({ name: "mihomo-mcp-test", version: "1.0.0" }, { capabilities: {} });
  await client.connect(clientTransport);

  return {
    store,
    client,
    rawCall: async (method: string, params: Record<string, unknown> = {}) =>
      await session.enqueue(
        JSON.stringify({ protocol: AGENT_CONTROL_PROTOCOL, id: nextId++, method, params }),
      ),
    cleanup: async () => {
      await client.close();
      await mcp.close();
      await session.disconnect();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("Mihomo & Proxy Pool MCP tools", () => {
  test("lists all 18 AliasMode tools with proper readOnly annotations and redacted mihomo status", async () => {
    const h = await createMcpHarness();
    try {
      const { tools } = await h.client.listTools();
      const aliasTools = tools.filter((t) => !t.name.startsWith("maitian_"));
      const maitianTools = tools.filter((t) => t.name.startsWith("maitian_"));
      expect(aliasTools.length).toBe(18);
      expect(maitianTools.length).toBe(8);
      expect(tools.length).toBe(26);
      const byName = new Map(tools.map((t) => [t.name, t]));
      expect(byName.get("aliasmode_mihomo_status")?.annotations?.readOnlyHint).toBe(true);
      expect(byName.get("aliasmode_proxy_subscriptions_list")?.annotations?.readOnlyHint).toBe(true);
      expect(byName.get("aliasmode_proxy_pool_list")?.annotations?.readOnlyHint).toBe(true);
      // Upstream contract (agent/mcp-host.test.ts): profiles_list mutates stale launch rows via reconcileOrphans().
      expect(byName.get("aliasmode_profiles_list")?.annotations?.readOnlyHint).toBe(false);
      expect(byName.get("aliasmode_proxy_pool_check")?.description).toMatch(/persist/i);

      const statusRes = await h.client.callTool({ name: "aliasmode_mihomo_status", arguments: {} });
      const status = statusRes.structuredContent as Record<string, unknown>;
      expect(typeof status.installed).toBe("boolean");
      expect(typeof status.version).toBe("string");
      expect(status.path).toBeUndefined(); // Never leaks host filesystem path
    } finally {
      await h.cleanup();
    }
  });

  test("manages subscriptions, pool listing, checking, profile binding & redacts all secrets across success and error paths", async () => {
    const secretSubUrl = "https://airport.example.com/sub?token=SUPER_SECRET_SUB_TOKEN_999";
    let fetchCalls = 0;
    const h = await createMcpHarness({
      subscriptionFetch: (async (url: RequestInfo | URL) => {
        fetchCalls++;
        if (String(url).includes("fail")) {
          throw new Error(`network failure contacting ${secretSubUrl} from /Users/alice/private.yaml`);
        }
        return new Response(Buffer.from([VLESS_SECRET, UNNAMED_TROJAN].join("\n")).toString("base64"), {
          status: 200,
          headers: { "subscription-userinfo": "upload=100; download=200; total=1000" },
        });
      }) as unknown as typeof fetch,
      proxyCheck: async (_proxy, opts) => ({
        status: "working",
        attempts: 1,
        successes: 1,
        ip: "203.0.113.55",
        country: "US",
        ...(opts?.includeRisk !== false
          ? {
              city: "San Jose",
              isp: "Residential ISP",
              ipType: "residential" as const,
              riskScore: 10,
              riskLevel: "low" as const,
              riskFlags: ["residential"],
            }
          : {}),
        latencyMs: 42,
      }),
    });

    try {
      // 1. Add subscription via URL -> response MUST NOT contain subscription URL or token
      const addRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_add",
        arguments: { name: "Airport-1", url: secretSubUrl },
      });
      expect(addRes.isError).toBeFalsy();
      const addText = JSON.stringify(addRes);
      expect(addText).not.toContain("SUPER_SECRET_SUB_TOKEN_999");
      expect(addText).not.toContain("airport.example.com/sub");
      const subId = (addRes.structuredContent as any).subscription.id as string;

      // 2. Import manual landing node via content
      const importRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_add",
        arguments: { content: SOCKS_LANDING, tags: ["residential"] },
      });
      expect(importRes.isError).toBeFalsy();
      const landingNodeId = (importRes.structuredContent as any).nodeIds[0] as string;

      // 3. List pool nodes -> NEVER leaks credentials, URIs, or unnamed server:port
      const poolRes = await h.client.callTool({ name: "aliasmode_proxy_pool_list", arguments: {} });
      const poolText = JSON.stringify(poolRes);
      expect(poolText).not.toContain("11111111-2222-4333-8444-555555555555");
      expect(poolText).not.toContain("supersecretpw");
      expect(poolText).not.toContain("hidden-origin.example.com");
      expect(poolText).not.toContain("respass");
      const nodes = (poolRes.structuredContent as any).nodes as Array<any>;
      expect(nodes).toHaveLength(3);
      const unnamedNode = nodes.find((n) => n.type === "trojan");
      expect(unnamedNode.name).toMatch(/^trojan-[a-f0-9]{8}$/);
      const vlessNode = nodes.find((n) => n.type === "vless");

      // 4. Check pool nodes with chained transit preProxy
      const checkRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_check",
        arguments: { nodeIds: [landingNodeId], preProxyNodeId: vlessNode.id, includeRisk: true },
      });
      expect(checkRes.isError).toBeFalsy();
      expect((checkRes.structuredContent as any).results[0]).toMatchObject({
        id: landingNodeId,
        status: "working",
        riskScore: 10,
        latencyMs: 42,
      });

      // 4b. Filter pool nodes by status ("unchecked" maps to "" without empty enum strings)
      const uncheckedRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_list",
        arguments: { status: "unchecked" },
      });
      expect(uncheckedRes.isError).toBeFalsy();
      const uncheckedIds = ((uncheckedRes.structuredContent as any).nodes as Array<any>).map((n) => n.id);
      expect(uncheckedIds).toHaveLength(2);
      expect(uncheckedIds).toContain(vlessNode.id);
      expect(uncheckedIds).toContain(unnamedNode.id);
      expect(uncheckedIds).not.toContain(landingNodeId);

      const workingRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_list",
        arguments: { status: "working" },
      });
      expect(workingRes.isError).toBeFalsy();
      expect(((workingRes.structuredContent as any).nodes as Array<any>).map((n) => n.id)).toEqual([landingNodeId]);

      // 5. Create Local profile bound to pool node + chained pre-proxy
      const createRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: {
          name: "Agent Profile 1",
          group: "Ops",
          proxyNodeId: landingNodeId,
          preProxyNodeId: vlessNode.id,
        },
      });
      expect(createRes.isError).toBeFalsy();
      const profileId = (createRes.structuredContent as any).id as string;
      const stored = h.store.getProfile(profileId)!;
      expect(stored.proxy?.type).toBe("socks5");
      expect(stored.proxy?.preProxy?.type).toBe("vless");

      // 6. List profiles -> redacted summary with zero secrets
      const listRes = await h.client.callTool({ name: "aliasmode_profiles_list", arguments: {} });
      const listText = JSON.stringify(listRes);
      expect(listText).not.toContain("respass");
      expect(listText).not.toContain("11111111-2222");
      const listed = (listRes.structuredContent as any).profiles[0];
      expect(listed.proxyMode).toBe("node");
      expect(listed.proxy).toMatch(/^socks5-[a-f0-9]{8} via US-Node-1$/);

      // 7. Strict validation & combinations on profile create/update
      const conflictRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId, proxyMode: "direct", proxyNodeId: vlessNode.id },
      });
      expect(conflictRes.isError).toBe(true);

      const bogusModeRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId, proxyMode: "BOGUS" as any },
      });
      expect(bogusModeRes.isError).toBe(true);

      const bogusPreModeRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId, preProxyMode: "BOGUS" as any },
      });
      expect(bogusPreModeRes.isError).toBe(true);

      const emptyUriRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId, proxyUri: "   " },
      });
      expect(emptyUriRes.isError).toBe(true);

      // proxyMode="node" combined with proxyFrom + preProxyMode="local-clash" succeeds
      const copyChainRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: {
          name: "Agent Profile Cloned",
          group: "Ops",
          proxyMode: "node",
          proxyFrom: profileId,
          preProxyMode: "local-clash",
        },
      });
      expect(copyChainRes.isError).toBeFalsy();
      const clonedId = (copyChainRes.structuredContent as any).id as string;
      const clonedStored = h.store.getProfile(clonedId)!;
      expect(clonedStored.proxy?.type).toBe("socks5");
      expect(clonedStored.proxy?.preProxy?.mode).toBe("local-clash");

      // Standalone preProxyMode="none" removes preProxy on an existing profile without changing landing node
      const clearPreRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId: clonedId, preProxyMode: "none" },
      });
      expect(clearPreRes.isError).toBeFalsy();
      expect(h.store.getProfile(clonedId)!.proxy?.preProxy).toBeUndefined();

      // P1-2: proxyMode="node" with empty set.proxy="" MUST fail instead of silently clearing proxy
      const emptyNodeSetRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId, proxyMode: "node", set: { proxy: "" } },
      });
      expect(emptyNodeSetRes.isError).toBe(true);
      expect(h.store.getProfile(profileId)!.proxy).not.toBeNull();

      // P1-3: updateProfile(proxyFrom) preserves full chained preProxy
      const copyBackRes = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId: clonedId, proxyFrom: profileId },
      });
      expect(copyBackRes.isError).toBeFalsy();
      expect(h.store.getProfile(clonedId)!.proxy?.preProxy?.type).toBe("vless");

      // P1-2: Invalid scope string on proxy.pool.assign MUST be rejected (never defaults to { all: true })
      const badScopeRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_assign",
        arguments: { nodeIds: [vlessNode.id], scope: "no-such-group" as any },
      });
      expect(badScopeRes.isError).toBe(true);

      // P1-4 / P2-3: proxyUri rejects local-clash://; self-loop proxyNodeId === preProxyNodeId rejected; proxyMode=node with empty proxy:{} rejected
      const localClashUriRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: { name: "BadUri", proxyUri: "local-clash://", preProxyNodeId: vlessNode.id },
      });
      expect(localClashUriRes.isError).toBe(true);

      const selfLoopRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: { name: "SelfLoop", proxyNodeId: vlessNode.id, preProxyNodeId: vlessNode.id },
      });
      expect(selfLoopRes.isError).toBe(true);

      const emptyObjNodeRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: { name: "EmptyObj", proxyMode: "node", proxy: {} },
      });
      expect(emptyObjNodeRes.isError).toBe(true);

      // P2-2: Invalid non-boolean removeNodes MUST be rejected
      const badRemoveNodesRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_delete",
        arguments: { subscriptionId: subId, removeNodes: "yes" as any },
      });
      expect(badRemoveNodesRes.isError).toBe(true);

      // 8. Assign pool nodes in bulk to Ops group AND verify standalone scope: { ids: [...] } (P1-8 fix)
      const assignByIdRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_assign",
        arguments: { nodeIds: [vlessNode.id], scope: { ids: [profileId] } },
      });
      expect(assignByIdRes.isError).toBeFalsy();
      expect((assignByIdRes.structuredContent as any).assigned).toBe(1);

      // P3-3: proxy.pool.assign rejects self-loop nodeIds containing preProxyNodeId
      const assignSelfLoopRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_assign",
        arguments: { nodeIds: [vlessNode.id], preProxyNodeId: vlessNode.id, scope: { ids: [profileId] } },
      });
      expect(assignSelfLoopRes.isError).toBe(true);

      // P1-1: safePoolNode redacts node.name that leaks chained preProxy password/host
      h.store.upsertProxyNode({
        id: "node_chain_leak",
        name: "Landing via SuperSecretPrePass999 at hidden-pre-host.example.com",
        subscriptionId: "",
        proxy: {
          type: "socks5",
          host: "203.0.113.56",
          port: "1080",
          user: "u",
          pass: "p",
          preProxy: {
            type: "trojan",
            host: "hidden-pre-host.example.com",
            port: "443",
            user: "",
            pass: "",
            uri: "trojan://SuperSecretPrePass999@hidden-pre-host.example.com:443?security=tls#Transit",
          },
        },
        tags: [],
        lastStatus: "",
        lastReason: "",
        lastIp: "",
        lastCountry: "",
        lastLatencyMs: null,
        lastCheckedAt: 0,
        createdAt: Date.now(),
      });
      const leakListRes = await h.client.callTool({ name: "aliasmode_proxy_pool_list", arguments: {} });
      const leakListText = JSON.stringify(leakListRes);
      expect(leakListText).not.toContain("SuperSecretPrePass999");
      expect(leakListText).not.toContain("hidden-pre-host.example.com");
      const leakedEntry = (leakListRes.structuredContent as any).nodes.find((n: any) => n.id === "node_chain_leak");
      expect(leakedEntry.name).toMatch(/^socks5-[a-f0-9]{8}$/);
      h.store.deleteProxyNodes(["node_chain_leak"]);

      // P2-4: Cross-ID self-loop (two distinct pool node IDs with identical proxyIdentityKey) rejected by proxy.pool.assign
      h.store.upsertProxyNode({
        id: "node_vless_dup",
        name: "Duplicate-VLESS",
        subscriptionId: "",
        proxy: h.store.getProxyNode(vlessNode.id)!.proxy,
        tags: [],
        lastStatus: "working",
        lastReason: "",
        lastIp: "203.0.113.55",
        lastCountry: "US",
        lastLatencyMs: 20,
        lastCheckedAt: Date.now(),
        createdAt: Date.now(),
      });
      const crossIdLoopRes = await h.rawCall("proxy.pool.assign", {
        nodeIds: ["node_vless_dup"],
        preProxyNodeId: vlessNode.id,
        scope: { ids: [profileId] },
      });
      expect(crossIdLoopRes.ok).toBe(false);
      expect(crossIdLoopRes.error?.code).toBe("invalid_request");
      h.store.deleteProxyNodes(["node_vless_dup"]);

      // P3-3: Two-step profiles.update self-loop (profile already uses vlessNode, setting preProxyNodeId=vlessNode) is rejected
      const twoStepLoopRes = await h.rawCall("profiles.update", {
        profileId,
        preProxyNodeId: vlessNode.id,
      });
      expect(twoStepLoopRes.ok).toBe(false);
      expect(twoStepLoopRes.error?.code).toBe("invalid_request");

      const assignRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_assign",
        arguments: { nodeIds: [vlessNode.id], scope: { groups: ["Ops"] } },
      });
      expect(assignRes.isError).toBeFalsy();
      expect((assignRes.structuredContent as any).assigned).toBe(2);

      // P2-1: proxy.pool.check with includeRisk=false and unchanged exit IP preserves existing risk profile
      const recheckNoRisk = await h.rawCall("proxy.pool.check", {
        nodeIds: [landingNodeId],
        includeRisk: false,
      });
      expect(recheckNoRisk.ok).toBe(true);
      expect((recheckNoRisk.result as any).results[0]).toMatchObject({
        id: landingNodeId,
        riskScore: 10,
        riskLevel: "low",
      });

      // 9. Error-path redaction: subscription failure never leaks token URL or filesystem path
      const failRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_add",
        arguments: { url: `${secretSubUrl}&fail=1` },
      });
      expect(failRes.isError).toBe(true);
      const failText = JSON.stringify(failRes);
      expect(failText).not.toContain("SUPER_SECRET_SUB_TOKEN_999");
      expect(failText).not.toContain("/Users/alice");

      // 10. Refresh and delete subscription (reports affectedProfiles count)
      const refreshRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_refresh",
        arguments: { subscriptionId: subId },
      });
      expect(refreshRes.isError).toBeFalsy();
      expect((refreshRes.structuredContent as any).preserved).toBe(2);

      const delRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_delete",
        arguments: { subscriptionId: subId },
      });
      expect(delRes.isError).toBeFalsy();
      expect((delRes.structuredContent as any).affectedProfiles).toBe(2);
      expect(fetchCalls).toBe(3);
    } finally {
      await h.cleanup();
    }
  });

  test("rejects invalid direct WebSocket pool params and IPv6-mapped SSRF proxyUri targets", async () => {
    let checkInvocations = 0;
    const h = await createMcpHarness({
      proxyCheck: async () => {
        checkInvocations++;
        return { status: "working", attempts: 1, successes: 1, latencyMs: 12 };
      },
    });
    try {
      const importRes = await h.client.callTool({
        name: "aliasmode_proxy_subscriptions_add",
        arguments: { content: SOCKS_LANDING },
      });
      expect(importRes.isError).toBeFalsy();
      const nodeId = (importRes.structuredContent as any).nodeIds[0] as string;

      // Direct WS validation: proxy.pool.list
      for (const badParams of [
        { maxRiskScore: -5 },
        { maxRiskScore: 101 },
        { maxRiskScore: 12.5 },
        { maxRiskScore: "10" },
        { status: "bogus" },
        { country: 42 },
      ]) {
        const res = await h.rawCall("proxy.pool.list", badParams);
        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe("invalid_request");
      }

      // Direct WS validation: proxy.pool.check (must never silently check all nodes on bad nodeIds)
      for (const badParams of [
        { nodeIds: "not-an-array" },
        { nodeIds: [] },
        { nodeIds: [123] },
        { nodeIds: [nodeId, ""] },
        { includeRisk: "false" },
        { useLocalClashPreProxy: "true" },
      ]) {
        const res = await h.rawCall("proxy.pool.check", badParams);
        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe("invalid_request");
      }
      expect(checkInvocations).toBe(0);

      // Direct WS validation: proxy.pool.assign (profilesPerNode / nodeIds / skipFailed)
      for (const badParams of [
        { nodeIds: [nodeId], profilesPerNode: 0 },
        { nodeIds: [nodeId], profilesPerNode: -2 },
        { nodeIds: [nodeId], profilesPerNode: 1.5 },
        { nodeIds: [nodeId], profilesPerNode: "2" },
        { nodeIds: "bad" },
        { nodeIds: [nodeId, 999] },
        { nodeIds: [nodeId], skipFailed: "no" },
      ]) {
        const res = await h.rawCall("proxy.pool.assign", badParams);
        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe("invalid_request");
      }

      // Direct WS validation: proxy.subscriptions.add invalid tags / useLocalClash
      const badTagsRes = await h.rawCall("proxy.subscriptions.add", { content: SOCKS_LANDING, tags: "bad" });
      expect(badTagsRes.ok).toBe(false);
      expect(badTagsRes.error?.code).toBe("invalid_request");

      const badClashFlagRes = await h.rawCall("proxy.subscriptions.add", {
        url: "https://example.com/sub",
        useLocalClash: "yes",
      });
      expect(badClashFlagRes.ok).toBe(false);
      expect(badClashFlagRes.error?.code).toBe("invalid_request");

      // P2-2: profiles.create rejects proxyMode="node" + string input.proxy and non-string proxyMode/preProxyMode arrays
      const strProxyCreate = await h.rawCall("profiles.create", {
        proxyMode: "node",
        input: { name: "StrProxy", proxy: "http://1.2.3.4:8080" },
      });
      expect(strProxyCreate.ok).toBe(false);
      expect(strProxyCreate.error?.code).toBe("invalid_request");

      const arrModeCreate = await h.rawCall("profiles.create", {
        proxyMode: ["node"],
        input: { name: "ArrMode" },
      });
      expect(arrModeCreate.ok).toBe(false);
      expect(arrModeCreate.error?.code).toBe("invalid_request");

      // P3-3: loopback proxyUri returns invalid_request (not operation_failed)
      const loopbackUriRaw = await h.rawCall("profiles.create", {
        proxyUri: "vless://11111111-2222-4333-8444-555555555555@[64:ff9b::127.0.0.1]:443?security=tls",
        input: { name: "LoopbackRaw" },
      });
      expect(loopbackUriRaw.ok).toBe(false);
      expect(loopbackUriRaw.error?.code).toBe("invalid_request");

      // MCP proxyUri SSRF defense: NAT64 / 6to4 / IPv4-compatible IPv6 loopback addresses rejected
      for (const ssrfUri of [
        "vless://11111111-2222-4333-8444-555555555555@[64:ff9b::127.0.0.1]:443?security=tls",
        "vless://11111111-2222-4333-8444-555555555555@[2002:7f00:1::1]:443?security=tls",
        "vless://11111111-2222-4333-8444-555555555555@[::127.0.0.1]:443?security=tls",
      ]) {
        const res = await h.client.callTool({
          name: "aliasmode_profile_create",
          arguments: { name: "SsrfBlocked", proxyUri: ssrfUri },
        });
        expect(res.isError).toBe(true);
      }
    } finally {
      await h.cleanup();
    }
  });

  test("rejects proxy pool / Mihomo tools and bindings in Cloud mode and rejects local file paths", async () => {
    const h = await createMcpHarness({
      cloudBrowser: {} as any,
    });
    try {
      const statusRes = await h.client.callTool({ name: "aliasmode_mihomo_status", arguments: {} });
      expect(statusRes.isError).toBe(true);

      const subRes = await h.client.callTool({ name: "aliasmode_proxy_subscriptions_list", arguments: {} });
      expect(subRes.isError).toBe(true);

      const bindRes = await h.client.callTool({
        name: "aliasmode_profile_create",
        arguments: { name: "CloudBlocked", proxyUri: VLESS_SECRET },
      });
      expect(bindRes.isError).toBe(true);

      // P1-5 & P3-4: Cloud mode blocks all local-clash variants in both profiles.update and profiles.create
      const cloudLocalClashUpdate = await h.rawCall("profiles.update", {
        profileId: "prof_1",
        expectedVersion: 1,
        set: { proxy: "local-clash://" },
      });
      expect(cloudLocalClashUpdate.ok).toBe(false);
      expect(cloudLocalClashUpdate.error?.code).toBe("invalid_request");

      for (const badCloudProxy of [
        { uri: "local-clash://" },
        { type: "local-clash" },
        { mode: "LOCAL-CLASH" },
        { type: "socks5", host: "203.0.113.10", port: "1080", preProxy: { mode: "local-clash" } },
      ]) {
        const res = await h.rawCall("profiles.create", {
          input: { name: "CloudLocalClashBypass", proxy: badCloudProxy },
        });
        expect(res.ok).toBe(false);
        expect(res.error?.code).toBe("invalid_request");
      }
    } finally {
      await h.cleanup();
    }

    // P3-4: Local mode MCP subscription & import tools strictly reject local filesystem paths and file:// URLs
    const localH = await createMcpHarness();
    try {
      for (const localPathUrl of ["/etc/passwd", "file:///etc/passwd", "C:\\Windows\\win.ini"]) {
        const subErr = await localH.client.callTool({
          name: "aliasmode_proxy_subscriptions_add",
          arguments: { name: "LocalFileBlocked", url: localPathUrl },
        });
        expect(subErr.isError).toBe(true);
        const text = JSON.stringify(subErr.content);
        expect(text).not.toContain("/etc/passwd");
      }
      const sshPathCreate = await localH.rawCall("profiles.create", {
        input: {
          name: "BadSSHPath",
          proxy: {
            mihomo: {
              type: "ssh",
              server: "203.0.113.90",
              port: 22,
              username: "ops",
              "private-key": "/etc/passwd",
            },
          },
        },
      });
      expect(sshPathCreate.ok).toBe(false);
      expect(String(sshPathCreate.error?.message)).toMatch(/inline PEM/i);

      // R8 P3-5: proxy.pool.check explicitly rejects self-loop preProxyNodeId when included in nodeIds
      const importedPool = await localH.rawCall("proxy.subscriptions.add", {
        content: VLESS_SECRET,
      });
      expect(importedPool.ok).toBe(true);
      const listedPool = await localH.rawCall("proxy.pool.list", {});
      const firstNodeId = (listedPool.result as any).nodes[0].id as string;
      const selfLoopCheck = await localH.rawCall("proxy.pool.check", {
        nodeIds: [firstNodeId],
        preProxyNodeId: firstNodeId,
      });
      expect(selfLoopCheck.ok).toBe(false);
      expect(selfLoopCheck.error?.code).toBe("invalid_request");
    } finally {
      await localH.cleanup();
    }

    // R8 P3-3: Cloud listProfiles redacts unnamed Mihomo host:port strings
    const cloudListH = await createMcpHarness({
      cloudBrowser: {
        listRoster: async () => ({
          profiles: [{
            id: "cloud_m1",
            name: "Cloud Mihomo",
            group: "g",
            platform: "",
            tags: [],
            proxy: "vless://203.0.113.199:443",
            version: 1,
            permission: "edit",
          }],
        }),
      } as any,
    });
    try {
      const listRes = await cloudListH.rawCall("profiles.list", {});
      expect(listRes.ok).toBe(true);
      const proxyStr = String((listRes.result as any).profiles[0].proxy);
      expect(proxyStr).toMatch(/^vless-[a-f0-9]{8}$/);
      expect(proxyStr).not.toContain("203.0.113.199");
    } finally {
      await cloudListH.cleanup();
    }
  });

  test("Round 9 MCP regressions: unauth Cloud appConfig isolation (P1-6), Cloud listProfiles cache/alias redaction (P1-7), 0-node refresh preserve (P2-2), cross-ID pool check self-loop (P3-3) & Cloud create proxyFrom guard (P3-4)", async () => {
    // P1-6: unauthenticated Cloud mode (appConfig.mode === "cloud", no cloudBrowser) blocks local-clash & local pool tools
    const cfgDir = mkdtempSync(join(tmpdir(), "aliasmode-r9-appcfg-"));
    try {
      const appConfig = new AppConfigStore(join(cfgDir, "config.json"));
      appConfig.setMode("cloud", "https://cloud.aliasmode.com");
      const unauthCloudH = await createMcpHarness({ appConfig });
      try {
        const st = await unauthCloudH.rawCall("proxy.mihomo.status", {});
        expect(st.ok).toBe(false);
        expect(st.error?.code).toBe("invalid_request");

        const pl = await unauthCloudH.rawCall("proxy.pool.list", {});
        expect(pl.ok).toBe(false);
        expect(pl.error?.code).toBe("invalid_request");

        const cr = await unauthCloudH.rawCall("profiles.create", {
          proxyMode: "local-clash",
          input: { name: "UnauthCloudLocalClash" },
        });
        expect(cr.ok).toBe(false);
        expect(cr.error?.code).toBe("invalid_request");

        const crObj = await unauthCloudH.rawCall("profiles.create", {
          input: { name: "UnauthCloudLocalClashObj", proxy: { mode: "local-clash" } },
        });
        expect(crObj.ok).toBe(false);
        expect(crObj.error?.code).toBe("invalid_request");

        // R10 P1-4: unauthenticated Cloud profiles.update(proxyFrom) rejects local-clash without mutating store or calling GeoIP
        const lcSrc = buildNewProfile({ name: "LocalClashSrc", group: "g" }, () => false);
        lcSrc.id = "lc_src_1";
        lcSrc.proxy = { type: "http", host: "127.0.0.1", port: "7897", user: "", pass: "", mode: "local-clash", label: "Local Clash" };
        const targetProf = buildNewProfile({ name: "TargetProf", group: "g" }, () => false);
        targetProf.id = "target_prof_1";
        unauthCloudH.store.upsertProfile(lcSrc);
        unauthCloudH.store.upsertProfile(targetProf);
        const updFromLc = await unauthCloudH.rawCall("profiles.update", {
          profileId: "target_prof_1",
          proxyFrom: "lc_src_1",
        });
        expect(updFromLc.ok).toBe(false);
        expect(updFromLc.error?.code).toBe("invalid_request");
        expect(unauthCloudH.store.getProfile("target_prof_1")?.proxy).toBeNull();
      } finally {
        await unauthCloudH.cleanup();
      }
    } finally {
      rmSync(cfgDir, { recursive: true, force: true });
    }

    // P1-7 & P3-4: Cloud listProfiles redacts cached Mihomo host:port + hy2/wg/shadowsocks aliases; Cloud create proxyFrom blocks chained/URI-less Mihomo
    const cachedMihomo = buildNewProfile({ name: "Cached", group: "g" }, () => false);
    cachedMihomo.id = "cloud_cached_1";
    cachedMihomo.proxy = parseProxySpec("trojan", UNNAMED_TROJAN)!;

    const chainedSource = buildNewProfile({ name: "ChainedSrc", group: "g" }, () => false);
    chainedSource.id = "cloud_chain_src";
    chainedSource.proxy = {
      type: "socks5",
      host: "203.0.113.55",
      port: "1080",
      user: "u",
      pass: "p",
      preProxy: parseProxySpec("vless", VLESS_SECRET)!,
    };

    const cloudH = await createMcpHarness({
      cloudBrowser: {
        listRoster: async () => ({
          profiles: [
            { id: "cloud_cached_1", name: "Cached Mihomo", group: "g", platform: "", tags: [], proxy: "hidden-origin.example.com:443", version: 1, permission: "edit" },
            { id: "cloud_hy2", name: "HY2 Alias", group: "g", platform: "", tags: [], proxy: "hy2://203.0.113.101:443", version: 1, permission: "edit" },
            { id: "cloud_wg", name: "WG Alias", group: "g", platform: "", tags: [], proxy: "wg://203.0.113.102:51820", version: 1, permission: "edit" },
            { id: "cloud_ss", name: "SS Alias", group: "g", platform: "", tags: [], proxy: "shadowsocks://203.0.113.103:8388", version: 1, permission: "edit" },
          ],
        }),
      } as any,
      cloudConnection: {
        deviceId: () => "dev_r9",
        client: {
          getProfile: async () => ({
            profile: { id: "cloud_chain_src", version: 1, activeOpens: [] },
            payload: encodePortableProfile(chainedSource, JSON.stringify({ cookies: [] })),
          }),
        },
      } as any,
    });
    try {
      cloudH.store.upsertProfile(cachedMihomo);
      const listed = await cloudH.rawCall("profiles.list", {});
      expect(listed.ok).toBe(true);
      const profs = (listed.result as any).profiles as Array<{ id: string; proxy: string }>;
      expect(profs[0]!.proxy).toMatch(/^trojan-[a-f0-9]{8}$/);
      expect(profs[0]!.proxy).not.toContain("hidden-origin.example.com");
      expect(profs[1]!.proxy).toMatch(/^hysteria2-[a-f0-9]{8}$/);
      expect(profs[1]!.proxy).not.toContain("203.0.113.101");
      expect(profs[2]!.proxy).toMatch(/^wireguard-[a-f0-9]{8}$/);
      expect(profs[2]!.proxy).not.toContain("203.0.113.102");
      expect(profs[3]!.proxy).toMatch(/^ss-[a-f0-9]{8}$/);
      expect(profs[3]!.proxy).not.toContain("203.0.113.103");

      const badCopy = await cloudH.rawCall("profiles.create", {
        proxyFrom: "cloud_chain_src",
        input: { name: "BadCloudCopy" },
      });
      expect(badCopy.ok).toBe(false);
      expect(badCopy.error?.code).toBe("invalid_request");
    } finally {
      await cloudH.cleanup();
    }

    // P2-2: proxy.subscriptions.refresh preserves existing nodes when upstream returns 0 valid nodes
    let feedBody = VLESS_SECRET;
    const refreshH = await createMcpHarness({
      subscriptionFetch: (async () => new Response(feedBody, { status: 200 })) as unknown as typeof fetch,
    });
    try {
      const added = await refreshH.rawCall("proxy.subscriptions.add", {
        name: "R9Sub",
        url: "https://203.0.113.200/sub",
      });
      expect(added.ok).toBe(true);
      const subId = (added.result as any).subscription.id as string;
      expect(refreshH.store.listProxyNodes(subId)).toHaveLength(1);

      feedBody = "# empty upstream response";
      const badRefresh = await refreshH.rawCall("proxy.subscriptions.refresh", { subscriptionId: subId });
      expect(badRefresh.ok).toBe(false);
      expect(refreshH.store.listProxyNodes(subId)).toHaveLength(1);
    } finally {
      await refreshH.cleanup();
    }

    // P3-3: proxy.pool.check rejects cross-ID same-fingerprint self-loop & omits self when nodeIds omitted
    const checkedEffs: Array<{ host: string; hasPre: boolean }> = [];
    const checkH = await createMcpHarness({
      proxyCheck: async (px) => {
        checkedEffs.push({ host: px.host, hasPre: Boolean(px.preProxy) });
        return { status: "working", attempts: 1, successes: 1, ip: "203.0.113.55", country: "US", latencyMs: 12 };
      },
    });
    try {
      const dupProxy = parseProxySpec("vless", VLESS_SECRET)!;
      const otherProxy = parseProxySpec("socks5", SOCKS_LANDING)!;
      const now = Date.now();
      checkH.store.upsertProxyNode({
        id: "node_dup_a", name: "DupA", subscriptionId: "", proxy: dupProxy, tags: [],
        lastStatus: "", lastReason: "", lastIp: "", lastCountry: "", lastLatencyMs: null, lastCheckedAt: 0, createdAt: now,
      });
      checkH.store.upsertProxyNode({
        id: "node_dup_b", name: "DupB", subscriptionId: "", proxy: dupProxy, tags: [],
        lastStatus: "", lastReason: "", lastIp: "", lastCountry: "", lastLatencyMs: null, lastCheckedAt: 0, createdAt: now + 1,
      });
      checkH.store.upsertProxyNode({
        id: "node_other", name: "Other", subscriptionId: "", proxy: otherProxy, tags: [],
        lastStatus: "", lastReason: "", lastIp: "", lastCountry: "", lastLatencyMs: null, lastCheckedAt: 0, createdAt: now + 2,
      });

      const crossIdLoop = await checkH.rawCall("proxy.pool.check", {
        nodeIds: ["node_dup_b"],
        preProxyNodeId: "node_dup_a",
      });
      expect(crossIdLoop.ok).toBe(false);
      expect(crossIdLoop.error?.code).toBe("invalid_request");

      const allWithPre = await checkH.rawCall("proxy.pool.check", {
        preProxyNodeId: "node_dup_a",
      });
      expect(allWithPre.ok).toBe(true);
      expect(checkedEffs).toEqual([{ host: "203.0.113.55", hasPre: true }]);
    } finally {
      await checkH.cleanup();
    }

    // R13 P1-6 & P3-3: Local profiles.update allows local-clash, preserves existing preProxy on primary-only edit, and clears non-manual timezone on direct mode
    const localUpH = await createMcpHarness();
    try {
      const pBefore = buildNewProfile({
        name: "R13LocalUpdate",
        engine: "chromium",
        proxy: normalizeProxySpec({
          ...parseProxySpec("socks5", SOCKS_LANDING)!,
          preProxy: parseProxySpec("vless", VLESS_SECRET)!,
        })!,
      }, (id) => !!localUpH.store.getProfile(id));
      pBefore.timezone = "America/New_York";
      delete pBefore.timezoneManual;
      localUpH.store.upsertProfile(pBefore);
      const pid = pBefore.id;

      // Primary-only edit preserves existing preProxy chain (both set.proxy AND proxyUri; R13 P1-6 / R14 P2-5)
      const editPrimary = await localUpH.rawCall("profiles.update", {
        profileId: pid,
        set: { proxyType: "socks5", proxy: "203.0.113.99:1080:u2:p2" },
      });
      expect(editPrimary.ok).toBe(true);
      const afterPrimary = localUpH.store.getProfile(pid)!;
      expect(afterPrimary.proxy?.host).toBe("203.0.113.99");
      expect(afterPrimary.proxy?.preProxy?.type).toBe("vless");

      const editPrimaryUri = await localUpH.rawCall("profiles.update", {
        profileId: pid,
        proxyUri: UNNAMED_TROJAN,
      });
      expect(editPrimaryUri.ok).toBe(true);
      const afterPrimaryUri = localUpH.store.getProfile(pid)!;
      expect(afterPrimaryUri.proxy?.type).toBe("trojan");
      expect(afterPrimaryUri.proxy?.preProxy?.type).toBe("vless");

      // Local mode accepts local-clash
      const editLocalClash = await localUpH.rawCall("profiles.update", {
        profileId: pid,
        set: { proxyType: "local-clash", proxy: "127.0.0.1:7897" },
      });
      expect(editLocalClash.ok).toBe(true);
      expect(localUpH.store.getProfile(pid)?.proxy?.mode).toBe("local-clash");

      // Switching to direct clears non-manual timezone consistently
      const editDirect = await localUpH.rawCall("profiles.update", {
        profileId: pid,
        proxyMode: "direct",
      });
      expect(editDirect.ok).toBe(true);
      const afterDirect = localUpH.store.getProfile(pid)!;
      expect(afterDirect.proxy).toBeNull();
      expect(afterDirect.timezone).toBe("");
    } finally {
      await localUpH.cleanup();
    }
  });

  test("proxy.pool.assign enforces ProtectedProfileGuard across default all-scope, explicit ids, and TOCTOU admission checks", async () => {
    const audits: Array<{ profileId: string; action: string; detail: string }> = [];
    const protectedIds = new Set<string>();
    const h = await createMcpHarness({
      protectedProfiles: {
        inspect: (profileId) => (
          protectedIds.has(profileId)
            ? { protected: true, accountIds: ["acc-1"], accountNames: ["麦田主号"], busy: false, nightGuardActive: false }
            : { protected: false, accountIds: [], accountNames: [], busy: false, nightGuardActive: false }
        ),
        recordAudit: (profileId, action, detail) => {
          audits.push({ profileId, action, detail });
        },
      },
    });
    try {
      const originalProxy = parseProxySpec("socks5", SOCKS_LANDING)!;
      const poolProxy = parseProxySpec("vless", VLESS_SECRET)!;
      h.store.upsertProxyNode({
        id: "node_assign_1",
        name: "US-Node-1",
        subscriptionId: "",
        proxy: poolProxy,
        tags: [],
        lastStatus: "working",
        lastReason: "",
        lastIp: "203.0.113.55",
        lastCountry: "US",
        lastLatencyMs: 25,
        lastCheckedAt: Date.now(),
        createdAt: Date.now(),
      });

      const protectedProfile = buildNewProfile({
        name: "Maitian Protected",
        group: "Ops",
        engine: "chromium",
        proxy: originalProxy,
      }, () => false);
      protectedProfile.timezone = "Asia/Shanghai";
      h.store.upsertProfile(protectedProfile);
      protectedIds.add(protectedProfile.id);

      const normalProfile = buildNewProfile({
        name: "Regular Profile",
        group: "Ops",
        engine: "chromium",
      }, (id) => id === protectedProfile.id);
      h.store.upsertProfile(normalProfile);

      // 1. Default omitted scope ({ all: true }) skips protected profile, writes audit, and assigns normal profile
      const bulkRes = await h.client.callTool({
        name: "aliasmode_proxy_pool_assign",
        arguments: { nodeIds: ["node_assign_1"] },
      });
      expect(bulkRes.isError).toBeFalsy();
      const bulk = bulkRes.structuredContent as { assigned: number; skipped: number; results: Array<{ profileId: string; status: string; reason?: string }> };
      expect(bulk.assigned).toBe(1);
      expect(bulk.skipped).toBe(1);
      expect(bulk.results).toContainEqual({
        profileId: protectedProfile.id,
        status: "skipped",
        reason: "protected_profile_mutation_forbidden",
      });
      expect(bulk.results.find((r) => r.profileId === normalProfile.id)?.status).toBe("assigned");

      // Protected profile's original proxy and timezone MUST remain completely untouched
      const afterBulkProtected = h.store.getProfile(protectedProfile.id)!;
      expect(afterBulkProtected.proxy?.type).toBe("socks5");
      expect(afterBulkProtected.proxy?.host).toBe("203.0.113.55");
      expect(afterBulkProtected.timezone).toBe("Asia/Shanghai");
      expect(h.store.getProfile(normalProfile.id)!.proxy?.type).toBe("vless");
      expect(audits).toContainEqual(expect.objectContaining({
        profileId: protectedProfile.id,
        action: "agent-guard-blocked",
      }));

      // 2. Explicit scope.ids targeting only protected profile rejects with protected_profile_mutation_forbidden
      const explicitRes = await h.rawCall("proxy.pool.assign", {
        nodeIds: ["node_assign_1"],
        scope: { ids: [protectedProfile.id] },
      });
      expect(explicitRes.ok).toBe(false);
      expect(explicitRes.error?.code).toBe("protected_profile_mutation_forbidden");
      expect(h.store.getProfile(protectedProfile.id)!.proxy?.type).toBe("socks5");
    } finally {
      await h.cleanup();
    }
  });
});
