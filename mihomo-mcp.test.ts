import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createAliasModeMcp } from "./agent/mcp-host.mjs";
import { AGENT_CONTROL_PROTOCOL, AgentControlSession, type AgentControlDeps } from "./agent-control.ts";
import { buildNewProfile } from "./create.ts";
import { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import { ProfileStore } from "./store.ts";

const NODE_URI = "vless://11111111-1111-4111-8111-111111111111@node.example.com:443?security=tls&sni=node.example.com#Node";

async function createMcpHarness() {
  const dir = mkdtempSync(join(tmpdir(), "aliasmode-mihomo-mcp-"));
  const store = new ProfileStore(join(dir, "profiles.db"));
  const admission = new LifecycleAdmissionController();
  const launcher = { reconcileOrphans: async () => [], certifiedActive: async () => false } as any;
  const session = new AgentControlSession({
    launcher,
    store,
    admission,
    timezoneFetch: async () => ({ json: async () => ({ timezone: "UTC", country_code: "US", ip: "203.0.113.1" }) }),
  } satisfies AgentControlDeps);
  let nextId = 1;
  const runtimeClient = {
    call: async (method: string, params: Record<string, unknown> = {}) => {
      const response = await session.enqueue(JSON.stringify({
        protocol: AGENT_CONTROL_PROTOCOL,
        id: nextId++,
        method,
        params,
      }));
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
    cleanup: async () => {
      await client.close();
      await mcp.close();
      await session.disconnect();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("local Mihomo MCP tools", () => {
  test("registers exactly the ten local AliasMode tools and no removed tools", async () => {
    const h = await createMcpHarness();
    try {
      const { tools } = await h.client.listTools();
      const names = tools.map((tool) => tool.name).sort();
      expect(names).toEqual([
        "aliasmode_browser_close",
        "aliasmode_browser_open",
        "aliasmode_browser_select",
        "aliasmode_browser_status",
        "aliasmode_mihomo_status",
        "aliasmode_profile_create",
        "aliasmode_profile_delete",
        "aliasmode_profile_update",
        "aliasmode_profiles_list",
        "browser_close",
      ]);
      for (const removed of [
        "aliasmode_proxy_pool_list",
        "aliasmode_proxy_pool_check",
        "aliasmode_proxy_pool_assign",
        "aliasmode_proxy_subscriptions_list",
        "aliasmode_proxy_subscriptions_add",
        "aliasmode_proxy_subscriptions_refresh",
        "aliasmode_proxy_subscriptions_delete",
        "aliasmode_profiles_replace_proxies",
      ]) {
        expect(names).not.toContain(removed);
      }
      const update = tools.find((tool) => tool.name === "aliasmode_profile_update");
      expect(update?.inputSchema).toMatchObject({
        properties: {
          proxyMode: { enum: ["direct", "local-clash", "node"] },
          proxyUri: { type: "string" },
          preProxyMode: { enum: ["none", "local-clash", "node"] },
          preProxyUri: { type: "string" },
        },
      });
      expect((update?.inputSchema as any).properties.expectedVersion).toBeUndefined();
      expect((update?.inputSchema as any).properties.proxyNodeId).toBeUndefined();
      expect((update?.inputSchema as any).properties.preProxyNodeId).toBeUndefined();
    } finally {
      await h.cleanup();
    }
  });

  test("exposes redacted local Mihomo status", async () => {
    const h = await createMcpHarness();
    try {
      const response = await h.client.callTool({ name: "aliasmode_mihomo_status", arguments: {} });
      expect(response.isError).not.toBe(true);
      const status = response.structuredContent as Record<string, unknown>;
      expect(typeof status.installed).toBe("boolean");
      expect(typeof status.version).toBe("string");
      expect(status.path).toBeUndefined();
    } finally {
      await h.cleanup();
    }
  });

  test("applies Mihomo node routing independently per profile", async () => {
    const h = await createMcpHarness();
    try {
      const first = buildNewProfile({ name: "First" }, () => false);
      first.id = "profile-first";
      const second = buildNewProfile({ name: "Second" }, () => false);
      second.id = "profile-second";
      h.store.upsertProfile(first);
      h.store.upsertProfile(second);

      const firstUpdate = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: {
          profileId: first.id,
          proxyMode: "node",
          proxyUri: NODE_URI,
          preProxyMode: "node",
          preProxyUri: "socks5://127.0.0.2:1080",
        },
      });
      expect(firstUpdate.isError).toBe(true); // loopback pre-proxies are rejected

      const validFirstUpdate = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId: first.id, proxyMode: "node", proxyUri: NODE_URI },
      });
      expect(validFirstUpdate.isError).not.toBe(true);

      const secondUpdate = await h.client.callTool({
        name: "aliasmode_profile_update",
        arguments: { profileId: second.id, proxyMode: "direct" },
      });
      expect(secondUpdate.isError).not.toBe(true);

      expect(h.store.getProfile(first.id)?.proxy?.type).toBe("vless");
      expect(h.store.getProfile(first.id)?.proxy?.host).toBe("node.example.com");
      expect(h.store.getProfile(second.id)?.proxy).toBeNull();
      const listed = await h.client.callTool({ name: "aliasmode_profiles_list", arguments: {} });
      expect(JSON.stringify(listed)).not.toContain("node.example.com");
      expect(JSON.stringify(listed)).not.toContain("11111111-1111-4111-8111-111111111111");
    } finally {
      await h.cleanup();
    }
  });
});
