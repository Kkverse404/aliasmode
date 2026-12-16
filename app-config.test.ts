import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AppConfigStore, parseAppConfig } from "./app-config.ts";
import { readLocalNetworkSettings, writeLocalNetworkSettings } from "./local-network.ts";

describe("AliasMode app config", () => {
  test("fresh installs default to local mode with Local analytics disabled", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    expect(new AppConfigStore(join(root, "config.json")).read()).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: false,
    });
  });

  test("silently normalizes legacy cloud, remote, unconfigured, and corrupt configs to local while preserving plugins and analytics", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-legacy-"));
    const cases: Array<{ name: string; raw: string; expected: Record<string, unknown> }> = [
      {
        name: "cloud-with-url",
        raw: JSON.stringify({
          version: 1,
          mode: "cloud",
          cloudUrl: "https://cloud.aliasmode.test",
          servicesHidden: true,
          localAnalytics: true,
          installedPlugins: ["maitian-ops", "BAD ID!"],
        }),
        expected: { version: 1, mode: "local", localAnalytics: true, installedPlugins: ["maitian-ops"] },
      },
      {
        name: "cloud-without-url",
        raw: JSON.stringify({ version: 1, mode: "cloud", installedPlugins: ["maitian-ops"] }),
        expected: { version: 1, mode: "local", localAnalytics: false, installedPlugins: ["maitian-ops"] },
      },
      {
        name: "remote",
        raw: JSON.stringify({ version: 1, mode: "remote", localAnalytics: true }),
        expected: { version: 1, mode: "local", localAnalytics: true },
      },
      {
        name: "unconfigured",
        raw: JSON.stringify({ version: 1, mode: "unconfigured", localAnalytics: false }),
        expected: { version: 1, mode: "local", localAnalytics: false },
      },
      {
        name: "corrupt-json",
        raw: "{not valid json",
        expected: { version: 1, mode: "local", localAnalytics: false },
      },
    ];
    for (const c of cases) {
      const p = join(root, `${c.name}.json`);
      writeFileSync(p, c.raw, "utf8");
      expect(new AppConfigStore(p).read()).toEqual(c.expected as any);
    }
    expect(parseAppConfig(null)).toEqual({ version: 1, mode: "local", localAnalytics: false });
  });

  test("ensureNormalizedLocal preserves clean local files, normalizes JSON null, and propagates write errors without overwriting defaults", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-ensure-"));

    // Clean local config is preserved byte-for-byte
    const cleanPath = join(root, "clean.json");
    const compact = '{"version":1,"mode":"local","localAnalytics":true,"installedPlugins":["maitian-ops"]}\n';
    writeFileSync(cleanPath, compact, "utf8");
    const cleanStore = new AppConfigStore(cleanPath);
    expect(cleanStore.ensureNormalizedLocal()).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    });
    expect(readFileSync(cleanPath, "utf8")).toBe(compact);

    // JSON literal null is normalized cleanly without TypeError
    const nullPath = join(root, "null.json");
    writeFileSync(nullPath, "null\n", "utf8");
    expect(new AppConfigStore(nullPath).ensureNormalizedLocal()).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: false,
    });

    // Write failure on legacy cloud config propagates instead of falling back to DEFAULT_CONFIG
    const legacyPath = join(root, "legacy.json");
    const legacyPayload = JSON.stringify({
      version: 1,
      mode: "cloud",
      cloudUrl: "https://cloud.aliasmode.test",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    });
    writeFileSync(legacyPath, legacyPayload, "utf8");
    const legacyStore = new AppConfigStore(legacyPath);
    const written: unknown[] = [];
    legacyStore.write = (cfg) => {
      written.push(cfg);
      throw new Error("simulated EBUSY");
    };
    expect(() => legacyStore.ensureNormalizedLocal()).toThrow("simulated EBUSY");
    expect(written).toHaveLength(1);
    expect(written[0]).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    });
    expect(readFileSync(legacyPath, "utf8")).toBe(legacyPayload);
  });

  test("writes normalized local config atomically", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    const path = join(root, "config.json");
    const store = new AppConfigStore(path);
    expect(store.write({
      version: 1,
      mode: "local",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    })).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    });
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(store.read());
  });

  test("write-through config caches isolate mutations and immediately pick up external disk edits", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-cache-"));
    const cfgPath = join(root, "config.json");
    const store = new AppConfigStore(cfgPath);
    store.write({ version: 1, mode: "local", localAnalytics: false, installedPlugins: ["maitian-ops"] });
    const first = store.read();
    first.installedPlugins?.push("mutated-in-memory");
    expect(store.read().installedPlugins).toEqual(["maitian-ops"]);

    // External manual edit with changed mtime/size is detected IMMEDIATELY (zero stale window)
    writeFileSync(cfgPath, JSON.stringify({
      version: 1,
      mode: "cloud",
      cloudUrl: "https://edited.example",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    }));
    const future = new Date(Date.now() + 2000);
    utimesSync(cfgPath, future, future);
    expect(store.read()).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: true,
      installedPlugins: ["maitian-ops"],
    });

    // Local network settings write-through cache + immediate external edit detection
    const netPath = join(root, "network-settings.json");
    writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: true }, netPath);
    expect(readLocalNetworkSettings(netPath)).toMatchObject({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: true });
    writeFileSync(netPath, JSON.stringify({ localClashUrl: "http://127.0.0.1:7899", routeNodesViaMihomo: false }));
    utimesSync(netPath, future, future);
    expect(readLocalNetworkSettings(netPath)).toMatchObject({ localClashUrl: "http://127.0.0.1:7899", routeNodesViaMihomo: false });
  });
});
