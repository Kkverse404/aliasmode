import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AppConfigStore, legacyHubUrl, parseAppConfig } from "./app-config.ts";
import { readLocalNetworkSettings, writeLocalNetworkSettings } from "./local-network.ts";

describe("AliasMode app config", () => {
  test("fresh installs remain unconfigured with Local analytics disabled", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    expect(new AppConfigStore(join(root, "config.json")).read()).toEqual({
      version: 1,
      mode: "unconfigured",
      localAnalytics: false,
    });
  });

  test("Cloud mode requires HTTPS except for loopback development", () => {
    expect(() => parseAppConfig({ version: 1, mode: "cloud", cloudUrl: "http://example.com", localAnalytics: false }))
      .toThrow("Cloud URL must use HTTPS");
    expect(parseAppConfig({ version: 1, mode: "cloud", cloudUrl: "http://127.0.0.1:54321", localAnalytics: false }).cloudUrl)
      .toBe("http://127.0.0.1:54321");
  });

  test("writes normalized config atomically", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    const path = join(root, "config.json");
    const store = new AppConfigStore(path);
    expect(store.setMode("cloud", "https://cloud.aliasmode.test/")).toEqual({
      version: 1,
      mode: "cloud",
      cloudUrl: "https://cloud.aliasmode.test",
      localAnalytics: false,
    });
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(store.read());
  });

  test("switching to Local removes the Cloud endpoint", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    const store = new AppConfigStore(join(root, "config.json"));
    store.setMode("cloud", "https://cloud.aliasmode.test");
    expect(store.setMode("local")).toEqual({ version: 1, mode: "local", localAnalytics: false });
  });

  test("legacy HUB_URL never handles an explicit Local or Cloud selection", () => {
    const env = { HUB_URL: "https://legacy-hub.example" };
    expect(legacyHubUrl({ version: 1, mode: "unconfigured", localAnalytics: false }, env))
      .toBe("https://legacy-hub.example");
    expect(legacyHubUrl({ version: 1, mode: "local", localAnalytics: false }, env)).toBeUndefined();
    expect(legacyHubUrl({
      version: 1,
      mode: "cloud",
      cloudUrl: "https://cloud.aliasmode.test",
      localAnalytics: false,
    }, env)).toBeUndefined();
  });

  test("write-through config caches isolate mutations and pick up external disk edits", async () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-cache-"));
    const cfgPath = join(root, "config.json");
    const store = new AppConfigStore(cfgPath);
    store.setMode("local");
    const first = store.read();
    first.mode = "cloud";
    expect(store.read().mode).toBe("local");

    // External manual edit with a bumped mtime is detected after the stat debounce window
    await Bun.sleep(280);
    writeFileSync(cfgPath, JSON.stringify({ version: 1, mode: "cloud", cloudUrl: "https://edited.example", localAnalytics: true }));
    const future = new Date(Date.now() + 2000);
    utimesSync(cfgPath, future, future);
    expect(store.read()).toMatchObject({ mode: "cloud", cloudUrl: "https://edited.example", localAnalytics: true });

    // Local network settings write-through cache + external edit detection
    const netPath = join(root, "network-settings.json");
    writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: true }, netPath);
    expect(readLocalNetworkSettings(netPath)).toMatchObject({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: true });
    await Bun.sleep(280);
    writeFileSync(netPath, JSON.stringify({ localClashUrl: "http://127.0.0.1:7899", routeNodesViaMihomo: false }));
    utimesSync(netPath, future, future);
    expect(readLocalNetworkSettings(netPath)).toMatchObject({ localClashUrl: "http://127.0.0.1:7899", routeNodesViaMihomo: false });
  });
});
