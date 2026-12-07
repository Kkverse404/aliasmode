import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AppConfigStore, parseAppConfig } from "./app-config.ts";

describe("AliasMode app config", () => {
  test("fresh installs use local mode with analytics disabled", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    expect(new AppConfigStore(join(root, "config.json")).read()).toEqual({
      version: 1,
      mode: "local",
      localAnalytics: false,
    });
  });

  test.each(["unconfigured", "cloud"] as const)("legacy %s config upgrades to local", (mode) => {
    expect(parseAppConfig({ version: 1, mode, localAnalytics: true, cloudUrl: "https://legacy.invalid" }))
      .toEqual({ version: 1, mode: "local", localAnalytics: true });
  });

  test("unknown modes and versions are rejected", () => {
    expect(() => parseAppConfig({ version: 1, mode: "remote" })).toThrow("invalid AliasMode mode");
    expect(() => parseAppConfig({ version: 2, mode: "local" })).toThrow("unsupported AliasMode config version");
  });

  test("writes normalized local config atomically", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-config-"));
    const path = join(root, "config.json");
    writeFileSync(path, JSON.stringify({ version: 1, mode: "cloud", localAnalytics: false, cloudUrl: "https://old.invalid" }));
    const store = new AppConfigStore(path);
    expect(store.read()).toEqual({ version: 1, mode: "local", localAnalytics: false });
    expect(store.setMode("local")).toEqual({ version: 1, mode: "local", localAnalytics: false });
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(store.read());
    expect(readFileSync(path, "utf8")).not.toContain("cloudUrl");
  });
});
