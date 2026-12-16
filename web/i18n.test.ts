import { test, expect } from "bun:test";
import { availableLanguages, detectLanguage, languageNativeName, translate } from "./i18n.tsx";
import enUS from "./locales/en-US.json";
import zhCN from "./locales/zh-CN.json";
import ruRU from "./locales/ru-RU.json";
import zhTW from "./locales/zh-TW.json";

const tables = {
  "en-US": enUS as Record<string, string>,
  "zh-CN": zhCN as Record<string, string>,
  "ru-RU": ruRU as Record<string, string>,
  "zh-TW": zhTW as Record<string, string>,
};

// Keys are the English source strings, so en-US only carries the keys whose
// value differs from the key. Every translated key must still exist in the UI
// source, or the translation is dead.
test("every zh-CN and zh-TW key is an English string used in the web source and ru-RU covers all Mihomo keys", async () => {
  const sources = await Promise.all(
    ["app.tsx", "proxies.tsx", "proxy-helpers.ts", "webdav-sync.tsx", "maitian-ops.tsx", "scripts.tsx", "trash.tsx", "agent.tsx", "markdown.tsx", "desktop-update-result.ts", "confirm.tsx"]
      .map((file) => Bun.file(new URL(`./${file}`, import.meta.url)).text()),
  );
  const source = sources.join("\n").replaceAll("\r\n", "\n");
  for (const locale of ["zh-CN", "zh-TW"] as const) {
    const stale = Object.keys(tables[locale]).filter((key) => !key.startsWith("language.") && !source.includes(key));
    expect(stale).toEqual([]);
  }
  for (const requiredMihomoKey of [
    "Mihomo kernel",
    "Install Mihomo",
    "Manage Mihomo nodes & chains",
    "Supports HTTP, SOCKS5, and Mihomo protocols (VLESS, VMess, Trojan, SS, Hysteria 2, TUIC, WireGuard, AnyTLS) as well as chained proxies.",
    "Sync profiles, portable login sessions (cookies & localStorage), and your Mihomo proxy pool across devices with client-side AES-256-GCM encryption.",
    "Profiles support 3 modes: Direct (bypasses system proxy), Local Clash (uses the address below), and Proxy Node (independent Mihomo / chained node bypassing Clash TUN).",
    "Route single-hop HTTP/SOCKS5 proxy nodes via Mihomo (recommended for Clash TUN bypass)",
    "Clash / Mihomo TUN bypass rules",
    "Routes traffic through your local Clash / Mihomo proxy at {url}. Even if Clash TUN has DIRECT rules for Chrome, 127.0.0.1 still enters Clash.",
    "Independent proxy routed via Mihomo (bypasses Clash TUN when DIRECT rule is set).",
    "Delete subscription \"{name}\" ({count} nodes, {affected} affected profiles)?",
    "This will remove the saved proxy configuration from this profile. Continue?",
    "Verified",
    "Unverified",
    "External",
    "Installed",
    "Not installed",
    "Unsupported",
  ]) {
    expect(source).toContain(requiredMihomoKey);
    expect(tables["zh-CN"][requiredMihomoKey]).toBeTruthy();
    expect(tables["ru-RU"][requiredMihomoKey]).toBeTruthy();
  }
  const staleSingBox = Object.keys(tables["ru-RU"]).filter((key) => /sing-?box/i.test(key));
  expect(staleSingBox).toEqual([]);
});

test("zh-TW has every zh-CN key, uses Traditional Chinese, and profile terminology is unified", () => {
  const placeholders = (text: string) => (text.match(/\{\{?\w+\}\}?/g) ?? []).sort().join();
  const missing = Object.keys(tables["zh-CN"]).filter((key) => !(key in tables["zh-TW"]));
  expect(missing).toEqual([]);
  const mismatched = Object.entries(tables["zh-TW"]).filter(([key, value]) => !key.startsWith("language.") && placeholders(key) !== placeholders(value));
  expect(mismatched).toEqual([]);
  // Unified Chinese profile terminology: "环境" in zh-CN, "環境" in zh-TW.
  expect(Object.values(tables["zh-CN"]).filter((value) => value.includes("配置文件"))).toEqual([]);
  expect(Object.values(tables["zh-TW"]).filter((value) => /(配置文件|配置檔案|設定檔)/.test(value))).toEqual([]);
  // Previously Simplified-Chinese Mihomo/WebDAV/Plugin entries are localized to Traditional Chinese.
  expect(tables["zh-TW"]["Node pool & subscriptions"]).toBe("節點池與訂閱");
  expect(tables["zh-TW"]["WebDAV Sync & Network"]).toBe("WebDAV 同步與網路");
  expect(tables["zh-TW"]["Ops Center"]).toBe("營運中心");
  expect(tables["zh-TW"]["Built-in Plugins"]).toBe("內建外掛中心");
});

test("t() returns the translation for the active language", () => {
  expect(translate(tables, "zh-CN", "Appearance")).toBe(tables["zh-CN"]!["Appearance"]!);
  expect(translate(tables, "zh-TW", "Appearance")).toBe(tables["zh-TW"]!["Appearance"]!);
  expect(translate(tables, "en-US", "Appearance")).toBe("Appearance");
});

test("t() falls back to English for missing keys", () => {
  const partial = {
    "en-US": { hello: "Hello" },
    "xx-YY": {} as Record<string, string>,
  };
  // Missing in xx-YY → English catalog value.
  expect(translate(partial, "xx-YY", "hello")).toBe("Hello");
  // Missing everywhere → the key itself.
  expect(translate(partial, "xx-YY", "unknown.key")).toBe("unknown.key");
  // Unknown language → English catalog.
  expect(translate(partial, "zz-ZZ", "hello")).toBe("Hello");
});

test("t() interpolates {name} and {{name}} placeholders", () => {
  const partial = { "en-US": { greeting: "Hello {name}", formal: "Hi {{name}}" } };
  expect(translate(partial, "en-US", "greeting", { name: "Ada" })).toBe("Hello Ada");
  expect(translate(partial, "en-US", "formal", { name: "Ada" })).toBe("Hi Ada");
  expect(translate(partial, "en-US", "greeting")).toBe("Hello {name}");
});

test("availableLanguages lists bundled locales with native names", () => {
  expect(availableLanguages()).toContain("en-US");
  expect(availableLanguages()).toContain("zh-CN");
  expect(availableLanguages()).toContain("zh-TW");
  expect(languageNativeName("en-US")).toBe("English");
  expect(languageNativeName("zh-CN")).toBe("简体中文");
  expect(languageNativeName("zh-TW")).toBe("繁體中文");
  expect(languageNativeName("xx-YY")).toBe("xx-YY");
});

test("detectLanguage matches the system language exactly, then by Chinese script/region, then by primary tag", () => {
  const known = ["en-US", "ru-RU", "zh-CN", "zh-TW"];
  expect(detectLanguage(["zh-CN", "en"], known)).toBe("zh-CN");
  expect(detectLanguage(["zh-TW", "en"], known)).toBe("zh-TW");
  expect(detectLanguage(["zh-Hant", "en"], known)).toBe("zh-TW");
  expect(detectLanguage(["zh-Hant-TW", "en"], known)).toBe("zh-TW");
  expect(detectLanguage(["zh-HK", "en"], known)).toBe("zh-TW");
  expect(detectLanguage(["zh-Hans-CN", "en-GB"], known)).toBe("zh-CN");
  expect(detectLanguage(["zh"], known)).toBe("zh-CN");
  expect(detectLanguage(["ru"], known)).toBe("ru-RU");
  expect(detectLanguage(["en-GB", "zh"], known)).toBe("en-US");
  expect(detectLanguage(["fr-FR", "de"], known)).toBeNull();
  expect(detectLanguage([], known)).toBeNull();
});
