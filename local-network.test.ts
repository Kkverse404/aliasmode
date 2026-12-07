import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProfileStore } from "./store.ts";
import { buildNewProfile } from "./create.ts";
import { Launcher } from "./launcher.ts";
import {
  buildClashTunRuleList,
  buildClashTunRules,
  buildClashVergeScript,
  buildLocalClashProxySpec,
  normalizeLocalClashUrl,
  readLocalNetworkSettings,
  resolveRuntimeProxy,
  setLocalNetworkStateRoot,
  writeLocalNetworkSettings,
} from "./local-network.ts";
import { normalizeProxySpec, proxyDisplaySummary } from "./proxy.ts";

describe("3-mode local network & Local Clash routing", () => {
  test("resolves local-clash proxy specs dynamically and formats summaries cleanly", () => {
    const root = mkdtempSync(join(tmpdir(), "aliasmode-net-"));
    try {
      const settingsPath = join(root, "network-settings.json");
      expect(normalizeLocalClashUrl("127.0.0.1:7890")).toBe("http://127.0.0.1:7890");
      expect(normalizeLocalClashUrl("socks5://127.0.0.1:10808")).toBe("socks5://127.0.0.1:10808");
      const saved = writeLocalNetworkSettings({ localClashUrl: "http://alice:secret@127.0.0.1:7897", routeNodesViaMihomo: true }, settingsPath);
      expect(readLocalNetworkSettings(settingsPath)).toEqual(saved);
      // P2-4 & P3-3: Saving the unchanged redacted URL from UI must preserve existing credentials (including port 80).
      const afterToggle = writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: false }, settingsPath);
      expect(afterToggle.localClashUrl).toBe("http://alice:secret@127.0.0.1:7897");
      expect(afterToggle.routeNodesViaMihomo).toBe(false);
      writeLocalNetworkSettings({ localClashUrl: "http://alice:secret@127.0.0.1:80", routeNodesViaMihomo: true }, settingsPath);
      const afterPort80Toggle = writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:80", routeNodesViaMihomo: false }, settingsPath);
      expect(afterPort80Toggle.localClashUrl).toBe("http://alice:secret@127.0.0.1:80");
      // Restore default for remaining assertions.
      writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:7898", routeNodesViaMihomo: true }, settingsPath);
      writeLocalNetworkSettings({ localClashUrl: "http://127.0.0.1:7897", routeNodesViaMihomo: true }, settingsPath);

      const clashSpec = normalizeProxySpec({ mode: "local-clash" })!;
      expect(clashSpec.mode).toBe("local-clash");
      expect(proxyDisplaySummary(clashSpec)).toBe("Local Clash (127.0.0.1:7897)");

      const resolved = resolveRuntimeProxy(clashSpec, { localClashUrl: "socks5://127.0.0.1:10808", routeNodesViaMihomo: true })!;
      expect(resolved.type).toBe("socks5");
      expect(resolved.host).toBe("127.0.0.1");
      expect(resolved.port).toBe("10808");
      expect(resolved.mode).toBe("local-clash");

      // Chained residential proxy with Local Clash pre-proxy resolves preProxy dynamically too.
      const chained = normalizeProxySpec({
        type: "socks5",
        host: "res.example.com",
        port: "1080",
        user: "u",
        pass: "p",
        preProxy: buildLocalClashProxySpec("http://127.0.0.1:7897"),
      })!;
      expect(proxyDisplaySummary(chained)).toBe("socks5://res.example.com:1080 via Local Clash");
      const resolvedChain = resolveRuntimeProxy(chained, { localClashUrl: "http://127.0.0.1:7890", routeNodesViaMihomo: true })!;
      expect(resolvedChain.preProxy?.port).toBe("7890");
      expect(resolvedChain.preProxy?.mode).toBe("local-clash");

      const rules = buildClashTunRules(root);
      expect(rules).toContain("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,");
      expect(rules).toContain(")),DIRECT");

      // Explicit stateRoot without browserRoot must derive `<stateRoot>\browser`, never process CWD
      const appDataRules = buildClashTunRuleList("C:\\Users\\Demo\\AppData\\Roaming\\com.aliasmode.desktop", {
        platform: "win32",
      });
      const mihomoInner = appDataRules[0]!.slice("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,".length, -")),DIRECT".length);
      expect(new RegExp(mihomoInner).test("C:\\Users\\Demo\\AppData\\Roaming\\com.aliasmode.desktop\\browser\\mihomo-v1.19.34\\mihomo.exe")).toBe(true);
    } finally {
      setLocalNetworkStateRoot(null);
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("generates Mihomo IN-TYPE,TUN rules without nested parentheses and valid Clash Verge String.raw JS script", () => {
    const winOpts = {
      platform: "win32" as const,
      browserRoot: "D:\\aliasmode\\browser",
      runtimesRoot: "D:\\aliasmode\\runtimes",
    };
    const ruleList = buildClashTunRuleList("D:\\aliasmode", winOpts);
    expect(ruleList).toHaveLength(3);

    const extractedRegexes: RegExp[] = [];
    for (const rule of ruleList) {
      expect(rule.startsWith("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")).toBe(true);
      expect(rule.endsWith(")),DIRECT")).toBe(true);
      const inner = rule.slice("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,".length, -")),DIRECT".length);
      // Must contain zero nested parentheses (no (?i), no (chrome|firefox), etc.)
      expect(inner).not.toContain("(");
      expect(inner).not.toContain(")");
      expect(inner.startsWith("^[Dd]:\\\\")).toBe(true);
      extractedRegexes.push(new RegExp(inner));
    }

    // Verify drive-letter case-insensitivity and exact executable matching
    expect(extractedRegexes[0]!.test("D:\\aliasmode\\browser\\mihomo-v1.19.34\\mihomo.exe")).toBe(true);
    expect(extractedRegexes[0]!.test("d:\\aliasmode\\browser\\mihomo-v1.19.34\\mihomo.exe")).toBe(true);
    expect(extractedRegexes[0]!.test("C:\\other\\mihomo.exe")).toBe(false);

    expect(extractedRegexes[1]!.test("D:\\aliasmode\\runtimes\\chromium-155\\chrome.exe")).toBe(true);
    expect(extractedRegexes[1]!.test("d:\\aliasmode\\runtimes\\cloakbrowser\\chrome.exe")).toBe(true);
    expect(extractedRegexes[1]!.test("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe")).toBe(false);

    expect(extractedRegexes[2]!.test("D:\\aliasmode\\runtimes\\firefox-138\\firefox.exe")).toBe(true);
    expect(extractedRegexes[2]!.test("d:\\aliasmode\\runtimes\\camoufox\\firefox.exe")).toBe(true);
    expect(extractedRegexes[2]!.test("D:\\aliasmode\\runtimes\\chromium-155\\chrome.exe")).toBe(false);

    // Paths containing literal parentheses must escape them as \x28 / \x29 without emitting nested parens
    const parenRules = buildClashTunRuleList("C:\\Program Files (x86)\\AliasMode", {
      platform: "win32",
      browserRoot: "C:\\Program Files (x86)\\AliasMode\\browser",
      runtimesRoot: "C:\\Program Files (x86)\\AliasMode\\runtimes",
    });
    for (const rule of parenRules) {
      const inner = rule.slice("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,".length, -")),DIRECT".length);
      expect(inner).not.toContain("(");
      expect(inner).not.toContain(")");
      expect(inner).toContain("\\x28x86\\x29");
    }
    const parenChromeInner = parenRules[1]!.slice("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,".length, -")),DIRECT".length);
    expect(new RegExp(parenChromeInner).test("c:\\Program Files (x86)\\AliasMode\\runtimes\\chromium\\chrome.exe")).toBe(true);

    // YAML output includes all 3 wrapped rules and no (?i) or (chrome|firefox)
    const yaml = buildClashTunRules("D:\\aliasmode", winOpts);
    expect(yaml).not.toContain("(?i)");
    expect(yaml).not.toContain("(chrome|firefox)");
    for (const rule of ruleList) {
      expect(yaml).toContain(`- ${rule}`);
    }

    // Clash Verge JS override script uses String.raw and preserves every backslash when evaluated!
    const js = buildClashVergeScript("D:\\aliasmode", winOpts);
    expect(js).toContain("String.raw`AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,");
    const runMain = new Function(`${js}\nreturn main;`) as () => (cfg: { rules?: string[] }) => { rules: string[] };
    const main = runMain();
    const out = main({ rules: ["MATCH,PROXY"] });
    expect(out.rules).toEqual([...ruleList, "MATCH,PROXY"]);
    // Running main() again must stay idempotent without duplicating rules
    const outAgain = main(out);
    expect(outAgain.rules).toEqual([...ruleList, "MATCH,PROXY"]);

    // POSIX rules also wrap with IN-TYPE,TUN and contain zero nested parens
    const posixRules = buildClashTunRuleList("/opt/aliasmode", {
      platform: "linux",
      browserRoot: "/opt/aliasmode/browser",
      runtimesRoot: "/opt/aliasmode/runtimes",
    });
    expect(posixRules).toHaveLength(4);
    for (const rule of posixRules) {
      const inner = rule.slice("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,".length, -")),DIRECT".length);
      expect(inner).not.toContain("(");
      expect(inner).not.toContain(")");
      expect(new RegExp(inner)).toBeInstanceOf(RegExp);
    }
  });

  test("Direct mode passes --no-proxy-server to Chromium while Local Clash passes --proxy-server", () => {
    const store = new ProfileStore(":memory:");
    const launcher = new Launcher({ store, binaryPath: "/fake" });
    const directProfile = buildNewProfile({ name: "Direct", engine: "chromium", proxy: null }, () => false);
    const clashProfile = buildNewProfile({ name: "Clash", engine: "chromium", proxy: { mode: "local-clash" } }, () => false);

    const directArgs = launcher.buildArgs(directProfile, 9333, "/data", []);
    expect(directArgs).toContain("--no-proxy-server");
    expect(directArgs.some((a) => a.startsWith("--proxy-server="))).toBe(false);

    const clashArgs = launcher.buildArgs(clashProfile, 9334, "/data", []);
    expect(clashArgs).not.toContain("--no-proxy-server");
    expect(clashArgs.some((a) => a.startsWith("--proxy-server=http://127.0.0.1:"))).toBe(true);
    store.close();
  });
});
