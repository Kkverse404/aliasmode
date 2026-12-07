import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { localeTimezoneMismatch } from "./profile-locale.ts";

const app = readFileSync(join(import.meta.dir, "web", "app.tsx"), "utf8").replaceAll("\r\n", "\n");
const indexHtml = readFileSync(join(import.meta.dir, "web", "index.html"), "utf8").replaceAll("\r\n", "\n");
const styles = readFileSync(join(import.meta.dir, "web", "styles.css"), "utf8").replaceAll("\r\n", "\n");
const trashCss = readFileSync(join(import.meta.dir, "web", "trash.css"), "utf8").replaceAll("\r\n", "\n");
const logo = readFileSync(join(import.meta.dir, "web", "alias-loop.svg"), "utf8").replaceAll("\r\n", "\n");
const notice = readFileSync(join(import.meta.dir, "NOTICE"), "utf8");

test("dashboard renders the approved Alias Loop logo and it survives dark mode", () => {
  expect(app).toContain("function AliasLoop(");
  expect(app).toContain('stroke="currentColor"');
  expect(app).toContain('<div className="brand"><AliasLoop />AliasMode</div>');
  expect(app).toContain('<div className="onboarding-brand"><AliasLoop />AliasMode');
  expect(styles).toContain(".alias-loop .loop-accent { stroke: var(--accent); }");
  expect(styles).not.toContain(".brand::before");
  const paths = [
    'd="M152 96H320C380 96 416 136 416 196V316C416 376 376 416 316 416H196C136 416 96 376 96 316V288"',
    'd="M96 288C96 240 136 208 184 208H280"',
  ];
  for (const path of paths) {
    expect(app).toContain(path);
    expect(logo).toContain(path);
  }
});

test("dashboard is pure local-only: removes Account/Cloud, Proxy Pool, AI Agent, WebDAV, Store/Services, and Updater", () => {
  for (const forbidden of [
    "AgentHost",
    'setView("agent")',
    "Ask agent",
    "ProxyProviderOffer",
    "StorePage",
    "ServicesPage",
    'className="navbuy"',
    "nobleproxy.com",
    "xreacher.com",
    "WebDavSyncPanel",
    'setView("sync")',
    'setView("proxies")',
    "ProxiesPage",
    "ModeSwitchConfirmation",
    "signInCloud",
    "signOutCloud",
    "SupportPromptCard",
    "support.css",
    "proxies.css",
    "remote_mcp_connector",
    'invoke("check_for_updates")',
    'invoke("update_now"',
    'invoke("restart_after_mode_change")',
    "Check for updates",
  ]) {
    expect(app).not.toContain(forbidden);
  }
  expect(existsSync(join(import.meta.dir, "web", "proxies.tsx"))).toBe(false);
  expect(existsSync(join(import.meta.dir, "web", "proxies.css"))).toBe(false);
  expect(existsSync(join(import.meta.dir, "web", "support.tsx"))).toBe(false);
  expect(existsSync(join(import.meta.dir, "web", "payment.tsx"))).toBe(false);
  expect(app).toContain("<LocalNetworkPanel");
  expect(app).toContain('{ key: "network", label: "Network & Appearance" }');
  expect(app).toContain('{ key: "advanced", label: "Advanced" }');
});

test("dashboard offers HTTPS proxies and per-profile 3-mode routing in both profile forms", () => {
  expect(app).toContain('"https"');
  expect(app).toContain('"direct"');
  expect(app).toContain('"local-clash"');
  expect(app).toContain('"node"');
  expect(app).toContain("Check proxy");
  expect(app).toContain("<ProxyCheckFeedback");
});

test("dashboard applies pre-paint theme, server theme persistence, native window theme, and dark-safe tokens", () => {
  expect(indexHtml).toContain("aliasmode\\.shell\\.theme");
  expect(indexHtml).toContain("document.documentElement.dataset.theme");
  expect(app).toContain("fetchShellTheme()");
  expect(app).toContain("saveShellTheme(choice)");
  expect(app).toContain("themeUserTouchedRef");
  expect(app).toContain('desktopInvoke()?.("set_window_theme", { theme })');
  expect(styles).toContain('.fpbadge.ok { background: var(--success-soft); color: var(--success-ink); border: 1px solid var(--success-line); }');
  expect(styles).toContain('.fpbadge.warn { background: var(--warn-soft); color: var(--warn-ink); border: 1px solid var(--warn-line); }');
  expect(styles).toContain('.persona-warning strong { display: flex; align-items: center; gap: 7px; color: var(--warn-ink);');
  expect(styles).toContain('background: var(--surface); border: 1px solid var(--line); border-radius: var(--r-xl);');
  expect(styles).toContain(':root[data-theme="dark"] .browser-info::before');
  expect(trashCss).toContain(".trash-layout");
  expect(trashCss).not.toContain(".pool-");
  expect(trashCss).not.toContain(".store-");
});

test("dashboard warns about low disk space without blocking anything", () => {
  expect(app).toContain("const timer = setInterval(check, 60_000);");
  expect(app).toContain("{diskSpace?.low && diskSpace.freeBytes !== null && !diskWarningDismissed && (");
  expect(app).toContain('<div className="update-banner update-result warning" role="alert">');
  expect(app).toContain('aria-label={t("Dismiss disk space warning")}');
  expect(app).not.toMatch(/disabled=\{[^}]*diskSpace/);
});

test("dashboard contains long roster labels inside the window", () => {
  expect(app).toContain('className="profile-table"');
  expect(app).toContain('<span className="n">{p.name}');
  expect(app).toContain('<td className="col-group" title={p.group}>');
  expect(app).toContain('className="select move-group"');
  expect(app).toContain('title={`${p.name}\\n${p.id}`}');
  expect(app).toContain('title={p.tags?.length ? p.tags.join(", ") : "No tags"}');
  expect(app).toContain('title={p.proxyError || p.proxy || "no proxy"}');
  expect(styles).toContain("table-layout: fixed");
  expect(styles).toContain("td.col-no, td.col-name, td.col-group, td.col-tags, td.col-proxy { overflow: hidden; text-overflow: ellipsis; }");
});

test("dashboard lists the supported profile platforms", () => {
  for (const platform of [
    "x.com",
    "instagram.com",
    "facebook.com",
    "tiktok.com",
    "linkedin.com",
    "reddit.com",
    "telegram.org",
  ]) {
    expect(app).toContain(`value: "${platform}"`);
  }
});

test("dashboard selects browser for new profiles and preserves fingerprint hints", () => {
  const createModal = app.slice(app.indexOf("{showCreate && ("), app.indexOf("{editId && ("));
  const editModal = app.slice(app.indexOf("{editId && ("), app.indexOf("{showBulk && ("));
  expect(createModal).toContain('className="browser-options"');
  expect(createModal).toContain('engine: "chromium", label: "Chrome"');
  expect(createModal).toContain('engine: "firefox", label: "Firefox"');
  expect(createModal).toContain('type="radio" name="browser-engine"');
  expect(createModal).toContain('aria-label={`${label}: ${runtime}`}');
  expect(editModal).toContain('value={editEngine ? browserLabel(editEngine, editChromiumRuntime) : ""} readOnly');
  expect(app).toContain('return chromiumRuntime ? "AliasMode Chromium" : "CloakBrowser";');
  const note = "CloakBrowser profiles on one computer can be linked to each other. Use AliasMode Chromium or AliasMode Firefox for separate identities.";
  expect(app).toContain(`const CLOAKBROWSER_NOTE = "${note}";`);
  const hints = [
    "The browser keeps the locked values coordinated. Screen and operating system are the only fingerprint settings you can override.",
    "Leave a field blank to keep it automatic. A timezone you type stays when the proxy changes.",
    "We recommend keeping every setting automatic. Custom values can make the browser look inconsistent, easier to detect, and can trigger account checks.",
  ];
  for (const hint of hints) expect(app).toContain(`t("${hint}")`);
  for (const locale of ["ru-RU", "zh-CN"]) {
    const catalog = JSON.parse(readFileSync(join(import.meta.dir, "web", "locales", `${locale}.json`), "utf8"));
    expect(catalog[note]).toContain("AliasMode Chromium");
    for (const hint of hints) expect(catalog[hint]).toBeTruthy();
  }
  expect(app).toContain("localeTimezoneMismatch(editForm.locale, editForm.timezone ?? \"\")");
  expect(localeTimezoneMismatch("en-GB", "America/New_York")).toBe(true);
  expect(localeTimezoneMismatch("en-US", "America/New_York")).toBe(false);
});

test("the dashboard typeface is bundled, never fetched at runtime", () => {
  expect(styles).toContain('src: url("./fonts/inter-latin.woff2") format("woff2")');
  expect(styles).toContain('src: url("./fonts/inter-latin-ext.woff2") format("woff2")');
  expect(styles).not.toContain("fonts.googleapis.com");
  expect(styles).not.toContain("fonts.gstatic.com");
  expect(styles).not.toMatch(/@import\s+url\(/);

  for (const file of ["inter-latin.woff2", "inter-latin-ext.woff2"]) {
    const bytes = readFileSync(join(import.meta.dir, "web", "fonts", file));
    expect(bytes.length).toBeGreaterThan(1000);
    expect(bytes.subarray(0, 4).toString("latin1")).toBe("wOF2");
  }

  expect(styles).toContain("font-weight: 100 900;");
  expect(styles).toContain("font-display: swap;");
  expect(styles.match(/unicode-range:/g)?.length).toBe(2);

  const license = readFileSync(join(import.meta.dir, "web", "fonts", "Inter-LICENSE.txt"), "utf8");
  expect(license).toContain("SIL OPEN FONT LICENSE");
  expect(notice).toContain("Inter typeface");
});

test("views, sidebar, dark theme, cookies, and extensions stay cohesive", () => {
  expect(app).toContain('useState<"profiles" | "scripts" | "settings" | "extensions" | "trash">("profiles")');
  expect(app).toContain('const SIDEBAR_KEY = "aliasmode.shell.sidebarCollapsed";');
  expect(app).toContain('data-tip={t("Bring to front")}');
  expect(app).toContain('data-tip={t("Add cookies")}');
  expect(app).toContain('setView("extensions")');
  expect(app).toContain("installWebStoreExtension(source)");
  expect(app).toContain("Upload ZIP/CRX/XPI");
  expect(styles).toContain(':root[data-theme="dark"] {');
  expect(styles).toContain("color-scheme: dark;");
  expect(styles).toContain("color-scheme: light;");
  expect(styles).toContain('--accent: #3366e6;');
  expect(styles).toContain('--accent-2: #ff9e7a;');
  expect(styles).toContain(':root[data-theme="dark"] .platform-pill .glyph.pm-x');
  expect(app).toContain('import { THEME_KEY, readThemeChoice, themeCookie, type ThemeChoice } from "./theme.ts";');
  expect(app).toContain('window.matchMedia("(prefers-color-scheme: dark)")');
  expect(app).toContain('media.addEventListener("change", apply)');
  for (const glyph of ["⤓", "⤒", "↩", "🧩", "📄", "▸", "▾"]) {
    expect(app).not.toContain(glyph);
  }
});
