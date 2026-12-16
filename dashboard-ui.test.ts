import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { localeTimezoneMismatch } from "./profile-locale.ts";

const app = readFileSync(join(import.meta.dir, "web", "app.tsx"), "utf8").replaceAll("\r\n", "\n");
const styles = readFileSync(join(import.meta.dir, "web", "styles.css"), "utf8").replaceAll("\r\n", "\n");
const proxies = readFileSync(join(import.meta.dir, "web", "proxies.tsx"), "utf8").replaceAll("\r\n", "\n");
const proxiesCss = readFileSync(join(import.meta.dir, "web", "proxies.css"), "utf8").replaceAll("\r\n", "\n");
const webdavSync = readFileSync(join(import.meta.dir, "web", "webdav-sync.tsx"), "utf8").replaceAll("\r\n", "\n");
const maitianOps = readFileSync(join(import.meta.dir, "web", "maitian-ops.tsx"), "utf8").replaceAll("\r\n", "\n");
const agent = readFileSync(join(import.meta.dir, "web", "agent.tsx"), "utf8").replaceAll("\r\n", "\n");
const api = readFileSync(join(import.meta.dir, "web", "api.ts"), "utf8").replaceAll("\r\n", "\n");
const logo = readFileSync(join(import.meta.dir, "web", "alias-loop.svg"), "utf8").replaceAll("\r\n", "\n");
const notice = readFileSync(join(import.meta.dir, "NOTICE"), "utf8");

test("dashboard renders the approved Alias Loop logo and it survives dark mode", () => {
  expect(app).toContain("function AliasLoop(");
  expect(app).toContain('stroke="currentColor"');
  expect(app).toContain('<div className="brand"><AliasLoop />AliasMode</div>');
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

test("all commercial and online cloud UI files and surfaces are stripped cleanly", () => {
  for (const removed of [
    "store.tsx", "store-events.ts", "proxy-offer.tsx", "qr.ts",
    "support.tsx", "support.css", "community.tsx", "community.css",
    "services.tsx", "services.css", "team-access.tsx",
  ]) {
    expect(existsSync(join(import.meta.dir, "web", removed))).toBe(false);
  }

  for (const forbidden of [
    "nobleproxy.com",
    "ProxyProviderOffer",
    "xreacher.com",
    "Developed by",
    "aliasmode.com/support",
    "t.me/aliasmode",
    "ModeSwitchConfirmation",
    "Remote MCP",
    "fetchCloudAuth",
    "signInCloud",
    "fetchCloudTeam",
    "fetchCloudEvents",
    "ServicesPage",
    "SupportModal",
    "CommunityModal",
    "WalletPanel",
    "StorePage",
    "navbuy",
  ]) {
    expect(app).not.toContain(forbidden);
  }
  expect(proxies).not.toContain("ProxyProviderOffer");
  expect(agent).not.toContain("WalletPanel");
  expect(agent).not.toContain("monthly credits");
  expect(app).toContain('const REPOSITORY_URL = "https://github.com/Kkverse404/aliasmode";');
  expect(app).toContain('href={REPOSITORY_URL} target="_blank" rel="noreferrer"');
});

test("dashboard exposes 4 clean Settings tabs with zero duplicated cards and clean WebDAV Sync view", () => {
  expect(app).toContain('{ key: "general", label: "General" }');
  expect(app).toContain('{ key: "account", label: "WebDAV Sync & Network" }');
  expect(app).toContain('{ key: "plugins", label: "Plugins" }');
  expect(app).toContain('{ key: "advanced", label: "Advanced" }');
  expect(app).not.toContain('{ key: "developer"');
  expect(app).not.toContain('{ key: "workspace"');
  expect(app).not.toContain("Show Services");

  // Appearance and Updates each render in exactly one place (General tab).
  expect(app.match(/<h2>\{t\("Appearance"\)\}<\/h2>/g)).toHaveLength(1);
  expect(app.match(/<h2>\{t\("Version & Updates"\)\}<\/h2>/g)).toHaveLength(1);
  expect(app.match(/<h2>\{t\("Default fingerprint preset"\)\}<\/h2>/g)).toHaveLength(1);
  expect(app).toContain('<WebDavSyncPanel');
  expect(app).toContain('<LocalNetworkPanel onChanged={setLocalNetwork} />');
  expect(app).toContain('aria-label={t("Open WebDAV Sync and Network settings")}');

  // Standalone WebDAV Sync page does not duplicate the topbar H1 with a second h2.sect-title.
  const syncBlock = app.slice(app.indexOf('view === "sync" ? ('), app.indexOf('view === "ops" ? ('));
  expect(syncBlock).not.toContain('<h2 className="sect-title">');
});

test("dashboard offers HTTPS proxies in both profile forms and fixes P0-3 proxy modal bugs", () => {
  expect(app.match(/<option value="https">https<\/option>/g)).toHaveLength(2);
  const createModal = app.slice(app.indexOf("{showCreate && ("), app.indexOf("{editId && ("));
  const editModal = app.slice(app.indexOf("{editId && ("), app.indexOf("{showBulk && ("));

  for (const modal of [createModal, editModal]) {
    expect(modal).toContain("Check proxy");
    expect(modal).toContain("<ProxyCheckFeedback");
  }
  // Saved proxy selector is only rendered inside proxyMode === "node".
  const savedIdx = createModal.indexOf('t("Saved proxy")');
  const nodeBranchIdx = createModal.indexOf('form.proxyMode === "node" && (');
  expect(savedIdx).toBeGreaterThan(nodeBranchIdx);
  // ProxyCheckFeedback is only rendered inside non-direct proxy modes.
  expect(createModal).toContain('form.proxyMode !== "direct"');
  expect(editModal).toContain('(editForm.proxyMode ?? "direct") !== "direct"');
  // Pre-proxy details elements are controlled with onToggle.
  expect(createModal).toContain("onToggle={(event) => setCreatePreProxyOpen(event.currentTarget.open)}");
  expect(editModal).toContain("onToggle={(event) => setEditPreProxyOpen(event.currentTarget.open)}");
  // closeCreate resets pickedSavedProxy.
  const closeCreate = app.slice(app.indexOf("const closeCreate = () => {"), app.indexOf("const applyProxyPaste = ("));
  expect(closeCreate).toContain('setPickedSavedProxy("")');
  // Clear pre-proxy button aligns cleanly with the input row.
  expect(styles).toContain(".proxy-paste-row { display: flex; align-items: flex-end; gap: 8px; }");
  expect(app).toContain('if (k === "proxyType" || k === "host" || k === "port" || k === "user" || k === "pass")');
  expect(app).toContain('if (k === "proxy" || k === "proxyType") {\n      resetEditProxyCheck();');
  expect(app).toContain("generation === createProxyCheckGeneration.current");
  expect(app).toContain("generation === editProxyCheckGeneration.current");
  expect(createModal).toContain('className="btn primary" disabled={creating}');
  expect(editModal).toContain('className="btn primary" disabled={editSaving || editLoading || timezoneBusy}');
  for (const tone of ["working", "unstable", "failed", "unavailable"]) {
    expect(styles).toContain(`.proxy-check-result.${tone}`);
  }
});

test("Proxies CSS restores tab/scope/folder-chip styles (P0-1) and unifies 30px control heights (P2-8)", () => {
  expect(proxiesCss).toContain(".tools-tabs {");
  expect(proxiesCss).toContain(".tools-tabs button.selected");
  expect(proxiesCss).toContain(".proxy-scope > .tools-hint");
  expect(proxiesCss).toContain(".proxy-folder-list {");
  expect(proxiesCss).toContain(".folder-chip {");
  expect(proxiesCss).toContain(".folder-chip.selected");
  expect(proxiesCss).toContain("height: 30px;");
  expect(proxiesCss).not.toContain("height: 34px;");
});

test("dark mode status badges use theme tokens (P1-5) and statusbar covers all pages including sync & ops (P1-6)", () => {
  expect(styles).toContain(".fpbadge.ok { background: var(--success-soft); color: var(--success-ink); border: 1px solid var(--success-line); }");
  expect(styles).toContain(".fpbadge.warn { background: var(--warn-soft); color: var(--warn-ink); border: 1px solid var(--warn-line); }");
  expect(styles).not.toContain("var(--green-soft)");
  expect(styles).not.toContain("#cbe9d5");
  expect(styles).not.toContain("#fdf3e2");
  expect(styles).toContain(".settings-card-wide > .card-body { max-width: none; }");

  expect(app).toContain('view === "sync" || view === "ops"');
  expect(webdavSync).toContain("settings-card-wide");
  expect(webdavSync).toContain("<svg ");
});

test("native browser confirm/alert dialogs are replaced with app useConfirm() and flash() (P2-9)", () => {
  for (const src of [app, proxies, webdavSync, maitianOps]) {
    expect(src).not.toMatch(/window\.confirm\(/);
    expect(src).not.toMatch(/window\.alert\(/);
    expect(src).not.toMatch(/(?<![.\w])alert\(/);
  }
  expect(proxies).toContain("useConfirm()");
  expect(webdavSync).toContain("useConfirm()");
  expect(maitianOps).toContain("useConfirm()");
});

test("frontend performance optimizations: memo rows, lazy views, Map lookups, ETag 304, visibility polling, parallel bootstrap", () => {
  // React.memo ProfileRow
  expect(app).toContain("const ProfileRow = memo(function ProfileRow(");
  // React.lazy dynamic code splitting for heavy secondary pages
  expect(app).toContain('const ScriptsPage = lazy(() => import("./scripts.tsx")');
  expect(app).toContain('const ProxiesPage = lazy(() => import("./proxies.tsx")');
  expect(app).toContain('const TrashPage = lazy(() => import("./trash.tsx")');
  expect(app).toContain('const AgentHost = lazy(() => import("./agent.tsx")');
  expect(app).toContain('const WebDavSyncPanel = lazy(() => import("./webdav-sync.tsx")');
  expect(app).toContain('const MaitianOpsPage = lazy(() => import("./maitian-ops.tsx")');
  expect(app).toContain("<Suspense ");
  // O(N) Map lookup instead of O(N^2) .find() inside loops
  expect(app).toContain("const profileById = useMemo(() => new Map(profiles.map((p) => [p.id, p])), [profiles]);");
  expect(app).not.toContain("profiles.find((p) => p.id === id)");
  // Fixed missing-dependency keydown listener via ref + []
  expect(app).toContain("escapeHandlerRef.current =");
  // Visibility-aware polling
  expect(app).toContain("document.hidden");
  expect(app).toContain("visibilitychange");
  // ETag / HTTP 304 conditional requests
  expect(api).toContain("If-None-Match");
  expect(api).toContain("r.status === 304");
  expect(app).toContain("if (res.notModified) return;");
  // Parallel startup bootstrap
  expect(app).toContain("Promise.allSettled([");
});

test("dashboard supports manual desktop updates with curated notes and live progress (no startup auto-check)", () => {
  expect(app).toContain('import { Channel } from "@tauri-apps/api/core"');
  expect(app).toContain('type DesktopUpdateStatus =');
  expect(app).toContain('invoke("check_for_updates")');
  expect(app).toContain('invoke("update_now", { onProgress })');
  expect(app).toContain('message.phase === "ready"');
  expect(app).toContain('{ ...status, version: message.version, highlights: message.highlights }');
  expect(app).not.toContain('invoke("check_for_updates",');
  expect(app).not.toContain("desktopUpdateCheckStarted.current = true");
  expect(app).toContain("Updates are checked manually when you click Check for updates.");
  expect(app).toContain('className="update-highlights"');
  expect(app).toContain('<progress max={100} value={percent ?? undefined}');
  expect(app).toContain("Preparing update…");
  expect(app).toContain("Downloading update…");
  expect(app).toContain("Verifying update…");
  expect(app).toContain("Saving and closing browsers…");
  expect(app).toContain("Installing and restarting…");
  expect(app).toContain('{desktopUpdateErr && <span className="modal-err" role="alert">{t(desktopUpdateErr)}</span>}');
  expect(app).toContain('progress.phase === "reconnecting"');
  expect(app).toContain("Connection lost. Reconnecting…");
  expect(app).toContain('t("{downloaded} of {total} MB"');
  expect(app).toContain('disabled={desktopUpdateChecking || desktopUpdateInstalling}');
  expect(app).toContain('className="update-banner"');
  expect(styles).toContain(".update-banner");
  expect(styles).toContain(".update-highlights");
  expect(styles).toContain(".update-progress progress");
  expect(styles).toContain("accent-color: var(--accent)");
});

test("dashboard shows the durable update result in its banner and Version & Updates panel", () => {
  expect(app).toContain("parseDesktopUpdateResult");
  expect(app).toContain('invoke("last_update_result")');
  expect(app).toContain("const result = parseDesktopUpdateResult(value);");
  expect(app).toContain("setDesktopUpdateResult(result);");
  expect(app).toContain("setDesktopUpdateResultDismissed(updateSuccessAlreadyShown(result, readPref(UPDATE_SUCCESS_SHOWN_KEY)));");
  expect(app).toContain('className={`update-banner update-result ${desktopUpdateResultSummary.tone}`}');
  expect(app).toContain('aria-label={t("Dismiss last update result")}');
  expect(app).toContain('className={`update-last-result ${desktopUpdateResultSummary.tone}`}');
  expect(app).toContain("{desktopUpdateResultSummary.title}");
  expect(app).toContain("{desktopUpdateResultSummary.detail}");
  expect(styles).toContain(".update-banner.update-result.success");
  expect(styles).toContain(".update-last-result.warning");
  expect(styles).toContain(".update-last-result.error");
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
  expect(app).toContain('title={p.tags?.length ? p.tags.join(", ") : t("No tags")}');
  expect(app).toContain('title={p.proxyError || p.proxy || t("no proxy")}');
  expect(styles).toContain("table-layout: fixed");
  expect(styles).toContain("td.col-no, td.col-name, td.col-group, td.col-tags, td.col-proxy { overflow: hidden; text-overflow: ellipsis; }");
});

test("dashboard shows close warnings without an open-only prefix", () => {
  expect(app).toContain("else if (r && r.warning) setActionErr(actionWarning(r));");
  expect(app).toContain('const actionWarning = useCallback((r: any): string => String(r.warning ?? ""), []);');
  expect(app).not.toContain("Opened — ${r.warning}");
  expect(app).toContain("if (r?.ok === false) issues.push");
  expect(app).toContain("else if (r?.warning) issues.push");
});

test("dashboard lists the supported profile platforms", () => {
  for (const platform of [
    "x.com", "instagram.com", "facebook.com", "tiktok.com",
    "linkedin.com", "reddit.com", "telegram.org",
  ]) {
    expect(app).toContain(`value: "${platform}"`);
  }
});

test("dashboard selects browser for new profiles", () => {
  const createModal = app.slice(app.indexOf("{showCreate && ("), app.indexOf("{editId && ("));
  const editModal = app.slice(app.indexOf("{editId && ("), app.indexOf("{showBulk && ("));
  expect(createModal).toContain('className="browser-options"');
  expect(createModal).toContain('engine: "chromium", label: "Chrome"');
  expect(createModal).toContain('engine: "firefox", label: "Firefox"');
  expect(createModal).toContain('type="radio" name="browser-engine"');
  expect(createModal).toContain("checked={form.engine === engine}");
  expect(createModal).toContain('setF("engine", engine)');
  expect(createModal).toContain("aria-label={`${label}: ${runtime}`}");
  expect(createModal).toContain("data-tip={runtime}");
  expect(createModal).not.toContain("<select value={form.engine}");
  expect(createModal.indexOf('className="browser-options"')).toBeLessThan(createModal.indexOf("open={createProxyOpen}"));
  expect(createModal.indexOf("open={createProxyOpen}")).toBeLessThan(createModal.indexOf("<FingerprintSettings"));
  expect(createModal.indexOf('className="browser-options"')).toBeLessThan(createModal.indexOf('className="modal-foot"'));
  expect(styles).toContain(".browser-info:focus-visible::after");
  expect(styles).toContain(".browser-card:has(input:focus-visible)");
  expect(styles).toContain(".browser-card:has(input:checked) { background: var(--browser-selected);");
  expect(app).toContain("engine: form.engine,");
  expect(editModal).toContain('value={editEngine ? browserLabel(editEngine, editChromiumRuntime) : ""} readOnly');
  expect(editModal).not.toContain('setEF("engine"');
  expect(editModal).not.toContain('setEF("chromiumRuntime"');
  expect(app).toContain('return chromiumRuntime ? "AliasMode Chromium" : "CloakBrowser";');
  expect(app).not.toContain("155 beta");
  expect(app).toContain('setForm({ ...BLANK_FORM, engine: appMode?.defaultEngine ?? "chromium", chromiumRuntime: appMode?.defaultChromiumRuntime ?? "", group:');
  expect(createModal).toContain('? <><option value="aliasmode">{t("AliasMode Chromium 159 (default)")}</option><option value="">{appMode.hostOs === "macos" ? t("CloakBrowser 145") : t("CloakBrowser 146")}</option></>');
  expect(createModal).toContain(': <><option value="">{appMode?.hostOs === "macos" ? t("CloakBrowser 145 (default)") : t("CloakBrowser 146 (default)")}</option><option value="aliasmode">{t("AliasMode Chromium 159")}</option></>}');
  expect(app).toContain('chromiumRuntime: "" as "" | "aliasmode"');
  const note = "CloakBrowser profiles on one computer can be linked to each other. Use AliasMode Chromium or AliasMode Firefox for separate identities.";
  expect(app).toContain(`const CLOAKBROWSER_NOTE = "${note}";`);
  expect(createModal).toMatch(/<small>\{!form\.chromiumRuntime\s+\? t\(CLOAKBROWSER_NOTE\)/);
  expect(editModal).toContain('{editEngine === "chromium" && !editChromiumRuntime && <small>{t(CLOAKBROWSER_NOTE)}</small>}');
  expect(app).toContain('useState<"chromium" | "firefox" | null>(null)');
  expect(app).not.toContain('setEditEngine("chromium")');
  expect(editModal).toContain("{editEngine && <FingerprintSettings");
  const hints = [
    "The browser keeps the locked values coordinated. Screen and operating system are the only fingerprint settings you can override.",
    "Leave a field blank to keep it automatic. A timezone you type stays when the proxy changes.",
    "We recommend keeping every setting automatic. Custom values can make the browser look inconsistent, easier to detect, and can trigger account checks.",
  ];
  for (const hint of hints) expect(app).toContain(`t("${hint}")`);
  for (const locale of ["ru-RU", "zh-CN", "zh-TW"]) {
    const catalog = JSON.parse(readFileSync(join(import.meta.dir, "web", "locales", `${locale}.json`), "utf8"));
    expect(catalog[note]).toContain("AliasMode Chromium");
    for (const hint of hints) expect(catalog[hint]).toBeTruthy();
  }
  expect(app).toContain("Native Firefox profile · Playwright, MCP, and Firefox add-ons");
  expect(app).toContain("onAct(p.id, bringToFront)");
  expect(app).toContain("selectedEngines.has(item.engine)");
});

test("both engines offer OS choices at creation and only Chromium allows later OS edits", () => {
  const settings = app.slice(app.indexOf("function FingerprintSettings("), app.indexOf("function FingerprintSettings(") + 3300);
  expect(settings).not.toMatch(/\{engine === "chromium" && \(\s*<label className="fld">\s*<span>Operating system/);
  for (const os of ["windows", "macos", "linux"]) expect(settings).toContain(`<option value="${os}">`);
  expect(settings).toContain("{onPlatformOsChange ? (");
  expect(settings).toContain("onPlatformOsChange(event.target.value)");
  expect(settings).toContain('readOnly tabIndex={-1} className="ro"');
  expect(app).toContain('platformOs={form.platformOs} onPlatformOsChange={(value) => setF("platformOs", value)}');
  expect(app).toContain('platformOs={editForm.platformOs ?? ""} onPlatformOsChange={editEngine === "chromium" ? (value) => setEF("platformOs", value) : undefined}');
  const warning = "Less safe on strict sites like Amazon, Nike and Google.";
  expect(settings).toContain(`{platformOs && hostOs && platformOs !== hostOs && <small>{t("${warning}")}</small>}`);
  expect(app).toContain('onPlatformOsChange={(value) => setF("platformOs", value)} hostOs={appMode?.hostOs} />');
  expect(app.match(/hostOs=\{appMode\?\.hostOs\}/g)).toHaveLength(2);
  for (const locale of ["ru-RU", "zh-CN", "zh-TW"]) {
    const catalog = JSON.parse(readFileSync(join(import.meta.dir, "web", "locales", `${locale}.json`), "utf8"));
    expect(catalog[warning]).toBeTruthy();
    expect(catalog["CloakBrowser 145 (default)"]).toContain("CloakBrowser 145");
  }
});

test("Local timezone follows the proxy and can be refreshed on request", () => {
  expect(app).toContain("Stored · set from the proxy automatically");
  expect(app).toContain("refreshProfileTimezone(id)");
  expect(app).toContain("Set timezone and language from proxy");
});

test("Edit shows the profile language and flags one that does not match the timezone", () => {
  expect(app).toContain('localeTimezoneMismatch(editForm.locale, editForm.timezone ?? "")');
  expect(localeTimezoneMismatch("en-GB", "America/New_York")).toBe(true);
  expect(localeTimezoneMismatch("en-US", "America/New_York")).toBe(false);
  expect(localeTimezoneMismatch("en", "America/New_York")).toBe(false);
  expect(localeTimezoneMismatch("en-GB", "Not/AZone")).toBe(false);
});

test("running profile rows expose Bring to front", () => {
  expect(app).toContain('data-tip={t("Bring to front")}');
  expect(app).toContain('aria-label={t("Bring this browser window to the front")}');
  expect(app).toContain("onClick={() => onAct(p.id, bringToFront)}");
});

test("every editable row and the selection bar can add cookies; closed profiles get them at next start", () => {
  expect(app).toContain('{t("Add cookies")}</button>');
  expect(app).toContain('aria-label={t("Add cookies to {profile}", { profile: p.name })}');
  expect(app).toContain("onClick={() => onOpenCookie([p])}");
  expect(app).toContain("openCookie(profiles.filter((profile) => selected.has(profile.id)))");
  expect(app).toContain('aria-labelledby="add-cookie-title"');
  expect(app).toContain('<span>{t("Paste cookies (JSON export or cookies.txt)")}</span>');
  expect(app).toContain('<span>{t("Name")}</span>');
  expect(app).toContain('<span>{t("Value")}</span>');
  expect(app).toContain('<span>{t("Domain")}</span>');
  expect(app).toContain('<span>{t("Path")}</span>');
  expect(app).toContain('type="password" autoComplete="off"');
  expect(app).toContain("await addProfileCookies(cookieTargets.map((profile) => profile.id), cookieText.trim() ? { text: cookieText } : cookieForm);");
  expect(app).toContain('t("The browser sets these cookies the next time it starts, before the first page opens.")');
  expect(app).toContain('{t("{count} cookie(s) at next start", { count: String(p.pendingCookieCount) })}');
  expect(app).not.toContain('className="modal-backdrop" onClick={closeCookie}');
});

test("bulk import accepts pasted AdsPower text and uploads provider files unchanged", () => {
  expect(app).toContain('className="btn importbtn tip"');
  expect(app).toContain("value={bulkText}");
  expect(app).toContain("onChange={(event) => setBulkText(event.target.value)}");
  expect(app).toContain('new File([bulkText], "pasted-adspower.txt", { type: "text/plain" })');
  expect(app).toContain('setBulkText("")');
  expect(app).not.toContain("max 1000");
  expect(app).toContain("const list = Array.from(files);");
  expect(app).toContain("const uploads = [...bulkFiles];");
  expect(app).not.toContain("prepUploads");
  expect(app).not.toContain("csvToBlocks");
  expect(app).toContain('accept=".csv,.txt,.json,.xlsx,text/plain,text/csv,application/json,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"');
  for (const provider of ["AdsPower", "GoLogin", "Multilogin", "Dolphin Anty", "HideMyAcc", "Incogniton", "Donut"]) {
    expect(app).toContain(provider);
  }
});

test("sidebar creates persistent groups and supports folder tree", () => {
  expect(app).toContain("const [registeredGroups, setRegisteredGroups] = useState<string[]>([]);");
  expect(app).toContain("folderTree(folders)");
  expect(app).toContain('className="newgroup"');
  expect(app).toContain('if (name === "all") {');
  expect(styles).toContain(".newgroup");
});

test("the roster numbers every profile and prefers a custom NO. over the serial", () => {
  expect(app).toContain("function displayNo(profile: UiProfile, fallbackIndex: number)");
  expect(app).toContain('const custom = (profile.customNo ?? "").trim();');
  expect(app).toContain("if (custom) return { value: custom, custom: true };");
  expect(app).toContain("if (profile.serial != null) return { value: String(profile.serial), custom: false };");
  expect(app).toContain("profiles.forEach((profile, index) => map.set(profile.id, displayNo(profile, index)));");
  expect(app).toContain('className={`no-text${no.custom ? " custom" : ""}`}');
  expect(app).not.toContain("ProfileAvatar");
  expect(styles).not.toContain(".no-avatar");
});

test("the custom NO. editor is digits-only and shows localized auto placeholder", () => {
  expect(app).toContain("const MAX_CUSTOM_NO = 12;");
  expect(app).toContain('<span>{t("Custom NO.")}</span>');
  expect(app).toContain('<small>{t("Digits only · blank uses the serial")}</small>');
  expect(app).toContain('placeholder={editSerial != null ? String(editSerial) : t("auto")}');
  expect(app).toContain('setEF("customNo", e.target.value.replace(/\\D/g, "").slice(0, MAX_CUSTOM_NO))');
});

test("the roster is sortable, pageable and its columns are selectable", () => {
  expect(app).toContain('const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: "no", dir: 1 });');
  expect(app).toContain("current.key === key ? { key, dir: current.dir === 1 ? -1 : 1 } : { key, dir: 1 }");
  expect(app).not.toContain("if (a.running !== b.running)");
  expect(app).toContain('aria-sort={sort.key === key ? (sort.dir === 1 ? "ascending" : "descending") : "none"}');
  expect(app).toContain('aria-label={t("Choose visible columns")}');
  expect(app).toContain('aria-label={t("Rows per page")}');
  expect(app).toContain("const PAGE_SIZES = [25, 50, 100, 200];");
  expect(app).toContain('const DEFAULT_HIDDEN_COLUMNS: ColumnKey[] = ["tags"];');
  expect(app).toContain("catch { return new Set(DEFAULT_HIDDEN_COLUMNS); }");
  expect(app).toContain("catch { /* private mode / disabled storage */ }");
});

test("the bulk bar shows Close only when a selected browser is open", () => {
  const block = app.slice(
    app.indexOf("  const selectedRunning = useMemo(() => {"),
    app.indexOf("  }, [selected, profileById]);", app.indexOf("  const selectedRunning = useMemo(() => {")),
  );
  const body = block.slice(block.indexOf("{") + 1);
  const selectedRunning = new Function("selected", "profileById", body);
  const byId = new Map([["a", { id: "a", running: false }], ["b", { id: "b", running: true }]]);
  expect(selectedRunning(new Set(["a"]), byId)).toBe(false);
  expect(selectedRunning(new Set(["a", "b"]), byId)).toBe(true);
  expect(app).toContain('{selectedRunning && (\n          <button className="btn solid-danger tip" data-tip={t("Close selected browsers")}');
});

function rosterSelection(filtered: { id: string }[], selected = new Set<string>(), group = "all", q = "", page = 0) {
  const source = app.slice(app.indexOf("  const allVisibleSelected ="), app.indexOf("  const moveSelected ="));
  const controls = new Function("visibleProfiles", "filtered", "selected", "group", "q", "setSelected", "t", "useMemo", `${source}
    return { toggleAll, selectAllFiltered, allFilteredSelected, selectedOutsideFilter, selectionScope };`)(
    filtered.slice(page * 50, (page + 1) * 50), filtered, selected, group, q,
    (next: Set<string> | ((current: Set<string>) => Set<string>)) => {
      selected = typeof next === "function" ? next(selected) : next;
    },
    (s: string) => s,
    (fn: () => unknown) => fn(),
  );
  return { ...controls, selected: () => selected };
}

test("tag search shares the existing folder, number, name, and ID filter", () => {
  const source = app.slice(app.indexOf("    const needle = q.toLowerCase();"), app.indexOf("    // Only the chosen column decides the order"));
  const filter = new Function("profiles", "group", "q", "numbering", "selectedScope = new Set([group])", `${source}\nreturn matched;`);
  const profiles = [
    { id: "alpha", name: "First", group: "A", tags: ["Warm", "Priority"] },
    { id: "beta", name: "Second", group: "B", tags: ["warm"] },
    { id: "gamma", name: "Third", group: "A", tags: [] },
    { id: "delta", name: "Fourth", group: "A" },
  ];
  const numbering = new Map(profiles.map((p, i) => [p.id, { value: String(i + 101) }]));
  const ids = (q: string, group = "all") => filter(profiles, group, q, numbering).map((p: { id: string }) => p.id);
  expect(ids("WARM")).toEqual(["alpha", "beta"]);
  expect(ids("warm", "A")).toEqual(["alpha"]);
  expect(ids("rior")).toEqual(["alpha"]);
  expect(ids("GAMMA")).toEqual(["gamma"]);
  expect(ids("FOURTH")).toEqual(["delta"]);
  expect(ids("103")).toEqual(["gamma"]);
  expect(ids("missing")).toEqual([]);
  expect(ids("", "A")).toEqual(["alpha", "gamma", "delta"]);
  expect(filter(profiles, "Parent", "warm", numbering, new Set(["Parent", "A"])).map((p: { id: string }) => p.id)).toEqual(["alpha"]);

  const tagged = Array.from({ length: 60 }, (_, i) => ({ id: `p-${i}`, name: "Profile", group: "A", tags: ["Warm"] }));
  const matched = filter(tagged, "A", "warm", new Map());
  const selection = rosterSelection(matched, new Set(["other-folder"]), "A", "warm");
  selection.selectAllFiltered();
  expect(selection.selected().size).toBe(60);
  expect(selection.selected().has("other-folder")).toBe(false);
  const page = rosterSelection(matched, new Set(), "A", "warm", 1);
  page.toggleAll();
  expect(page.selected().size).toBe(10);
});

test("import entry points keep collapsed labels", () => {
  const sidebar = app.slice(app.indexOf('className="newrow"'), app.indexOf('className="sidenav"'));
  const empty = app.slice(app.indexOf('className="empty-actions"'), app.indexOf('className="empty-actions"') + 450);
  for (const entry of [sidebar, empty]) {
    expect(entry).toContain("onClick={openBulk}");
  }
  expect(sidebar).toContain('aria-label={t("Import profiles")}');
  expect(sidebar).toContain('<span className="navlabel">{t("Import profiles")}</span>');
});

test("page selection stays page-only and scope selection reaches all 1600 profiles", () => {
  const profiles = Array.from({ length: 1600 }, (_, i) => ({ id: `profile-${i}` }));
  const page = rosterSelection(profiles);
  page.toggleAll();
  expect([...page.selected()]).toEqual(profiles.slice(0, 50).map((p) => p.id));
  const scope = rosterSelection(profiles, page.selected());
  expect(scope.allFilteredSelected).toBe(false);
  scope.selectAllFiltered();
  expect([...scope.selected()]).toEqual(profiles.map((p) => p.id));
  expect(rosterSelection(profiles, scope.selected(), "all", "", 12).allFilteredSelected).toBe(true);
});

test("folder and search scope selection replaces unrelated hidden selections", () => {
  const profiles = Array.from({ length: 1600 }, (_, i) => ({ id: `folder-${i}` }));
  const scope = rosterSelection(profiles, new Set(["other-folder"]), "Imported");
  expect(scope.selectedOutsideFilter).toBe(1);
  expect(scope.selectionScope).toContain("Imported");
  scope.selectAllFiltered();
  expect([...scope.selected()]).toEqual(profiles.map((p) => p.id));
  expect(scope.selected().has("other-folder")).toBe(false);

  const matches = profiles.filter((_, i) => i % 2 === 0);
  const search = rosterSelection(matches, scope.selected(), "Imported", "search");
  expect(search.selectedOutsideFilter).toBe(800);
  expect(search.allFilteredSelected).toBe(false);
  search.selectAllFiltered();
  expect([...search.selected()]).toEqual(matches.map((p) => p.id));
  expect(rosterSelection([], new Set()).allFilteredSelected).toBe(false);
});

test("selection controls expose scope selection and clearing", () => {
  expect(app).not.toContain("allVisibleSelected && !allFilteredSelected");
  expect(app).toContain("allVisibleSelected && filtered.length > visibleProfiles.length");
  expect(app).toContain("onClick={selectAllFiltered}");
  expect(app).toContain('aria-label={t("Clear selection")} onClick={() => setSelected(new Set())}');
  expect(app).toContain('q ? t("matching profiles") : t("profiles")');
  expect(app).toContain('group === "all" ? "" :');
  expect(app).toContain("const ids = [...selected];");
  expect(app).toContain("await exportProfiles(ids, format, (progress) => setExportProgress(progress));");
});

test("export shows live progress, blocks duplicate exports, and always clears busy state", async () => {
  const source = app
    .slice(app.indexOf("const exportSelected = async"), app.indexOf("// ---- Transient success banner"))
    .replace("(format: ExportFormat)", "(format)");
  expect(source).toContain("exportProfiles(ids, format, (progress) => setExportProgress(progress))");
  const makeExportSelected = new Function(
    "selected", "exportProgress", "exportProfiles", "setExportOpen", "setActionErr", "setExportProgress", "flash",
    `${source}\nreturn (format) => exportSelected(format);`,
  );
  const ids = new Set(["a", "b", "c"]);
  const progress: unknown[] = [];
  let opened = false;
  let err: string | null = "stale";
  const flashes: string[] = [];
  type ExportFn = (ids: string[], format: string, onProgress?: (p: { completed: number; total: number }) => void) => Promise<void>;
  const run = (busy: unknown, impl: ExportFn): ((format: string) => Promise<void>) =>
    makeExportSelected(ids, busy, impl, () => { opened = false; }, (e: string | null) => { err = e; }, (p: unknown) => { progress.push(p); }, (m: string) => { flashes.push(m); }) as (format: string) => Promise<void>;

  await run(null, async (_ids, _format, onProgress) => {
    onProgress?.({ completed: 3, total: 3 });
    await new Promise((resolve) => setTimeout(resolve, 1));
  })("txt");
  expect(progress).toEqual([{ completed: 0, total: 3 }, { completed: 3, total: 3 }, null]);
  expect(opened).toBe(false);
  expect(err).toBeNull();
  expect(flashes).toEqual(["Exported 3 profiles as TXT"]);

  progress.length = 0;
  let called = 0;
  await run({ completed: 0, total: 3 }, async () => { called++; })("txt");
  expect(called).toBe(0);

  await run(null, async () => { throw new Error("Export interrupted"); })("txt");
  expect(progress.at(-1)).toBeNull();
  expect(err).toBe("Error: Export interrupted");
  expect(flashes).toEqual(["Exported 3 profiles as TXT"]);
});

test("export progress banner renders counts, the build phase, and disables competing actions", () => {
  expect(app).toContain("const [exportProgress, setExportProgress] = useState<ExportProgress | null>(null);");
  expect(app).toContain("exportProgress.completed >= exportProgress.total");
  expect(app).toContain('t("Building export file…")');
  expect(app).toContain('t("Preparing export: {completed} / {total} profiles"');
  expect(app).toContain("disabled={!selected.size || !!exportProgress}");
  expect(app).toContain('disabled={!selected.size || !!exportProgress} onClick={() => { setExportOpen(false); exportSelected("csv"); }}');
});

test("header controls stay reachable and dismissable", () => {
  expect(app).toContain("function useDismiss<T extends HTMLElement>(open: boolean, close: () => void)");
  expect(app).toContain('document.addEventListener("mousedown", onDown);');
  expect(app).toContain('if (event.key === "Escape") onClose.current();');
  expect(app).toContain('aria-label={t("Refresh profiles")}');
  expect(app).toContain('aria-label={t("Open WebDAV Sync and Network settings")}');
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

test("New profile and Edit are instant dialogs; Scripts, Settings and Extensions are pages", () => {
  expect(app).toContain('type AppView = "profiles" | "scripts" | "settings" | "extensions" | "proxies" | "trash" | "agent" | "sync" | "ops";');
  expect(app).toContain('{ key: "plugins", label: "Plugins" }');
  expect(app).toContain("{maitianOpsInstalled && (");
  expect(app).toContain("<PluginCenterPanel");
  expect(app).toContain("const [showCreate, setShowCreate] = useState(false);");
  expect(app).toContain('aria-labelledby="create-profile-title"');
  expect(app).toContain('aria-labelledby="edit-profile-title"');
  expect(app).toContain("PAGE_TITLES[view]");
  expect(app).toContain("editFetchId.current = id;");
  expect(app).toContain("if (editFetchId.current !== id) return;");
  expect(app).toContain('<p className="hint" role="status">{t("Loading profile…")}</p>');
  expect(app).toContain("disabled={editSaving || editLoading || timezoneBusy}");
});

test("running profiles are editable and show restart pending chip when needed", () => {
  expect(app).toContain("This browser is open. Changes save now. Proxy and fingerprint changes apply at the next start.");
  expect(app).toContain("disabled={editSaving || timezoneBusy}");
  expect(app).toContain("{p.restartPending && (");
  expect(app).toContain('{t("Applies at next start")}');
  expect(app).toContain("onClick={() => onAct(p.id, restartProfile)}");
  expect(app).toContain("if (r.restartRequired) flash(");
  expect(app).toContain('className="status-chip warn tip"');
  expect(app).not.toContain('{t("Restart now")}');
});

test("pending cookies of a closed profile can be seen (domain and name) and removed", () => {
  expect(app).toContain("onClick={() => onOpenPendingCookies(p)}");
  expect(app).toContain("await fetchPendingCookies(profile.id)");
  expect(app).toContain("await clearPendingCookies(pendingView.profile.id)");
  expect(app).toContain('<li key={index}><span className="mono">{cookie.domain}</span><span className="mono muted">{cookie.name}</span></li>');
  expect(app).toContain('{t("Remove pending cookies")}');
});

test("the sidebar collapses to an icon rail and remembers it", () => {
  expect(app).toContain('const SIDEBAR_KEY = "aliasmode.shell.sidebarCollapsed";');
  expect(app).toContain("function readSidebarCollapsed(): boolean {");
  expect(app).toContain('writeSetting(SIDEBAR_KEY, collapsed ? "0" : "1")');
  expect(app).toContain("aria-expanded={!sidebarCollapsed}");
  expect(app).toContain('data-tip={sidebarCollapsed ? t("Expand sidebar") : t("Collapse sidebar")}');
  expect(app).toContain('<Icon name="plus" /><span className="navlabel">{t("New Profile")}</span>');
  expect(app).toContain('<Icon name="profiles" /><span className="navlabel">{t("All profiles")}</span>');
  expect(styles).toContain(".sidebar.collapsed");
  expect(styles).toContain(".rail-toggle");
  expect(app).toContain('data-tip={t("All profiles")}');
  expect(app).toContain('data-tip={t("Settings")}');
});

test("short sidebars keep folder space and let navigation scroll without clipping rail tooltips", () => {
  const navigation = styles.match(/\n\.sidenav \{([^}]+)\}/)?.[1] ?? "";
  expect(navigation).toContain("min-height: 0");
  expect(navigation).toContain("overflow-y: auto");
  expect(styles.includes(".sidebar.collapsed .sidenav { overflow: visible; }")).toBe(true);
  expect(styles.includes(".sidesection:has(.folders) { min-height: 140px; }")).toBe(true);
  const compact = styles.slice(styles.indexOf("@media (max-height: 720px)"), styles.indexOf("@media (max-width: 920px)"));
  expect(compact).toContain(".footer-mark { display: none; }");
  expect(compact).toContain(".sidebar .navitem { padding-top: 6px; padding-bottom: 6px; }");
  expect(compact).not.toMatch(/\.sidefoot\s*\{[^}]*display:\s*none/);
});

test("roster columns declare their own width and never collapse", () => {
  expect(app).toContain('{ key: "name", label: "Name", sort: true, width: 220 }');
  expect(app).toContain("const CHECKBOX_COLUMN_WIDTH = 44;");
  expect(app).toContain("const tableMinWidth = CHECKBOX_COLUMN_WIDTH + shownColumns.reduce((total, column) => total + column.width, 0);");
  expect(app).toContain("style={{ minWidth: tableMinWidth }}");
  expect(app).toContain("const style = { width: column.width } as CSSProperties;");
  expect(app).toContain('const label = column.key === "action" ? ""');
  expect(styles).not.toMatch(/th\.col-\w+, td\.col-\w+ \{ width:/);
  expect(styles).toContain("table-layout: fixed");
  expect(styles).toContain(".tablewrap { flex: 1; min-height: 0; overflow: auto; }");
});

test("the roster keeps only the columns that matter and stays compact", () => {
  for (const key of ["health", "created", "opened"]) {
    expect(app).not.toContain(`key: "${key}"`);
  }
  expect(app).toContain('{ key: "proxy", label: "Proxy", sort: true, width: 160 }');
  expect(app).toContain('{ key: "action", label: "Action", sort: false, width: 190 }');
  expect(app).not.toContain("healthFilter");
});

test("every row action sits beside Open in the Action cell — nothing hides on hover", () => {
  expect(app).toContain('<span className="rowactions">');
  expect(app).toContain('aria-label={t("Open {name}", { name: p.name })}');
  expect(app).toContain('aria-label={t("Close {name}", { name: p.name })}');
  expect(app).toContain('aria-label={t("Edit {name}", { name: p.name })}');
  expect(app).toContain('aria-label={t("Copy current 2FA code")}');
  expect(app).not.toContain("rowquick");
  expect(styles).not.toContain(".rowquick");
  expect(styles).toContain(".rowactions { display: inline-flex; align-items: center; justify-content: flex-end;");
});

test("the Action column stays reachable while the roster scrolls sideways", () => {
  expect(styles).toContain("position: sticky; right: 0;");
  expect(styles).toContain(".profile-table tbody tr.selected td.col-action { background: var(--accent-soft); }");
  expect(styles).toContain(".profile-table thead th.col-action { z-index: 3; background: var(--surface); }");
  expect(styles).toContain(".profile-table tbody tr:hover td.col-action { background: var(--surface-sunken); z-index: 2; }");
  expect(app).toContain("setTableScrolled(event.currentTarget.scrollLeft > 0);");
  expect(styles).toContain(".tablewrap.scrolled td.col-action::before");
});

test("small windows keep navigation and dialogs keep typed input", () => {
  expect(app).toContain('const RAIL_MEDIA = "(max-width: 760px)";');
  expect(app).toContain("sidebarCollapsed || railForced");
  expect(styles).not.toContain(".sidebar { display: none; }");
  expect(styles).toContain("max-width: 1704px; margin: 0 auto;");
  expect(styles).not.toContain("width: min(1440px");
  expect(app).toContain('if (event.key === "Escape") escapeHandlerRef.current();');
  expect(app).not.toContain('className="modal-backdrop" onClick={closeCreate}');
  expect(app).not.toContain('className="modal-backdrop" onClick={closeEdit}');
  expect(app).not.toContain('className="modal-backdrop" onClick={closeBulk}');
});

test("import offers one source at a time and counts what was pasted", () => {
  expect(app).toContain('const [bulkSource, setBulkSource] = useState<"file" | "paste">("file");');
  expect(app).toContain('aria-label={t("Import source")}');
  expect(app).toContain('onClick={() => { setBulkSource("file"); setBulkText(""); }}');
  expect(app).toContain('onClick={() => { setBulkSource("paste"); setBulkFiles([]); }}');
  expect(app).toContain("function countPastedRecords(text: string): number {");
  expect(app).toContain('return (text.match(/^id=/gm) ?? []).length;');
  expect(app).toContain('t("1 record detected — each one starts with its own id= line.")');
  expect(app).toContain('t("{count} records detected — each one starts with its own id= line.", { count: pastedRecordCount })');
  expect(app).toContain('aria-label={`Remove ${file.name}`}');
  expect(app).toContain('>{t("Clear all")}</button>');
  expect(styles).toContain(".filechip");
  expect(styles).toContain(".segmented");
});

test("no legacy arrow glyphs survive in place of icons", () => {
  for (const glyph of ["⤓", "⤒", "↩", "🧩", "📄", "▸", "▾"]) {
    expect(app).not.toContain(glyph);
  }
});

test("the second accent marks identity and the footer wordmark renders cleanly", () => {
  expect(styles).toContain("--accent: #3366e6;");
  expect(styles).toContain("--accent-2: #ff9e7a;");
  expect(styles).toContain("td.col-no .no-text.custom { color: var(--accent-2-ink); }");
  expect(styles).toContain("linear-gradient(150deg, var(--accent), var(--accent-2))");
  expect(styles).not.toMatch(/\.btn\.primary \{[^}]*--accent-2/);
  expect(logo).toContain('stroke="#2457D6"');
  expect(styles).not.toContain("#6d4aff");
  expect(styles).not.toContain("#8b6dff");
  expect(app).toContain('<p className="footer-mark" aria-hidden="true">AliasMode</p>');
  expect(styles).toContain("-webkit-background-clip: text; background-clip: text; color: transparent;");
  expect(styles).toContain(".sidebar.collapsed .footer-mark { display: none; }");
});

test("Extensions is a page, consistent with the rest of the shell", () => {
  expect(app).toContain('setView("extensions")');
  expect(app).not.toContain("showExts");
  expect(app).toContain('view === "extensions" ? (');
  expect(app).toContain('className={`navitem${view === "extensions" ? " active" : ""}`}');
  expect(app).toContain('extensions: "Extensions",');
});

test("the dark theme is a token swap, and native controls follow it", () => {
  expect(styles).toContain(':root[data-theme="dark"] {');
  expect(styles).toContain("color-scheme: dark;");
  expect(styles).toContain("color-scheme: light;");
  const rules = styles.slice(styles.indexOf("\n}", styles.indexOf(":root {")));
  expect(rules).not.toContain("linear-gradient(180deg, #ffffff");
  expect(rules).not.toMatch(/background: #fff /);
  expect(styles).toContain(':root[data-theme="dark"] .platform-pill .glyph.pm-x');
  expect(app).toContain('import { THEME_KEY, readThemeChoice, themeCookie, type ThemeChoice } from "./theme.ts";');
  expect(app).toContain("return readThemeChoice(cookies, stored);");
  expect(app).toContain("document.cookie = themeCookie(choice);");
  expect(app).toContain('window.matchMedia("(prefers-color-scheme: dark)")');
  expect(app).toContain("document.documentElement.dataset.theme =");
  expect(app).toContain('media.addEventListener("change", apply)');
});

test("file update results retain partial counts and per-profile failures before refreshing", () => {
  const submit = app.slice(app.indexOf("const submitUpdate ="), app.indexOf("// ---- Group create"));
  expect(submit).toContain('if (typeof r.updated !== "number") return;');
  expect(submit).toContain("r.errors.map(");
  expect(submit).toContain("${item.id}: ${item.error}");
  expect(submit).toContain("setUpdateResult(m);\n      await load();");
  const modal = app.slice(app.indexOf("{showUpdate && ("));
  expect(modal).toContain("{updateErr &&");
  expect(modal).toContain("{updateResult &&");
  expect(modal).toContain("<code>custom_no</code>");
});

test("the Extensions page installs from a Chrome Web Store or addons.mozilla.org link and keeps archive upload", () => {
  expect(app).toContain("Install from a store");
  expect(app).toContain('aria-label={t("Chrome Web Store or addons.mozilla.org link")}');
  expect(app).toContain("installWebStoreExtension(source)");
  expect(app).toContain("Chrome extensions load in Chromium profiles, Firefox add-ons in Firefox profiles.");
  expect(app).toContain('t("Edit > Extensions")');
  expect(app).toContain("Upload ZIP/CRX/XPI");
  expect(app).toContain('accept=".zip,.crx,.xpi,application/zip,application/x-chrome-extension,application/x-xpinstall"');
  expect(app).not.toContain("Chrome Web Store installs are not supported in AliasMode");
  expect(app.match(/setView\("extensions"\)/g)).toHaveLength(1);
});

test("extensions preserve missing IDs and support group defaults", () => {
  expect(app).toContain("const [editInitialExts, setEditInitialExts] = useState<string[]>([]);");
  expect(app).toContain("!sameExtensionSelection(editExts, editInitialExts)");
  expect(app).toContain("Not installed on this device");
  expect(app).toContain("new Set([...editInitialExts, ...editExts])");
  expect(app).toContain("new Set([...storedGroupDefaultExts, ...groupDefaultExts])");
  expect(app).toContain("{editExtensionChoices.length > 0 && (");
  expect(app).toContain("extensionEngine(id) === editEngine");
  expect(app).toContain("Group defaults");
  expect(app).toContain("fetchGroupExtensionDefaults()");
  expect(app).toContain("setGroupExtensionDefaults(groupDefaultName, groupDefaultExts)");
});

test("the update banner shows release highlights and native install progress", () => {
  expect(app).toContain("<UpdateHighlights version={desktopUpdate.version} highlights={desktopUpdate.highlights} />");
  expect(app).toContain("function DesktopUpdateProgressView(");
  expect(app).toContain('invoke("update_now", { onProgress })');
  expect(styles).toContain(".update-progress progress");
});

test("Firefox shows its screen, editable at creation and when editing", () => {
  const settings = app.slice(app.indexOf("function FingerprintSettings("), app.indexOf("function FingerprintSettings(") + 3600);
  expect(settings).not.toMatch(/\{engine === "chromium" && \(\s*<label className="fld">\s*<span>Screen/);
  expect(settings).toContain("onChange={(event) => onScreenChange(event.target.value)}");
  expect(app).not.toContain("screenReadOnly");
  expect(app).toContain("screen: form.screen,");
  expect(app).toContain('t("Leave a field blank to keep it automatic. A timezone you type stays when the proxy changes.")');
});

test("Agent page works with own OpenAI-compatible model and lazy-loads cleanly", () => {
  expect(app).toContain('<button type="button" className={`navitem${view === "agent" ? " active" : ""}`} data-tip={t("Agent")} title={t("Agent")} onClick={() => setView("agent")}>');
  expect(app).toContain('active={view === "agent"}');
  expect(app).toContain("askAgent(profiles.filter((profile) => selected.has(profile.id)))");
  expect(app).toContain('text: `Profiles: ${picked.map((profile) => `${profile.name} (${profile.id})`).join(", ")}\\n\\n`');
  expect(app).toContain('onOpenPage={() => setView("agent")}');
  expect(agent).toContain("if (!active) setPanelOpen(true);");
  expect(agent).toContain('className="agent-launcher"');
  expect(agent).toContain("onClick={() => { setPanelOpen(false); onOpenPage(); }}");
  expect(agent).toContain('t("Page content the agent reads is sent to the model you choose.")');
  expect(agent).toContain('t("Configure your own model")');
});

test("a full proxy string pasted into Host, Port or User fills every proxy field in New profile", () => {
  expect(app).toContain("onPaste={onProxyFieldPaste}");
  expect(app.match(/onPaste=\{onProxyFieldPaste\}/g)).toHaveLength(3);
  expect(app).toContain("parsePastedProxy(pasted,");
  expect(app).not.toMatch(/value=\{form\.pass\}[^>]*onPaste=\{onProxyFieldPaste\}/);
});
