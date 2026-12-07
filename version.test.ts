import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ALIASMODE_VERSION } from "./version.ts";

const root = import.meta.dir;

test("release version and desktop bundle config stay aligned without updater plugin", () => {
  const packageJson = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    version: string;
    scripts: { "desktop:build:nsis": string };
  };
  const tauriConfig = JSON.parse(readFileSync(join(root, "src-tauri", "tauri.conf.json"), "utf8")) as {
    version: string;
    bundle: {
      createUpdaterArtifacts?: boolean | string;
      resources: Record<string, string>;
      windows: {
        webviewInstallMode: { type: string };
        nsis: { compression: string; installMode: string; installerIcon: string };
      };
    };
    plugins?: { updater?: unknown };
  };
  const tauriSlimConfig = JSON.parse(readFileSync(join(root, "src-tauri", "tauri.slim.conf.json"), "utf8")) as {
    bundle?: {
      createUpdaterArtifacts?: unknown;
      windows?: { webviewInstallMode?: { type?: string; silent?: boolean } };
    };
  };
  const cargoToml = readFileSync(join(root, "src-tauri", "Cargo.toml"), "utf8");
  const cargoLock = readFileSync(join(root, "src-tauri", "Cargo.lock"), "utf8");
  const browserInstallSource = readFileSync(join(root, "browser-install.ts"), "utf8");
  const ciWorkflow = readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8").replaceAll("\r\n", "\n");
  const releaseAllWorkflow = readFileSync(join(root, ".github", "workflows", "release-all.yml"), "utf8").replaceAll("\r\n", "\n");
  const buildWinScript = readFileSync(join(root, "scripts", "build-windows-installer.ps1"), "utf8");
  const cargoVersion = cargoToml.match(/^version = "([^"]+)"$/m)?.[1];
  const lockedVersion = cargoLock.match(/\[\[package\]\]\r?\nname = "aliasmode-desktop"\r?\nversion = "([^"]+)"/)?.[1];

  expect(ALIASMODE_VERSION).toBe("0.1.0-beta.75.3");
  expect(packageJson.version).toBe(ALIASMODE_VERSION);
  expect(packageJson.scripts["desktop:build:nsis"]).toBe("bun run desktop:prepare && tauri build --bundles nsis --no-sign");
  expect(tauriConfig.version).toBe(ALIASMODE_VERSION);
  expect(cargoVersion).toBe(ALIASMODE_VERSION);
  expect(lockedVersion).toBe(ALIASMODE_VERSION);
  expect(tauriConfig.bundle.windows.webviewInstallMode.type).toBe("offlineInstaller");
  expect(tauriConfig.bundle.windows.nsis.compression).toBe("zlib");
  expect(tauriConfig.bundle.windows.nsis.installMode).toBe("currentUser");
  expect(tauriConfig.bundle.windows.nsis.installerIcon).toBe("icons/icon.ico");
  expect(tauriConfig.bundle.createUpdaterArtifacts).toBeUndefined();
  expect(tauriConfig.plugins?.updater).toBeUndefined();

  // Slim Windows installer overlay uses downloadBootstrapper without updater artifacts.
  expect(tauriSlimConfig.bundle?.windows?.webviewInstallMode?.type).toBe("downloadBootstrapper");
  expect(tauriSlimConfig.bundle?.windows?.webviewInstallMode?.silent).toBe(true);
  expect(tauriSlimConfig.bundle?.createUpdaterArtifacts).toBeUndefined();
  expect(buildWinScript).toContain("src-tauri/tauri.slim.conf.json");
  expect(buildWinScript).not.toContain("tauri.updater.conf.json");
  expect(ciWorkflow).toContain("--config src-tauri/tauri.slim.conf.json");
  expect(ciWorkflow).not.toContain("tauri.updater.conf.json");
  expect(releaseAllWorkflow).not.toContain("WebDAV 端到端加密同步");

  expect(browserInstallSource).toContain('CLOAKBROWSER_VERSION = "146.0.7680.177.5"');
  expect(browserInstallSource).toContain('env.CLOAKBROWSER_AUTO_UPDATE = "false"');
  expect(tauriConfig.bundle.resources).not.toHaveProperty("resources/cloakbrowser/");
  expect(ciWorkflow).not.toContain("cloakbrowser-cache");
  expect(ciWorkflow).not.toContain("cloakbrowser-version=");
  expect(cargoToml).not.toContain("tauri-plugin-updater");
  expect(existsSync(join(root, "src-tauri", "src", "releases.rs"))).toBe(false);
  expect(existsSync(join(root, "src-tauri", "src", "credentials.rs"))).toBe(false);
  expect(existsSync(join(root, "src-tauri", "tauri.updater.conf.json"))).toBe(false);
  expect(existsSync(join(root, "src-tauri", "tauri.unsigned.conf.json"))).toBe(false);
  expect(existsSync(join(root, ".github", "workflows", "release-candidate.yml"))).toBe(false);
});
