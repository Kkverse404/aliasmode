import { editedProfileHardware } from "./fingerprint.ts";
import { parseStrictCores, parseStrictPlatformOs, parseStrictProxy, parseStrictResolution, parseStrictSeed, parseStrictTimezone } from "./parse.ts";
import { setFirefoxScreen, syncFirefoxTimezone } from "./firefox-config.ts";
import { normalizeProfileLocale } from "./profile-locale.ts";
import { flattenProxyChain } from "./mihomo-config.ts";
import { normalizeProxySpec, proxyIdentityKey, type ProxyInput } from "./proxy.ts";
import type { Profile } from "./types.ts";

export class ProfileEditError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "ProfileEditError";
  }
}

export interface ApplyProfileEditsOptions {
  allowLocalClash?: boolean;
  preservePreProxy?: boolean;
}

export function applyProfileEdits(
  profile: Profile,
  set: Record<string, unknown>,
  options: ApplyProfileEditsOptions = {},
): boolean {
  if ("engine" in set && set.engine !== (profile.engine ?? "chromium")) {
    throw new ProfileEditError("profile engine cannot be changed", 400);
  }
  let proxyChanged = false;
  if ("name" in set) profile.name = String(set.name ?? "");
  if ("group" in set) profile.group = String(set.group ?? "");
  if ("platform" in set) profile.platform = String(set.platform ?? "");
  if ("username" in set) profile.username = String(set.username ?? "");
  if ("password" in set) profile.password = String(set.password ?? "");
  if ("email" in set) profile.email = String(set.email ?? "");
  if ("emailPassword" in set) profile.emailPassword = String(set.emailPassword ?? "");
  if ("twofa" in set) profile.twofa = String(set.twofa ?? "");
  if ("resolution" in set) {
    const resolution = parseStrictResolution(set.resolution);
    if (profile.engine === "firefox" && (resolution.width !== profile.screenWidth || resolution.height !== profile.screenHeight)) {
      setFirefoxScreen(profile, resolution.width, resolution.height);
    }
    profile.screenWidth = resolution.width;
    profile.screenHeight = resolution.height;
  }
  if ("platformOs" in set) {
    const platformOs = parseStrictPlatformOs(set.platformOs);
    if (profile.engine === "firefox" && platformOs !== (profile.platformOs ?? "")) {
      throw new ProfileEditError("Firefox operating system cannot be changed", 400);
    }
    profile.platformOs = platformOs;
  }
  if ("locale" in set) {
    const locale = normalizeProfileLocale(set.locale);
    // A typed language stays when the proxy changes. A blank one goes back to the default rule.
    if (locale) { profile.locale = locale; profile.localeManual = true; }
    else delete profile.localeManual;
  }
  if ("timezone" in set) {
    profile.timezone = parseStrictTimezone(set.timezone);
    // A typed timezone stays when the proxy changes and on every launch. A blank one follows the proxy.
    if (profile.timezone) profile.timezoneManual = true;
    else delete profile.timezoneManual;
    syncFirefoxTimezone(profile);
  }
  if ("blockMedia" in set) {
    if (typeof set.blockMedia !== "boolean") throw new ProfileEditError("blockMedia must be true or false", 400);
    if (set.blockMedia) profile.blockMedia = true;
    else delete profile.blockMedia;
  }
  if ("fingerprintSeed" in set) profile.fingerprintSeed = parseStrictSeed(set.fingerprintSeed);
  if ("cores" in set) {
    const hardware = editedProfileHardware(profile, parseStrictCores(set.cores));
    if (hardware) profile.hardware = hardware;
    else delete profile.hardware;
  }
  const proxyModeRaw = typeof set.proxyMode === "string" ? set.proxyMode.trim().toLowerCase() : "";
  const proxyTypeRaw = typeof set.proxyType === "string" ? set.proxyType.trim().toLowerCase() : "";
  const wantsLocalClash = proxyModeRaw === "local-clash"
    || (typeof set.preProxyMode === "string" && set.preProxyMode.trim().toLowerCase() === "local-clash")
    || proxyTypeRaw === "local-clash"
    || (typeof set.preProxyType === "string" && set.preProxyType.trim().toLowerCase() === "local-clash");
  if (!options.allowLocalClash && wantsLocalClash) {
    throw new ProfileEditError("Local Clash proxy is only available in Local mode", 400);
  }
  if (proxyModeRaw === "direct" && !("proxy" in set)) {
    const previousProxy = profile.proxy;
    proxyChanged = !!profile.proxyError || proxyIdentityKey(previousProxy) !== proxyIdentityKey(null);
    profile.proxy = null;
    delete profile.proxyError;
    if (proxyChanged && profile.engine !== "firefox" && !("timezone" in set) && !profile.timezoneManual) profile.timezone = "";
  } else if (options.allowLocalClash && proxyModeRaw === "local-clash" && !("proxy" in set)) {
    const nextProxy = normalizeProxySpec({ mode: "local-clash" });
    const previousProxy = profile.proxy;
    proxyChanged = !!profile.proxyError || proxyIdentityKey(previousProxy) !== proxyIdentityKey(nextProxy);
    profile.proxy = nextProxy;
    delete profile.proxyError;
    if (proxyChanged && profile.engine !== "firefox" && !("timezone" in set) && !profile.timezoneManual) profile.timezone = "";
  } else if ("proxy" in set) {
    let nextProxy = proxyModeRaw === "direct"
      ? null
      : (set.proxy && typeof set.proxy === "object" && !Array.isArray(set.proxy)
          ? normalizeProxySpec(set.proxy as ProxyInput)
          : (options.allowLocalClash && (proxyModeRaw === "local-clash" || proxyTypeRaw === "local-clash") && typeof set.proxy === "string" && set.proxy.trim() && !/^local-clash(?::\/\/)?$/i.test(set.proxy.trim())
              ? (() => {
                  const parsedLocal = parseStrictProxy("http", set.proxy);
                  return parsedLocal
                    ? normalizeProxySpec({ ...parsedLocal, mode: "local-clash", label: parsedLocal.label || "Local Clash" })
                    : normalizeProxySpec({ mode: "local-clash" });
                })()
              : parseStrictProxy(proxyModeRaw === "local-clash" ? "local-clash" : (set.proxyType ?? profile.proxy?.type ?? "http"), set.proxy)));
    if (!options.allowLocalClash && nextProxy && flattenProxyChain(nextProxy).some((hop) => hop.mode === "local-clash")) {
      throw new ProfileEditError("Local Clash proxy is only available in Local mode", 400);
    }
    if (
      options.preservePreProxy
      && nextProxy
      && nextProxy.mode !== "local-clash"
      && !nextProxy.preProxy
      && profile.proxy?.preProxy
      && !("preProxy" in set)
      && !("preProxyMode" in set)
    ) {
      nextProxy = normalizeProxySpec({ ...nextProxy, preProxy: profile.proxy.preProxy });
    }
    const previousProxy = profile.proxy;
    proxyChanged = !!profile.proxyError
      || proxyIdentityKey(previousProxy) !== proxyIdentityKey(nextProxy);
    profile.proxy = nextProxy;
    delete profile.proxyError;
    if (proxyChanged && profile.engine !== "firefox" && !("timezone" in set) && !profile.timezoneManual) profile.timezone = "";
  }
  if ("extensions" in set) {
    profile.extensions = Array.isArray(set.extensions) ? set.extensions.map(String) : [];
  }
  if ("tags" in set) {
    profile.tags = Array.isArray(set.tags)
      ? set.tags.map(String)
      : String(set.tags ?? "").split(",").map((tag) => tag.trim()).filter(Boolean);
  }
  return proxyChanged;
}
