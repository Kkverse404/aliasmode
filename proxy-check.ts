/** Pre-save proxy connectivity checks through the same relay used by launched browsers. */

import {
  fetchDirectEgress,
  fetchDirectEgressTimed,
  measureHttp204Latency,
  type EgressInfo,
  type EgressLookupOptions,
} from "./egress.ts";
import { lookupIpRisk, type IpNetworkType, type IpRiskInfo, type IpRiskLevel } from "./ip-risk.ts";
import { resolveRuntimeProxy, shouldRouteNodesViaMihomo } from "./local-network.ts";
import {
  startMihomoBatchRelay,
  type MihomoBatchEntry,
  type MihomoBatchRelay,
  type MihomoBatchRelayOptions,
} from "./mihomo-runtime.ts";
import { isMihomoProxy, normalizeProxySpec, type ProxyInput } from "./proxy.ts";
import { startProxyRelay, startProxyRelayForSpec, type ProxyRelay, type RelayOptions, type UpstreamProxy } from "./proxy-relay.ts";
import type { ProxySpec } from "./types.ts";

const ATTEMPT_COUNT = 3;

export type ProxyCheckStatus = "working" | "unstable" | "failed" | "unavailable";
export type ProxyCheckReason =
  | "authentication_failed"
  | "timeout"
  | "dns_failed"
  | "unreachable"
  | "connection_failed"
  | "intermittent"
  | "proxy_bypassed"
  | "check_unavailable";

type ProxyConnectionFailureReason = Exclude<
  ProxyCheckReason,
  "intermittent" | "proxy_bypassed" | "check_unavailable"
>;

export interface ProxyCheckAttempt {
  info: EgressInfo | null;
  latencyMs?: number;
  reason?: ProxyConnectionFailureReason | "check_unavailable";
}

export interface ProxyCheckResult {
  status: ProxyCheckStatus;
  attempts: number;
  successes: number;
  reason?: ProxyCheckReason;
  ip?: string;
  country?: string;
  region?: string;
  city?: string;
  isp?: string;
  asn?: string;
  ipType?: IpNetworkType;
  riskScore?: number;
  riskLevel?: IpRiskLevel;
  riskFlags?: string[];
  latencyMs?: number;
  rotating?: boolean;
}

type RelayFactory = (upstream: UpstreamProxy, options?: RelayOptions) => Promise<ProxyRelay>;
type SpecRelayFactory = (proxy: ProxySpec, options?: RelayOptions) => Promise<ProxyRelay>;

export interface ProxyCheckOptions extends EgressLookupOptions {
  fetchFn?: typeof fetch;
  relayFactory?: RelayFactory;
  specRelayFactory?: SpecRelayFactory;
  /** Number of egress check attempts (default 3 for single-proxy check; set 1 for fast node pool checks). */
  attempts?: number;
  /** Reuse a single relay across latency probe and egress attempt(s). Defaults to true for Mihomo, local-clash, or 1-attempt checks. */
  reuseRelay?: boolean;
  /** Decouple latency testing onto lightweight Anycast HTTP 204 endpoints (default true when using default egress endpoints). */
  measureLatency?: boolean;
  /** Custom HTTP 204 latency endpoints (defaults to cp.cloudflare.com and gstatic.com generate_204). */
  latencyEndpoints?: readonly string[];
  /** Optional IP risk lookup override (for tests); defaults to keyless lookupIpRisk when includeRisk is true. */
  riskLookup?: (ip: string) => Promise<IpRiskInfo | null>;
  /** Set true to enrich successful checks with IP risk score, IP type (residential/datacenter/vpn/proxy), and ISP. */
  includeRisk?: boolean;
  /** Bulk runs share the direct-IP lookup, including a failed lookup (null). */
  direct?: EgressInfo | null;
  /** True when direct-IP comparison was intentionally skipped (e.g. Mihomo or chained pool nodes) rather than offline. */
  skipDirect?: boolean;
  /** Pre-mounted loopback HTTP/SOCKS5 relay port (e.g. from a pooled multi-listener Mihomo batch relay). */
  externalRelayPort?: number;
  /** Optional log provider for an external pooled relay. */
  externalRelayLogs?: () => readonly string[];
  /** Run 204 latency probe and egress lookup in parallel (used in fast 1-attempt batch pool checks). */
  parallelProbe?: boolean;
}

/** Whether checking `proxy` will route through embedded Mihomo rather than the lightweight TCP relay. */
export function needsMihomoForCheck(proxy: ProxySpec): boolean {
  const resolved = resolveRuntimeProxy(proxy) ?? proxy;
  return isMihomoProxy(resolved)
    || resolved.type === "https"
    || (resolved.mode !== "local-clash" && shouldRouteNodesViaMihomo(resolved));
}

/**
 * Mount a batch of Mihomo-routed proxies behind ONE shared multi-listener Mihomo instance.
 * Returns null if fewer than 1 Mihomo-routed entry exists or if batch startup fails (caller falls back per-item).
 */
export async function openPooledMihomoBatch(
  entries: readonly MihomoBatchEntry[],
  opts: MihomoBatchRelayOptions = {},
): Promise<MihomoBatchRelay | null> {
  const mihomoEntries: MihomoBatchEntry[] = [];
  for (const entry of entries) {
    const resolved = resolveRuntimeProxy(entry.proxy) ?? entry.proxy;
    if (needsMihomoForCheck(resolved)) {
      mihomoEntries.push({ id: entry.id, proxy: resolved });
    }
  }
  if (mihomoEntries.length === 0) return null;
  try {
    return await startMihomoBatchRelay(mihomoEntries, opts);
  } catch {
    return null;
  }
}

/** Classify a pre-spawn / batch-validation failure string into a safe ProxyCheckReason. */
export function classifyProxyErrorReason(message: string): ProxyConnectionFailureReason {
  return safeFailureReason([message]);
}

/** Create a batch-scoped deduplicating IP risk lookup so nodes sharing an exit IP query risk only once. */
export function createDeduplicatedRiskLookup(fetchFn: typeof fetch = fetch): (ip: string) => Promise<IpRiskInfo | null> {
  const cache = new Map<string, Promise<IpRiskInfo | null>>();
  return (ip: string) => {
    const key = ip.trim();
    if (!key) return Promise.resolve(null);
    let inflight = cache.get(key);
    if (!inflight) {
      inflight = lookupIpRisk(key, { fetchFn }).catch(() => null);
      cache.set(key, inflight);
    }
    return inflight;
  };
}

function safeFailureReason(logs: readonly string[]): ProxyConnectionFailureReason {
  const text = logs.join("\n");
  if (/\b407\b|\bauth(?:entication)?\b|credential|rejected\s+username\/password|invalid\s+(?:username|password|auth)\b|socks5.*\bauth(?:entication)?\b/i.test(text)) {
    return "authentication_failed";
  }
  if (/ENOTFOUND|EAI_AGAIN|no such host|name.+resolv|dns\s+resolve\s+failed|couldn't\s+find\s+ip|lookup\s+.*no\s+such\s+host|host\s+could\s+not\s+be\s+(?:safely\s+)?resolved/i.test(text)) {
    return "dns_failed";
  }
  if (/timed?\s*out|timeout|deadline exceeded/i.test(text)) return "timeout";
  if (/ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|refused|network is unreachable/i.test(text)) return "unreachable";
  return "connection_failed";
}

function egressFields(info: EgressInfo): Pick<ProxyCheckResult, "ip" | "country" | "region" | "city"> {
  return {
    ip: info.ip,
    ...(info.country ? { country: info.country } : {}),
    ...(info.region ? { region: info.region } : {}),
    ...(info.city ? { city: info.city } : {}),
  };
}

function preferredFailureReason(attempts: readonly ProxyCheckAttempt[]): ProxyConnectionFailureReason {
  const reasons = attempts.map((attempt) => attempt.reason).filter(Boolean);
  for (const candidate of ["authentication_failed", "timeout", "dns_failed", "unreachable"] as const) {
    if (reasons.includes(candidate)) return candidate;
  }
  return "connection_failed";
}

export function classifyProxyAttempts(
  attempts: readonly ProxyCheckAttempt[],
  direct: EgressInfo | null,
  options?: { directSkipped?: boolean },
): ProxyCheckResult {
  const successful = attempts.flatMap((attempt) => attempt.info ? [attempt.info] : []);
  const latencies = attempts
    .filter((attempt) => !!attempt.info && typeof attempt.latencyMs === "number" && Number.isFinite(attempt.latencyMs))
    .map((attempt) => attempt.latencyMs!);
  const minLatencyMs = latencies.length ? Math.min(...latencies) : undefined;
  const failed = attempts.filter((attempt) => !attempt.info);
  const base = { attempts: attempts.length, successes: successful.length };

  if (direct && successful.some((info) => info.ip === direct.ip)) {
    return { ...base, status: "failed", reason: "proxy_bypassed" };
  }
  if (successful.length > 0 && failed.every((attempt) => attempt.reason === "check_unavailable")) {
    return {
      ...base,
      status: "working",
      ...egressFields(successful[0]!),
      ...(minLatencyMs !== undefined ? { latencyMs: minLatencyMs } : {}),
      rotating: new Set(successful.map((info) => info.ip)).size > 1,
    };
  }
  if (successful.length > 0) {
    return {
      ...base,
      status: "unstable",
      reason: "intermittent",
      ...egressFields(successful[0]!),
      ...(minLatencyMs !== undefined ? { latencyMs: minLatencyMs } : {}),
      rotating: new Set(successful.map((info) => info.ip)).size > 1,
    };
  }
  const objectiveFailure = failed.some((attempt) =>
    attempt.reason === "authentication_failed" ||
    attempt.reason === "dns_failed" ||
    attempt.reason === "unreachable"
  );
  if (objectiveFailure) {
    return { ...base, status: "failed", reason: preferredFailureReason(attempts) };
  }
  if (failed.some((attempt) => attempt.reason === "check_unavailable")) {
    return { ...base, status: "unavailable", reason: "check_unavailable" };
  }
  if (direct || options?.directSkipped) {
    return { ...base, status: "failed", reason: preferredFailureReason(attempts) };
  }
  return { ...base, status: "unavailable", reason: "check_unavailable" };
}

async function openCheckRelay(
  proxy: ProxySpec,
  options: Required<Pick<ProxyCheckOptions, "relayFactory">> & Pick<ProxyCheckOptions, "specRelayFactory"> & { useSpecRelay: boolean },
  logs: string[],
): Promise<ProxyRelay> {
  return options.useSpecRelay
    ? (options.specRelayFactory ?? startProxyRelayForSpec)(proxy, { log: (message) => logs.push(message) })
    : options.relayFactory({
        type: proxy.type === "socks5" ? "socks5" : "http",
        host: proxy.host,
        port: Number(proxy.port),
        user: proxy.user,
        pass: proxy.pass,
      }, { log: (message) => logs.push(message) });
}

function makeProxiedFetch(fetchFn: typeof fetch, port: number): typeof fetch {
  const proxyUrl = `http://127.0.0.1:${port}`;
  return ((input: RequestInfo | URL, init?: RequestInit) =>
    fetchFn(input, { ...init, proxy: proxyUrl })) as typeof fetch;
}

function hasRelayOutboundError(logs: readonly string[]): boolean {
  if (!logs.length) return false;
  const text = logs.join("\n");
  return /\bFATAL\b|\bERROR\b|upstream|refused|timed?\s*out|timeout|EOF|ENOTFOUND|EAI_AGAIN|no such host|ECONN|EHOST|ENET|\b407\b|auth/i.test(text);
}

async function runEgressAttempt(
  proxiedFetch: typeof fetch,
  lookupOptions: EgressLookupOptions,
  logs: readonly string[],
  fastFailEndpoints = false,
): Promise<ProxyCheckAttempt> {
  let serviceFailed = false;
  let authenticationFailed = false;
  const effectiveEndpoints = fastFailEndpoints && !lookupOptions.endpoints
    ? ["https://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"]
    : lookupOptions.endpoints;
  const { info, latencyMs } = await fetchDirectEgressTimed({
    endpoints: effectiveEndpoints,
    timeoutMs: lookupOptions.timeoutMs,
  }, proxiedFetch, (failure) => {
    if (failure === "service_failed") serviceFailed = true;
    if (failure === "proxy_authentication_failed") authenticationFailed = true;
  });
  return info
    ? { info, latencyMs }
    : {
        info: null,
        reason: authenticationFailed
          ? "authentication_failed"
          : (serviceFailed && !hasRelayOutboundError(logs))
            ? "check_unavailable"
            : safeFailureReason(logs),
      };
}

function hasFatalRelayLog(logs: readonly string[]): boolean {
  if (!logs.length) return false;
  if (/\bFATAL\b/i.test(logs.join("\n"))) return true;
  const reason = safeFailureReason(logs);
  return reason === "authentication_failed"
    || reason === "dns_failed"
    || reason === "unreachable"
    || reason === "timeout";
}

async function proxyAttempt(
  proxy: ProxySpec,
  options: Required<Pick<ProxyCheckOptions, "fetchFn" | "relayFactory">>
    & Pick<ProxyCheckOptions, "specRelayFactory" | "latencyEndpoints">
    & { useSpecRelay: boolean; measure204?: boolean }
    & EgressLookupOptions,
): Promise<{ attempt: ProxyCheckAttempt; latency204Ms: number | null }> {
  const logs: string[] = [];
  let relay: ProxyRelay | undefined;
  let latency204Ms: number | null = null;
  try {
    relay = await openCheckRelay(proxy, options, logs);
    const proxiedFetch = makeProxiedFetch(options.fetchFn, relay.port);
    if (options.measure204) {
      const probe = await measureHttp204Latency(proxiedFetch, {
        endpoints: options.latencyEndpoints,
        timeoutMs: options.timeoutMs,
      });
      if (probe.authenticationFailed) {
        return { attempt: { info: null, reason: "authentication_failed" }, latency204Ms: null };
      }
      latency204Ms = probe.latencyMs;
      if (latency204Ms === null && hasFatalRelayLog(logs)) {
        return { attempt: { info: null, reason: safeFailureReason(logs) }, latency204Ms: null };
      }
    }
    const fastFail = options.measure204 === true && latency204Ms === null && hasRelayOutboundError(logs);
    const attempt = await runEgressAttempt(proxiedFetch, options, logs, fastFail);
    return { attempt, latency204Ms };
  } catch (error) {
    const errMsg = error instanceof Error ? error.message : String(error);
    if (errMsg) logs.push(errMsg);
    return { attempt: { info: null, reason: safeFailureReason(logs) }, latency204Ms: null };
  } finally {
    relay?.close();
  }
}

async function runAttemptsOnSharedRelay(
  proxy: ProxySpec,
  attemptCount: number,
  options: Required<Pick<ProxyCheckOptions, "fetchFn" | "relayFactory">>
    & Pick<ProxyCheckOptions, "specRelayFactory" | "latencyEndpoints" | "externalRelayPort" | "externalRelayLogs" | "parallelProbe">
    & { useSpecRelay: boolean; measure204: boolean }
    & EgressLookupOptions,
): Promise<{ attempts: ProxyCheckAttempt[]; latency204Ms: number | null }> {
  const localLogs: string[] = [];
  const currentLogs = (): readonly string[] =>
    options.externalRelayLogs ? [...localLogs, ...options.externalRelayLogs()] : localLogs;
  let relay: ProxyRelay | undefined;
  let latency204Ms: number | null = null;
  try {
    const relayPort = options.externalRelayPort
      ?? (relay = await openCheckRelay(proxy, options, localLogs)).port;
    const proxiedFetch = makeProxiedFetch(options.fetchFn, relayPort);
    if (options.measure204 && options.parallelProbe && attemptCount === 1) {
      const [probe, attempt] = await Promise.all([
        measureHttp204Latency(proxiedFetch, {
          endpoints: options.latencyEndpoints,
          timeoutMs: options.timeoutMs,
        }),
        runEgressAttempt(proxiedFetch, options, currentLogs(), false),
      ]);
      if (probe.authenticationFailed) {
        return {
          attempts: [{ info: null, reason: "authentication_failed" as const }],
          latency204Ms: null,
        };
      }
      latency204Ms = probe.latencyMs;
      if (!attempt.info && options.externalRelayLogs) {
        const mergedLogs = currentLogs();
        if (mergedLogs.length && attempt.reason === "connection_failed") {
          return {
            attempts: [{ info: null, reason: safeFailureReason(mergedLogs) }],
            latency204Ms,
          };
        }
      }
      return { attempts: [attempt], latency204Ms };
    }
    if (options.measure204) {
      const probe = await measureHttp204Latency(proxiedFetch, {
        endpoints: options.latencyEndpoints,
        timeoutMs: options.timeoutMs,
      });
      if (probe.authenticationFailed) {
        return {
          attempts: Array.from({ length: attemptCount }, () => ({ info: null, reason: "authentication_failed" as const })),
          latency204Ms: null,
        };
      }
      latency204Ms = probe.latencyMs;
      const snapLogs = currentLogs();
      if (latency204Ms === null && hasFatalRelayLog(snapLogs)) {
        const reason = safeFailureReason(snapLogs);
        return {
          attempts: Array.from({ length: attemptCount }, () => ({ info: null, reason })),
          latency204Ms: null,
        };
      }
    }
    const snapLogs = currentLogs();
    const fastFail = options.measure204 && latency204Ms === null && hasRelayOutboundError(snapLogs);
    const attempts = await Promise.all(
      Array.from({ length: attemptCount }, () => runEgressAttempt(proxiedFetch, options, currentLogs(), fastFail)),
    );
    return { attempts, latency204Ms };
  } catch (error) {
    const errMsg = error instanceof Error ? error.message : String(error);
    if (errMsg) localLogs.push(errMsg);
    const reason = safeFailureReason(currentLogs());
    return {
      attempts: Array.from({ length: attemptCount }, () => ({ info: null, reason })),
      latency204Ms: null,
    };
  } finally {
    relay?.close();
  }
}

/** Check unsaved proxy settings without storing them or launching a browser. */
export async function checkProxy(
  input: ProxyInput | ProxySpec | null | undefined,
  options: ProxyCheckOptions = {},
): Promise<ProxyCheckResult> {
  const normalized = normalizeProxySpec(input);
  if (!normalized) throw new Error("proxy is required");
  const proxy = resolveRuntimeProxy(normalized) ?? normalized;
  if (!isMihomoProxy(proxy) && proxy.type !== "http" && proxy.type !== "https" && proxy.type !== "socks5") {
    throw new Error("unsupported proxy type (use http, https, socks5, or a Mihomo protocol)");
  }

  const fetchFn = options.fetchFn ?? fetch;
  const relayFactory = options.relayFactory ?? startProxyRelay;
  const useSpecRelay = isMihomoProxy(proxy)
    || proxy.type === "https"
    || (!options.relayFactory && proxy.mode !== "local-clash" && shouldRouteNodesViaMihomo(proxy));
  const attemptCount = Number.isInteger(options.attempts) && options.attempts! >= 1 ? options.attempts! : ATTEMPT_COUNT;
  const reuseRelay = options.externalRelayPort !== undefined
    || (options.reuseRelay ?? (useSpecRelay || attemptCount === 1 || proxy.mode === "local-clash"));
  const measure204 = options.measureLatency ?? (options.endpoints === undefined || options.latencyEndpoints !== undefined);
  const lookupOptions = { endpoints: options.endpoints, timeoutMs: options.timeoutMs };
  const skipDirectCompare = Boolean(
    options.skipDirect
    || proxy.mode === "local-clash"
    || normalized.mode === "local-clash"
    || (options.direct === null && (isMihomoProxy(proxy) || proxy.type === "https" || !!proxy.preProxy)),
  );

  const [direct, probeRun] = await Promise.all([
    skipDirectCompare
      ? Promise.resolve(null)
      : (options.direct === undefined ? fetchDirectEgress(lookupOptions, fetchFn) : options.direct),
    reuseRelay
      ? runAttemptsOnSharedRelay(proxy, attemptCount, {
          ...lookupOptions,
          fetchFn,
          relayFactory,
          specRelayFactory: options.specRelayFactory,
          latencyEndpoints: options.latencyEndpoints,
          externalRelayPort: options.externalRelayPort,
          externalRelayLogs: options.externalRelayLogs,
          parallelProbe: options.parallelProbe,
          useSpecRelay,
          measure204,
        })
      : Promise.all(Array.from(
          { length: attemptCount },
          (_, index) => proxyAttempt(proxy, {
            ...lookupOptions,
            fetchFn,
            relayFactory,
            specRelayFactory: options.specRelayFactory,
            latencyEndpoints: options.latencyEndpoints,
            useSpecRelay,
            measure204: measure204 && index === 0,
          }),
        )).then((runs) => ({
          attempts: runs.map((r) => r.attempt),
          latency204Ms: runs.find((r) => r.latency204Ms !== null)?.latency204Ms ?? null,
        })),
  ]);
  const classified = classifyProxyAttempts(probeRun.attempts, direct, { directSkipped: skipDirectCompare });
  const result: ProxyCheckResult = (classified.status === "working" || classified.status === "unstable")
    && probeRun.latency204Ms !== null
    ? { ...classified, latencyMs: probeRun.latency204Ms }
    : classified;
  if (options.includeRisk && result.ip && (result.status === "working" || result.status === "unstable")) {
    const riskFn = options.riskLookup ?? ((ip: string) => lookupIpRisk(ip, { fetchFn }));
    const risk = await riskFn(result.ip).catch(() => null);
    if (risk) {
      return {
        ...result,
        ...(risk.country && !result.country ? { country: risk.country } : {}),
        ...(risk.city && !result.city ? { city: risk.city } : {}),
        ...(risk.isp ? { isp: risk.isp } : {}),
        ...(risk.asn ? { asn: risk.asn } : {}),
        ipType: risk.ipType,
        riskScore: risk.riskScore,
        riskLevel: risk.riskLevel,
        riskFlags: risk.flags,
      };
    }
  }
  return result;
}
