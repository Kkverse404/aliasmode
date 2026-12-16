import { parse } from "csv-parse/sync";
import {
  checkProxy,
  classifyProxyErrorReason,
  createDeduplicatedRiskLookup,
  openPooledMihomoBatch,
  type ProxyCheckOptions,
  type ProxyCheckResult,
} from "./proxy-check.ts";
import { fetchDirectEgress, type EgressInfo } from "./egress.ts";
import { flattenProxyChain } from "./mihomo-config.ts";
import { isMihomoProxy, normalizeProxySpec, parseProxySpec, proxyDisplaySummary, proxyHostPort, proxyIdentityKey } from "./proxy.ts";
import type { ProxySpec } from "./types.ts";
import type { ProxyCheckView, ProxyPreviewInput, ProxyProgressEvent, ProxyReplacementView, ProxyScope, SavedProxyCheck } from "./proxy-tools-types.ts";

const CSV_PROXY_COLUMNS = ["type", "host", "port", "user", "pass"] as const;
const CSV_OPTIONAL_COLUMNS = new Set(["expectedVersion"]);
const CSV_SELECTORS = ["profileId", "username"] as const;

export type ProxyReplacementCsvRow =
  | {
      profileId: string;
      username?: never;
      proxy: { type: string; host: string; port: string; user: string; pass: string };
      expectedVersion?: number | string;
    }
  | {
      username: string;
      profileId?: never;
      proxy: { type: string; host: string; port: string; user: string; pass: string };
      expectedVersion?: number | string;
    };

export class ProxyReplacementInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProxyReplacementInputError";
  }
}

function csvInputError(message: string): never {
  throw new ProxyReplacementInputError(message);
}

export function parseProxyReplacementCsv(csv: string): ProxyReplacementCsvRow[] {
  let records: string[][];
  try {
    records = parse(csv, {
      bom: true,
      relax_column_count: false,
      skip_empty_lines: true,
    }) as string[][];
  } catch {
    csvInputError("CSV input is invalid");
  }
  if (records.length < 2) csvInputError("CSV input must contain a header and at least one row");

  const headers = records[0]!.map((header) => header.trim());
  if (headers.some((header) => !header) || new Set(headers).size !== headers.length) {
    csvInputError("CSV headers must be unique and non-empty");
  }
  const selectors = CSV_SELECTORS.filter((selector) => headers.includes(selector));
  if (selectors.length !== 1) csvInputError("CSV must contain exactly one selector header: username or profileId");
  if (CSV_PROXY_COLUMNS.some((column) => !headers.includes(column))) {
    csvInputError("CSV must contain type, host, port, user, and pass headers");
  }
  const allowed = new Set<string>([...CSV_SELECTORS, ...CSV_PROXY_COLUMNS, ...CSV_OPTIONAL_COLUMNS]);
  if (headers.some((header) => !allowed.has(header))) csvInputError("CSV contains an unsupported header");

  const selector = selectors[0]!;
  return records.slice(1).map((record) => {
    const values = Object.fromEntries(headers.map((header, index) => [header, record[index] ?? ""]));
    const replacement: Record<string, unknown> = {
      [selector]: values[selector]!,
      proxy: {
        type: values.type!,
        host: values.host!,
        port: values.port!,
        user: values.user!,
        pass: values.pass!,
      },
    };
    const rawVersion = values.expectedVersion;
    if (rawVersion !== undefined && rawVersion !== "") {
      const normalized = rawVersion.trim();
      const version = Number(normalized);
      replacement.expectedVersion = /^\d+$/.test(normalized) && Number.isSafeInteger(version) && version > 0
        ? version
        : rawVersion;
    }
    return replacement as unknown as ProxyReplacementCsvRow;
  });
}

export interface ProxyInventoryProfile {
  id: string;
  name: string;
  group: string;
  proxy: ProxySpec | null;
  proxyError?: string;
  version?: number;
  permission: "view" | "edit";
  running: boolean;
}

export interface PlannedProxyReplacement {
  view: ProxyReplacementView;
  next?: ProxySpec;
  originalKey: string;
  expectedVersion?: number;
}

export class ProxyToolsError extends Error {
  constructor(message: string, readonly status = 400) { super(message); }
}

export function selectProxyProfiles(profiles: ProxyInventoryProfile[], scope: ProxyScope): ProxyInventoryProfile[] {
  if (!scope || typeof scope !== "object" ||
      (scope.all !== undefined && typeof scope.all !== "boolean") ||
      (scope.groups !== undefined && (!Array.isArray(scope.groups) || scope.groups.some((x) => typeof x !== "string"))) ||
      (scope.ids !== undefined && (!Array.isArray(scope.ids) || scope.ids.some((x) => typeof x !== "string")))) {
    throw new ProxyToolsError("Invalid folder selection");
  }
  const groups = new Set(scope.groups ?? []), ids = scope.ids ? new Set(scope.ids) : null;
  return profiles.filter((p) => (scope.all || groups.has(p.group)) && (!ids || ids.has(p.id)));
}

export function replacementState(profile: ProxyInventoryProfile | undefined, next: ProxySpec): Pick<ProxyReplacementView, "status" | "code"> {
  if (!profile || profile.permission !== "edit") return { status: "skipped", code: "no_editable_match" };
  if (profile.running) return { status: "skipped", code: "profile_open" };
  if (!profile.proxyError && proxyIdentityKey(profile.proxy) === proxyIdentityKey(next)) return { status: "unchanged" };
  return { status: "ready" };
}

/** `saved`: the saved proxies that no profile uses, best first. They take the place of a pasted list when the input asks for them. */
export function buildProxyPreview(
  profiles: ProxyInventoryProfile[],
  input: ProxyPreviewInput,
  savedOrOptions: ProxySpec[] | { allowLocalClash?: boolean } = [],
  options: { allowLocalClash?: boolean } = {},
): { rows: PlannedProxyReplacement[]; unusedProxies: number } {
  const saved = Array.isArray(savedOrOptions) ? savedOrOptions : [];
  const effectiveOptions = Array.isArray(savedOrOptions) ? options : savedOrOptions;
  const allowLocalClash = effectiveOptions.allowLocalClash !== false;
  if (!input || typeof input.input !== "string" || (input.pool !== undefined && typeof input.pool !== "boolean")) throw new ProxyToolsError("Paste or upload replacement proxies");
  const fromSaved = input.pool === true && input.mode === "list";
  if (fromSaved ? !saved.length : !input.input.trim()) throw new ProxyToolsError(fromSaved ? "No saved proxy is free. Add proxies first." : "Paste or upload replacement proxies");
  const selected = selectProxyProfiles(profiles, input.scope).sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const byId = new Map(selected.map((p) => [p.id, p]));
  const rows: PlannedProxyReplacement[] = [];
  let unusedProxies = 0;
  const assertAllowedNext = (next?: ProxySpec) => {
    if (!allowLocalClash && next && flattenProxyChain(next).some((hop) => hop.mode === "local-clash")) {
      throw new ProxyToolsError("Local Clash proxy is only available in Local mode");
    }
  };
  const add = (profile: ProxyInventoryProfile | undefined, next?: ProxySpec, code?: string) => {
    assertAllowedNext(next);
    rows.push({
      view: {
        index: rows.length,
        ...(profile ? { profileId: profile.id, name: profile.name, group: profile.group } : {}),
        previousProxy: profile?.proxy ? proxyDisplaySummary(profile.proxy) : null,
        proxy: next ? proxyDisplaySummary(next) : null,
        ...(code ? { status: "skipped" as const, code } : next ? replacementState(profile, next) : { status: "skipped" as const, code: "no_replacement" }),
      },
      next,
      originalKey: proxyIdentityKey(profile?.proxy ?? null),
      expectedVersion: profile?.version,
    });
  };
  try {
    if (input.mode === "profileId") {
      for (const row of parseProxyReplacementCsv(input.input)) {
        const profile = row.profileId ? byId.get(row.profileId) : undefined;
        const next = normalizeProxySpec(row.proxy);
        add(profile, next ?? undefined, row.profileId ? undefined : "invalid_row");
      }
    } else if (input.mode === "oldProxy") {
      const records: string[][] = parse(input.input, { bom: true, skip_empty_lines: true });
      if (records.length < 2 || records[0]?.join(",") !== "oldProxy,newProxy") throw new Error("headers");
      const byProxy = new Map<string, ProxyInventoryProfile[]>();
      for (const profile of selected) {
        const key = proxyIdentityKey(profile.proxy);
        const group = byProxy.get(key) ?? [];
        group.push(profile); byProxy.set(key, group);
      }
      for (const values of records.slice(1)) {
        if (values.length !== 2) throw new Error("columns");
        const old = parseProxySpec("http", values[0]), next = parseProxySpec("http", values[1]);
        if (!old || !next) throw new Error("empty");
        const matches = byProxy.get(proxyIdentityKey(old)) ?? [];
        if (!matches.length) add(undefined, next, "no_editable_match");
        else for (const profile of matches) add(profile, next);
      }
    } else if (input.mode === "list") {
      const proxies = fromSaved ? saved : input.input.split(/\r?\n/).filter((line) => line.trim()).map((line) => {
        const proxy = parseProxySpec("http", line);
        if (!proxy) throw new Error("empty");
        assertAllowedNext(proxy);
        return proxy;
      });
      const perProxy = input.profilesPerProxy ?? 1;
      if (!Number.isInteger(perProxy) || perProxy < 1) throw new Error("profilesPerProxy");
      if (input.keepSharing !== undefined && typeof input.keepSharing !== "boolean") throw new Error("keepSharing");
      if (input.keepSharing) {
        // One new proxy per current proxy: profiles that share a proxy now share its replacement.
        const shared = new Map<string, ProxyInventoryProfile[]>();
        for (const profile of selected) {
          const key = profile.proxy && !profile.proxyError ? proxyIdentityKey(profile.proxy) : JSON.stringify(["profile", profile.id]);
          shared.set(key, [...(shared.get(key) ?? []), profile]);
        }
        [...shared.values()].forEach((group, index) => { for (const profile of group) add(profile, proxies[index]); });
        unusedProxies = Math.max(0, proxies.length - shared.size);
      } else {
        selected.forEach((profile, index) => add(profile, proxies[Math.floor(index / perProxy)]));
        unusedProxies = Math.max(0, proxies.length - Math.ceil(selected.length / perProxy));
      }
    } else throw new Error("mode");
  } catch (err) {
    if (err instanceof ProxyToolsError) throw err;
    throw new ProxyToolsError("Invalid proxy input. Check the selected format and proxy settings.");
  }
  const targets = new Map<string, number>();
  for (const row of rows) if (row.view.profileId) targets.set(row.view.profileId, (targets.get(row.view.profileId) ?? 0) + 1);
  for (const row of rows) if (row.view.profileId && targets.get(row.view.profileId)! > 1) {
    row.view.status = "skipped"; row.view.code = "duplicate_target";
  }
  return { rows, unusedProxies };
}

export async function checkProfileProxies(
  profiles: ProxyInventoryProfile[],
  send: (event: ProxyProgressEvent) => void,
  cancelled: () => boolean,
  deps: {
    direct?: () => Promise<EgressInfo | null>;
    check?: (proxy: ProxySpec, options: ProxyCheckOptions) => Promise<ProxyCheckResult>;
    allowLocalClash?: boolean;
    /** Send the same rows with no check run: the proxy list. */
    listOnly?: boolean;
    /** Saved proxies that no profile uses: each is a row of its own, under its own key. */
    extra?: ReadonlyArray<{ key: string; proxy: ProxySpec }>;
    /** A result that needs no new check: the kept one for the list, a recent one for a background check. */
    known?: (proxy: ProxySpec) => SavedProxyCheck | undefined;
    /** Called with each new result. */
    onResult?: (proxy: ProxySpec, row: ProxyCheckView) => void;
  } = {},
): Promise<void> {
  const allowLocalClash = deps.allowLocalClash !== false;
  const unique = new Map<string, { proxy: ProxySpec; row: ProxyCheckView; known?: boolean }>();
  const excluded: ProxyCheckView[] = [];
  for (const profile of profiles) {
    const ref = { id: profile.id, name: profile.name, group: profile.group };
    const base = { key: crypto.randomUUID(), proxy: profile.proxy ? proxyDisplaySummary(profile.proxy) : null, profiles: [ref], checkedAt: Date.now() };
    if (profile.proxyError || !profile.proxy) {
      excluded.push({ ...base, status: profile.proxyError ? "invalid" : "missing" });
      continue;
    }
    if (!allowLocalClash && flattenProxyChain(profile.proxy).some((hop) => hop.mode === "local-clash")) {
      excluded.push({ ...base, status: "unsupported" });
      continue;
    }
    const supported = isMihomoProxy(profile.proxy)
      || profile.proxy.type === "http"
      || profile.proxy.type === "https"
      || profile.proxy.type === "socks5";
    if (!supported) {
      excluded.push({ ...base, status: "unsupported" });
      continue;
    }
    const key = proxyIdentityKey(profile.proxy);
    const group = unique.get(key);
    if (group) group.row.profiles.push(ref);
    else unique.set(key, { proxy: profile.proxy, row: { ...base, status: deps.listOnly ? "unchecked" : "unavailable" } });
  }
  const shared = profiles.length - excluded.length - unique.size;
  for (const extra of deps.extra ?? []) {
    const key = proxyIdentityKey(extra.proxy);
    // A profile that uses the same proxy already has the row.
    if (unique.has(key)) continue;
    unique.set(key, { proxy: extra.proxy, row: {
      key: extra.key, proxy: `${extra.proxy.type}://${proxyHostPort(extra.proxy)}`, profiles: [], pool: true, checkedAt: Date.now(),
      status: extra.proxy.type === "https" ? "unsupported" : deps.listOnly ? "unchecked" : "unavailable",
    } });
  }
  send({ type: "summary", selectedProfiles: profiles.length, uniqueProxies: unique.size, duplicatesSkipped: shared });
  for (const row of excluded) send({ type: "check", row });
  const items = [...unique.values()];
  for (const item of items) {
    const known = item.row.status === "unsupported" ? undefined : deps.known?.(item.proxy);
    if (!known) continue;
    item.row = { ...item.row, status: known.status, reason: known.reason, ip: known.ip, country: known.country, checkedAt: known.checkedAt };
    item.known = true;
  }
  if (deps.listOnly) {
    for (const item of items) send({ type: "check", row: item.row });
    return;
  }
  const shouldSkipDirect = (p: ProxySpec) => isMihomoProxy(p) || p.type === "https" || !!p.preProxy || p.mode === "local-clash";
  const direct = items.some((item) => item.row.status !== "unsupported" && !item.known && !shouldSkipDirect(item.proxy)) && !cancelled()
    ? await (deps.direct ?? (() => fetchDirectEgress()))().catch(() => null) : null;
  let completed = 0;
  const CONCURRENCY = 16;
  const POOL_CHUNK_SIZE = 64;
  const sharedRiskLookup = !deps.check ? createDeduplicatedRiskLookup() : undefined;
  send({ type: "progress", phase: "checking", completed, total: items.length });

  const chunks: Array<typeof items> = [];
  const step = deps.check ? Math.max(1, items.length) : POOL_CHUNK_SIZE;
  for (let start = 0; start < items.length; start += step) {
    chunks.push(items.slice(start, start + step));
  }

  for (const chunk of chunks) {
    if (cancelled()) break;
    const toCheckInChunk = chunk.filter((item) => item.row.status !== "unsupported" && !item.known);
    const pooledBatch = !deps.check && toCheckInChunk.length > 0
      ? await openPooledMihomoBatch(toCheckInChunk.map((item) => ({ id: item.row.key, proxy: item.proxy })))
      : null;

    let index = 0;
    const worker = async () => {
      while (!cancelled() && index < chunk.length) {
        const item = chunk[index++]!;
        if (item.row.status !== "unsupported" && !item.known) {
          try {
            const preError = pooledBatch?.errors.get(item.row.key);
            const isBindFallback = Boolean(preError && /^listener bind error:/i.test(preError));
            let result: ProxyCheckResult;
            if (preError && !isBindFallback) {
              result = {
                status: "failed",
                attempts: 3,
                successes: 0,
                reason: classifyProxyErrorReason(preError),
              };
            } else {
              const skipDirect = shouldSkipDirect(item.proxy);
              const externalRelayPort = pooledBatch?.ports.get(item.row.key);
              const checkOpts: ProxyCheckOptions = {
                direct: skipDirect ? null : direct,
                ...(skipDirect ? { skipDirect: true } : {}),
                ...(sharedRiskLookup ? { riskLookup: sharedRiskLookup } : {}),
                ...(externalRelayPort
                  ? {
                      externalRelayPort,
                      externalRelayLogs: () => pooledBatch!.getLogs(item.row.key),
                    }
                  : {}),
              };
              result = await (deps.check
                ? deps.check(item.proxy, checkOpts)
                : checkProxy(item.proxy, { ...checkOpts, includeRisk: true }));
            }
            item.row = {
              ...item.row,
              status: result.status,
              reason: result.reason,
              ip: result.ip,
              country: result.country,
              ...(result.city ? { city: result.city } : {}),
              ...(result.isp ? { isp: result.isp } : {}),
              ...(result.ipType ? { ipType: result.ipType } : {}),
              ...(typeof result.riskScore === "number" ? { riskScore: result.riskScore } : {}),
              ...(result.riskLevel ? { riskLevel: result.riskLevel } : {}),
              ...(Array.isArray(result.riskFlags) && result.riskFlags.length ? { riskFlags: result.riskFlags } : {}),
              ...(typeof result.latencyMs === "number" ? { latencyMs: result.latencyMs } : {}),
              checkedAt: Date.now(),
            };
            deps.onResult?.(item.proxy, item.row);
          } catch { item.row = { ...item.row, status: "unavailable", reason: "check_unavailable", checkedAt: Date.now() }; }
        }
        send({ type: "check", row: item.row });
        send({ type: "progress", phase: "checking", completed: ++completed, total: items.length });
      }
    };
    try {
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, chunk.length) }, worker));
    } finally {
      pooledBatch?.close();
    }
  }
}
