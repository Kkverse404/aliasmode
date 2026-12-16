import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { discoverRuntime } from "./runtime-client.mjs";
import { PlaywrightToolProxy } from "./playwright-proxy.mjs";

const VERSION = process.env.ALIASMODE_APP_VERSION || "0.1.0-beta.32";
const EMPTY_SCHEMA = { type: "object", properties: {}, additionalProperties: false };
const FIREFOX_FILTERED_TOOLS = new Set(["browser_close", "browser_install", "browser_pdf_save", "browser_run_code"]);
/** Align external MCP safety with the built-in AgentRunner: block host-VM code execution & binary installs. */
const BLOCKED_EXTERNAL_BROWSER_TOOLS = new Set(["browser_run_code", "browser_install"]);
const TOOL_RESULT_MAX_CHARS = 40_000;
const MAITIAN_PROFILE_BROWSER_TOOL_NAMES = new Set([
  "aliasmode_profiles_list",
  "aliasmode_browser_open",
  "aliasmode_browser_select",
  "aliasmode_browser_status",
  "aliasmode_browser_close",
  "browser_close",
]);

function firefoxTools(tools) {
  return tools.filter((tool) => !FIREFOX_FILTERED_TOOLS.has(tool.name) && !/pdf/i.test(tool.name));
}

function safePlaywrightTools(tools) {
  return tools.filter((tool) => !BLOCKED_EXTERNAL_BROWSER_TOOLS.has(tool.name));
}

function truncateToolOutput(result) {
  if (!result || !Array.isArray(result.content)) return result;
  let changed = false;
  const notice = `[Output truncated at ${TOOL_RESULT_MAX_CHARS} chars]`;
  const content = result.content.map((item) => {
    if (item && item.type === "text" && typeof item.text === "string" && item.text.length > TOOL_RESULT_MAX_CHARS) {
      changed = true;
      return {
        ...item,
        text: `${item.text.slice(0, TOOL_RESULT_MAX_CHARS)}\n${notice}`,
      };
    }
    return item;
  });
  let structuredContent = result.structuredContent;
  if (structuredContent !== undefined) {
    const sJson = JSON.stringify(structuredContent);
    if (sJson.length > TOOL_RESULT_MAX_CHARS) {
      changed = true;
      structuredContent = {
        truncated: true,
        notice,
        originalChars: sJson.length,
        preview: sJson.slice(0, Math.max(0, TOOL_RESULT_MAX_CHARS - 256)),
      };
    }
  }
  return changed
    ? { ...result, content, ...(result.structuredContent !== undefined ? { structuredContent } : {}) }
    : result;
}

function safeBrowserResult(value) {
  if (value?.engine !== "firefox") return value;
  const {
    profileId, running, state, engine, capabilities, headless, alreadyOpen,
    ownedByConnection, attachedExisting, selected, closed, sync, deleted, detached,
  } = value;
  return {
    ...(profileId !== undefined ? { profileId } : {}),
    ...(running !== undefined ? { running } : {}),
    ...(state !== undefined ? { state } : {}),
    engine,
    ...(capabilities !== undefined ? { capabilities } : {}),
    ...(headless !== undefined ? { headless } : {}),
    ...(alreadyOpen !== undefined ? { alreadyOpen } : {}),
    ...(ownedByConnection !== undefined ? { ownedByConnection } : {}),
    ...(attachedExisting !== undefined ? { attachedExisting } : {}),
    ...(selected !== undefined ? { selected } : {}),
    ...(closed !== undefined ? { closed } : {}),
    ...(sync !== undefined ? { sync } : {}),
    ...(deleted !== undefined ? { deleted } : {}),
    ...(detached !== undefined ? { detached } : {}),
  };
}
const PROFILE_ID = { type: "string", minLength: 1 };
const PROXY_REPLACEMENT_ROW = {
  type: "object",
  properties: {
    profileId: PROFILE_ID,
    username: { type: "string", minLength: 1, maxLength: 255 },
    expectedVersion: { type: "integer", minimum: 1 },
    proxy: {
      type: "object",
      properties: {
        type: { type: "string", enum: ["http", "https", "socks5"] },
        host: { type: "string" },
        port: { type: "string" },
        user: { type: "string" },
        pass: { type: "string" },
      },
      required: ["type", "host", "port", "user", "pass"],
      additionalProperties: false,
    },
  },
  required: ["proxy"],
  oneOf: [
    { required: ["profileId"], not: { required: ["username"] } },
    { required: ["username"], not: { required: ["profileId"] } },
  ],
  additionalProperties: false,
};

function diagnose(message) {
  if (process.env.ALIASMODE_MCP_DIAGNOSTICS === "1") {
    process.stderr.write(`[aliasmode-mcp-host] ${message}\n`);
  }
}

function toolAnnotations(title, { readOnly = false, destructive = false, openWorld = false } = {}) {
  return {
    title,
    readOnlyHint: readOnly,
    destructiveHint: destructive,
    openWorldHint: openWorld,
  };
}

const ALIAS_TOOLS = [
  {
    name: "aliasmode_profiles_list",
    description: "List AliasMode profiles, their redacted proxy summary (never credentials) and current browser state. Cloud profiles include expectedVersion and permission for editing.",
    annotations: toolAnnotations("List AliasMode profiles"),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_profiles_replace_proxies",
    description: "Dry-run or apply bulk proxy replacements to closed AliasMode Cloud profiles. Apply always preflights first.",
    annotations: toolAnnotations("Replace AliasMode profile proxies", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: {
        dryRun: { type: "boolean", default: true },
        replacements: {
          type: "array",
          minItems: 1,
          items: PROXY_REPLACEMENT_ROW,
        },
        csv: { type: "string", minLength: 1 },
      },
      oneOf: [
        { required: ["replacements"], not: { required: ["csv"] } },
        { required: ["csv"], not: { required: ["replacements"] } },
      ],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_profile_create",
    description: "Create a persistent AliasMode profile, or an explicit temporary profile. Without engine, Windows creates an AliasMode Chromium profile, and macOS and Linux create an AliasMode Firefox profile.",
    annotations: toolAnnotations("Create an AliasMode profile"),
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        group: { type: "string" },
        platform: { type: "string" },
        engine: { type: "string", enum: ["chromium", "firefox"] },
        chromiumRuntime: {
          type: "string",
          enum: ["aliasmode", "cloakbrowser"],
          description: "Chromium profiles only. aliasmode (AliasMode Chromium 159) is the default where this computer can run it. CloakBrowser profiles on one computer can be linked to each other.",
        },
        screen: { type: "string" },
        proxy: {
          anyOf: [
            { type: "null" },
            {
              type: "object",
              properties: {
                type: { type: "string", enum: ["http", "https", "socks5"] },
                host: { type: "string" },
                port: { type: "string" },
                user: { type: "string" },
                pass: { type: "string" },
              },
              additionalProperties: false,
            },
          ],
        },
        proxyFrom: { ...PROFILE_ID, description: "Copy the proxy of this profile ID (credentials included) instead of passing proxy" },
        proxyMode: { type: "string", enum: ["direct", "local-clash", "node"], description: "Local mode routing: direct, local-clash, or node (Mihomo / proxy pool)." },
        proxyNodeId: { ...PROFILE_ID, description: "Bind a Local profile to a Proxy Pool node ID (credentials stay server-side)." },
        proxyUri: { type: "string", minLength: 1, description: "Write-only single Mihomo share URI (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://, anytls://) for Local profiles." },
        preProxyMode: { type: "string", enum: ["none", "local-clash", "node"], description: "Optional upstream pre-proxy chain mode for Local profiles." },
        preProxyNodeId: { ...PROFILE_ID, description: "Optional Proxy Pool node ID used as upstream transit pre-proxy." },
        temporary: { type: "boolean", default: false },
      },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_profile_update",
    description: "Edit a closed AliasMode profile by ID. Cloud profiles need expectedVersion from aliasmode_profiles_list. Only supplied fields change; empty strings clear fields. Sessions and cookies are preserved. Returns confirmation, not credentials.",
    annotations: toolAnnotations("Edit an AliasMode profile", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: {
        profileId: PROFILE_ID,
        proxyFrom: { ...PROFILE_ID, description: "Copy the proxy of this profile ID (credentials included) instead of set.proxy" },
        proxyMode: { type: "string", enum: ["direct", "local-clash", "node"], description: "Local mode routing: direct, local-clash, or node." },
        proxyNodeId: { ...PROFILE_ID, description: "Bind a Local profile to a Proxy Pool node ID (credentials stay server-side)." },
        proxyUri: { type: "string", minLength: 1, description: "Write-only single Mihomo share URI for Local profiles." },
        preProxyMode: { type: "string", enum: ["none", "local-clash", "node"], description: "Optional upstream pre-proxy chain mode for Local profiles." },
        preProxyNodeId: { ...PROFILE_ID, description: "Optional Proxy Pool node ID used as upstream transit pre-proxy." },
        expectedVersion: { type: "integer", minimum: 0 },
        set: {
          type: "object",
          properties: {
            name: { type: "string" },
            group: { type: "string" },
            platform: { type: "string" },
            username: { type: "string" },
            password: { type: "string" },
            email: { type: "string" },
            emailPassword: { type: "string" },
            twofa: { type: "string" },
            proxy: { type: "string", description: "host:port:user:pass, or an empty string to remove the proxy" },
            proxyType: { type: "string" },
            resolution: { type: "string", description: "WIDTH*HEIGHT" },
            blockMedia: { type: "boolean", description: "Block images to save proxy traffic (Firefox profiles also stop video autoplay). Takes effect at next open." },
            extensions: { type: "array", items: { type: "string" } },
            tags: { anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }] },
          },
          additionalProperties: false,
        },
      },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_profile_delete",
    description: "Move a closed AliasMode profile to Trash. Only the user can empty Trash.",
    annotations: toolAnnotations("Delete an AliasMode profile", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { profileId: PROFILE_ID },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_profile_new_identity",
    description: "Give an AliasMode profile a new identity, like Mullvad Browser's New Identity: delete its whole browser data on this computer (cookies, logins, history, bookmarks, saved passwords, site data and add-ons installed inside the browser) and give it a new fingerprint on the same system and browser. Name, folder, proxy, login details, tags and extensions assigned in AliasMode stay. An open profile is closed and opened again. An AliasMode Cloud profile is reset on every computer: other computers finish the reset when they next open it. There is no undo.",
    annotations: toolAnnotations("Start a new identity for an AliasMode profile", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { profileId: PROFILE_ID },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_browser_open",
    description: "Open an AliasMode browser and select it for Playwright actions.",
    annotations: toolAnnotations("Open an AliasMode browser", { destructive: true, openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        profileId: PROFILE_ID,
        headless: { type: "boolean", default: false },
        startupUrls: {
          type: "array",
          items: { type: "string", pattern: "^https?://" },
        },
        select: { type: "boolean", default: true },
      },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_browser_select",
    description: "Select an open AliasMode browser for subsequent Playwright actions.",
    annotations: toolAnnotations("Select an AliasMode browser", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { profileId: PROFILE_ID },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_browser_status",
    description: "Get the selected browser state, or the state of one profile.",
    annotations: toolAnnotations("Get AliasMode browser status", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { profileId: PROFILE_ID },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_browser_close",
    description: "Safely capture and close one AliasMode browser.",
    annotations: toolAnnotations("Close an AliasMode browser", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { profileId: PROFILE_ID },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_scripts_list",
    description: "List the user's Script Library scripts (id, name, language, description; never source code). Use an id with aliasmode_scripts_run.",
    annotations: toolAnnotations("List AliasMode library scripts", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_scripts_get",
    description: "Read one Script Library script: its metadata, revision and full source code. Use it before changing a script.",
    annotations: toolAnnotations("Read an AliasMode library script", { readOnly: true }),
    inputSchema: {
      type: "object",
      properties: { scriptId: { type: "string", minLength: 1 } },
      required: ["scriptId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_scripts_save",
    description: "Create a script in the user's own Script Library, or update one by passing its scriptId. On update, omitted fields keep their current value; source replaces the whole file. JavaScript scripts export a default async function receiving { browser, context, page, profile, inputs, credentials, log }; Python scripts define async def run(...) with the same names. Read an existing script first to match its shape.",
    annotations: toolAnnotations("Save an AliasMode library script"),
    inputSchema: {
      type: "object",
      properties: {
        scriptId: { type: "string", minLength: 1, description: "Omit to create a new script." },
        name: { type: "string" },
        description: { type: "string" },
        language: { type: "string", enum: ["javascript", "python"] },
        source: { type: "string" },
        expectedRevision: { type: "integer", minimum: 1, description: "Revision you read; the save fails if the script changed since." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_scripts_run",
    description: "Run a Script Library script on one or more profiles; AliasMode opens and closes each browser. Only one run can be active at a time, and a second request fails while one is running. Returns the run immediately: follow it with aliasmode_scripts_status and aliasmode_scripts_log.",
    annotations: toolAnnotations("Run an AliasMode library script"),
    inputSchema: {
      type: "object",
      properties: {
        scriptId: { type: "string", minLength: 1 },
        profileIds: { type: "array", minItems: 1, items: PROFILE_ID },
        inputs: { type: "object", description: "JSON inputs passed to the script." },
        headless: { type: "boolean", description: "Run the browsers hidden." },
        useCredentials: { type: "boolean", default: false, description: "Give the script the saved login details of each profile. They are shown as *** in the status and log." },
      },
      required: ["scriptId", "profileIds"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_scripts_status",
    description: "Get the current or last script run: its id, status (running, stopping, finished) and the state of each profile. The run is null when none exists.",
    annotations: toolAnnotations("Get AliasMode script run status", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_scripts_log",
    description: "Read the output log of a script run from a byte offset. Pass the nextOffset of the previous call to read only new output.",
    annotations: toolAnnotations("Read AliasMode script run log", { readOnly: true }),
    inputSchema: {
      type: "object",
      properties: {
        runId: { type: "string", minLength: 1 },
        offset: { type: "integer", minimum: 0, default: 0 },
      },
      required: ["runId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_scripts_stop",
    description: "Stop the running script and close its browsers. Returns the final run state.",
    annotations: toolAnnotations("Stop the AliasMode script run", { destructive: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_scripts_on_open",
    description: "Set the script that runs each time a profile is opened from the AliasMode app, or omit scriptId to clear it.",
    annotations: toolAnnotations("Set an AliasMode run-on-open script"),
    inputSchema: {
      type: "object",
      properties: {
        profileId: PROFILE_ID,
        scriptId: { type: "string", minLength: 1, description: "Omit to clear the profile's run-on-open script." },
      },
      required: ["profileId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_schedules_list",
    description: "List script schedules (jobs with their next and last run), the recent schedule run history, and the run-on-open script of each profile.",
    annotations: toolAnnotations("List AliasMode script schedules", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_schedules_save",
    description: "Create a schedule that runs a library script on profiles every few hours or daily at a set time, or update one by passing its scheduleId. On update, omitted fields keep their current value. Schedules run only while the AliasMode app is open.",
    annotations: toolAnnotations("Save an AliasMode script schedule"),
    inputSchema: {
      type: "object",
      properties: {
        scheduleId: { type: "string", minLength: 1, description: "Omit to create a new schedule." },
        name: { type: "string" },
        scriptId: { type: "string", minLength: 1 },
        profileIds: { type: "array", minItems: 1, items: PROFILE_ID },
        everyHours: { type: "number", exclusiveMinimum: 0, description: "Run every this many hours. Set this or dailyAt." },
        dailyAt: { type: "string", pattern: "^([01]\\d|2[0-3]):[0-5]\\d$", description: "Run daily at HH:MM in the computer's local time. Set this or everyHours." },
        inputs: { type: "object", description: "JSON inputs passed to the script." },
        headless: { type: "boolean", description: "Run the browsers hidden." },
        useCredentials: { type: "boolean", description: "Give the script the saved login details of each profile. Off for a new schedule." },
        enabled: { type: "boolean", description: "On for a new schedule." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_schedules_delete",
    description: "Delete a script schedule. The script itself stays in the library.",
    annotations: toolAnnotations("Delete an AliasMode script schedule", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: { scheduleId: { type: "string", minLength: 1 } },
      required: ["scheduleId"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_close",
    description: "Safely capture and close the selected AliasMode browser.",
    annotations: toolAnnotations("Close the selected AliasMode browser", { destructive: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_mihomo_status",
    description: "Inspect Local Mihomo (Clash Meta) kernel status, SHA-256 verification state, and host TUN bypass state without exposing host filesystem paths.",
    annotations: toolAnnotations("Get Mihomo kernel status", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_proxy_subscriptions_list",
    description: "List Local proxy subscriptions with node counts, userinfo, and scrubbed status (never subscription URLs or tokens).",
    annotations: toolAnnotations("List proxy subscriptions", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "aliasmode_proxy_subscriptions_add",
    description: "Add a Local proxy subscription from an HTTP(S) URL or import pasted URIs / Base64 / Clash Mihomo YAML directly into the node pool. Local filesystem paths are rejected.",
    annotations: toolAnnotations("Add proxy subscription or import nodes", { openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", minLength: 1, maxLength: 120 },
        url: { type: "string", pattern: "^https?://", description: "Remote HTTP(S) subscription URL (never echoed back)." },
        useLocalClash: { type: "boolean", default: false, description: "Fetch the subscription through the configured Local Clash proxy." },
        content: { type: "string", minLength: 1, description: "Raw share URIs, Base64 list, Clash/Mihomo YAML, or sing-box JSON to import as manual pool nodes." },
        tags: { type: "array", items: { type: "string", minLength: 1, maxLength: 64 }, maxItems: 16 },
      },
      oneOf: [
        { required: ["url"], not: { required: ["content"] } },
        { required: ["content"], not: { required: ["url"] } },
      ],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_proxy_subscriptions_refresh",
    description: "Refresh a Local proxy subscription by ID, preserving existing node IDs and check metadata for unchanged nodes.",
    annotations: toolAnnotations("Refresh proxy subscription", { destructive: true, openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        subscriptionId: PROFILE_ID,
        useLocalClash: { type: "boolean", default: false },
      },
      required: ["subscriptionId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_proxy_subscriptions_delete",
    description: "Delete a Local proxy subscription by ID and optionally remove its nodes from the pool.",
    annotations: toolAnnotations("Delete proxy subscription", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: {
        subscriptionId: PROFILE_ID,
        removeNodes: { type: "boolean", default: true },
      },
      required: ["subscriptionId"],
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_proxy_pool_list",
    description: "List Local proxy pool nodes with redacted names, protocol types, latency, and IP risk metadata (never credentials, share URIs, or unnamed server addresses).",
    annotations: toolAnnotations("List proxy pool nodes", { readOnly: true }),
    inputSchema: {
      type: "object",
      properties: {
        subscriptionId: { type: "string" },
        status: {
          type: "string",
          enum: ["working", "unstable", "failed", "unavailable", "unchecked"],
          description: "Optional health status filter (use 'unchecked' for nodes not yet checked).",
        },
        type: { type: "string", minLength: 1 },
        maxRiskScore: { type: "integer", minimum: 0, maximum: 100 },
        country: { type: "string", minLength: 1, maxLength: 16 },
        search: { type: "string", maxLength: 120 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_proxy_pool_check",
    description: "Check connectivity, RTT latency, and optional exit IP risk for Local proxy pool nodes through Mihomo, persisting updated status, latency, and risk metadata to the local database.",
    annotations: toolAnnotations("Check proxy pool nodes", { openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        nodeIds: { type: "array", items: PROFILE_ID, minItems: 1, maxItems: 100 },
        preProxyNodeId: PROFILE_ID,
        useLocalClashPreProxy: { type: "boolean", default: false },
        includeRisk: { type: "boolean", default: true },
      },
      additionalProperties: false,
    },
  },
  {
    name: "aliasmode_proxy_pool_assign",
    description: "Assign Local proxy pool nodes (optionally chained via a pre-proxy) to closed Local profiles in the target scope.",
    annotations: toolAnnotations("Assign proxy pool nodes to profiles", { destructive: true }),
    inputSchema: {
      type: "object",
      properties: {
        nodeIds: { type: "array", items: PROFILE_ID, minItems: 1, maxItems: 500 },
        scope: {
          type: "object",
          properties: {
            all: { type: "boolean" },
            groups: { type: "array", items: { type: "string" } },
            ids: { type: "array", items: PROFILE_ID },
          },
          additionalProperties: false,
        },
        preProxyNodeId: PROFILE_ID,
        useLocalClashPreProxy: { type: "boolean", default: false },
        profilesPerNode: { type: "integer", minimum: 1, maximum: 1000, default: 1 },
        skipFailed: { type: "boolean", default: true },
      },
      required: ["nodeIds"],
      additionalProperties: false,
    },
  },
];

const MAITIAN_TOOLS = [
  {
    name: "maitian_matrix_overview",
    description: "Read-only local query (<5ms, zero browser popup): get Maitian multi-account KPIs, follower totals, 7-day views, platform login health, audit/limit warnings, and actionable todo items.",
    annotations: toolAnnotations("Maitian matrix overview", { readOnly: true }),
    inputSchema: EMPTY_SCHEMA,
  },
  {
    name: "maitian_account_analytics",
    description: "Read-only local query (<5ms, zero browser popup): get one Maitian account's fans, daily traffic trend, same-age episode ranking, per-platform quality funnel (CTR/bounce/completion), and plain-Chinese insights.",
    annotations: toolAnnotations("Maitian account analytics", { readOnly: true }),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string", description: "Account ID or name (optional when only one account exists)" },
        days: { type: "integer", minimum: 7, maximum: 180, default: 30 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "maitian_episode_detail",
    description: "Read-only local query (<5ms, zero browser popup): inspect one episode's per-platform status, audit rejection/limit reasons, 1/3/7-day cohort reviews, 72h sample curve, and copy snapshot.",
    annotations: toolAnnotations("Maitian episode detail", { readOnly: true }),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string", description: "Account ID or name" },
        episodeId: { type: "string", minLength: 1 },
      },
      required: ["episodeId"],
      additionalProperties: false,
    },
  },
  {
    name: "maitian_scan_episodes",
    description: "Scan local Maitian project directories for new or updated episodes and register them into the plan. Audit-logged.",
    annotations: toolAnnotations("Scan Maitian episodes"),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string", description: "Optional account ID or name; omit to scan all enabled accounts" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "maitian_collect",
    description: "Trigger guarded Maitian data collection (metrics, followers, or daily) for an account. Enforces night guard, busy lock, and audit logging.",
    annotations: toolAnnotations("Collect Maitian metrics or followers", { openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string" },
        kind: { type: "string", enum: ["metrics", "followers", "daily"], default: "metrics" },
        episodeId: { type: "string" },
        platforms: { type: "array", items: { type: "string", enum: ["douyin", "xhs", "channels"] } },
        wait: { type: "boolean", default: false },
      },
      additionalProperties: false,
    },
  },
  {
    name: "maitian_sync_episode",
    description: "Reconcile real platform publish status, audit state, and published URLs for one episode. Enforces night guard, busy lock, and audit logging.",
    annotations: toolAnnotations("Sync Maitian episode status", { openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string" },
        episodeId: { type: "string", minLength: 1 },
        platforms: { type: "array", items: { type: "string", enum: ["douyin", "xhs", "channels"] } },
        wait: { type: "boolean", default: false },
      },
      required: ["episodeId"],
      additionalProperties: false,
    },
  },
  {
    name: "maitian_cleanup_browsers",
    description: "Safely close idle Maitian browsers (mode='idle') or clean stray tabs on one account (mode='tabs') without touching active tasks. Audit-logged.",
    annotations: toolAnnotations("Cleanup Maitian browsers or tabs"),
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["idle", "tabs"], default: "idle" },
        accountId: { type: "string", description: "Required when mode='tabs'" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "maitian_fill_draft",
    description: "Fill video, cover, title, and tags into platform creator pages WITHOUT clicking publish (forces fillOnly/manual draft pause on all target platforms for human confirmation). Blocked during night guard hours and audit-logged.",
    annotations: toolAnnotations("Fill Maitian draft without publishing", { destructive: true, openWorld: true }),
    inputSchema: {
      type: "object",
      properties: {
        accountId: { type: "string" },
        episodeId: { type: "string", minLength: 1 },
        platforms: { type: "array", items: { type: "string", enum: ["douyin", "xhs", "channels"] } },
        wait: { type: "boolean", default: false },
      },
      required: ["episodeId"],
      additionalProperties: false,
    },
  },
];

const MAITIAN_TOOL_TO_RPC = {
  maitian_matrix_overview: "maitian.matrix",
  maitian_account_analytics: "maitian.account",
  maitian_episode_detail: "maitian.episode",
  maitian_scan_episodes: "maitian.scan",
  maitian_collect: "maitian.collect",
  maitian_sync_episode: "maitian.sync",
  maitian_cleanup_browsers: "maitian.cleanup_browsers",
  maitian_fill_draft: "maitian.fill_draft",
};

function toolResult(value, options = {}) {
  const json = JSON.stringify(value);
  if (options.truncate === true && json.length > TOOL_RESULT_MAX_CHARS) {
    const truncatedPayload = {
      truncated: true,
      notice: `[Output truncated at ${TOOL_RESULT_MAX_CHARS} chars]`,
      originalChars: json.length,
      preview: json.slice(0, Math.max(0, TOOL_RESULT_MAX_CHARS - 256)),
    };
    return {
      content: [{ type: "text", text: JSON.stringify(truncatedPayload) }],
      structuredContent: truncatedPayload,
    };
  }
  return {
    content: [{ type: "text", text: json }],
    structuredContent: value,
  };
}

function safeError(error) {
  const message = error instanceof Error ? error.message : "AliasMode operation failed";
  return message
    .replace(/wss?:\/\/\S+/gi, "CDP endpoint")
    .replace(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, "[redacted-url]")
    .replace(/(?:\/(?:Users|home|var|tmp|private|opt|etc|Applications|Library|Volumes|mnt|media|run|root)\/[^\r\n"'<>]*)/g, "[path]")
    .replace(/(?:\/[A-Za-z0-9._-]+){2,}/g, "[path]")
    .replace(/[A-Za-z]:\\[^\r\n"'<>]*/g, "[path]")
    .slice(0, 500);
}

function errorResult(error) {
  return {
    isError: true,
    content: [{ type: "text", text: safeError(error) }],
  };
}

function profileInput(args) {
  const {
    temporary = false,
    proxyFrom,
    proxyMode,
    proxyNodeId,
    proxyUri,
    preProxyMode,
    preProxyNodeId,
    ...input
  } = args;
  return {
    input,
    temporary,
    ...(proxyFrom === undefined ? {} : { proxyFrom }),
    ...(proxyMode === undefined ? {} : { proxyMode }),
    ...(proxyNodeId === undefined ? {} : { proxyNodeId }),
    ...(proxyUri === undefined ? {} : { proxyUri }),
    ...(preProxyMode === undefined ? {} : { preProxyMode }),
    ...(preProxyNodeId === undefined ? {} : { preProxyNodeId }),
  };
}

export async function createAliasModeMcp(options = {}) {
  const profileMode = options.profile === "maitian" || process.env.ALIASMODE_MCP_PROFILE === "maitian"
    ? "maitian"
    : "full";
  const playwright = options.playwright ?? new PlaywrightToolProxy(VERSION);
  await playwright.initialize();
  // Clients give up on a slow initialize, so the host answers at once and finds the app in the
  // background. Tool calls wait for it, and a failed search reports its reason and starts again.
  let discovering;
  const discover = () => discovering ??= (options.discovered ? Promise.resolve(options.discovered) : discoverRuntime(options.runtime))
    .catch((error) => {
      discovering = undefined;
      throw error;
    });
  discover().catch((error) => console.error(`AliasMode MCP could not reach AliasMode: ${safeError(error)}`));
  const runtime = {
    call: async (method, params) => (await discover()).client.call(method, params),
    close: async () => { await discovering?.then((found) => found.client.close(), () => {}); },
  };
  const server = new Server(
    { name: "aliasmode", version: VERSION },
    { capabilities: { tools: {} } },
  );
  let selectedProfileId;
  let selectedEngine;
  let selectedFirefoxTools = [];
  const ownedProfileIds = new Set();
  let closing;

  const baseAliasTools = profileMode === "maitian"
    ? ALIAS_TOOLS.filter((tool) => MAITIAN_PROFILE_BROWSER_TOOL_NAMES.has(tool.name))
    : ALIAS_TOOLS;
  const selectedTools = () => selectedEngine === "firefox"
    ? selectedFirefoxTools
    : safePlaywrightTools(playwright.listTools());

  const selectBrowser = async (profileId, knownStatus) => {
    const status = knownStatus ?? await runtime.call("browser.status", { profileId, forAttach: true });
    if (!status.running) throw new Error("open this AliasMode profile before selecting it");
    const wasChromium = selectedEngine === "chromium";
    selectedProfileId = undefined;
    selectedEngine = undefined;
    selectedFirefoxTools = [];
    if (wasChromium) await playwright.detach();
    if (status.engine === "firefox") {
      const result = await runtime.call("firefox.tools.list", { profileId });
      selectedFirefoxTools = firefoxTools(result.tools ?? []);
      selectedProfileId = profileId;
      selectedEngine = "firefox";
      return safeBrowserResult({ ...status, selected: true });
    }
    if (!status.ws) throw new Error("open this AliasMode profile before selecting it");
    await playwright.attach(status.ws);
    selectedProfileId = profileId;
    selectedEngine = "chromium";
    return {
      profileId,
      selected: true,
      running: true,
      ...(status.protectedByMaitian || status.port === undefined ? {} : { port: status.port }),
      ...(status.protectedByMaitian ? { protectedByMaitian: true } : {}),
      headless: status.headless,
    };
  };

  const closeBrowser = async (profileId) => {
    const target = profileId || selectedProfileId;
    if (!target) throw new Error("select an open AliasMode browser first");
    const selected = target === selectedProfileId;
    const engine = selectedEngine;
    if (selected) await playwright.detach();
    try {
      const result = await runtime.call("browser.close", { profileId: target });
      ownedProfileIds.delete(target);
      if (selected) {
        selectedProfileId = undefined;
        selectedEngine = undefined;
        selectedFirefoxTools = [];
      }
      return safeBrowserResult(result);
    } catch (error) {
      if (selected) {
        const status = await runtime.call("browser.status", { profileId: target }).catch(() => undefined);
        if (status?.running) {
          if (engine === "firefox") await selectBrowser(target, status).catch(() => {});
          else if (status.ws) await playwright.attach(status.ws).catch(() => {});
        }
      }
      throw error;
    }
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      ...baseAliasTools,
      ...MAITIAN_TOOLS,
      ...(profileMode === "maitian" && !selectedProfileId ? [] : selectedTools()),
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const name = request.params.name;
    const args = request.params.arguments ?? {};
    try {
      if (Object.hasOwn(MAITIAN_TOOL_TO_RPC, name)) {
        return toolResult(await runtime.call(MAITIAN_TOOL_TO_RPC[name], args), { truncate: true });
      }
      if (profileMode === "maitian" && ALIAS_TOOLS.some((tool) => tool.name === name) && !MAITIAN_PROFILE_BROWSER_TOOL_NAMES.has(name)) {
        throw new Error(`tool ${name} is disabled in maitian MCP profile; use full profile for profile administration`);
      }
      if (name === "aliasmode_profiles_list") {
        return toolResult(await runtime.call("profiles.list"));
      }
      if (name === "aliasmode_profiles_replace_proxies") {
        return toolResult(await runtime.call("profiles.replaceProxies", args));
      }
      if (name === "aliasmode_profile_create") {
        return toolResult(await runtime.call("profiles.create", profileInput(args)));
      }
      if (name === "aliasmode_profile_update") {
        return toolResult(await runtime.call("profiles.update", args));
      }
      if (name === "aliasmode_profile_delete") {
        return toolResult(await runtime.call("profiles.delete", { profileId: args.profileId }));
      }
      if (name === "aliasmode_profile_new_identity") {
        const result = await runtime.call("profiles.newIdentity", { profileId: args.profileId });
        // The browser closed and may have opened again, so the selection moves to the new one.
        if (args.profileId === selectedProfileId) {
          if (selectedEngine === "chromium") await playwright.detach();
          selectedProfileId = undefined;
          selectedEngine = undefined;
          selectedFirefoxTools = [];
          if (result.reopened) await selectBrowser(args.profileId).catch(() => {});
        }
        if (!result.reopened) ownedProfileIds.delete(args.profileId);
        return toolResult(result);
      }
      if (name === "aliasmode_browser_open") {
        const opened = await runtime.call("browser.open", {
          profileId: args.profileId,
          ...(args.headless !== undefined ? { headless: args.headless } : {}),
          ...(args.startupUrls ? { startupUrls: args.startupUrls } : {}),
        });
        if (opened.ownedByConnection) ownedProfileIds.add(args.profileId);
        if (args.select !== false) {
          try {
            await selectBrowser(args.profileId, {
              running: true,
              protectedByMaitian: opened.protectedByMaitian === true,
              ...(opened.engine === "firefox"
                ? { engine: "firefox", capabilities: opened.capabilities, headless: opened.headless }
                : { ws: opened.ws, port: opened.port, headless: opened.headless }),
            });
          } catch (error) {
            if (opened.ownedByConnection) {
              const closed = await runtime.call("browser.close", { profileId: args.profileId })
                .then(() => true, () => false);
              if (closed) ownedProfileIds.delete(args.profileId);
            }
            throw error;
          }
        }
        return toolResult(safeBrowserResult({
          profileId: opened.profileId,
          ...(opened.engine === "firefox"
            ? { engine: "firefox", capabilities: opened.capabilities }
            : opened.protectedByMaitian || opened.port === undefined
              ? {}
              : { port: opened.port }),
          ...(opened.protectedByMaitian ? { protectedByMaitian: true } : {}),
          headless: opened.headless,
          alreadyOpen: opened.alreadyOpen,
          selected: args.select !== false,
        }));
      }
      if (name === "aliasmode_scripts_list") {
        return toolResult(await runtime.call("scripts.list"));
      }
      if (name === "aliasmode_scripts_get") {
        return toolResult(await runtime.call("scripts.get", args));
      }
      if (name === "aliasmode_scripts_save") {
        return toolResult(await runtime.call("scripts.save", args));
      }
      if (name === "aliasmode_scripts_run") {
        return toolResult(await runtime.call("scripts.run", args));
      }
      if (name === "aliasmode_scripts_status") {
        return toolResult(await runtime.call("scripts.status"));
      }
      if (name === "aliasmode_scripts_log") {
        return toolResult(await runtime.call("scripts.log", args));
      }
      if (name === "aliasmode_scripts_stop") {
        return toolResult(await runtime.call("scripts.stop"));
      }
      if (name === "aliasmode_scripts_on_open") {
        return toolResult(await runtime.call("scripts.onOpen", args));
      }
      if (name === "aliasmode_schedules_list") {
        return toolResult(await runtime.call("schedules.list"));
      }
      if (name === "aliasmode_schedules_save") {
        return toolResult(await runtime.call("schedules.save", args));
      }
      if (name === "aliasmode_schedules_delete") {
        return toolResult(await runtime.call("schedules.delete", args));
      }
      if (name === "aliasmode_browser_select") {
        return toolResult(await selectBrowser(args.profileId));
      }
      if (name === "aliasmode_browser_status") {
        const profileId = args.profileId || selectedProfileId;
        if (!profileId) throw new Error("select an open AliasMode browser first");
        const status = await runtime.call("browser.status", { profileId });
        const { ws: _ws, firefoxOwner: _firefoxOwner, ...safeStatus } = safeBrowserResult(status);
        return toolResult({ ...safeStatus, selected: profileId === selectedProfileId });
      }
      if (name === "aliasmode_browser_close" || name === "browser_close") {
        return toolResult(await closeBrowser(args.profileId));
      }
      if (name === "aliasmode_mihomo_status") {
        return toolResult(await runtime.call("proxy.mihomo.status"));
      }
      if (name === "aliasmode_proxy_subscriptions_list") {
        return toolResult(await runtime.call("proxy.subscriptions.list"));
      }
      if (name === "aliasmode_proxy_subscriptions_add") {
        return toolResult(await runtime.call("proxy.subscriptions.add", args));
      }
      if (name === "aliasmode_proxy_subscriptions_refresh") {
        return toolResult(await runtime.call("proxy.subscriptions.refresh", args));
      }
      if (name === "aliasmode_proxy_subscriptions_delete") {
        return toolResult(await runtime.call("proxy.subscriptions.delete", args));
      }
      if (name === "aliasmode_proxy_pool_list") {
        return toolResult(await runtime.call("proxy.pool.list", args));
      }
      if (name === "aliasmode_proxy_pool_check") {
        return toolResult(await runtime.call("proxy.pool.check", args));
      }
      if (name === "aliasmode_proxy_pool_assign") {
        return toolResult(await runtime.call("proxy.pool.assign", args));
      }
      if (!selectedProfileId) throw new Error("select an open AliasMode browser first");
      if (BLOCKED_EXTERNAL_BROWSER_TOOLS.has(name) || !selectedTools().some((tool) => tool.name === name)) {
        throw new Error(`unknown AliasMode tool: ${name}`);
      }
      if (selectedEngine === "firefox") {
        return truncateToolOutput(await runtime.call("firefox.tools.call", {
          profileId: selectedProfileId,
          name,
          arguments: args,
        }));
      }
      // Unconditionally verify runtime guard before EVERY Chromium page call,
      // so a profile bound to Maitian after attachment cannot bypass busy/night guards.
      try {
        const check = await runtime.call("browser.status", { profileId: selectedProfileId, forAttach: true });
        if (!check.running || !check.ws) {
          throw new Error("浏览器已关闭或进入保护状态，已断开页面操作");
        }
      } catch (guardError) {
        await playwright.detach().catch(() => {});
        selectedProfileId = undefined;
        selectedEngine = undefined;
        throw guardError;
      }
      return truncateToolOutput(await playwright.callTool(name, args));
    } catch (error) {
      return errorResult(error);
    }
  });

  const close = async () => {
    if (closing) return closing;
    closing = (async () => {
      diagnose("close started");
      await playwright.detach();
      diagnose("playwright detached");
      for (const profileId of [...ownedProfileIds]) {
        diagnose("owned browser close started");
        const closed = await runtime.call("browser.close", { profileId })
          .then(() => true, () => false);
        diagnose(`owned browser close finished closed=${closed}`);
        if (closed) ownedProfileIds.delete(profileId);
      }
      await runtime.close();
      diagnose("runtime closed");
    })();
    return closing;
  };
  server.onclose = () => { void close(); };
  return { server, close };
}

export function sanitizeEnvironment(env = process.env) {
  const allowed = new Set([
    "APPDATA", "HOME", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATH",
    "ALIASMODE_APP_VERSION", "ALIASMODE_DESKTOP_EXE", "ALIASMODE_MCP_DIAGNOSTICS",
    "ALIASMODE_MCP_PROFILE", "ALIASMODE_RUNTIME_DESCRIPTOR",
    "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE",
    // Linux: the app that the host may start needs the desktop session, and the data folder.
    "DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_DATA_HOME", "XDG_RUNTIME_DIR",
  ]);
  for (const key of Object.keys(env)) {
    if (!allowed.has(key.toUpperCase())) delete env[key];
  }
}

async function main() {
  sanitizeEnvironment();
  const profileArgIdx = process.argv.indexOf("--profile");
  const cliProfile = profileArgIdx >= 0 ? process.argv[profileArgIdx + 1] : undefined;
  const profile = cliProfile === "maitian" || process.env.ALIASMODE_MCP_PROFILE === "maitian" ? "maitian" : "full";
  const desktopExecutable = join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    // macOS: Contents/Resources -> Contents/MacOS; Linux: lib/<app> -> bin.
    ...(process.platform === "darwin" ? ["..", "MacOS", "aliasmode"]
      : process.platform === "linux" ? ["..", "..", "bin", "aliasmode"] : ["AliasMode.exe"]),
  );
  const host = await createAliasModeMcp({ runtime: { desktopExecutable }, profile });
  let shuttingDown = false;
  const shutdown = (event = "signal") => {
    if (shuttingDown) return;
    shuttingDown = true;
    diagnose(`shutdown requested event=${event}`);
    void host.close().finally(() => {
      diagnose("shutdown complete");
      process.exit(0);
    });
  };
  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.stdin.once("end", () => shutdown("stdin-end"));
  process.stdin.once("close", () => shutdown("stdin-close"));
  await host.server.connect(new StdioServerTransport());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`AliasMode MCP could not start: ${safeError(error)}`);
    console.error("Run AliasMode setup again or open the app once.");
    process.exit(1);
  });
}
