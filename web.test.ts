import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import { ProfileStore } from "./store.ts";
import { buildNewProfile } from "./create.ts";
import {
  serveAutomationApi,
  serveDashboard,
  serveDesktopAutomationApi,
} from "./web.ts";

const webSource = readFileSync(join(import.meta.dir, "web.ts"), "utf8");

test("profile identity cards do not fetch egress IP automatically", () => {
  expect(webSource).not.toContain("ip-api.com/json");
  expect(webSource).not.toContain("checking egress IP");
  expect(webSource).toContain("AliasMode Firefox");
  expect(webSource).toContain("Playwright, MCP, and Firefox add-ons");
});

test("identity cards load stored Chromium and Firefox metadata without egress lookup", async () => {
  const store = new ProfileStore(":memory:");
  const chromium = buildNewProfile({ chromiumRuntime: "cloakbrowser", name: "Chromium card" }, () => false);
  const firefox = buildNewProfile({ engine: "firefox", name: "Firefox card" }, (id) => id === chromium.id);
  const chromium155 = buildNewProfile({ chromiumRuntime: "aliasmode", name: "Chromium 155 card" }, (id) => id === chromium.id || id === firefox.id);
  store.upsertProfiles([chromium, firefox, chromium155]);
  const server = serveDashboard({ port: 0, launcher: {} as any, store, log: () => {} });

  try {
    for (const [profile, browser] of [
      [chromium, "CloakBrowser"],
      [firefox, "AliasMode Firefox"],
      [chromium155, "AliasMode Chromium"],
    ] as const) {
      const response = await fetch(`http://127.0.0.1:${server.port}/card?id=${profile.id}`);
      expect(response.status).toBe(200);
      const card = await response.text();
      expect(card).toContain(browser);
      expect(card).toContain(profile.timezone || "—");
      expect(card).not.toContain("ip-api.com");
    }
  } finally {
    await server.stop(true);
    store.close();
  }
});

test("dashboard serves in production mode so it never watches the app folder", async () => {
  const server = serveDashboard({ port: 0, launcher: {} as any, store: {} as any, log: () => {} });
  try {
    expect(server.development).toBe(false);
  } finally {
    await server.stop(true);
  }
});

test("local file update API accepts an empty update batch", async () => {
  const store = new ProfileStore(":memory:");
  const server = serveDashboard({
    port: 0, launcher: {} as any, store,
    log: () => {},
  });
  try {
    const response = await fetch(`http://127.0.0.1:${server.port}/ui/api/profiles/update-file`, {
      method: "POST", body: new FormData(),
    });
    expect(await response.json()).toMatchObject({ ok: true, updated: 0 });
  } finally {
    await server.stop(true);
    store.close();
  }
});

test("automation API serves compatibility routes without desktop UI", async () => {
  const store = new ProfileStore(":memory:");
  const server = serveAutomationApi({
    port: 0,
    launcher: {} as any,
    store,
    log: () => {},
  });

  try {
    const origin = `http://127.0.0.1:${server.port}`;
    const status = await fetch(`${origin}/api/v1/status`).then((response) => response.json());
    expect(status.code).toBe(0);

    const profiles = await fetch(`${origin}/api/v1/user/list?page=1&page_size=10`).then((response) => response.json());
    expect(profiles).toMatchObject({ code: 0, data: { list: [] } });

    for (const path of ["/", "/ui/api/health", "/card?id=p1", "/api/agent/v1/connect"]) {
      const response = await fetch(`${origin}${path}`);
      expect(response.headers.get("content-type")).not.toContain("text/html");
      expect(await response.text()).not.toContain("<!doctype html>");
    }
  } finally {
    await server.stop(true);
    store.close();
  }
});

test("dashboard and automation API share lifecycle admission", async () => {
  const store = new ProfileStore(":memory:");
  const admission = new LifecycleAdmissionController({ limit: 1 });
  let release = () => {};
  const blocker = admission.run(
    { kind: "start", profileIds: ["held"] },
    () => new Promise<void>((resolve) => { release = resolve; }),
  );
  const dashboard = serveDashboard({
    port: 0,
    launcher: {} as any,
    store,
    lifecycleAdmission: admission,
    log: () => {},
  });
  const automation = serveAutomationApi({
    port: 0,
    launcher: {} as any,
    store,
    lifecycleAdmission: admission,
    log: () => {},
  });

  try {
    const dashboardStatus = await fetch(`http://127.0.0.1:${dashboard.port}/status`).then((response) => response.json());
    const automationStatus = await fetch(`http://127.0.0.1:${automation.port}/status`).then((response) => response.json());
    expect(dashboardStatus.data.admission.inFlight).toBe(1);
    expect(automationStatus.data.admission.inFlight).toBe(1);
  } finally {
    release();
    await blocker;
    await Promise.all([dashboard.stop(true), automation.stop(true)]);
    store.close();
  }
});

test("desktop automation API owns 127.0.0.1:50400 and desktop startup survives conflicts", async () => {
  const store = new ProfileStore(":memory:");
  const logs: string[] = [];
  const options = {
    launcher: {} as any,
    store,
    log: (message: string) => logs.push(message),
  };
  const server = serveDesktopAutomationApi(options);
  const dashboard = serveDashboard({ ...options, port: 0, log: () => {} });
  try {
    expect(dashboard.port).not.toBe(50_400);
    if (server) {
      expect(server.port).toBe(50_400);
      const response = await fetch("http://127.0.0.1:50400/status");
      expect(await response.json()).toMatchObject({ code: 0 });
      expect(serveDesktopAutomationApi(options)).toBeUndefined();
    }

    expect(logs.some((message) =>
      message.includes("automation API could not bind to http://127.0.0.1:50400")
    )).toBeTrue();
    expect(logs.filter((message) => message.includes("automation API on")).length)
      .toBe(server ? 1 : 0);

    const health = await fetch(`http://127.0.0.1:${dashboard.port}/ui/api/health`);
    expect(health.status).toBe(200);
  } finally {
    await Promise.all([server?.stop(true), dashboard.stop(true)]);
    store.close();
  }
});
