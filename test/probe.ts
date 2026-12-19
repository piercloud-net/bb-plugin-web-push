// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The end-to-end check the 2026-11-22 research proved by hand and this repository
// keeps: a REAL browser registers the worker this plugin serves from its own route
// at ROOT scope, mints a real push subscription, this plugin encrypts a real
// message to those keys and POSTs it to the real push service, and the browser
// decrypts it and shows the notification. Nothing here is mocked except bb
// itself.
//
// It runs where a Chromium binary exists and says SKIP where there is none (a CI
// runner without one is not a red). PC_WEBPUSH_PROBE=required turns a missing
// browser into a failure, because a job that believes it proves the channel must
// not be green while it proves nothing.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createWebPush, TEST_MESSAGE } from "../src/server.ts";
import { fakeBb } from "./fakes.ts";

const CHROMIUM_CANDIDATES = [
  process.env.PC_CHROMIUM ?? "",
  "chromium",
  "chromium-browser",
  "google-chrome",
  "google-chrome-stable",
];

const SHELL = [
  "<!doctype html><meta charset=utf-8><title>bb</title>",
  "<script type=module>",
  "const rpc = async (method, input) => {",
  '  const response = await fetch("/api/v1/plugins/web-push/rpc/" + method, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(input ?? {}) });',
  "  const body = await response.json();",
  "  if (!body.ok) throw new Error(body.error && body.error.message ? body.error.message : method + \" failed\");",
  "  return body.result;",
  "};",
  "window.__status = () => rpc(\"push.status\", {});",
  "window.__subscribe = async () => {",
  "  const status = await rpc(\"push.status\", {});",
  "  const raw = status.publicKey.replace(/-/g, \"+\").replace(/_/g, \"/\");",
  "  const padded = raw + \"=\".repeat((4 - (raw.length % 4)) % 4);",
  "  const binary = atob(padded);",
  "  const key = new Uint8Array(binary.length);",
  "  for (let i = 0; i < binary.length; i += 1) key[i] = binary.charCodeAt(i);",
  "  const registration = await navigator.serviceWorker.register(status.swPath, { scope: \"/\" });",
  "  await navigator.serviceWorker.ready;",
  "  window.__registration = registration;",
  "  const subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });",
  "  const answer = await rpc(\"push.subscribe\", { subscription: subscription.toJSON() });",
  "  return { scope: registration.scope, subscription: subscription.toJSON(), subscribed: answer };",
  "};",
  "window.__notifications = async () => {",
  "  const registration = window.__registration ?? (await navigator.serviceWorker.getRegistration(\"/\"));",
  "  if (!registration) return [];",
  "  const list = await registration.getNotifications();",
  "  return list.map((n) => ({ title: n.title, body: n.body, data: n.data ?? null, tag: n.tag }));",
  "};",
  "window.__controlled = () => navigator.serviceWorker.controller !== null;",
  "window.__reset = async () => { const list = await window.__notifications(); return list.length; };",
  "window.__ready = true;",
  "</script>",
].join("\n");

function bodyOf(request: any): Promise<string> {
  return new Promise((resolve) => {
    let text = "";
    request.on("data", (chunk: Buffer) => {
      text += chunk.toString("utf8");
    });
    request.on("end", () => resolve(text === "" ? "{}" : text));
  });
}

class Cdp {
  socket: any;
  id = 0;
  pending = new Map<number, (value: any) => void>();
  constructor(socket: any) {
    this.socket = socket;
    socket.onmessage = (message: any) => {
      const parsed = JSON.parse(message.data);
      if (parsed.id !== undefined && this.pending.has(parsed.id)) {
        this.pending.get(parsed.id)?.(parsed);
        this.pending.delete(parsed.id);
      }
    };
  }
  send(method: string, params: any = {}, sessionId?: string): Promise<any> {
    const id = ++this.id;
    return new Promise((resolve) => {
      this.pending.set(id, resolve);
      this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
  async evaluate(sessionId: string, expression: string, awaitPromise = true): Promise<any> {
    const answer = await this.send("Runtime.evaluate", { expression, awaitPromise, returnByValue: true }, sessionId);
    if (answer.result?.exceptionDetails !== undefined) {
      throw new Error("evaluate failed: " + JSON.stringify(answer.result.exceptionDetails).slice(0, 400));
    }
    return answer.result?.result?.value;
  }
}

function findChromium(): string | null {
  for (const candidate of CHROMIUM_CANDIDATES) {
    if (candidate !== "" && existsSync(candidate)) return candidate;
  }
  const path = (process.env.PATH ?? "").split(":");
  for (const candidate of CHROMIUM_CANDIDATES) {
    if (candidate === "") continue;
    for (const directory of path) {
      const full = join(directory, candidate);
      if (existsSync(full)) return full;
    }
  }
  return null;
}

async function waitFor(check: () => Promise<any>, timeoutMs: number): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  let last: any = null;
  while (Date.now() < deadline) {
    last = await check();
    if (Array.isArray(last) ? last.length > 0 : last === true) return last;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return last;
}

async function main(): Promise<number> {
  const chromium = findChromium();
  if (chromium === null) {
    if (process.env.PC_WEBPUSH_PROBE === "required") {
      console.error("probe: no Chromium on this machine, and PC_WEBPUSH_PROBE=required");
      return 2;
    }
    console.log("probe: SKIP (no Chromium on this machine)");
    return 0;
  }

  const fake = fakeBb();
  const sizes: number[] = [];
  const service = createWebPush(fake.bb, {
    fetch: (async (url: any, init: any) => {
      sizes.push(Buffer.from(init.body).length);
      return globalThis.fetch(url, init);
    }) as typeof fetch,
  });
  await service.ready;

  const swRoute = fake.routes.get("GET /sw.js");
  if (swRoute === undefined) {
    console.error("probe: the plugin registered no GET /sw.js route");
    return 1;
  }
  const server = createServer(async (request, response) => {
    const url = request.url ?? "/";
    if (url === "/api/v1/plugins/web-push/http/sw.js") {
      const answer = await swRoute.handler({ req: { raw: request } });
      const headers: Record<string, string> = {};
      answer.headers.forEach((value: string, name: string) => {
        headers[name] = value;
      });
      response.writeHead(answer.status, headers);
      response.end(Buffer.from(await answer.arrayBuffer()));
      return;
    }
    if (url.startsWith("/api/v1/plugins/web-push/rpc/")) {
      const method = url.slice("/api/v1/plugins/web-push/rpc/".length);
      const handler = fake.rpc.get(method);
      if (handler === undefined) {
        response.writeHead(404).end();
        return;
      }
      const input = JSON.parse(await bodyOf(request));
      const result = await handler(input);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ ok: true, result }));
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(SHELL);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = "http://127.0.0.1:" + (server.address() as any).port;

  const profile = mkdtempSync(join(tmpdir(), "web-push-probe-"));
  const child = spawn(chromium, [
    "--headless=new",
    "--remote-debugging-port=0",
    "--user-data-dir=" + profile,
    "--no-sandbox",
    "--disable-gpu",
    "--no-first-run",
    "about:blank",
  ], { stdio: ["ignore", "pipe", "pipe"] });

  const portFile = join(profile, "DevToolsActivePort");
  let tries = 0;
  while (!existsSync(portFile) && tries < 150) {
    tries += 1;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (!existsSync(portFile)) {
    console.error("probe: Chromium never wrote DevToolsActivePort");
    child.kill("SIGKILL");
    server.close();
    return 1;
  }
  const port = readFileSync(portFile, "utf8").split("\n")[0];
  const version = await (await fetch("http://127.0.0.1:" + port + "/json/version")).json() as any;
  const socket = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve as any;
    socket.onerror = reject as any;
  });
  const cdp = new Cdp(socket);
  await cdp.send("Browser.grantPermissions", { origin, permissions: ["notifications"] });
  const target = await cdp.send("Target.createTarget", { url: origin + "/" });
  const attached = await cdp.send("Target.attachToTarget", { targetId: target.result.targetId, flatten: true });
  const session = attached.result.sessionId;
  const connected = await waitFor(() => cdp.evaluate(session, "Boolean(window.__ready)"), 15000);
  if (connected !== true) {
    console.error("probe: the probe page never loaded");
    child.kill("SIGKILL");
    server.close();
    return 1;
  }

  const status = await cdp.evaluate(session, "window.__status()");
  const subscribed = await cdp.evaluate(session, "window.__subscribe()");
  const result: any = {
    origin,
    status: { devices: status.devices, swPath: status.swPath, publicKeyBytes: status.publicKey.length },
    scope: subscribed.scope,
    endpoint: subscribed.subscription.endpoint,
    subscribed: subscribed.subscribed,
  };
  let failures = 0;
  const check = (name: string, ok: boolean, detail?: unknown) => {
    result[name] = ok ? "ok" : { failed: true, detail };
    if (!ok) failures += 1;
  };
  check("the worker registered at root scope", subscribed.scope === origin + "/", subscribed.scope);
  check("the subscription is real", typeof subscribed.subscription.endpoint === "string" && subscribed.subscription.endpoint.startsWith("https://"), subscribed.subscription.endpoint);
  check("the slice stored the device", subscribed.subscribed?.ok === true && subscribed.subscribed?.devices === 1, subscribed.subscribed);

  // A reload after activation is what makes the page controlled: the worker's
  // scope is the point, not its luck at install time.
  await cdp.send("Page.reload", {}, session);
  await waitFor(() => cdp.evaluate(session, "Boolean(window.__ready)"), 15000);
  const controlled = await waitFor(() => cdp.evaluate(session, "window.__controlled()"), 15000);
  check("the worker controls the app page", controlled === true, controlled);

  const sent = await service.send({
    title: "piercloud: a certificate you did not ask for",
    body: "Open your piercloud home, Certificates for your names, to see the evidence.",
    url: "/plugins/pc-notify/alerts",
    tag: "probe-1",
  });
  check("the push service accepted the push", sent.sent === 1 && sent.failed.length === 0, sent);

  const shown = await waitFor(() => cdp.evaluate(session, "window.__notifications()"), 30000);
  const notification = Array.isArray(shown) && shown.length > 0 ? shown[0] : null;
  check("the browser decrypted it and showed the notification", notification !== null, shown);
  if (notification !== null) {
    check("the title is the slice's own words", notification.title === "piercloud: a certificate you did not ask for", notification.title);
    check("the body is the slice's own words", notification.body === "Open your piercloud home, Certificates for your names, to see the evidence.", notification.body);
    check("the deep link rode with it", notification.data?.url === "/plugins/pc-notify/alerts", notification.data);
  }

  const second = await service.send({
    title: "piercloud: the repair door opened",
    body: "Someone asked your piercloud to open the repair door.",
    url: "/plugins/pc-notify/alerts",
    tag: "probe-2",
  });
  check("a second, different alert was accepted", second.sent >= 1, second);
  check("both pushes were ONE size (Q3 B)", sizes.length >= 2 && new Set(sizes).size === 1, sizes);

  console.log(JSON.stringify(result, null, 2));
  child.kill("SIGKILL");
  server.close();
  return failures === 0 ? 0 : 1;
}

main().then((code) => process.exit(code)).catch((error) => {
  console.error("probe: " + (error instanceof Error ? error.stack ?? error.message : String(error)));
  process.exit(1);
});
