// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The base plugin of the three the owner named (2026-12-19, Q4): it owns the
// service worker, the per-slice VAPID pair, the subscription store, the RFC 8291
// encryption and ONE API a consumer calls. bb-web-push and ntfy-web-push depend
// on this plugin and call push.send; neither carries its own crypto.
//
// WHAT THIS PLUGIN KNOWS: a device, an endpoint, and the text a consumer handed
// it. It has no idea what an alert is, no topic, no witness, no thread. That is
// the whole point of the split: the transport is shareable, the triggers are not.
import { MAX_URL_BYTES, PUSH_CHANGED, SW_PATH, TTL_SECONDS } from "./shared.ts";
import { boundUrl, composeText, truncateUtf8 } from "./text.ts";
import { createStore, endpointProblem } from "./store.ts";
import { subscriptionFrom } from "./store.ts";
import { SERVICE_WORKER_SOURCE } from "./sw-source.ts";
import {
  b64urlEncode,
  derivePublicKey,
  encodeMessage,
  mintVapidKeyPair,
  padPlaintext,
  sealRecord,
  vapidJwt,
  type PushSubscriptionLike,
} from "./webpush.ts";

/** The words a test push carries: they say what the device is, not what an
 * alert is, so a lock screen cannot be mistaken for a finding. */
export const TEST_MESSAGE = {
  title: "Your piercloud can reach this phone",
  body: "This is a test. A real alert will name what happened, and open the screen that shows the evidence.",
  url: "/",
  tag: "webpush-test",
};

// --- the rpc contract (Standard Schema v1, hand-rolled: no runtime deps) ----
// The same shape pc-notify and pc-secrets ship, so a reviewer reads one form.

function objectSchema(check: (value: unknown) => string | null) {
  return {
    "~standard": {
      version: 1 as const,
      vendor: "pc-tenant",
      validate(value: unknown) {
        const problem = check(value);
        if (problem !== null) return { issues: [{ message: problem }] };
        return { value };
      },
    },
  };
}

/** Every method here takes one object; the suite calls the handlers directly. */
const record = objectSchema((value) =>
  value === undefined || value === null || (typeof value === "object" && value !== null) ? null : "this call takes an object",
);

/** Everything it answers carries an ok. */
const answer = objectSchema((value) => {
  if (typeof value !== "object" || value === null) return "expected an object";
  if (typeof (value as { ok?: unknown }).ok !== "boolean") return "ok must be a boolean";
  return null;
});

export interface PushSendInput {
  title?: unknown;
  body?: unknown;
  url?: unknown;
  tag?: unknown;
  urgency?: unknown;
}

export interface PushSendResult {
  ok: boolean;
  sent: number;
  gone: number;
  failed: Array<{ endpoint: string; status: number; error: string }>;
  devices: number;
}

export interface WebPushService {
  ready: Promise<void>;
  send(input: PushSendInput): Promise<PushSendResult>;
  publicKey(): string;
}

/** The whole plugin, given a bb. `fetch` and `now` are injected by the suite so
 * a push service can be a function that answers 201, 410 or 503 on command. */
export function createWebPush(
  bb: any,
  options: { fetch?: typeof fetch; now?: () => Date } = {},
): WebPushService {
  const fetchImpl = options.fetch ?? (globalThis.fetch as typeof fetch);
  const clock = options.now ?? (() => new Date());
  const store = createStore(bb.storage.kv);
  const settings = bb.settings.define({
    vapidPrivateKey: {
      type: "string",
      label: "VAPID private key",
      description: "Minted on this piercloud the first time the plugin loads, and it never leaves it. Rotation is a new key and one re-subscribe.",
      secret: true,
    },
    vapidPublicKey: {
      type: "string",
      label: "VAPID public key",
      description: "The other half, the one a browser subscribes with. It is public by definition.",
      default: "",
    },
    vapidSubject: {
      type: "string",
      label: "Contact for the push services",
      description: "An RFC 8292 sub claim: a mailto: or https: URL a push service can use to reach whoever runs this piercloud. It is not a secret and it is not an alert.",
      default: "https://piercloud.net/",
    },
  });

  let publicKey = "";
  let privateKey = "";

  /** D-P4 A: the pair is minted HERE, kept HERE, and the platform never holds
   * one. A second load reuses the pair — rotating a VAPID key would silently
   * invalidate every subscription the tenant already made. */
  const ready = (async () => {
    const values = (await settings.get()) as { vapidPrivateKey?: string; vapidPublicKey?: string };
    let secret = typeof values.vapidPrivateKey === "string" ? values.vapidPrivateKey : "";
    if (secret === "") {
      const pair = mintVapidKeyPair();
      secret = pair.privateKey;
      await settings.experimental_set({ vapidPrivateKey: pair.privateKey, vapidPublicKey: pair.publicKey });
      publicKey = pair.publicKey;
    } else {
      publicKey = b64urlEncode(derivePublicKey(secret));
    }
    privateKey = secret;
  })();

  async function subject(): Promise<string> {
    const values = (await settings.get()) as { vapidSubject?: string };
    const claim = typeof values.vapidSubject === "string" ? values.vapidSubject.trim() : "";
    return claim === "" ? "https://piercloud.net/" : claim;
  }

  async function send(input: PushSendInput): Promise<PushSendResult> {
    await ready;
    const text = composeText({ title: input?.title, body: input?.body });
    const message = {
      title: text.title,
      body: text.body,
      url: boundUrl(input?.url, MAX_URL_BYTES),
      tag: typeof input?.tag === "string" ? truncateUtf8(input.tag, 64) : "",
    };
    const rows = await store.rows();
    const failed: PushSendResult["failed"] = [];
    let sent = 0;
    let gone = 0;
    if (rows.length === 0) return { ok: true, sent: 0, gone: 0, failed, devices: 0 };
    // Q3 B: ONE padded plaintext for every push, so the ciphertext length the
    // push service sees is a constant, whatever the alert says.
    const plaintext = padPlaintext(encodeMessage(message));
    const contact = await subject();
    const urgency = input?.urgency === "high" || input?.urgency === "low" ? input.urgency : "normal";
    for (const row of rows) {
      const problem = endpointProblem(row.endpoint);
      if (problem !== null) {
        // Q6 A again, at send time: a row that somehow got in is not a target,
        // it is a failure we report and a row we prune.
        failed.push({ endpoint: row.endpoint, status: 0, error: problem });
        await store.remove(row.endpoint);
        continue;
      }
      const subscription: PushSubscriptionLike = { endpoint: row.endpoint, keys: row.keys };
      const sealed = sealRecord(plaintext, subscription);
      const { authorization } = vapidJwt({
        endpoint: row.endpoint,
        privateKey,
        publicKey,
        subject: contact,
        now: Math.floor(clock().getTime() / 1000),
      });
      const result = await post(subscription, sealed.body, authorization, urgency);
      if (result.gone) {
        await store.remove(row.endpoint);
        gone += 1;
      }
      if (result.ok) sent += 1;
      else failed.push({ endpoint: row.endpoint, status: result.status, error: result.error ?? "the push service refused it" });
    }
    try {
      if (typeof bb?.realtime?.publish === "function") bb.realtime.publish(PUSH_CHANGED, { reason: "sent", sent });
    } catch {
      // A realtime publish that throws changes nothing about the push.
    }
    return { ok: true, sent, gone, failed, devices: rows.length };
  }

  async function post(subscription: PushSubscriptionLike, body: Buffer, authorization: string, urgency: string) {
    const headers: Record<string, string> = {
      authorization,
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: String(TTL_SECONDS),
      urgency,
    };
    try {
      const response = await fetchImpl(subscription.endpoint, { method: "POST", headers, body: Buffer.from(body) });
      const status = response.status;
      return { ok: status >= 200 && status < 300, status, gone: status === 404 || status === 410, error: status >= 200 && status < 300 ? undefined : "the push service answered " + status };
    } catch (error) {
      return { ok: false, status: 0, gone: false, error: error instanceof Error ? error.message : "the push service could not be reached" };
    }
  }

  // --- the wire ------------------------------------------------------------

  bb.http.route("GET", "/sw.js", () => new Response(SERVICE_WORKER_SOURCE, {
    headers: {
      "content-type": "application/javascript; charset=utf-8",
      // The one header that makes a worker served from a plugin sub-path legal
      // at root scope. bb re-wraps plugin route responses header for header.
      "service-worker-allowed": "/",
      "cache-control": "no-store",
    },
  }));

  const contract = {
    "push.status": { input: record, output: answer },
    "push.subscribe": { input: record, output: answer },
    "push.unsubscribe": { input: record, output: answer },
    "push.send": { input: record, output: answer },
    "push.test": { input: record, output: answer },
  };

  bb.rpc.register(contract, {
    "push.status": async () => {
      await ready;
      return {
        ok: true,
        publicKey,
        swPath: SW_PATH,
        subject: await subject(),
        devices: await store.count(),
        cap: store.cap,
      };
    },
    "push.subscribe": async (input: any) => {
      await ready;
      const subscription = subscriptionFrom(input?.subscription);
      if (subscription === null) {
        return { ok: false, code: "refused", message: "that is not a push subscription this piercloud will store" };
      }
      const existing = await store.rows();
      const already = existing.some((row) => row.endpoint === subscription.endpoint);
      if (!already && existing.length >= store.cap) {
        return { ok: false, code: "cap", message: "this piercloud already has " + store.cap + " devices; remove one first" };
      }
      const row = await store.add(subscription, clock().toISOString());
      try {
        if (typeof bb?.realtime?.publish === "function") bb.realtime.publish(PUSH_CHANGED, { reason: "subscribed", id: row.id });
      } catch {
        // as above
      }
      return { ok: true, id: row.id, devices: await store.count() };
    },
    "push.unsubscribe": async (input: any) => {
      await ready;
      const endpoint = typeof input?.endpoint === "string" ? input.endpoint : "";
      const id = typeof input?.id === "string" ? input.id : "";
      const removed = endpoint !== "" ? await store.remove(endpoint) : id !== "" ? await store.removeById(id) : 0;
      return { ok: true, removed, devices: await store.count() };
    },
    "push.send": async (input: any) => send(input ?? {}),
    "push.test": async () => send(TEST_MESSAGE),
  });

  return {
    ready,
    send,
    publicKey: () => publicKey,
  };
}

export default function plugin(bb: any): void {
  createWebPush(bb);
}
