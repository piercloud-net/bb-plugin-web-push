// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// Where a device lives, and what may be one. A subscription is a browser-chosen
// outbound POST target, every member of a shared slice can reach the settings
// row, and the push service never sees what we send — so the two things that
// keep that true live here: the endpoint allowlist (owner ruling 2026-12-19,
// Q6 A) and the key shapes RFC 8291 requires.
import { createHash } from "node:crypto";
import { KNOWN_PUSH_HOSTS, MAX_DEVICES } from "./shared.ts";
import { b64urlDecode, type PushSubscriptionLike } from "./webpush.ts";

const PREFIX = "subscription:";

/** null when this endpoint is a push service we are willing to POST to, a
 * sentence when it is not. The sentence is what a settings row shows, so it names
 * the rule rather than the offending string. */
export function endpointProblem(endpoint: unknown): string | null {
  if (typeof endpoint !== "string" || endpoint.trim() === "") return "an endpoint is a URL string";
  let url: URL;
  try {
    url = new URL(endpoint.trim());
  } catch {
    return "an endpoint is a URL string";
  }
  if (url.protocol !== "https:") return "an endpoint is https, never anything else";
  if (url.username !== "" || url.password !== "") return "an endpoint carries no credentials";
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") || host.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return "the endpoint host is not a push service";
  }
  if (url.port !== "" && url.port !== "443") return "the endpoint host is not a push service";
  const known = KNOWN_PUSH_HOSTS.some((suffix) => host === suffix || host.endsWith("." + suffix));
  if (!known) return "the endpoint host is not a known push service";
  return null;
}

/** null when the two keys are the shapes RFC 8291 needs. */
export function keysProblem(value: unknown): string | null {
  if (value === null || typeof value !== "object") return "a subscription is an object";
  const keys = (value as { keys?: unknown }).keys as { p256dh?: unknown; auth?: unknown } | undefined;
  if (keys === null || keys === undefined || typeof keys !== "object") return "a subscription carries its keys";
  const p256dh = typeof keys.p256dh === "string" ? safeDecode(keys.p256dh) : null;
  if (p256dh === null || p256dh.length !== 65 || p256dh[0] !== 0x04) return KEY_PROBLEMS.p256dh;
  const auth = typeof keys.auth === "string" ? safeDecode(keys.auth) : null;
  if (auth === null || auth.length !== 16) return KEY_PROBLEMS.auth;
  return null;
}

const KEY_PROBLEMS = {
  p256dh: "the p256dh key is not a P-256 public key",
  auth: "the auth secret is not 16 bytes",
} as const;

/** null when the value is a subscription this slice may store. */
export function subscriptionProblem(value: unknown): string | null {
  const keys = keysProblem(value);
  if (keys !== null) return keys;
  const endpoint = endpointProblem((value as { endpoint?: unknown }).endpoint);
  if (endpoint !== null) return endpoint;
  return null;
}

function safeDecode(text: string): Buffer | null {
  try {
    return b64urlDecode(text);
  } catch {
    return null;
  }
}

/** The normalised subscription, or null: nothing a browser sends rides through
 * as it arrived. */
export function subscriptionFrom(value: unknown): PushSubscriptionLike | null {
  if (subscriptionProblem(value) !== null) return null;
  const candidate = value as { endpoint: string; keys: { p256dh: string; auth: string } };
  return {
    endpoint: candidate.endpoint.trim(),
    keys: { p256dh: candidate.keys.p256dh, auth: candidate.keys.auth },
  };
}

/** The row key: a stable digest of the endpoint, so the store never carries the
 * full endpoint in a key a log line might print. */
export function deviceId(endpoint: string): string {
  return createHash("sha256").update(endpoint, "utf8").digest("hex").slice(0, 32);
}

export interface DeviceRow extends PushSubscriptionLike {
  id: string;
  addedAt: string;
}

export interface KvLike {
  get<T>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  list(prefix?: string): Promise<string[]>;
}

export function createStore(kv: KvLike) {
  async function rows(): Promise<DeviceRow[]> {
    const keys = await kv.list(PREFIX);
    const found: DeviceRow[] = [];
    for (const key of keys) {
      const row = await kv.get<DeviceRow>(key);
      if (row === null || typeof row !== "object") continue;
      // The key shape is what makes a row usable at all; the ENDPOINT is judged
      // at send time, so an off-allowlist row is reported loudly and pruned
      // rather than vanishing quietly out of the list.
      if (keysProblem(row) !== null) continue;
      found.push(row);
    }
    return found;
  }

  return {
    rows,
    async count(): Promise<number> {
      return (await rows()).length;
    },
    async add(subscription: PushSubscriptionLike, now: string): Promise<DeviceRow> {
      const id = deviceId(subscription.endpoint);
      const row: DeviceRow = { id, endpoint: subscription.endpoint, keys: subscription.keys, addedAt: now };
      await kv.set(PREFIX + id, row);
      return row;
    },
    async remove(endpoint: string): Promise<number> {
      const key = PREFIX + deviceId(endpoint);
      const existing = await kv.get<DeviceRow>(key);
      if (existing === undefined) return 0;
      await kv.delete(key);
      return 1;
    },
    async removeById(id: string): Promise<number> {
      const key = PREFIX + id;
      const existing = await kv.get<DeviceRow>(key);
      if (existing === undefined) return 0;
      await kv.delete(key);
      return 1;
    },
    cap: MAX_DEVICES,
  };
}
