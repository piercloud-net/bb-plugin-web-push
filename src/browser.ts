// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The pure half of the browser side: no react, no SDK, so the suite can hold the
// iOS rule (D-P3 A), the state line and the subscription flow without a browser.
// app.ts is the React shell around it.
export const PUSH_COPY = {
  sectionTitle: "Wake this device",
  sectionDescription: "A push is encrypted to this browser's keys before it leaves your piercloud, so Apple, Google or Mozilla deliver it without being able to read it.",
  loading: "Checking this device\u2026",
  unsupported: "This browser cannot receive a push, so alerts appear in bb only.",
  install: 'To get alerts on this iPhone or iPad, tap Share \u2192 "Add to Home Screen", then open your piercloud from the Home Screen and come back here.',
  blocked: "Your browser is blocking notifications for this piercloud. Allow them in the site settings, then try again.",
  off: "This device is not woken yet.",
  on: (devices: number) => (devices === 1 ? "This device is woken. 1 device." : "This device is woken. " + devices + " devices."),
  enable: "Wake this device",
  disable: "Turn off on this device",
  test: "Send a test push",
  testing: "Sending\u2026",
  tested: (n: number) => (n === 0 ? "Nothing was sent: this piercloud has no device yet." : n === 1 ? "One push sent. Watch this device." : n + " pushes sent. Watch this device."),
  failed: "That did not work: ",
  pruned: (n: number) => (n === 1 ? " One device had gone away and was removed." : " " + n + " devices had gone away and were removed."),
  states: {
    checking: "checking",
    unsupported: "unsupported",
    install: "install",
    blocked: "blocked",
    off: "off",
    on: "on",
  } as const,
};

export type PushPhase = "checking" | "unsupported" | "install" | "blocked" | "off" | "on";

export interface DeviceState {
  /** The page is inside a Home Screen app, not a Safari tab. */
  installed: boolean;
  /** The user agent is iOS or iPadOS. */
  ios: boolean;
  /** This browser can subscribe at all. */
  capable: boolean;
  /** The permission the browser is in. */
  permission: "default" | "granted" | "denied" | "unknown";
}

/** pc-control's order, copied rather than re-derived: the iPadOS 13+ case
 * reports itself as a Mac, and only the touch-point count gives it away. */
export function iosState(nav: any): { ios: boolean; installed: boolean } {
  const userAgent = typeof nav?.userAgent === "string" ? nav.userAgent : "";
  const ios = /(iPad|iPhone|iPod)/.test(userAgent) || (nav?.platform === "MacIntel" && (nav?.maxTouchPoints ?? 0) > 1);
  const standalone = nav?.standalone === true || (typeof globalThis.matchMedia === "function" && globalThis.matchMedia("(display-mode: standalone)").matches === true);
  return { ios, installed: standalone };
}

/** What the row says. One function, so a reviewer reads the whole honesty of the
 * card in one place. */
export function pushStateLine(phase: PushPhase, devices = 0): string {
  if (phase === "unsupported") return PUSH_COPY.unsupported;
  if (phase === "install") return PUSH_COPY.install;
  if (phase === "blocked") return PUSH_COPY.blocked;
  if (phase === "on") return PUSH_COPY.on(devices);
  if (phase === "off") return PUSH_COPY.off;
  return PUSH_COPY.loading;
}

/** The phase this device is in, from the device and the slice's own count. */
export function pushPhase(state: DeviceState, devices: number): PushPhase {
  if (!state.capable) return "unsupported";
  if (state.ios && !state.installed) return "install";
  if (state.permission === "denied") return "blocked";
  return devices > 0 ? "on" : "off";
}

function base64urlToBytes(text: string): ArrayBuffer {
  const normalised = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalised + "=".repeat((4 - (normalised.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer as ArrayBuffer;
}

/** Register the worker at root scope. Idempotent, and it never unregisters: a
 * disabled plugin leaves the browser's last good worker installed, so the
 * failure is silence, not a broken app. */
export async function ensureWorker(swPath: string, nav: any): Promise<ServiceWorkerRegistration | null> {
  const container = nav?.serviceWorker;
  if (container === undefined || container === null || typeof container.register !== "function") return null;
  const registration = await container.register(swPath, { scope: "/" });
  await container.ready;
  return registration;
}

/** Subscribe (or reuse the subscription the browser already has) and hand it to
 * the slice. The permission prompt must follow a real gesture, which is why this
 * is only ever called from a click. */
export async function enablePush(rpc: any, nav: any, swPath: string): Promise<{ ok: boolean; message: string }> {
  try {
    const status = await rpc.call("push.status");
    const registration = await ensureWorker(swPath, nav);
    if (registration === null) return { ok: false, message: PUSH_COPY.unsupported };
    const existing = await registration.pushManager.getSubscription();
    const subscription = existing ?? (await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: base64urlToBytes(status.publicKey),
    }));
    const answer = await rpc.call("push.subscribe", { subscription: subscription.toJSON(), platform: nav?.platform ?? "" });
    if (answer?.ok !== true) return { ok: false, message: String(answer?.message ?? "the slice refused the subscription") };
    return { ok: true, message: PUSH_COPY.on(answer.devices ?? 1) };
  } catch (error) {
    return { ok: false, message: PUSH_COPY.failed + (error instanceof Error ? error.message : "unknown error") };
  }
}

/** Turn this device off: the browser forgets the subscription, then the slice
 * does. Both, in that order, because a slice row without a browser is dead. */
export async function disablePush(rpc: any, nav: any): Promise<{ ok: boolean; message: string }> {
  try {
    const registration = nav?.serviceWorker ? await nav.serviceWorker.getRegistration("/") : null;
    const subscription = registration ? await registration.pushManager.getSubscription() : null;
    if (subscription !== null && subscription !== undefined) {
      const endpoint = subscription.endpoint;
      await subscription.unsubscribe();
      await rpc.call("push.unsubscribe", { endpoint });
    }
    const status = await rpc.call("push.status");
    return { ok: true, message: PUSH_COPY.on(status?.devices ?? 0) };
  } catch (error) {
    return { ok: false, message: PUSH_COPY.failed + (error instanceof Error ? error.message : "unknown error") };
  }
}

