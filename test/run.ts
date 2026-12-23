// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The suite is red-first and it pins DECISIONS, not shapes: the owner's 256-byte
// text ceiling and one fixed payload size (Q3 B), a deep link that can only be a
// route inside bb (Q5), an endpoint allowlist (Q6 A), a per-slice VAPID pair whose
// private half never comes back out (D-P4 A), and a push service that learns a
// constant ciphertext length and nothing else.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { createVerify } from "node:crypto";

import {
  MAX_TEXT_BYTES,
  MAX_URL_BYTES,
  RECORD_BYTES,
  SW_PATH,
} from "../src/shared.ts";
import { boundText, boundUrl, composeText, truncateUtf8 } from "../src/text.ts";
import {
  b64urlDecode,
  b64urlEncode,
  deriveCek,
  derivePublicKey,
  encodeMessage,
  mintVapidKeyPair,
  padPlaintext,
  sealRecord,
  vapidJwt,
} from "../src/webpush.ts";
import { endpointProblem, subscriptionFrom, subscriptionProblem, testingChannelProblem } from "../src/store.ts";
import { SERVICE_WORKER_SOURCE } from "../src/sw-source.ts";
import { createWebPush } from "../src/server.ts";
import { fakeBb } from "./fakes.ts";
import { pushPhase, pushStateLine, iosState } from "../src/browser.ts";
import { createContext, runInContext } from "node:vm";

// --- RFC 8291 Appendix A, verbatim ----------------------------------------

const RFC = {
  uaPublic: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
  asPublic: "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  asPrivate: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
  salt: "DGv6ra1nlYgDCS1FRnbzlw",
  auth: "BTBZMqHH6r4Tts7J_aSIgg",
  plaintext: "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24",
  ecdhSecret: "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs",
  prkKey: "Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k",
  ikm: "S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg",
  prk: "09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc",
  cek: "oIhVW04MRdy2XN9CiKLxTg",
  nonce: "4h_95klXJ5E_qnoN",
  header:
    "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  paddedPlaintext: "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24C",
  ciphertext: "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ",
};

const rfcSubscription = { endpoint: "https://push.example/rfc", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } };

test("RFC 8291: every published intermediate value, from our own derivation", () => {
  const derived = deriveCek(rfcSubscription, b64urlDecode(RFC.salt), b64urlDecode(RFC.asPrivate), b64urlDecode(RFC.asPublic));
  assert.equal(b64urlEncode(derived.ecdhSecret), RFC.ecdhSecret, "ecdh_secret");
  assert.equal(b64urlEncode(derived.prkKey), RFC.prkKey, "PRK_key");
  assert.equal(b64urlEncode(derived.ikm), RFC.ikm, "IKM");
  assert.equal(b64urlEncode(derived.prk), RFC.prk, "PRK");
  assert.equal(b64urlEncode(derived.cek), RFC.cek, "CEK");
  assert.equal(b64urlEncode(derived.nonce), RFC.nonce, "NONCE");
});

test("RFC 8291: the 86-byte header and the whole body, byte for byte", () => {
  const plaintext = Buffer.concat([b64urlDecode(RFC.plaintext), Buffer.from([0x02])]);
  const sealed = sealRecord(plaintext, rfcSubscription, {
    salt: b64urlDecode(RFC.salt),
    asPrivate: b64urlDecode(RFC.asPrivate),
    recordSize: 4096,
  });
  // two base64url strings concatenated are not base64url: decode them apart
  const expected = Buffer.concat([b64urlDecode(RFC.header), b64urlDecode(RFC.ciphertext)]);
  assert.equal(b64urlEncode(sealed.body.subarray(0, 86)), RFC.header, "the header");
  assert.equal(b64urlEncode(sealed.body.subarray(86)), RFC.ciphertext, "the ciphertext");
  assert.deepEqual(sealed.body, expected);
  assert.equal(b64urlEncode(plaintext), RFC.paddedPlaintext, "the RFC's own padded plaintext");
});

test("a minted VAPID pair derives its own public half, and nothing else can", () => {
  const pair = mintVapidKeyPair();
  assert.equal(b64urlDecode(pair.privateKey).length, 32);
  assert.equal(b64urlEncode(derivePublicKey(pair.privateKey)), pair.publicKey);
  const other = mintVapidKeyPair();
  assert.notEqual(other.privateKey, pair.privateKey);
  assert.notEqual(b64urlEncode(derivePublicKey(other.privateKey)), pair.publicKey);
});

test("the VAPID JWT verifies against the public half and names the push service", () => {
  const pair = mintVapidKeyPair();
  const now = 1_790_000_000;
  const { jwt, authorization, aud, exp } = vapidJwt({
    endpoint: "https://jmt17.google.com/fcm/send/abc",
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    subject: "mailto:ops@pcad.it",
    now,
  });
  assert.equal(aud, "https://jmt17.google.com");
  assert.ok(exp <= now + 24 * 3600 && exp > now);
  const [header, claims, signature] = jwt.split(".");
  assert.deepEqual(JSON.parse(b64urlDecode(header).toString("utf8")), { typ: "JWT", alg: "ES256" });
  assert.deepEqual(JSON.parse(b64urlDecode(claims).toString("utf8")), { aud, exp, sub: "mailto:ops@pcad.it" });
  assert.equal(b64urlDecode(signature).length, 64, "ES256 is raw r||s, never DER");
  const publicJwk = (() => {
    const point = b64urlDecode(pair.publicKey);
    return { kty: "EC", crv: "P-256", x: b64urlEncode(point.subarray(1, 33)), y: b64urlEncode(point.subarray(33, 65)) };
  })();
  const verifier = createVerify("sha256");
  verifier.update(header + "." + claims);
  assert.equal(verifier.verify({ key: publicJwk, format: "jwk", dsaEncoding: "ieee-p1363" }, b64urlDecode(signature)), true);
  assert.equal(authorization, "vapid t=" + jwt + ", k=" + pair.publicKey);
});

test("Q3: the text is bounded to 256 bytes, on a code point and on a word", () => {
  const long = "a certificate was issued for a name you did not request ".repeat(20);
  const bounded = boundText(long);
  assert.ok(Buffer.byteLength(bounded, "utf8") <= MAX_TEXT_BYTES, "never over the ceiling");
  assert.ok(bounded.endsWith("\u2026"), "a cut is marked");
  assert.ok(!bounded.includes("  "), "no trailing partial word");

  const emoji = "\u{1F600}".repeat(200);
  const cut = truncateUtf8(emoji, 7);
  assert.equal(Buffer.byteLength(cut, "utf8"), 4, "a 4-byte code point is never split: 7 bytes holds one");
  assert.equal(cut, "\u{1F600}");

  const short = "a certificate nobody asked for";
  assert.equal(boundText(short), short, "short text is left exactly as it is");
});

test("Q3: title plus body is 256 bytes together, not each", () => {
  const composed = composeText({ title: "t".repeat(200), body: "b".repeat(400) });
  assert.ok(Buffer.byteLength(composed.title, "utf8") + Buffer.byteLength(composed.body, "utf8") <= MAX_TEXT_BYTES);
  const normal = composeText({ title: "piercloud: a certificate you did not ask for", body: "Open your piercloud home, Certificates for your names, to see the evidence." });
  assert.equal(normal.title, "piercloud: a certificate you did not ask for");
  assert.ok(normal.body.startsWith("Open your piercloud home"));
});

test("Q5: a deep link is a route inside bb, and nothing else", () => {
  assert.equal(boundUrl("/plugins/pc-notify/alerts", MAX_URL_BYTES), "/plugins/pc-notify/alerts");
  assert.equal(boundUrl("https://evil.example/", MAX_URL_BYTES), "", "an absolute URL is not a route");
  assert.equal(boundUrl("//evil.example/", MAX_URL_BYTES), "", "a protocol-relative URL is not a route");
  assert.equal(boundUrl("javascript:alert(1)", MAX_URL_BYTES), "", "a scheme is not a route");
  assert.equal(boundUrl("", MAX_URL_BYTES), "");
  assert.equal(boundUrl(42, MAX_URL_BYTES), "");
  assert.equal(boundUrl("/plugins/notes/" + "x".repeat(400), 32), "/plugins/notes/" + "x".repeat(17), "bounded to 32 bytes");
});

test("Q3 B: every push pads to ONE plaintext size and ONE ciphertext size", () => {
  const pair = mintVapidKeyPair();
  const subscription = rfcSubscription;
  const small = padPlaintext(encodeMessage({ title: "t", body: "b", url: "", tag: "t1" }));
  const large = padPlaintext(encodeMessage({ title: "t", body: "b".repeat(200), url: "/plugins/x", tag: "t2" }));
  assert.equal(small.length, RECORD_BYTES);
  assert.equal(large.length, RECORD_BYTES);
  assert.equal(large[RECORD_BYTES - 1], 0x02, "the RFC 8188 last-record delimiter");
  assert.equal(large.subarray(0, 0).length, 0);
  const a = sealRecord(small, subscription, { salt: Buffer.alloc(16, 1) });
  const b = sealRecord(large, subscription, { salt: Buffer.alloc(16, 1) });
  assert.equal(a.body.length, b.body.length, "the push service sees one size for every alert");
  assert.equal(a.body.length, 86 + RECORD_BYTES + 16);
  assert.throws(() => padPlaintext(Buffer.alloc(RECORD_BYTES)), /does not fit/);
});

test("the advertised rs exceeds the full encrypted record (RFC 8291 section 4)", () => {
  const { body } = sealRecord(padPlaintext(Buffer.from("hello")), rfcSubscription);
  const rs = body.readUInt32BE(16);
  const headerBytes = 21 + body.readUInt8(20);
  assert.ok(rs > body.length - headerBytes, "the final record includes the authentication tag");
});

test("a testing push channel is named, so a probe run there is a skip and not a red", () => {
  // Measured on the CI runner 2026-12-21: the preprod sender, 410 on a 20-second-old
  // subscription, then 200 with no notification — and the day before, delivered.
  const sentence = testingChannelProblem("https://fcm.googleapis.com/preprod/wp/fIwCEIDEstg:APA91bGm21");
  assert.match(String(sentence), /preprod/);
  assert.match(String(sentence), /fcm\.googleapis\.com/);
  // A real production endpoint is not a testing channel, and neither is a host we do not know.
  assert.equal(testingChannelProblem("https://fcm.googleapis.com/wp/abc"), null);
  assert.equal(testingChannelProblem("https://jmt17.google.com/fcm/send/abc"), null);
  assert.equal(testingChannelProblem("https://web.push.apple.com/QGx"), null);
  assert.equal(testingChannelProblem("https://evil.example/preprod/wp/x"), null);
  assert.equal(testingChannelProblem(undefined), null);
});

test("Q6 A: an endpoint is https on a known push service, or it is refused", () => {
  assert.equal(endpointProblem("https://jmt17.google.com/fcm/send/abc"), null);
  assert.equal(endpointProblem("https://fcm.googleapis.com/wp/abc"), null);
  assert.equal(endpointProblem("https://web.push.apple.com/QGx"), null);
  assert.equal(endpointProblem("https://updates.push.services.mozilla.com/wpush/v2/abc"), null);
  assert.equal(endpointProblem("https://wns2-par02p.notify.windows.com/w/?token=abc"), null);
  assert.match(String(endpointProblem("http://jmt17.google.com/fcm/send/abc")), /https/);
  assert.match(String(endpointProblem("https://127.0.0.1/push")), /host/);
  assert.match(String(endpointProblem("https://[::1]/push")), /host/);
  assert.match(String(endpointProblem("https://evil.example/push")), /host/);
  assert.match(String(endpointProblem("https://user:pw@web.push.apple.com/x")), /credential/);
  assert.match(String(endpointProblem("not a url")), /endpoint/);
  assert.match(String(endpointProblem("")), /endpoint/);
  assert.match(String(endpointProblem(undefined)), /endpoint/);
});

test("a subscription is two key shapes and an endpoint, and nothing else survives", () => {
  const good = subscriptionFrom({ endpoint: "https://web.push.apple.com/QGx", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } });
  assert.ok(good !== null);
  assert.equal(good?.keys.p256dh, RFC.uaPublic);
  assert.equal(subscriptionProblem({ endpoint: "https://web.push.apple.com/QGx", keys: { p256dh: "AAAA", auth: RFC.auth } }), "the p256dh key is not a P-256 public key");
  assert.equal(subscriptionProblem({ endpoint: "https://web.push.apple.com/QGx", keys: { p256dh: RFC.uaPublic, auth: "AAAA" } }), "the auth secret is not 16 bytes");
  assert.equal(subscriptionFrom({ endpoint: "https://evil.example/x", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } }), null);
  assert.equal(subscriptionFrom(null), null);
});

test("the worker is served from the plugin route, at root scope, with the one header", () => {
  assert.match(SERVICE_WORKER_SOURCE, /addEventListener\("push"/);
  assert.match(SERVICE_WORKER_SOURCE, /addEventListener\("notificationclick"/);
  assert.match(SERVICE_WORKER_SOURCE, /showNotification/);
  assert.match(SERVICE_WORKER_SOURCE, /skipWaiting/);
  assert.equal(SW_PATH, "/api/v1/plugins/web-push/http/sw.js");
});


// --- the worker, run the way a browser runs it -----------------------------

function bootWorker(source: string) {
  const shown: Array<{ title: string; options: any }> = [];
  const listeners: Record<string, (event: any) => void> = {};
  const self = {
    addEventListener: (type: string, listener: (event: any) => void) => {
      listeners[type] = listener;
    },
    registration: {
      showNotification: async (title: string, options: any) => {
        shown.push({ title, options });
      },
    },
    clients: {
      matchAll: async () => [],
      openWindow: async () => undefined,
      claim: async () => undefined,
    },
    location: { origin: "https://home.example" },
    skipWaiting: () => undefined,
  };
  const context = createContext({ self, JSON, String, console });
  runInContext(source, context);
  return { listeners, shown };
}

function pushEvent(text: string | null) {
  const pending: Array<Promise<unknown>> = [];
  return {
    event: {
      data: text === null ? null : { text: () => text },
      waitUntil: (promise: Promise<unknown>) => pending.push(promise),
    },
    settle: () => Promise.all(pending),
  };
}

test("the worker strips the RFC 8188 zero padding a browser hands through", async () => {
  const worker = bootWorker(SERVICE_WORKER_SOURCE);
  const message = { v: 1, title: "piercloud: a certificate you did not ask for", body: "Open your piercloud home.", url: "/plugins/pc-notify/alerts", tag: "alert-7" };
  // Measured on Chromium: a 3072-byte record arrives as the JSON plus its zeros.
  const { event, settle } = pushEvent(JSON.stringify(message) + "\u0000".repeat(200));
  worker.listeners.push(event);
  await settle();
  assert.equal(worker.shown.length, 1);
  assert.equal(worker.shown[0].title, message.title);
  assert.equal(worker.shown[0].options.body, message.body);
  assert.equal(worker.shown[0].options.data.url, message.url);
  assert.equal(worker.shown[0].options.tag, "alert-7");
});

test("the worker degrades to the generic line, and never to nothing", async () => {
  const worker = bootWorker(SERVICE_WORKER_SOURCE);
  for (const text of [null, "", "not json", JSON.stringify({ v: 1 })]) {
    const { event, settle } = pushEvent(text);
    worker.listeners.push(event);
    await settle();
  }
  assert.equal(worker.shown.length, 4, "a push always shows something");
  for (const shown of worker.shown) {
    assert.equal(shown.title, "Your piercloud has an alert");
    assert.equal(shown.options.data.url, "/", "an unparseable push cannot deep-link anywhere else");
  }
});

test("the worker refuses a deep link that is not a route inside bb", async () => {
  const worker = bootWorker(SERVICE_WORKER_SOURCE);
  for (const url of ["https://evil.example/", "//evil.example/", "javascript:alert(1)"]) {
    const { event, settle } = pushEvent(JSON.stringify({ v: 1, title: "t", body: "b", url, tag: "" }));
    worker.listeners.push(event);
    await settle();
  }
  assert.deepEqual(worker.shown.map((shown) => shown.options.data.url), ["/", "/", "/"]);
});

// --- D-P3 A: the iOS rule, copied from pc-control and not re-derived --------

test("an iPhone in a Safari tab is told to install, not told it is unsupported", () => {
  const iphone = { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15", platform: "iPhone", maxTouchPoints: 5 };
  const state = iosState(iphone);
  assert.deepEqual(state, { ios: true, installed: false });
  assert.equal(pushPhase({ ...state, capable: true, permission: "default" }, 0), "install");
  assert.match(pushStateLine("install"), /Add to Home Screen/);
});

test("an iPadOS 13+ reports itself as a Mac and is still iOS", () => {
  const ipad = { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15", platform: "MacIntel", maxTouchPoints: 5 };
  assert.deepEqual(iosState(ipad), { ios: true, installed: false });
  const mac = { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", platform: "MacIntel", maxTouchPoints: 0 };
  assert.equal(iosState(mac).ios, false, "a real Mac has no touch points");
});

test("the installed iOS web app is not asked to install again", () => {
  const iphone = { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)", platform: "iPhone", maxTouchPoints: 5, standalone: true };
  const state = iosState(iphone);
  assert.equal(state.installed, true);
  assert.equal(pushPhase({ ...state, capable: true, permission: "default" }, 0), "off");
});

test("Android in a tab needs no install, and an unsupported browser says so", () => {
  const android = { userAgent: "Mozilla/5.0 (Linux; Android 14) Chrome/131", platform: "Linux armv8l", maxTouchPoints: 5 };
  assert.deepEqual(iosState(android), { ios: false, installed: false });
  assert.equal(pushPhase({ ...iosState(android), capable: true, permission: "granted" }, 2), "on");
  assert.equal(pushPhase({ ios: false, installed: false, capable: false, permission: "unknown" }, 0), "unsupported");
  assert.equal(pushPhase({ ios: false, installed: false, capable: true, permission: "denied" }, 0), "blocked");
});

// --- the plugin, inside a fake bb -----------------------------------------

function load(seed: Record<string, unknown> = {}) {
  const fake = fakeBb(seed);
  const sent: Array<{ url: string; init: any }> = [];
  const fetch = async (url: string, init: any) => {
    sent.push({ url, init });
    return { status: 201 };
  };
  const service = createWebPush(fake.bb, { fetch: fetch as unknown as typeof globalThis.fetch });
  return { fake, service, sent };
}

test("push.status answers the browser's applicationServerKey and never a secret", async () => {
  const { fake, service } = load();
  await service.ready;
  const status = await fake.rpc.get("push.status")();
  assert.equal(status.ok, true);
  assert.equal(typeof status.publicKey, "string");
  assert.equal(b64urlDecode(status.publicKey).length, 65);
  assert.equal(status.swPath, SW_PATH);
  assert.equal(status.devices, 0);
  const wire = JSON.stringify(status);
  assert.ok(!wire.includes(String(fake.settings.vapidPrivateKey)), "the private half never leaves the slice");
  assert.equal(Object.keys(status).includes("vapidPrivateKey"), false);
});

test("the factory mints the per-slice VAPID pair once and keeps the private half", async () => {
  const { fake, service } = load();
  await service.ready;
  const minted = fake.settings.vapidPrivateKey;
  assert.equal(typeof minted, "string");
  assert.equal(b64urlEncode(derivePublicKey(String(minted))), fake.settings.vapidPublicKey);
  const again = load({ vapidPrivateKey: minted, vapidPublicKey: fake.settings.vapidPublicKey });
  await again.service.ready;
  assert.equal(again.fake.settings.vapidPrivateKey, minted, "a second load does not rotate the key");
});

test("a device subscribes, appears in the status, and can be removed", async () => {
  const { fake, service } = load();
  await service.ready;
  const subscribed = await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/abc", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  assert.equal(subscribed.ok, true);
  assert.equal(subscribed.devices, 1);
  assert.match(String(subscribed.id), /^[0-9a-f]{32}$/);
  const rows = await fake.bb.storage.kv.list("subscription:");
  assert.equal(rows.length, 1);
  const gone = await fake.rpc.get("push.unsubscribe")({ endpoint: "https://jmt17.google.com/fcm/send/abc" });
  assert.equal(gone.removed, 1);
  assert.equal((await fake.bb.storage.kv.list("subscription:")).length, 0);
});

test("push.send delivers one padded, encrypted push per device", async () => {
  const { fake, service, sent } = load();
  await service.ready;
  await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/abc", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://web.push.apple.com/QGx", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  const result = await fake.rpc.get("push.send")({ title: "piercloud: a certificate you did not ask for", body: "Open your piercloud home, Certificates for your names, to see the evidence.", url: "/plugins/pc-notify/alerts", tag: "alert-7" });
  assert.equal(result.ok, true);
  assert.equal(result.sent, 2);
  assert.equal(sent.length, 2, "one POST per device, never one for everyone");
  const bodies = new Set(sent.map((call) => Buffer.from(call.init.body).length));
  assert.deepEqual([...bodies], [86 + RECORD_BYTES + 16], "one fixed size for every text");
  for (const call of sent) {
    assert.equal(call.init.method, "POST");
    assert.equal(call.init.headers["content-encoding"], "aes128gcm");
    assert.match(call.init.headers.authorization, /^vapid t=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+, k=[A-Za-z0-9_-]+$/);
    assert.equal(call.init.headers.ttl, "3600");
  }
});

test("a dead endpoint is dropped, a bad minute is reported and kept", async () => {
  const answers: number[] = [410, 503];
  const fake = fakeBb();
  const service = createWebPush(fake.bb, { fetch: (async () => ({ status: answers.shift() ?? 201 })) as unknown as typeof globalThis.fetch });
  await service.ready;
  await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/dead", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  const first = await fake.rpc.get("push.send")({ title: "a", body: "b", url: "", tag: "a" });
  assert.equal(first.ok, true);
  assert.equal(first.sent, 0, "a 410 is a dead subscription, not a push sent");
  assert.equal(first.gone, 1, "and the row goes with it");
  assert.equal((await fake.bb.storage.kv.list("subscription:")).length, 0, "410 deleted the row");
  await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/slow", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  const second = await fake.rpc.get("push.send")({ title: "a", body: "b", url: "", tag: "a" });
  assert.equal(second.sent, 0);
  assert.equal(second.failed.length, 1, "a 503 is loud, not silent");
  assert.equal((await fake.bb.storage.kv.list("subscription:")).length, 1, "a 503 keeps the device");
});

test("push.send never POSTs to an endpoint that is not on the allowlist", async () => {
  const { fake, service, sent } = load();
  await service.ready;
  await fake.bb.storage.kv.set("subscription:deadbeef", { endpoint: "https://evil.example/push", keys: { p256dh: RFC.uaPublic, auth: RFC.auth }, addedAt: "2026-12-19T00:00:00Z" });
  const result = await fake.rpc.get("push.send")({ title: "a", body: "b", url: "", tag: "a" });
  assert.equal(sent.length, 0);
  assert.equal(result.failed.length, 1);
  assert.equal(result.gone, 0);
});

test("the service worker route carries the two headers that make root scope legal", async () => {
  const { fake, service } = load();
  await service.ready;
  const route = fake.routes.get("GET /sw.js");
  assert.ok(route !== undefined, "the route is registered under the plugin's own http namespace");
  const response = await route.handler({ req: { raw: new Request("http://127.0.0.1/sw.js") } });
  assert.equal(response.headers.get("content-type"), "application/javascript; charset=utf-8");
  assert.equal(response.headers.get("service-worker-allowed"), "/");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(await response.text(), SERVICE_WORKER_SOURCE);
});

test("push.test is one push to every device, with the tester's own words", async () => {
  const { fake, service, sent } = load();
  await service.ready;
  await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/abc", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  const result = await fake.rpc.get("push.test")({});
  assert.equal(result.ok, true);
  assert.equal(result.sent, 1);
  assert.equal(sent.length, 1);
});

test("a slice with no device sends nothing and says so", async () => {
  const { fake, service, sent } = load();
  await service.ready;
  const result = await fake.rpc.get("push.send")({ title: "a", body: "b", url: "", tag: "a" });
  assert.equal(result.ok, true);
  assert.equal(result.sent, 0);
  assert.equal(sent.length, 0);
});

test("the device cap is a boundary, not an opinion", async () => {
  const { fake, service } = load();
  await service.ready;
  for (let i = 0; i < 32; i += 1) {
    await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/d" + i, keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  }
  const refused = await fake.rpc.get("push.subscribe")({ subscription: { endpoint: "https://jmt17.google.com/fcm/send/one-too-many", keys: { p256dh: RFC.uaPublic, auth: RFC.auth } } });
  assert.equal(refused.ok, false);
  assert.equal((await fake.bb.storage.kv.list("subscription:")).length, 32);
});
