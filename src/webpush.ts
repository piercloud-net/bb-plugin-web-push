// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// RFC 8291 (aes128gcm), RFC 8292 (VAPID) and RFC 8030 (the POST), on node:crypto
// only. Nothing here is a dependency: the one code path that touches a secret is
// the one we can read, and the suite pins it against the RFC's own intermediate
// values (test/run.ts) as well as against a real browser (test/probe.ts).
import {
  createCipheriv,
  createECDH,
  createHmac,
  createPrivateKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
} from "node:crypto";
import { RECORD_BYTES, RECORD_SIZE_FIELD, TTL_SECONDS } from "./shared.ts";

/** What the browser minted: the endpoint plus the two secrets RFC 8291 needs. */
export interface PushSubscriptionLike {
  endpoint: string;
  keys: { p256dh: string; auth: string };
}

/** The record we put in front of every push: a title, a body, a deep link. */
export interface PushMessage {
  title: string;
  body: string;
  url: string;
  tag: string;
}

export function b64urlEncode(bytes: Buffer): string {
  return Buffer.from(bytes).toString("base64url");
}

export function b64urlDecode(text: string): Buffer {
  if (typeof text !== "string") throw new Error("not base64url");
  const normalised = text.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(normalised, "base64");
}

/** A P-256 key pair for VAPID: the private half is a 32-byte scalar, the public
 * half an uncompressed point (0x04 || x || y), both base64url. */
export function mintVapidKeyPair(): { privateKey: string; publicKey: string } {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = privateKey.export({ format: "jwk" }) as { x: string; y: string; d: string };
  const raw = b64urlDecode(jwk.d);
  return { privateKey: b64urlEncode(raw), publicKey: b64urlEncode(derivePublicKey(raw)) };
}

/** The public half of a VAPID private key, as the browser's
 * applicationServerKey wants it. */
export function derivePublicKey(privateKey: Buffer | string): Buffer {
  const raw = typeof privateKey === "string" ? b64urlDecode(privateKey) : privateKey;
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(raw);
  return ecdh.getPublicKey();
}

function keyObject(privateKey: Buffer | string, publicKey: Buffer | string) {
  const d = typeof privateKey === "string" ? b64urlDecode(privateKey) : privateKey;
  const point = typeof publicKey === "string" ? b64urlDecode(publicKey) : publicKey;
  if (d.length !== 32) throw new Error("a VAPID private key is 32 bytes");
  if (point.length !== 65 || point[0] !== 0x04) throw new Error("a VAPID public key is 65 bytes starting 0x04");
  return createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: b64urlEncode(point.subarray(1, 33)),
      y: b64urlEncode(point.subarray(33, 65)),
      d: b64urlEncode(d),
    },
    format: "jwk",
  });
}

export interface SealInputs {
  /** Injected only by the suite: RFC 8291 Appendix A's salt and private key. */
  salt?: Buffer;
  asPrivate?: Buffer;
  asPublic?: Buffer;
  recordSize?: number;
}

/** RFC 8291 `3.4: derive the content encryption key and nonce from the
 * subscription's keys and an ephemeral ECDH secret. Exported because the RFC's
 * intermediate values are the test. */
export function deriveCek(
  subscription: PushSubscriptionLike,
  salt: Buffer,
  asPrivate: Buffer,
  asPublic: Buffer,
): { cek: Buffer; nonce: Buffer; ecdhSecret: Buffer; prkKey: Buffer; ikm: Buffer; prk: Buffer } {
  const uaPublic = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) throw new Error("a subscription p256dh is 65 bytes starting 0x04");
  if (authSecret.length !== 16) throw new Error("a subscription auth secret is 16 bytes");
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(asPrivate);
  const ecdhSecret = ecdh.computeSecret(uaPublic);
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\u0000", "utf8"), uaPublic, asPublic]);
  // HKDF-Extract(salt=auth_secret, IKM=ecdh_secret) is the RFC's PRK_key, and
  // HKDF-Expand of it under key_info is its IKM. Both are published values.
  const prkKey = createHmac("sha256", authSecret).update(ecdhSecret).digest();
  const ikm = Buffer.from(hkdfSync("sha256", ecdhSecret, authSecret, keyInfo, 32));
  // HKDF-Extract on its own: the RFC publishes this value, so the suite pins it.
  const prk = createHmac("sha256", salt).update(ikm).digest();
  const cek = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\u0000", "utf8"), 16));
  const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\u0000", "utf8"), 12));
  return { cek, nonce, ecdhSecret, prkKey, ikm, prk };
}

/** The whole body a push service accepts: the 86-byte header
 * (salt || rs || idlen || keyid) and the single AES-128-GCM record. */
export function sealRecord(
  plaintext: Buffer,
  subscription: PushSubscriptionLike,
  inputs: SealInputs = {},
): { body: Buffer; salt: Buffer; asPublic: Buffer; cek: Buffer; nonce: Buffer } {
  const salt = inputs.salt ?? randomBytes(16);
  if (salt.length !== 16) throw new Error("the salt is 16 bytes");
  let asPrivate = inputs.asPrivate;
  let asPublic = inputs.asPublic;
  if (asPrivate === undefined) {
    const ephemeral = createECDH("prime256v1");
    ephemeral.generateKeys();
    asPrivate = ephemeral.getPrivateKey();
    asPublic = ephemeral.getPublicKey();
  }
  const publicKey = asPublic ?? derivePublicKey(asPrivate as Buffer);
  const recordSize = inputs.recordSize ?? RECORD_SIZE_FIELD;
  const { cek, nonce } = deriveCek(subscription, salt, asPrivate as Buffer, publicKey);
  const header = Buffer.alloc(16 + 4 + 1 + publicKey.length);
  salt.copy(header, 0);
  header.writeUInt32BE(recordSize, 16);
  header.writeUInt8(publicKey.length, 20);
  publicKey.copy(header, 21);
  const cipher = createCipheriv("aes-128-gcm", cek, nonce);
  const sealed = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { body: Buffer.concat([header, sealed]), salt, asPublic: publicKey, cek, nonce };
}

/** RFC 8188's last-record form: the data, then zeros to one byte short of the
 * record size, then the 0x02 padding delimiter. Every push therefore encrypts
 * exactly the same number of bytes, whatever the alert says (Q3 B). */
export function padPlaintext(plaintext: Buffer, recordBytes: number = RECORD_BYTES): Buffer {
  if (plaintext.length > recordBytes - 1) {
    throw new Error("this record does not fit the fixed push size");
  }
  const padded = Buffer.alloc(recordBytes);
  plaintext.copy(padded, 0);
  padded[recordBytes - 1] = 0x02;
  return padded;
}

/** The record as bytes: deterministic key order, so two equal messages seal to
 * equal plaintexts and the size claim is testable. */
export function encodeMessage(message: PushMessage): Buffer {
  const doc = { v: 1, title: message.title, body: message.body, url: message.url, tag: message.tag };
  return Buffer.from(JSON.stringify(doc), "utf8");
}

/** An RFC 8292 VAPID ES256 JWT and the header it rides in. The signal is
 * ES256 over the JWT signing input with a raw r||s signature, and `aud` is the
 * push service's origin: a token for one push service is useless to another. */
export function vapidJwt(input: {
  endpoint: string;
  privateKey: Buffer | string;
  publicKey: Buffer | string;
  subject: string;
  now?: number;
  ttlSeconds?: number;
}): { jwt: string; authorization: string; aud: string; exp: number } {
  const aud = new URL(input.endpoint).origin;
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const exp = now + Math.min(input.ttlSeconds ?? TTL_SECONDS, 24 * 3600);
  const header = b64urlEncode(Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" }), "utf8"));
  const claims = b64urlEncode(Buffer.from(JSON.stringify({ aud, exp, sub: input.subject }), "utf8"));
  const signingInput = header + "." + claims;
  const key = keyObject(input.privateKey, input.publicKey);
  const signature = sign("sha256", Buffer.from(signingInput, "utf8"), { key, dsaEncoding: "ieee-p1363" });
  const jwt = signingInput + "." + b64urlEncode(signature);
  return { jwt, authorization: "vapid t=" + jwt + ", k=" + (typeof input.publicKey === "string" ? input.publicKey : b64urlEncode(input.publicKey)), aud, exp };
}

export interface SendResult {
  endpoint: string;
  status: number;
  ok: boolean;
  /** The push service says the subscription is dead: drop the row. */
  gone: boolean;
  error?: string;
}

/** RFC 8030: POST the sealed body, with the VAPID authorization. A 404/410 is
 * the browser having gone away and is the only status that deletes a
 * subscription; a 429 or a 5xx is the push service having a bad minute and is
 * reported, not swallowed. */
export async function deliver(input: {
  subscription: PushSubscriptionLike;
  body: Buffer;
  authorization: string;
  ttlSeconds?: number;
  urgency?: string;
  topic?: string;
  fetch: typeof fetch;
}): Promise<SendResult> {
  const headers: Record<string, string> = {
    authorization: input.authorization,
    "content-encoding": "aes128gcm",
    "content-type": "application/octet-stream",
    ttl: String(Math.min(input.ttlSeconds ?? TTL_SECONDS, 24 * 3600)),
  };
  if (input.urgency !== undefined) headers.urgency = input.urgency;
  if (input.topic !== undefined) headers.topic = input.topic;
  try {
    const response = await input.fetch(input.subscription.endpoint, {
      method: "POST",
      headers,
      body: Buffer.from(input.body),
    });
    const status = response.status;
    return { endpoint: input.subscription.endpoint, status, ok: status >= 200 && status < 300, gone: status === 404 || status === 410 };
  } catch (error) {
    return { endpoint: input.subscription.endpoint, status: 0, ok: false, gone: false, error: error instanceof Error ? error.message : "the push service could not be reached" };
  }
}
