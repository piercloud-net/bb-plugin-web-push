// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The numbers of the channel, in one file, because every one of them is a
// decision the owner made and none of them is a tuning knob:
//
//  - MAX_TEXT_BYTES is the owner's ceiling (2026-12-19, Q3: "we bound to what is
//    it 256 chars?"). A lock screen shows about four lines (~150-180
//    characters) on iOS and one or two collapsed on Android, so 256 bytes is
//    generous there and conservative here: the plugin cuts the text itself so
//    the OS never silently chops a finding mid-sentence.
//  - RECORD_BYTES is Q3 B, "pad every payload to one fixed size". The text is
//    bounded, then the JSON record is padded with zeros to exactly this many
//    bytes, so the push service sees the SAME ciphertext length for every alert
//    ("a long finding" and "a short one" stop being distinguishable).
//    RECORD_BYTES + the 86-byte aes128gcm header + the 16-byte GCM tag is
//    3174 bytes, comfortably under the ~4 KB Web Push payload limit.
//  - SW_PATH is the plugin's own HTTP route. bb mounts it under
//    /api/v1/plugins/<id>/http/, and the response carries
//    "service-worker-allowed: /" so the worker registers at ROOT scope and can
//    control the app page. It is exported here so the server, the app and the
//    probe cannot drift apart.

export const PLUGIN_ID = "web-push";

/** The one route the worker is fetched from. */
export const SW_PATH = "/api/v1/plugins/web-push/http/sw.js";

/** The owner's text ceiling (Q3): title plus body, in UTF-8 bytes. */
export const MAX_TEXT_BYTES = 256;

/** A title is one line on a lock screen whether we like it or not. */
export const MAX_TITLE_BYTES = 96;

/** A deep link (Q5) is a route inside bb, not a document: it does not need more. */
export const MAX_URL_BYTES = 128;

/** The one fixed plaintext size every push carries (Q3 B). */
export const RECORD_BYTES = 3072;

/** RFC 8291 §4 requires rs > padded plaintext + 16-byte authentication tag.
 * Use the RFC example's 4096-byte limit. The wire length stays fixed. */
export const RECORD_SIZE_FIELD = 4096;

/** How long the push service may hold a push while the device is offline. */
export const TTL_SECONDS = 3600;

/** Devices per slice. A family sharing a slice has a handful; 32 is a guard,
 * not a product limit, and it is what keeps the kv store bounded. */
export const MAX_DEVICES = 32;

/** The realtime event the app refreshes on. */
export const PUSH_CHANGED = "webpush.changed";

/** The hosts a subscription endpoint may name (owner ruling 2026-12-19, Q6 A).
 * The endpoint is an outbound POST target a browser chooses, and every member of
 * a shared slice can reach the settings row, so it is an allowlist and not a
 * validator: `googleapis.com` and `google.com` cover FCM, `push.apple.com`
 * Apple's web push, Mozilla autopush, WNS for Edge. */
export const KNOWN_PUSH_HOSTS: readonly string[] = [
  "googleapis.com",
  "google.com",
  "push.apple.com",
  "push.services.mozilla.com",
  "notify.windows.com",
];
