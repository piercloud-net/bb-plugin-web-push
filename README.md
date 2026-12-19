# Web Push (piercloud) — the plugin that wakes a phone bb is closed on

The **base** plugin of a three-plugin family: it owns the service worker, the per-slice VAPID key pair, the subscription store, the RFC 8291 encryption and one API — `push.send` — that a consumer plugin calls. It knows nothing about alerts, threads or topics; that is the point.

- `bb-plugin-web-push` (this repository) — the transport. Anyone can install it.
- `bb-plugin-bb-push` — bb's own events (a thread waiting on you) sent through this plugin.
- `bb-plugin-ntfy-push` — your piercloud's alerts, sent through this plugin.

Built for piercloud (cad0p/pc-tenant#531, the push half), and written to be useful on its own: a bb plugin that gives any app on this origin a real, encrypted, deep-linking Web Push channel.

## Why it is a plugin and not an upstream change

bb 0.51.1 ships **no service worker**, so it cannot subscribe to Web Push. It turns out it does not need to: a bb plugin serves the worker from its own HTTP route (`/api/v1/plugins/web-push/http/sw.js`), and a `Service-Worker-Allowed: /` response header — which bb re-wraps header for header — makes it legal at **root scope**, so it controls the app page. bb ships no worker of its own, so ours is the only one. Measured, not assumed: `npm run test:probe` registers it at root scope in a real Chromium, mints a real push subscription, encrypts a real message and asserts the notification the browser shows.

## What a push service can and cannot learn

| it learns | it cannot learn |
| --- | --- |
| the endpoint (a routing id it minted itself), your slice's IP, when a push happened, **one constant size**, the VAPID public key and the contact claim | the title, the body, the deep link, the tag — all of it is `aes128gcm` ciphertext only that browser can decrypt |

Two rules keep the table honest, and both are in the suite:

- **One fixed payload size.** Every message is bounded to 256 bytes of text (the owner's ceiling), JSON-encoded, then zero-padded so the AES-128-GCM record is exactly `RECORD_BYTES` for every alert, and the ciphertext is a constant 86 + 3072 + 16 bytes. A long finding and a short one look identical on the wire.
- **An endpoint allowlist.** A subscription is an outbound POST target a browser chose, so only `https` endpoints on a known push service are stored, and the rule is enforced again at send time.

## The API a consumer plugin calls

```jsonc
// bb.sdk.plugins.callRpc("web-push", "push.send", { title, body, url, tag, urgency })
{
  "title": "piercloud: a certificate you did not ask for", // <= 96 bytes
  "body": "Open your piercloud home, Certificates for your names, to see the evidence.", // title + body <= 256 bytes
  "url": "/plugins/pc-notify/alerts",                       // a route inside bb, never a URL
  "tag": "alert-7",                                         // collapses repeats per device
  "urgency": "high"                                         // "high" | "normal" | "low"
}
```

It answers `{ ok, sent, gone, failed, devices }`: `gone` is the push services that said the device had gone away (those rows are deleted), `failed` is everything else that went wrong, said out loud. There is no silent fallback.

Other methods: `push.status` (the browser's `applicationServerKey`, the worker path, the device count — never a secret), `push.subscribe`, `push.unsubscribe`, `push.test`.

## Install on a slice

```sh
bb plugin install --yes path:/opt/pc-bb/plugins/web-push
```

The first load mints the VAPID pair on the slice (the private half goes into the plugin's 0600 secret store and never leaves it), and the settings page grows one row: **Wake this device**. On an iPhone/iPad that row says *Add to Home Screen* until the page is the home-screen app — Safari delivers no web push in a tab — and the button is greyed rather than hidden, so the instruction and the action are the same row.

## Development

```sh
npm run check       # tsc --noEmit, strict
npm test            # the suite: RFC 8291 vectors, the worker in a vm, the plugin in a fake bb
npm run test:probe  # the real thing in headless Chromium, if one is installed
```

The probe skips when there is no browser and fails when `PC_WEBPUSH_PROBE=required` says a browser was claimed and none is there. It talks to the browser vendor's real push service; it is the only part of the suite that needs the network.

MIT.
