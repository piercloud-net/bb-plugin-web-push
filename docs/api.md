# The contract a consumer plugin calls

This is the base of the three plugins (owner ruling 2026-12-19, Q4). `bb-plugin-bb-push` and `bb-plugin-ntfy-push` depend on it; neither carries crypto, a subscription store or a service worker.

A consumer calls it through bb's own plugin-to-plugin bridge:

```ts
const answer = await bb.sdk.plugins.callRpc("web-push", "push.send", {
  title: "piercloud: a certificate you did not ask for",
  body: "Open your piercloud home, Certificates for your names, to see the evidence.",
  url: "/plugins/pc-notify/alerts",
  tag: "alert-7",
  urgency: "high",
});
```

## `push.send` (input)

| field | type | rule |
| --- | --- | --- |
| `title` | string | optional; bounded to 96 bytes; one line on a lock screen |
| `body` | string | optional; **title + body together are bounded to 256 bytes of UTF-8** (the owner's ceiling), cut on a code point and then on a word, with an ellipsis when something was cut |
| `url` | string | optional; **a route inside bb** (`/plugins/<id>/<path>`), never an absolute URL; anything else becomes `/` |
| `tag` | string | optional, 64 bytes; a repeat with the same tag replaces the earlier notification on that device |
| `urgency` | `"high" | "normal" | "low"` | optional; the RFC 8030 urgency header |

## `push.send` (output)

```ts
{ ok: true, sent: 2, gone: 1, failed: [{ endpoint, status, error }], devices: 3 }
```

- `sent` — pushes the push service accepted.
- `gone` — devices the push service said had gone away (404/410). Their rows are deleted; nothing else is.
- `failed` — everything else, with the status and a sentence. A consumer must show this: there is no silent fallback by ruling (2026-11-22).
- `devices` — rows before the send, so a consumer can tell "nobody is listening" from "everybody failed".

## The rest

| method | input | answers |
| --- | --- | --- |
| `push.status` | `{}` | `{ ok, publicKey, swPath, subject, devices, cap }` — never a private key, never a subscription secret |
| `push.subscribe` | `{ subscription: <browser's toJSON()> }` | `{ ok, id, devices }` or `{ ok: false, code: "refused" | "cap", message }` |
| `push.unsubscribe` | `{ endpoint }` or `{ id }` | `{ ok, removed, devices }` |
| `push.test` | `{}` | one push to every device with the plugin's own test words |

## What a consumer must NOT do

- Do not decide the text on the browser side: the whole point of the sender being on the slice is that the text is composed where the finding is.
- Do not carry a topic, a key or a secret into `title`/`body`: a lock screen is a public surface, and the push service sees a constant size no matter what.
- Do not treat `sent: 0` as success with nothing to say: `devices: 0` means nobody subscribed, and that is a state the UI owes the tenant.
