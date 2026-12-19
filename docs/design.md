# What this plugin implements, and where each rule comes from

The decision sheet is `personal/github/pcad.it-infra/decisions/2026-12-19-bb-phone-push-decision-sheet.md` in the owner's vault. These are the rulings, and where each one lives in the code.

| ruling (2026-12-19, owner's words) | what it means here | where |
| --- | --- | --- |
| **D-P1 A** — Web Push sent by the slice, the worker served by a bb plugin | the worker is a plugin HTTP route with `service-worker-allowed: /`; the sender is this process | `src/server.ts`, `src/sw-source.ts` |
| **D-P2 A** — the alert's own text may ride, encrypted to the browser | the payload is the message itself, sealed per subscription | `src/webpush.ts` (RFC 8291) |
| **D-P3 A / Q2** — "require the install for ios PWA" | an iPhone/iPad in a Safari tab gets the Add to Home Screen line and a greyed button | `src/browser.ts` `iosState`, `pushPhase` |
| **D-P4 A** — a per-slice VAPID pair, minted and held on the slice | minted on first load into the plugin's secret setting; the platform never holds one; a second load never rotates it | `src/server.ts` `createWebPush` |
| **D-P5 A** — the tap crosses the gate | nothing here mints a token; the deep link is a plain route and the gate does its job | `src/sw-source.ts` (notificationclick) |
| **D-P6 A** — bb's own Expo channel stays off | this plugin is a different channel on bb's own origin; it never touches `push-notifications` | (there is no code for it, by design) |
| **Q3 B + 256 bytes** — "Q3 B directly ... we bound to what is it 256 chars?" | text bounded to 256 bytes on a word boundary, then a constant-size record | `src/text.ts`, `src/webpush.ts` `padPlaintext` |
| **Q4** — three plugins, the consumers depending on the base | this is the base; it exports no trigger of its own | `docs/api.md` |
| **Q5** — "deep link yes" | the payload carries a route inside bb and the worker opens or focuses the app on it | `src/sw-source.ts` |
| **Q6 A** — only known push services | an allowlist checked at subscribe AND at send | `src/store.ts` `endpointProblem` |

## Measured facts this plugin rests on

- **Root scope from a plugin sub-path works, and the header is what does it.** Without `service-worker-allowed: /`: `SecurityError: The path of the provided scope ('/') is not under the max scope allowed ('/api/v1/plugins/web-push/http/')`. With it: scope `<origin>/` and `navigator.serviceWorker.controller` non-null after one reload. bb re-wraps plugin route responses through `adoptHttpRouteResponse` (`new Headers(value.headers)`), so the header survives.
- **A browser hands the RFC 8188 padding through.** Chromium delivered a 3072-byte record to the `push` handler as *the JSON plus 3000-odd zero bytes*: it strips the `0x02` delimiter and nothing else. Parsing that without stripping the zeros throws, and every alert silently degrades to the generic line — so `textOf` cuts at the first NUL. `test/run.ts` runs the worker in a `vm` and pins it.
- **A real subscription needs no credentials of ours.** Chromium minted `https://jmt17.google.com/fcm/send/...` and the push service answered 201 to a plain RFC 8291/8292 POST.
- **The payload size limit is not the binding constraint** (~4 KB); the lock screen is (~4 lines on iOS, 1-2 collapsed on Android). 256 bytes of text is generous there and 3174 constant bytes on the wire is far below the ceiling.
