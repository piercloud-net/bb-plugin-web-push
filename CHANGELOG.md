# Changelog

## 0.1.0 (2026-12-19)

The first landing: the base plugin of the three-plugin family (owner ruling 2026-12-19, Q4), built for the push half of cad0p/pc-tenant#531.

- **The service worker from a plugin route at root scope.** `GET /sw.js` answers `content-type: application/javascript` and `service-worker-allowed: /`; a content script registers it at scope `/` on every frontend generation and never unregisters, so disabling the plugin degrades to a silent worker.
- **RFC 8291 `aes128gcm` and RFC 8292 VAPID on `node:crypto` only** — no dependency touches the one code path that handles a secret. Pinned against every intermediate value in RFC 8291 Appendix A, byte for byte.
- **A per-slice VAPID pair**, minted on the slice on first load, kept in the plugin's secret store, never returned by any RPC, never rotated by a reload (D-P4 A).
- **One fixed payload size** (Q3 B): text bounded to 256 bytes, JSON record zero-padded to a constant, so the push service sees the same ciphertext length for every alert.
- **A deep link** (Q5): the payload carries a route inside bb and the worker focuses the app window or opens one on it.
- **An endpoint allowlist** (Q6 A): https, no credentials, a known push service — checked at subscribe and again at send.
- **The iOS rule** (D-P3 A): an iPhone/iPad in a Safari tab is told to Add to Home Screen, with a greyed button rather than a hidden one.
- **`push.send`** for the consumers, and a headless-Chromium probe that proves the whole chain end to end (root scope, a real subscription, a real push service, a decrypted notification with its deep link).
