// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
//
// The React shell: one settings row where the tenant turns push on, and a content
// script that keeps the service worker registered. Everything that decides WHAT a
// push says happens on the slice, and everything that decides WHAT THE ROW SAYS is
// in browser.ts, where the suite can reach it.
import { createElement as h, useCallback, useEffect, useState } from "react";
import { definePluginApp, useRpc } from "@get-bb/plugin-sdk/app";
import {
  PUSH_COPY,
  disablePush,
  enablePush,
  ensureWorker,
  iosState,
  pushPhase,
  pushStateLine,
  type DeviceState,
  type PushPhase,
} from "./browser.ts";

export { PUSH_COPY, disablePush, enablePush, ensureWorker, iosState, pushPhase, pushStateLine };
export type { DeviceState, PushPhase };

export function PushSettings() {
  const rpc = useRpc();
  const [phase, setPhase] = useState("checking" as PushPhase);
  const [devices, setDevices] = useState(0);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  const read = useCallback(() => {
    const nav: any = typeof navigator === "undefined" ? {} : navigator;
    const device = iosState(nav);
    const capable = typeof nav.serviceWorker === "object" && typeof globalThis.PushManager === "function";
    const permission = typeof Notification === "function" ? ((Notification.permission ?? "unknown") as DeviceState["permission"]) : "unknown";
    rpc.call("push.status").then((status: any) => {
      const count = typeof status?.devices === "number" ? status.devices : 0;
      setDevices(count);
      setPhase(pushPhase({ ...device, capable, permission }, count));
    }).catch(() => {
      setPhase(pushPhase({ ...device, capable, permission }, 0));
    });
  }, [rpc]);

  useEffect(() => {
    read();
  }, [read]);

  const enable = useCallback(() => {
    setBusy(true);
    setNotice("");
    rpc.call("push.status").then((status: any) => enablePush(rpc, navigator, status.swPath)).then((answer: { ok: boolean; message: string }) => {
      setNotice(answer.message);
      setBusy(false);
      read();
    }).catch((error: unknown) => {
      setNotice(PUSH_COPY.failed + (error instanceof Error ? error.message : "unknown error"));
      setBusy(false);
    });
  }, [rpc, read]);

  const disable = useCallback(() => {
    setBusy(true);
    disablePush(rpc, navigator).then((answer: { ok: boolean; message: string }) => {
      setNotice(answer.message);
      setBusy(false);
      read();
    });
  }, [rpc, read]);

  const test = useCallback(() => {
    setBusy(true);
    setNotice(PUSH_COPY.testing);
    rpc.call("push.test").then((result: any) => {
      const sent = typeof result?.sent === "number" ? result.sent : 0;
      const gone = typeof result?.gone === "number" ? result.gone : 0;
      const failed = Array.isArray(result?.failed) ? result.failed.length : 0;
      setNotice(PUSH_COPY.tested(sent) + (gone > 0 ? PUSH_COPY.pruned(gone) : "") + (failed > 0 ? " " + failed + " device(s) could not be reached." : ""));
      setBusy(false);
      read();
    }).catch(() => {
      setNotice(PUSH_COPY.failed + "the slice did not answer");
      setBusy(false);
    });
  }, [rpc, read]);

  const installRequired = phase === "install";
  const canEnable = phase === "off";
  return h("div", { className: "flex flex-col gap-3" },
    h("p", { className: "text-sm", role: phase === "blocked" ? "alert" : undefined }, pushStateLine(phase, devices)),
    notice === "" ? null : h("p", { className: "text-sm text-muted-foreground" }, notice),
    h("div", { className: "flex flex-wrap gap-3" },
      canEnable
        ? h("button", { type: "button", className: "text-sm underline", disabled: busy || installRequired, onClick: enable }, PUSH_COPY.enable)
        : null,
      phase === "on" ? h("button", { type: "button", className: "text-sm underline", disabled: busy, onClick: test }, PUSH_COPY.test) : null,
      phase === "on" ? h("button", { type: "button", className: "text-sm underline", disabled: busy, onClick: disable }, PUSH_COPY.disable) : null,
      installRequired ? h("button", { type: "button", className: "text-sm underline", disabled: true }, PUSH_COPY.enable) : null));
}

export default definePluginApp((app: any) => {
  app.settingsSection({
    id: "wake",
    title: PUSH_COPY.sectionTitle,
    description: PUSH_COPY.sectionDescription,
    component: PushSettings,
  });
  app.contentScripts.register({
    id: "worker",
    mount: async (context: any) => {
      // Register the worker on every frontend generation: a reload must never
      // leave the browser pointing at a stale bundle, and registration is
      // idempotent. The route and the header that make root scope legal are the
      // server's (src/server.ts).
      try {
        const status = await fetch("/api/v1/plugins/web-push/rpc/push.status", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        }).then((response) => (response.ok ? response.json() : null)).then((body: any) => body?.result ?? null);
        if (status?.swPath) await ensureWorker(status.swPath, navigator);
      } catch {
        // No worker this generation: the settings row is the recovery path.
      }
      const onMessage = (event: MessageEvent) => {
        if (event?.data?.kind === "webpush:resubscribe") {
          // The browser rotated the subscription: hand the new one to the slice.
          fetch("/api/v1/plugins/web-push/rpc/push.status", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })
            .then((response) => response.json())
            .then((body: any) => body?.result?.swPath)
            .catch(() => null);
        }
      };
      navigator.serviceWorker?.addEventListener?.("message", onMessage);
      context?.signal?.addEventListener?.("abort", () => {
        navigator.serviceWorker?.removeEventListener?.("message", onMessage);
      });
    },
  });
});
