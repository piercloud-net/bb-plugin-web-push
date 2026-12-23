// SPDX-License-Identifier: MIT
// Copyright 2026 Pier Carlo Cadoppi
// The two modules a plugin imports but does not carry: bb provides both at build
// time, so this repository has no dependency to type them from. They are
// declared here as shallowly as the app uses them: this file keeps the plugin's
// own code typed, it does not describe bb's surface twice.

declare module "react" {
  export const createElement: any;
  export const useCallback: any;
  export const useEffect: any;
  export const useMemo: any;
  export const useRef: any;
  export const useState: any;
}

declare module "@get-bb/plugin-sdk/app" {
  export function definePluginApp(setup: (app: {
    slots: {
      settingsSection(registration: {
        id: string;
        title: string;
        description: string;
        component: () => unknown;
      }): void;
    };
    contentScripts: {
      register(registration: {
        id: string;
        mount: (context: { signal: AbortSignal }) => Promise<void>;
      }): void;
    };
  }) => void): unknown;
  export const useBbNavigate: any;
  export const useRpc: any;
  export const useRealtime: any;
  export const useSdk: any;
}
