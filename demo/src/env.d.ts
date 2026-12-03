/** Injected by Vite `define`: `"true"` for static builds, `"false"` for the dev server. */
declare const __DEMO_SIMULATED__: string;

interface ImportMetaEnv {
  /**
   * The Privy app ID for live Privy, set by `vite.config.ts` from `privy.config.json` (public), overridden by the
   * `VITE_PRIVY_APP_ID` environment variable (see `.env.example`). Empty: Privy is simulated.
   */
  readonly VITE_PRIVY_APP_ID?: string;
}
