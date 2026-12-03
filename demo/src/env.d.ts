/** Injected by Vite `define`: `"true"` for static builds, `"false"` for the dev server. */
declare const __DEMO_SIMULATED__: string;

interface ImportMetaEnv {
  /** The Privy app ID for live Privy (public; see `.env.example`). Unset: Privy is simulated. */
  readonly VITE_PRIVY_APP_ID?: string;
}
