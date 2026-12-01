interface ImportMetaEnv {
  /** Your Privy dev app's id. */
  readonly VITE_PRIVY_APP_ID?: string;
  /** Where the example's server serves the organization routes. Defaults to `/api/organization`. */
  readonly VITE_ORG_API?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
