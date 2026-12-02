interface ImportMetaEnv {
  /** Your Privy dev app's id. */
  readonly VITE_PRIVY_APP_ID?: string;
  /** Where the example's server serves the organization routes. Defaults to `http://localhost:8787/api/organization`. */
  readonly VITE_ORG_API?: string;
  /** The organization's Privy wallet id, as the app knows it (the page never takes it from the server). */
  readonly VITE_ORG_WALLET_ID?: string;
  /** The organization's party id, as the app knows it (the page never takes it from the server). */
  readonly VITE_ORG_PARTY_ID?: string;
  /** The participant that must host a party being created (`name::1220…`). Needed for party proposals only. */
  readonly VITE_PARTICIPANT_UID?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
