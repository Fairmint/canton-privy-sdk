/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_PRIVY_APP_ID?: string;
  readonly VITE_BACKEND_URL?: string;
  readonly VITE_CANTON_AUDIENCE?: string;
  readonly VITE_CANTON_NETWORK_ID?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
