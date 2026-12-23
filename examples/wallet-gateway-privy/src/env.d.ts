/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The Gateway's dApp API. */
  readonly VITE_GATEWAY_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
