/** The page's settings, from `.env` (see `.env.example`). All public: no secret belongs in a Vite page. */
function required(name: string, value: string | undefined): string {
  if (!value) throw new Error(`Set ${name} in .env (see .env.example).`);
  return value;
}

export const config = {
  privyAppId: required("VITE_PRIVY_APP_ID", import.meta.env.VITE_PRIVY_APP_ID),
  /** examples/devnet-reference: `POST /api/canton` is its `server.handle(request)`. */
  backendUrl: import.meta.env.VITE_BACKEND_URL ?? "http://localhost:8787",
  audience: import.meta.env.VITE_CANTON_AUDIENCE ?? "devnet-reference",
  networkId: import.meta.env.VITE_CANTON_NETWORK_ID ?? "canton:devnet",
} as const;
