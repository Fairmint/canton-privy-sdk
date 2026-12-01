import { fileURLToPath } from "node:url";

import { defineConfig, loadEnv } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));

// The SDK from this repository's source (no build step): the same paths as tsconfig.json.
const sdk = (entry: string) =>
  fileURLToPath(new URL(`../../src/${entry}.ts`, import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "VITE_");
  return {
    // The page calls examples/devnet-reference same-origin through `/api`, as that example's own page does: no CORS.
    server: {
      proxy: { "/api": env["VITE_BACKEND_URL"] ?? "http://localhost:8787" },
    },
    resolve: {
      alias: [
        {
          find: "@fairmint/canton-privy-sdk/browser",
          replacement: sdk("browser"),
        },
        { find: "@fairmint/canton-privy-sdk", replacement: sdk("index") },
      ],
    },
  };
});
