import { fileURLToPath } from "node:url";

import { defineConfig } from "vite";

// The SDK from this repository's source (no build step): the same paths as tsconfig.json.
const sdk = (entry: string) =>
  fileURLToPath(new URL(`../../src/${entry}.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: [
      {
        find: "@fairmint/canton-privy-sdk/browser",
        replacement: sdk("browser"),
      },
      { find: "@fairmint/canton-privy-sdk", replacement: sdk("index") },
    ],
  },
});
