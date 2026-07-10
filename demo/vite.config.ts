import { resolve } from "node:path";

import { defineConfig } from "vite";

export default defineConfig({
  build: {
    emptyOutDir: true,
    outDir: "dist",
  },
  resolve: {
    alias: [
      {
        find: "@fairmint/canton-privy-sdk/browser",
        replacement: resolve(__dirname, "../src/browser.ts"),
      },
      {
        find: "@fairmint/canton-privy-sdk/server",
        replacement: resolve(__dirname, "../src/server.ts"),
      },
      {
        find: "@fairmint/canton-privy-sdk",
        replacement: resolve(__dirname, "../src/index.ts"),
      },
    ],
  },
});
