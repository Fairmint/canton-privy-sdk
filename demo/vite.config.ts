import { resolve } from "node:path";
import { env } from "node:process";

import { defineConfig } from "vite";

export default defineConfig(({ command }) => ({
  // Static builds run the simulation in-browser (no `/api` server). The dev
  // server (`command === "serve"`) keeps talking to the Node simulation.
  base: env.DEMO_BASE_PATH || "/",
  define: {
    __DEMO_SIMULATED__: JSON.stringify(String(command === "build")),
  },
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
        // Server only: the organization examples (server/organization) import it, the page never does.
        find: "@fairmint/canton-privy-sdk/node-sdk",
        replacement: resolve(__dirname, "../src/node-sdk.ts"),
      },
      {
        find: "@fairmint/canton-privy-sdk",
        replacement: resolve(__dirname, "../src/index.ts"),
      },
    ],
  },
}));
