import { resolve } from "node:path";

import { defineConfig, loadEnv } from "vite";

// The page talks to server.ts (`npm start`) through `/api`; in development Vite proxies it, to the backend's PORT:
// the exported one, else the one in `.env`.
export default defineConfig(({ mode }) => ({
  build: { emptyOutDir: true, outDir: "dist" },
  server: {
    proxy: {
      "/api": `http://localhost:${loadEnv(mode, import.meta.dirname, "PORT")["PORT"] ?? "8787"}`,
    },
  },
  resolve: {
    alias: [
      {
        find: "@fairmint/canton-privy-sdk/browser",
        replacement: resolve(import.meta.dirname, "../../src/browser.ts"),
      },
      {
        find: "@fairmint/canton-privy-sdk",
        replacement: resolve(import.meta.dirname, "../../src/index.ts"),
      },
    ],
  },
}));
