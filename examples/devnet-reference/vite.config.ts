import { resolve } from "node:path";
import { env } from "node:process";

import { defineConfig } from "vite";

// The page talks to server.ts (`npm start`) through `/api`; in development Vite proxies it.
export default defineConfig({
  build: { emptyOutDir: true, outDir: "dist" },
  server: {
    proxy: {
      "/api": `http://localhost:${env.PORT ?? "8787"}`,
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
});
