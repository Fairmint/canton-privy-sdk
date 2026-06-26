import { resolve } from "node:path";

import { defineConfig } from "vite";

export default defineConfig({
  build: {
    emptyOutDir: true,
    outDir: "dist",
  },
  resolve: {
    alias: {
      "@fairmint/canton-privy-sdk": resolve(__dirname, "../src/index.ts"),
      "@fairmint/canton-privy-sdk/client": resolve(
        __dirname,
        "../src/client.ts",
      ),
      "@fairmint/canton-privy-sdk/contracts": resolve(
        __dirname,
        "../src/contracts.ts",
      ),
      "@fairmint/canton-privy-sdk/server": resolve(
        __dirname,
        "../src/server.ts",
      ),
    },
  },
});
