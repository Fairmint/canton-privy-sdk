import { resolve } from "node:path";

import { defineConfig } from "vite";

export default defineConfig({
  build: {
    emptyOutDir: true,
    outDir: "dist",
  },
  resolve: {
    alias: {
      "canton-privy-sdk": resolve(__dirname, "../src/index.ts"),
    },
  },
});
