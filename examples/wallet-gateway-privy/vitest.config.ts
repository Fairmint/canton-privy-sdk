import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

const src = (entry: string) =>
  fileURLToPath(new URL(`../../src/${entry}.ts`, import.meta.url));

export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  resolve: {
    alias: [
      { find: "@fairmint/canton-privy-sdk/server", replacement: src("server") },
      { find: "@fairmint/canton-privy-sdk", replacement: src("index") },
    ],
  },
  test: { include: ["check/**/*.test.ts"] },
});
