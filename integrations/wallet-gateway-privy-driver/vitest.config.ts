import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

const here = (path: string): string =>
  fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  root: here("."),
  // core/signing-privy/tsconfig.json names upstream's project references, which are not here.
  tsconfig: here("./tsconfig.json"),
  resolve: {
    alias: [
      {
        find: /^@canton-network\/core-signing-lib$/,
        replacement: here("./local/core-signing-lib.ts"),
      },
      {
        find: /^@fairmint\/canton-privy-sdk\/privy-node$/,
        replacement: here("../../src/privy-node.ts"),
      },
    ],
  },
  test: {
    include: ["core/signing-privy/src/**/*.test.ts", "local/**/*.test.ts"],
    globals: false,
    // The signing store logs each migration.
    silent: "passed-only",
  },
});
