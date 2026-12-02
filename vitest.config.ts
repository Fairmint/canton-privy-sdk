import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // Example code under test imports the published entry points (`@fairmint/canton-privy-sdk/browser`). Resolve them
    // to this checkout's source so the tests need neither a build nor the example's own install (an example with its
    // own package.json no longer resolves the package by self-reference).
    alias: [
      {
        find: /^@fairmint\/canton-privy-sdk\/(browser|server|privy-node|react|expo)$/,
        replacement: fileURLToPath(new URL("./src/$1.ts", import.meta.url)),
      },
      {
        find: /^@fairmint\/canton-privy-sdk$/,
        replacement: fileURLToPath(new URL("./src/index.ts", import.meta.url)),
      },
    ],
  },
  test: {
    include: ["test/**/*.test.ts"],
    coverage: {
      reporter: ["text", "lcov"],
    },
    globals: false,
  },
});
