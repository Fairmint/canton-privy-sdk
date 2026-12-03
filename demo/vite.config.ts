import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { env } from "node:process";

import { defineConfig, loadEnv } from "vite";

/** The playground's public Privy app id: `privy.config.json` (null: simulated), overridden by `VITE_PRIVY_APP_ID`. */
function privyAppId(mode: string): string {
  const config = JSON.parse(
    readFileSync(resolve(__dirname, "privy.config.json"), "utf8"),
  ) as { readonly appId: string | null };
  return (
    env.VITE_PRIVY_APP_ID?.trim() ||
    loadEnv(mode, __dirname, "VITE_").VITE_PRIVY_APP_ID?.trim() ||
    config.appId ||
    ""
  );
}

export default defineConfig(({ command, mode }) => ({
  // Static builds run the simulation in-browser (no `/api` server). The dev
  // server (`command === "serve"`) keeps talking to the Node simulation.
  base: env.DEMO_BASE_PATH || "/",
  define: {
    __DEMO_SIMULATED__: JSON.stringify(String(command === "build")),
    "import.meta.env.VITE_PRIVY_APP_ID": JSON.stringify(privyAppId(mode)),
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
        find: "@fairmint/canton-privy-sdk",
        replacement: resolve(__dirname, "../src/index.ts"),
      },
    ],
  },
}));
