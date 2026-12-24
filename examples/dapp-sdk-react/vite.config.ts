import { fileURLToPath } from "node:url";

import { defineConfig, loadEnv } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "VITE_");
  return {
    // The page calls the backend same-origin through `/api`, so the backend needs no CORS headers.
    server: {
      proxy: { "/api": env["VITE_BACKEND_URL"] || "http://localhost:8787" },
    },
    // The SDK is linked from the repository root, which has its own copies of react and Privy.
    // One copy of each must run, or Privy's context is not found.
    resolve: { dedupe: ["react", "react-dom", "@privy-io/react-auth"] },
  };
});
