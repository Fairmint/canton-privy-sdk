import { fileURLToPath } from "node:url";

import { defineConfig, loadEnv, type ProxyOptions } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));

/** A public server that answers by Host name, as LocalNet's Scan and registry do. The user's token is not sent to it. */
const publicServer = (url: string | undefined): ProxyOptions => ({
  target: url ?? "http://scan.localhost:4000",
  changeOrigin: true,
  configure: (proxy) => {
    proxy.on("proxyReq", (request) => request.removeHeader("authorization"));
  },
});

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, here, "VITE_");
  return {
    server: {
      // The Gateway's config allows this origin only.
      port: 5173,
      strictPort: true,
      // The page reads both same-origin: no CORS.
      proxy: {
        "/registry": publicServer(env["VITE_REGISTRY_URL"]),
        "/api/scan": publicServer(env["VITE_SCAN_URL"]),
      },
    },
  };
});
