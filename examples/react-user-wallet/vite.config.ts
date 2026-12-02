import { defineConfig } from "vite";

export default defineConfig({
  // The SDK is linked from the repository root, which has its own copies of react and Privy.
  // One copy of each must run, or Privy's context is not found.
  resolve: { dedupe: ["react", "react-dom", "@privy-io/react-auth"] },
});
