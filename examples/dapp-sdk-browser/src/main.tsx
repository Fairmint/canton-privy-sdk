import { PrivyProvider } from "@privy-io/react-auth";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { config } from "./config";

const root = document.querySelector<HTMLDivElement>("#app");
if (!root) throw new Error("Missing #app root.");

createRoot(root).render(
  <StrictMode>
    <PrivyProvider
      appId={config.privyAppId}
      config={{ loginMethods: ["email"] }}
    >
      <App />
    </PrivyProvider>
  </StrictMode>,
);
