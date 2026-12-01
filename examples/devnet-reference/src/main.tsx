import { PrivyProvider } from "@privy-io/react-auth";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { loadConfig } from "./api.js";
import { App } from "./App.js";

const root = createRoot(document.getElementById("app") as HTMLElement);

loadConfig().then(
  (config) => {
    root.render(
      <StrictMode>
        <PrivyProvider
          appId={config.privyAppId}
          config={{ loginMethods: ["email"] }}
        >
          <App config={config} />
        </PrivyProvider>
      </StrictMode>,
    );
  },
  (error: unknown) => {
    root.render(
      <p>
        Could not load /api/config:{" "}
        {error instanceof Error ? error.message : "unknown error"}. Is server.ts
        running?
      </p>,
    );
  },
);
