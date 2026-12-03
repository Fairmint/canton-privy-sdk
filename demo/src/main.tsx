import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { readPrivyMode } from "./privyMode";
import { useSimulatedPrivyWallet } from "./useSimulatedPrivyWallet";
import "./styles.css";

const root = document.querySelector<HTMLDivElement>("#app");
if (!root) throw new Error("Missing #app root.");
const render = (page: ReactNode) =>
  createRoot(root).render(<StrictMode>{page}</StrictMode>);

// A Privy app ID is public (every Privy web app ships one); the app secret never reaches the browser.
const privyAppId = import.meta.env.VITE_PRIVY_APP_ID;

if (
  privyAppId &&
  readPrivyMode(privyAppId, window.location.search) === "live"
) {
  void import("./LivePrivyApp").then(({ LivePrivyApp }) =>
    render(<LivePrivyApp appId={privyAppId} />),
  );
} else {
  render(
    <App
      liveAvailable={Boolean(privyAppId)}
      privyMode="simulated"
      usePrivyWallet={useSimulatedPrivyWallet}
    />,
  );
}
