import "@mantine/core/styles.css";
import { Anchor, Container, MantineProvider, Text } from "@mantine/core";
import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { privyModeHref, readPrivyMode } from "./privyMode";
import { theme } from "./theme";
import { useSimulatedPrivyWallet } from "./useSimulatedPrivyWallet";

const root = document.querySelector<HTMLDivElement>("#app");
if (!root) throw new Error("Missing #app root.");
const render = (page: ReactNode) =>
  createRoot(root).render(
    <StrictMode>
      <MantineProvider defaultColorScheme="auto" theme={theme}>
        {page}
      </MantineProvider>
    </StrictMode>,
  );

/** Shown when the live Privy mode's code cannot load: the simulated mode needs none of it. */
function LiveModeLoadError() {
  return (
    <Container py="xl" role="alert">
      <Text>
        The live Privy mode could not load. Reload the page, or{" "}
        <Anchor href={privyModeHref("simulated", window.location.href)}>
          use the simulated mode
        </Anchor>
        .
      </Text>
    </Container>
  );
}

// A Privy app ID is public (every Privy web app ships one); the app secret never reaches the browser.
const privyAppId = import.meta.env.VITE_PRIVY_APP_ID;

if (
  privyAppId &&
  readPrivyMode(privyAppId, window.location.search) === "live"
) {
  void import("./LivePrivyApp").then(
    ({ LivePrivyApp }) => render(<LivePrivyApp appId={privyAppId} />),
    (error: unknown) => {
      // A chunk that failed to load (a deploy replaced it, the network dropped): say so, never a blank page.
      console.error("The live Privy mode failed to load.", error);
      render(<LiveModeLoadError />);
    },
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
