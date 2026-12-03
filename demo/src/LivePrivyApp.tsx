import { PrivyProvider } from "@privy-io/react-auth";

import { App } from "./App";
import { useLivePrivyWallet } from "./useLivePrivyWallet";

/**
 * The page with live Privy: Privy's own provider around it, and the user's real `canton` wallet in place of the
 * simulated one. Loaded only in live mode, so the simulated page never downloads Privy.
 */
export function LivePrivyApp({ appId }: { readonly appId: string }) {
  document.title = "Canton + Privy Playground (live Privy)";
  return (
    // Email login only: the app's Privy dashboard must enable it, and allow this page's origin.
    <PrivyProvider appId={appId} config={{ loginMethods: ["email"] }}>
      <App liveAvailable privyMode="live" usePrivyWallet={useLivePrivyWallet} />
    </PrivyProvider>
  );
}
