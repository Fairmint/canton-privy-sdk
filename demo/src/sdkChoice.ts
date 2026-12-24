import { useCallback, useState } from "react";

import { SDK_IDS, type SdkId } from "../integrations/tokenWallet.js";

/** The SDK path in `?sdk=`, or `wallet-sdk`, Canton's own. */
export function readSdkChoice(search: string = window.location.search): SdkId {
  const value = new URLSearchParams(search).get("sdk");
  return SDK_IDS.find((sdk) => sdk === value) ?? "wallet-sdk";
}

/** The URL of this page on another SDK path. */
export function sdkChoiceHref(sdk: SdkId): string {
  const url = new URL(window.location.href);
  url.searchParams.set("sdk", sdk);
  return `${url.pathname}${url.search}${url.hash}`;
}

/** The active SDK path, kept in `?sdk=` so a link opens the same path. */
export function useSdkChoice(): [SdkId, (sdk: SdkId) => void] {
  const [sdk, setSdk] = useState<SdkId>(() => readSdkChoice());
  const choose = useCallback((next: SdkId) => {
    setSdk(next);
    window.history.replaceState(window.history.state, "", sdkChoiceHref(next));
  }, []);
  return [sdk, choose];
}
