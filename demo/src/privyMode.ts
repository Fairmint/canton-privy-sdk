/**
 * Which Privy the page uses. `live`: real Privy login and the user's real Privy `canton` embedded wallet, which raw-signs
 * the real prepared hashes (the participant, registry and backend stay simulated). `simulated`: an in-memory stand-in for
 * Privy. Live needs a Privy app ID at build time (`privy.config.json`, or `VITE_PRIVY_APP_ID`); without one the page is simulated only.
 */
export type PrivyMode = "live" | "simulated";

/** Live when the build has a Privy app ID, unless the URL asks for `?privy=simulated`. */
export function readPrivyMode(
  appId: string | undefined,
  search: string,
): PrivyMode {
  if (!appId) return "simulated";
  return new URLSearchParams(search).get("privy") === "simulated"
    ? "simulated"
    : "live";
}

/** This page's URL in the other mode: `?privy=simulated`, or without the parameter (live, the default). */
export function privyModeHref(mode: PrivyMode, href: string): string {
  const url = new URL(href);
  if (mode === "simulated") url.searchParams.set("privy", "simulated");
  else url.searchParams.delete("privy");
  return `${url.pathname}${url.search}${url.hash}`;
}
