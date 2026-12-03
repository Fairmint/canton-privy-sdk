import { describe, expect, it } from "vitest";

import { privyModeHref, readPrivyMode } from "./privyMode";

describe("readPrivyMode", () => {
  it("is simulated without a Privy app ID, whatever the URL asks", () => {
    expect(readPrivyMode(undefined, "")).toBe("simulated");
    expect(readPrivyMode("", "?privy=live")).toBe("simulated");
  });

  it("is live by default with a Privy app ID", () => {
    expect(readPrivyMode("app-id", "")).toBe("live");
    expect(readPrivyMode("app-id", "?sdk=wallet-sdk")).toBe("live");
    expect(readPrivyMode("app-id", "?privy=live")).toBe("live");
  });

  it("switches back to the simulation with ?privy=simulated", () => {
    expect(readPrivyMode("app-id", "?privy=simulated&sdk=node-sdk")).toBe(
      "simulated",
    );
  });
});

describe("privyModeHref", () => {
  const page = "https://privy.canton.fairmint.com/?sdk=wallet-sdk#tokens";

  it("keeps the other parameters and the hash", () => {
    expect(privyModeHref("simulated", page)).toBe(
      "/?sdk=wallet-sdk&privy=simulated#tokens",
    );
    expect(
      privyModeHref(
        "live",
        "https://privy.canton.fairmint.com/?sdk=wallet-sdk&privy=simulated",
      ),
    ).toBe("/?sdk=wallet-sdk");
  });

  it("round-trips through readPrivyMode", () => {
    const simulated = new URL(privyModeHref("simulated", page), page);
    expect(readPrivyMode("app-id", simulated.search)).toBe("simulated");
    const live = new URL(privyModeHref("live", simulated.href), page);
    expect(readPrivyMode("app-id", live.search)).toBe("live");
  });
});
