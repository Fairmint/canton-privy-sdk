import { describe, expect, it } from "vitest";

import { SDK_IDS } from "../integrations/tokenWallet.js";
import { BrowserSimulation } from "./browserSimulation";

describe("the static build's in-page app servers", () => {
  it.each(SDK_IDS)(
    "answers the %s path's routes in the page, with the server's errors",
    async (sdk) => {
      const simulation = new BrowserSimulation();
      const url =
        sdk === "node-sdk"
          ? "/api/node-sdk/ownership/challenge"
          : "/api/wallet-sdk/ownership/challenge";
      const response = await simulation.appFetch(sdk)(url, {
        method: "POST",
        body: JSON.stringify({ network: "devnet", partyId: "nobody::1220" }),
      });
      expect(response.status).toBe(404);
      await expect(response.json()).resolves.toStrictEqual({
        error: "Create the party first.",
      });
      const unknown = await simulation.appFetch(sdk)("/api/elsewhere", {
        method: "POST",
        body: "{}",
      });
      expect(unknown.status).toBe(404);
    },
  );
});
