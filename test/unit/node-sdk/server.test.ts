/** `createNodeSdkCantonPrivyServer`: the one-call server over node-sdk's client (deleted with `/node-sdk`). */
import { describe, expect, it } from "vitest";

import { createNodeSdkCantonPrivyServer } from "../../../src/node-sdk.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  createTestLedger,
} from "../../support/index.js";

const URL_ = "https://app.example/api/canton";

describe("createNodeSdkCantonPrivyServer", () => {
  const base = {
    audience: AUDIENCE,
    networkId: "canton:devnet",
    secret: SECRET,
    synchronizerId: SYNCHRONIZER,
    authenticate: async () => null,
    policy: { writes: () => false, account: async () => null },
  };
  const ledgerClient = {
    getApiUrl: () => "https://participant.example",
    makeGetRequest: async <T>() => ({}) as T,
    makePostRequest: async <T>() => ({}) as T,
  };

  it("refuses a hashingSchemeVersion other than V2 or V3", async () => {
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V4",
      "V3",
      "",
      null,
    ]) {
      await expect(
        createNodeSdkCantonPrivyServer({
          ...base,
          ledgerClient,
          userId: "app-user",
          hashingSchemeVersion: hashingSchemeVersion as never,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });

  it("createNodeSdkCantonPrivyServer takes ledgerClient and userId, not ledger", async () => {
    await expect(
      createNodeSdkCantonPrivyServer({
        ...base,
        ledger: createTestLedger(),
        ledgerClient,
        userId: "u",
      } as never),
    ).rejects.toThrowError(/not ledger/u);
    await expect(
      createNodeSdkCantonPrivyServer({ ...base, ledgerClient } as never),
    ).rejects.toThrowError(/userId/u);
    await expect(
      createNodeSdkCantonPrivyServer({
        ...base,
        ledgerClient: {} as never,
        userId: "u",
      }),
    ).rejects.toThrowError(/LedgerJsonApiClient/u);
    // With ledgerClient, the node-sdk ports serve the backend and onboarding.
    const server = await createNodeSdkCantonPrivyServer({
      ...base,
      ledgerClient,
      userId: "app-user",
    });
    expect(typeof server.handle).toBe("function");
  });

  it("needs a configured party on ledgerClient to look the synchronizer up", async () => {
    const { synchronizerId: _synchronizerId, ...noSynchronizer } = base;
    await expect(
      createNodeSdkCantonPrivyServer({
        ...noSynchronizer,
        ledgerClient,
        userId: "app-user",
      }),
    ).rejects.toThrowError(/synchronizerId/u);
    await expect(
      createNodeSdkCantonPrivyServer({
        ...noSynchronizer,
        ledgerClient: {
          ...ledgerClient,
          getPartyId: () => {
            throw new Error("no party configured");
          },
        },
        userId: "app-user",
      }),
    ).rejects.toThrowError(/synchronizerId/u);
    const server = await createNodeSdkCantonPrivyServer({
      ...noSynchronizer,
      ledgerClient: { ...ledgerClient, getPartyId: () => "validator::1220ab" },
      userId: "app-user",
    });
    expect(typeof server.handle).toBe("function");
  });

  it("keeps onboarding off with parties: false", async () => {
    const caller = { subject: "s" };
    const off = await createNodeSdkCantonPrivyServer({
      ...base,
      authenticate: async () => caller,
      ledgerClient,
      userId: "app-user",
      parties: false,
    });
    const get = new Request(URL_, {
      method: "GET",
      headers: { authorization: "Bearer s" },
    });
    expect(await (await off.handle(get)).json()).toMatchObject({
      onboarding: false,
    });
  });
});
