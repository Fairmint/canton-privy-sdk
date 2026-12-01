/** `createNodeSdkPartyPort`: what only node-sdk's client sees (its request semantics); deleted with `/node-sdk`. */
import { describe, expect, it } from "vitest";

import { normalizeEd25519PublicKeyForCanton } from "@fairmint/canton-protocol/party";
import {
  createNodeSdkPartyPort,
  type CantonPrivyNodeSdkLedgerClient,
} from "../../../src/node-sdk.js";
import { createEd25519Key } from "../../support/index.js";

describe("createNodeSdkPartyPort request semantics", () => {
  it("generates the topology as a read and allocates as a mutation", async () => {
    const key = await createEd25519Key();
    const posts: { url: string; options: unknown }[] = [];
    const client: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>() => ({}) as T,
      makePostRequest: async <T, Body = unknown>(
        url: string,
        _body: Body,
        _config?: unknown,
        options?: unknown,
      ) => {
        posts.push({ url, options });
        return (
          url.endsWith("/generate-topology")
            ? {
                partyId: key.partyId,
                publicKeyFingerprint: key.fingerprint,
                topologyTransactions: ["dHg="],
                multiHash: "EiA=",
              }
            : { partyId: key.partyId }
        ) as T;
      },
    };
    const input = {
      partyId: key.partyId,
      partyHint: "alice",
      publicKeyDer: normalizeEd25519PublicKeyForCanton(key.publicKeyDer),
      publicKeyFingerprint: key.fingerprint,
      synchronizerId: "sync::1220",
    };
    const port = createNodeSdkPartyPort({ ledgerClient: client });
    await port.generateTopology(input);
    await port.allocate({
      ...input,
      multiHashHex: "1220",
      signatureBase64: "c2ln",
      topologyTransactions: ["dHg="],
      submissionId: "op-1",
    });
    expect(posts).toEqual([
      {
        url: "https://participant.example/v2/parties/external/generate-topology",
        options: { requestSemantics: "read" },
      },
      {
        url: "https://participant.example/v2/parties/external/allocate",
        options: undefined,
      },
    ]);
  });
});
