/** Disclosed contracts as clients hand them over, including a token-standard registry's choice context. */
import { describe, expect, it } from "vitest";

import { parseCip103DisclosedContracts } from "../../../src/internal/cip103.js";

const contract = {
  templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
  contractId:
    "00aa00000000000000000000000000000000000000000000000000000000000000",
  createdEventBlob: "CgM=",
  synchronizerId: "global-domain::1220",
};

describe("parseCip103DisclosedContracts", () => {
  it("accepts a token-standard registry's debug fields and drops them", () => {
    const parsed = parseCip103DisclosedContracts([
      {
        ...contract,
        debugPackageName: "splice-amulet",
        debugPayload: { dso: "DSO::1220" },
        debugCreatedAt: "2026-12-01T18:14:00Z",
      },
    ]);
    expect(parsed).toEqual([contract]);
  });

  it("still refuses any other key, a missing contract id and a missing blob", () => {
    expect(
      parseCip103DisclosedContracts([{ ...contract, extra: 1 }]),
    ).toBeNull();
    const { contractId: _id, ...noId } = contract;
    expect(parseCip103DisclosedContracts([noId])).toBeNull();
    const { createdEventBlob: _blob, ...noBlob } = contract;
    expect(parseCip103DisclosedContracts([noBlob])).toBeNull();
  });
});
