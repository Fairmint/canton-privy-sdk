/**
 * The onboarding check fails closed whatever `@fairmint/canton-protocol/topology` answers: every rejection is a refusal
 * with a reason, nothing it rejects with escapes, and a hash it did not verify is never accepted.
 */
import { CantonProtocolError } from "@fairmint/canton-protocol/topology";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { singleHosting } from "../../../src/internal/party-hosting.js";
import { checkPartyTopology } from "../../../src/server/party-topology.js";
import {
  GENERATED_TOPOLOGY,
  GENERATED_TOPOLOGY_PARTICIPANT_UID,
  GENERATED_TOPOLOGY_PARTY_ID,
  GENERATED_TOPOLOGY_PUBLIC_KEY,
} from "../../vectors/topology.js";

const verify = vi.hoisted(() => vi.fn());

vi.mock("@fairmint/canton-protocol/topology", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@fairmint/canton-protocol/topology")
  >()),
  verifyPartyOnboardingTopology: verify,
}));

const EXPECTED = {
  partyId: GENERATED_TOPOLOGY_PARTY_ID,
  publicKeyDer: GENERATED_TOPOLOGY_PUBLIC_KEY,
  hosting: singleHosting(GENERATED_TOPOLOGY_PARTICIPANT_UID),
};
const VECTOR = GENERATED_TOPOLOGY.v31;
const HASH = Buffer.from(VECTOR.multiHash, "base64").toString("hex");

const run = (hash: string = HASH) =>
  checkPartyTopology(VECTOR.topologyTransactions, hash, EXPECTED);

describe("checkPartyTopology over canton-protocol", () => {
  beforeEach(() => {
    verify.mockReset();
  });

  it("passes this package's onboarding policy as the expectation", () => {
    verify.mockReturnValue({ multiHash: HASH });
    expect(run()).toEqual({
      ok: true,
      multiHashHex: HASH,
      hosting: EXPECTED.hosting,
    });
    expect(verify).toHaveBeenCalledTimes(1);
    const [input] = verify.mock.calls[0] as [Record<string, unknown>];
    expect(input).toMatchObject({
      transactions: VECTOR.topologyTransactions,
      multiHash: HASH,
      expected: {
        partyId: EXPECTED.partyId,
        threshold: 1,
        participants: [
          {
            participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
            permission: "CONFIRMATION",
          },
        ],
        keyUsages: ["NAMESPACE", "PROTOCOL", "PROOF_OF_OWNERSHIP"],
      },
    });
    expect(
      Buffer.from(
        (input["expected"] as { publicKey: Uint8Array }).publicKey,
      ).toString("base64"),
    ).toBe(EXPECTED.publicKeyDer);
  });

  it("maps each canton-protocol refusal to its reason, with the error as the cause", () => {
    const cases: [CantonProtocolError, string][] = [
      [new CantonProtocolError("UNDECODABLE", "undecodable"), "undecodable"],
      [new CantonProtocolError("UNSUPPORTED", "unsupported"), "undecodable"],
      [
        new CantonProtocolError("UNEXPECTED", "unexpected", { field: "party" }),
        "unexpected",
      ],
      [
        new CantonProtocolError("HASH_MISMATCH", "mismatch", {
          field: "multiHash",
        }),
        "mismatch",
      ],
      [
        new CantonProtocolError("INVALID_INPUT", "hash", {
          field: "multiHash",
        }),
        "mismatch",
      ],
      [
        new CantonProtocolError("INVALID_INPUT", "key", {
          field: "expected.publicKey",
        }),
        "unexpected",
      ],
      [
        new CantonProtocolError("INVALID_INPUT", "transactions", {
          field: "transactions",
        }),
        "unexpected",
      ],
    ];
    for (const [error, reason] of cases) {
      verify.mockImplementation(() => {
        throw error;
      });
      expect(run(), error.code).toEqual({ ok: false, reason, cause: error });
    }
  });

  it("refuses, without its message, anything else canton-protocol throws", () => {
    for (const thrown of [
      new TypeError("secret-value"),
      "secret-value",
      undefined,
    ]) {
      verify.mockImplementation(() => {
        throw thrown;
      });
      const result = run();
      expect(result).toMatchObject({ ok: false, reason: "undecodable" });
      expect(!result.ok && result.cause).toBeInstanceOf(Error);
      expect(!result.ok && result.cause.message).not.toContain("secret");
    }
  });

  it("never accepts a hash other than the participant's, nor a malformed one, whatever canton-protocol answers", () => {
    verify.mockReturnValue({ multiHash: `1220${"11".repeat(32)}` });
    expect(run()).toMatchObject({ ok: false, reason: "mismatch" });
    for (const malformed of [HASH.toUpperCase(), "", `${HASH}00`]) {
      verify.mockReturnValue({ multiHash: malformed });
      expect(run(malformed), malformed).toMatchObject({
        ok: false,
        reason: "mismatch",
      });
      // The malformed hash is never what canton-protocol is asked to verify: it is left out.
      expect(
        "multiHash" in (verify.mock.lastCall?.[0] as Record<string, unknown>),
      ).toBe(false);
    }
  });
});
