/**
 * Fairmint's naming policy for new party hints (src/internal/party-hints.ts), which this package owns:
 * `@fairmint/canton-protocol` checks only Canton's rules. The expected answers were recorded from
 * @fairmint/canton-node-sdk 0.0.298 (`validateExternalPartyHint`, `suggestExternalPartyHint`), the code this policy was
 * ported from, so they stay fixed.
 */
import { describe, expect, it } from "vitest";

import {
  CANTON_PRIVY_DEFAULT_PARTY_HINT,
  CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH,
  suggestCantonPrivyPartyHint,
  validateCantonPrivyPartyHint,
} from "../../../src/index.js";
import {
  DEFAULT_PARTY_HINT,
  MAX_NEW_PARTY_HINT_LENGTH,
  suggestPartyHint,
  validateNewPartyHint,
} from "../../../src/internal/party-hints.js";

describe("party hint policy: new hints", () => {
  it("validates new hints as node-sdk 0.0.298 did", () => {
    for (const [hint, taken, expected] of [
      ["wallet", [], null],
      ["  wallet  ", ["wallet"], "taken"],
      ["", [], "empty"],
      ["   ", [], "empty"],
      ["x".repeat(40), [], null],
      ["x".repeat(41), [], "too-long"],
      ["-wallet", [], "charset"],
      ["_wallet", [], "charset"],
      ["wal let", [], "charset"],
      ["wal:let", [], "charset"],
      ["wal.let", [], "charset"],
      ["é", [], "charset"],
      ["a-b_C9", [], null],
      ["Wallet_2", ["wallet_2"], null],
      ["Wallet_2", ["Wallet_2"], "taken"],
      [undefined as unknown as string, [], "empty"],
    ] as const) {
      expect(validateNewPartyHint(hint, taken), String(hint)).toBe(expected);
      expect(validateCantonPrivyPartyHint(hint, taken), String(hint)).toBe(
        expected,
      );
    }
  });

  it("suggests hints as node-sdk 0.0.298 did: taken suffixes, NFKD accents, long and empty bases", () => {
    for (const [options, expected] of [
      [undefined, "wallet"],
      [{}, "wallet"],
      [{ base: "My App" }, "my-app"],
      [{ base: "Crème Brûlée ﬁ" }, "creme-brulee-fi"],
      [{ base: "---" }, "wallet"],
      [{ base: "" }, "wallet"],
      [{ base: "x".repeat(2_000) }, "x".repeat(24)],
      [{ base: `${"a".repeat(23)}-b` }, "a".repeat(23)],
      [
        { base: "wallet", taken: ["wallet", "wallet-2", "wallet-3"] },
        "wallet-4",
      ],
      [{ taken: new Set(["wallet"]) }, "wallet-2"],
      [{ base: 42 as unknown as string }, "wallet"],
    ] as const) {
      expect(suggestPartyHint(options), JSON.stringify(options)).toBe(expected);
      expect(
        suggestCantonPrivyPartyHint(options),
        JSON.stringify(options),
      ).toBe(expected);
    }
  });

  it("keeps node-sdk 0.0.298's constants", () => {
    expect(DEFAULT_PARTY_HINT).toBe("wallet");
    expect(CANTON_PRIVY_DEFAULT_PARTY_HINT).toBe("wallet");
    expect(MAX_NEW_PARTY_HINT_LENGTH).toBe(40);
    expect(CANTON_PRIVY_MAX_NEW_PARTY_HINT_LENGTH).toBe(40);
  });
});
