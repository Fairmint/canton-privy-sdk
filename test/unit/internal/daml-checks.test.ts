/**
 * The SDK's contract-ID, amount and command-ID checks are canton-protocol's `./daml` (0.4.0) and its token reader
 * (`./token-standard`, 0.6.0): V1 contract IDs only, positive `Numeric 10` amounts (Daml-LF's `100.` form too),
 * `LedgerString` command IDs without surrounding spaces.
 */
import { describe, expect, it } from "vitest";

import { isCip103CommandId } from "../../../src/internal/cip103.js";
import { decimalUnits } from "../../../src/server/organization/token-actions.js";
import { parseNumeric } from "@fairmint/canton-protocol/daml";
import {
  parseCantonTokenCommand,
  TRANSFER_INSTRUCTION_INTERFACE,
} from "@fairmint/canton-protocol/token-standard";

/** A token amount as canton-protocol's token reader takes it: a positive `Numeric 10`. */
const isAmount = (value: string): boolean =>
  (parseNumeric(value)?.units ?? 0n) > 0n;

const accept = (contractId: string): unknown =>
  parseCantonTokenCommand({
    ExerciseCommand: {
      templateId: TRANSFER_INSTRUCTION_INTERFACE,
      contractId,
      choice: "TransferInstruction_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  });

describe("Daml value checks from canton-protocol", () => {
  it("reads a V1 contract ID and refuses anything shorter, longer, uppercase or of another version", () => {
    const v1 = `00${"ab".repeat(32)}`;
    expect(accept(v1)).not.toBeNull();
    expect(accept(v1 + "cd".repeat(94))).not.toBeNull();
    for (const contractId of [
      "00d1",
      v1.toUpperCase(),
      `01${"ab".repeat(32)}`,
      v1 + "c",
      v1 + "cd".repeat(95),
    ]) {
      expect(accept(contractId), contractId).toBeNull();
    }
  });

  it("takes positive Numeric 10 amounts, Daml-LF's 100. form included", () => {
    for (const amount of [
      "1",
      "100.",
      "12.5",
      "100.0000000000",
      "0.0000000001",
    ]) {
      expect(isAmount(amount), amount).toBe(true);
    }
    for (const amount of [
      "0",
      "0.0",
      "-1",
      "1.00000000001",
      "01",
      "1e3",
      "",
      "9".repeat(29),
    ]) {
      expect(isAmount(amount), amount).toBe(false);
    }
  });

  it("reads an organization proposal's amount as the token wallet does: 100, 100. and 100.0000000000 are one amount", () => {
    const units = 1_000_000_000_000n;
    for (const amount of ["100", "100.", "100.0000000000", " 100 "]) {
      expect(decimalUnits(amount), amount).toBe(units);
    }
    for (const amount of ["0", "-1", "007", "1.00000000001", "1e3"]) {
      expect(decimalUnits(amount), amount).toBeNull();
      expect(isAmount(amount.trim()), amount).toBe(false);
    }
  });

  it("takes Daml-LF LedgerString command IDs without surrounding spaces", () => {
    expect(isCip103CommandId("cmd-1:a/b#c.d_e f")).toBe(true);
    for (const id of ["", " cmd", "cmd ", "cmd+1", "é", "x".repeat(256)]) {
      expect(isCip103CommandId(id), id).toBe(false);
    }
  });
});
