/**
 * The reference policy's tap rule against the submission the page and the LocalNet smoke send: wallet-sdk's
 * `AmuletRules_DevNet_Tap` (its template renamed to the package-name reference) with the disclosed contracts Scan
 * answers in package-ID form, after the command builder kept the tap's own (`isTapDisclosure`). And the non-CC example's
 * Note commands, as the page and the smoke build them.
 *
 *   npm test
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "@fairmint/canton-privy-sdk";

import { isTapDisclosure } from "../commands.js";
import { noteCreateCommand, noteEditCommand } from "../src/note-commands.js";
import type { ReferenceEnv } from "../env.js";
import { referencePolicy, type ReferenceCaller } from "../policy.js";

const PARTY = "alice::1220aa";
/** A Splice package id, as Scan names templates (64 lowercase hex characters). */
const PACKAGE =
  "c5203dee918350373a993328e345872113bd5f8c8f0f51967014d813e583ae66";
const SYNCHRONIZER = "global-domain::1220cc";
const ENV = { maxTapAmount: 1000 } as ReferenceEnv;

function disclosed(
  entity: string,
  contractId: string,
): Record<string, unknown> {
  return {
    templateId: `${PACKAGE}:${entity}`,
    contractId,
    createdEventBlob: "AAAA",
    synchronizerId: SYNCHRONIZER,
  };
}

/** What the registry's transfer-factory choice context discloses, which wallet-sdk's tap hands over whole. */
const TRANSFER_FACTORY_CONTEXT = [
  disclosed("Splice.AmuletRules:AmuletRules", "00a1"),
  disclosed("Splice.Round:OpenMiningRound", "00a2"),
  disclosed("Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules", "00a3"),
  disclosed("Splice.ExternalPartyConfigState:ExternalPartyConfigState", "00a4"),
];

function tap(amount = "10.0000000000", receiver = PARTY): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
      contractId: "00a1",
      choice: "AmuletRules_DevNet_Tap",
      choiceArgument: { receiver, amount, openRound: "00a2" },
    },
  } as unknown as Cip103Command;
}

async function check(
  command: Cip103Command,
  disclosedContracts: readonly Record<string, unknown>[],
): Promise<unknown> {
  const policy = referencePolicy(ENV).commands;
  assert.ok(policy);
  const caller: ReferenceCaller = { subject: "did:privy:alice", identity: {} };
  return policy.check({
    operation: "prepare",
    caller,
    account: { partyId: PARTY, publicKeyDer: "AA", organization: false },
    commands: [command],
    disclosedContracts:
      disclosedContracts as unknown as readonly Cip103DisclosedContract[],
    ledger: { read: () => Promise.resolve({}) },
  });
}

describe("the tap rule", () => {
  it("allows the tap with the AmuletRules and the open round disclosed", async () => {
    const kept = TRANSFER_FACTORY_CONTEXT.filter(isTapDisclosure);
    assert.deepEqual(
      kept.map((contract) => contract["contractId"]),
      ["00a1", "00a2"],
    );
    assert.deepEqual(await check(tap(), kept), { allow: true });
  });

  it("refuses the rest of the transfer-factory context", async () => {
    assert.deepEqual(await check(tap(), TRANSFER_FACTORY_CONTEXT), {
      allow: false,
      code: "DISCLOSED_CONTRACT_REFUSED",
      reason:
        "Disclosed contract 2 is of a template no rule of the submission's commands expects.",
    });
  });

  it("still refuses another receiver and an amount over the limit", async () => {
    const kept = TRANSFER_FACTORY_CONTEXT.filter(isTapDisclosure);
    for (const command of [tap("10", "bob::1220bb"), tap("1000.0000000001")]) {
      const decision = await check(command, kept);
      assert.ok(
        typeof decision === "object" &&
          decision !== null &&
          (decision as { allow?: unknown }).allow === false,
      );
    }
  });
});

describe("the Note rules (examples/daml)", () => {
  it("allow the page's create of the caller's own note and its Note_Edit", async () => {
    assert.deepEqual(await check(noteCreateCommand(PARTY, "Buy milk"), []), {
      allow: true,
    });
    assert.deepEqual(await check(noteEditCommand("00n1", "Buy oat milk"), []), {
      allow: true,
    });
  });

  it("refuse a note owned by another party", async () => {
    const decision = await check(noteCreateCommand("bob::1220bb", "x"), []);
    assert.equal((decision as { allow?: unknown }).allow, false);
  });
});
