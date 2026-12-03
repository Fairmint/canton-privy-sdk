/**
 * The approval prompt of a Canton Coin transfer, as DA's wallet-sdk 1.7.0 builds it (`npm run fixtures:token-standard`,
 * fixture `da-wallet-sdk:v1.transfer.amulet`). This test is the source of the "What the user sees" section of
 * docs/signing-boundary.md: it pins the exact text, and fails when the describer or the page changes without the other.
 */
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  type CantonPrivySigningIntent,
  describeCantonPrivySigningIntent,
} from "../../../src/index.js";
import { readPreparedExternalCalls } from "../../../src/internal/prepared-transaction.js";
import { tokenStandardFixture } from "../../fixtures/token-standard/index.js";
import { CAPTURED_V4_PREPARED_TRANSACTIONS } from "../../vectors/prepared-transactions.js";

const AMULET_TRANSFER = tokenStandardFixture(
  "da-wallet-sdk:v1.transfer.amulet",
);
const SENDER =
  "alice::12204444444444444444444444444444444444444444444444444444444444444444";
const RECEIVER =
  "bob::12203333333333333333333333333333333333333333333333333333333333333333";
const DSO =
  "dso::12205555555555555555555555555555555555555555555555555555555555555555";
const SYNCHRONIZER =
  "fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777";
const cid = (tag: string) => `00${tag.repeat(32)}`;

function amuletTransferIntent(): CantonPrivySigningIntent {
  const [command, ...rest] = AMULET_TRANSFER.commands;
  if (command === undefined) throw new Error("The fixture has no command");
  return {
    kind: "transaction",
    partyId: SENDER,
    commandId: "amulet-transfer-1",
    commands: [command, ...rest],
    disclosedContracts: AMULET_TRANSFER.disclosedContracts,
    // Only the expiry is shown: five minutes after the fixtures' clock (2026-11-20T12:00:00Z).
    prepared: {
      expiresAt: "2026-11-20T12:05:00.000Z",
    } as Extract<CantonPrivySigningIntent, { kind: "transaction" }>["prepared"],
  };
}

/** The first ```text block of the page's "What the user sees" section. */
function documentedPrompt(): string {
  const page = readFileSync(
    new URL("../../../docs/signing-boundary.md", import.meta.url),
    "utf8",
  );
  const section = page
    .split(/^## /mu)
    .find((part) => part.startsWith("What the user sees\n"));
  if (section === undefined) throw new Error("No 'What the user sees' section");
  const block = /^```text\n([\s\S]*?)\n```$/mu.exec(section);
  if (block?.[1] === undefined) throw new Error("No ```text block in it");
  return block[1];
}

describe("what the user sees: a Canton Coin transfer from DA wallet-sdk 1.7.0", () => {
  it("is the fixture the page names: wallet-sdk's Amulet transfer, read as a transfer", () => {
    expect(AMULET_TRANSFER.action).toBe("transfer");
    expect(AMULET_TRANSFER.actAs).toEqual([SENDER]);
    expect(AMULET_TRANSFER.registry?.path).toBe(
      "/registry/transfer-instruction/v1/transfer-factory",
    );
  });

  it("has this exact title, button, summary and lines", () => {
    const described = describeCantonPrivySigningIntent(amuletTransferIntent());
    expect(described.title).toBe("Send tokens");
    expect(described.buttonText).toBe("Send");
    expect(described.description.split("\n")[0]).toBe(
      `Send 25.0 of instrument "Amulet" to ${RECEIVER}.`,
    );
    const disclosed = (tag: string, templateId: string) =>
      JSON.stringify({
        contractId: cid(tag),
        templateId,
        synchronizerId: SYNCHRONIZER,
      });
    expect(described.lines).toEqual([
      ["Action", "Send tokens"],
      ["Amount", "25.0"],
      ["Instrument", "Amulet"],
      ["Instrument admin", DSO],
      ["From", "you"],
      ["To", RECEIVER],
      ["Memo", "dinner"],
      ["Requested at", "2026-11-20T11:59:00.000Z"],
      ["Offer expires", "2026-11-21T12:00:00.000Z"],
      ["Factory", cid("ea")],
      ["Input holdings", cid("c1")],
      [
        "Choice context",
        JSON.stringify({
          "amulet-rules": { tag: "AV_ContractId", value: cid("ae") },
          "open-round": { tag: "AV_ContractId", value: cid("af") },
          "external-party-config-state": {
            tag: "AV_ContractId",
            value: cid("ec"),
          },
        }),
      ],
      [
        "Disclosed contract 1",
        disclosed("ae", "#splice-amulet:Splice.AmuletRules:AmuletRules"),
      ],
      [
        "Disclosed contract 2",
        disclosed("af", "#splice-amulet:Splice.Round:OpenMiningRound"),
      ],
      [
        "Disclosed contract 3",
        disclosed(
          "ec",
          "#splice-amulet:Splice.ExternalPartyConfigState:ExternalPartyConfigState",
        ),
      ],
      [
        "Disclosed contract 4",
        disclosed(
          "ea",
          "#splice-amulet:Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
        ),
      ],
      ["Party", SENDER],
      ["Expires", "2026-11-20T12:05:00.000Z"],
    ]);
  });

  it("is the text docs/signing-boundary.md shows, verbatim", () => {
    const described = describeCantonPrivySigningIntent(amuletTransferIntent());
    expect(documentedPrompt()).toBe(described.description);
  });
});

describe("what the user sees: an external call (hashing scheme V4)", () => {
  it("is the text docs/signing-boundary.md shows for the call of DA's v4-external-call vector", () => {
    const vector = CAPTURED_V4_PREPARED_TRANSACTIONS.find(
      (candidate) => candidate.id === "v4-external-call",
    );
    if (vector === undefined) throw new Error("no vector");
    const read = readPreparedExternalCalls(vector.preparedTransaction);
    if (!read.ok) throw new Error("unreadable");
    const intent = amuletTransferIntent();
    if (intent.kind !== "transaction") throw new Error("not a transaction");
    const described = describeCantonPrivySigningIntent({
      ...intent,
      prepared: { ...intent.prepared, externalCalls: read.externalCalls },
    });
    expect(described.description.split("\n")[0]).toBe(
      `Send 25.0 of instrument "Amulet" to ${RECEIVER}. The transaction also makes 1 external call to the participant's extensions, shown below; the wallet does not interpret them.`,
    );
    const page = readFileSync(
      new URL("../../../docs/signing-boundary.md", import.meta.url),
      "utf8",
    );
    const section = page.split(/^### External calls\n/mu)[1] ?? "";
    const block = /^```text\n([\s\S]*?)\n```$/mu.exec(section)?.[1];
    expect(block).toBe(
      described.lines
        .filter(([label]) => label.startsWith("External call"))
        .map(([label, value]) => `${label}: ${value}`)
        .join("\n"),
    );
  });
});
