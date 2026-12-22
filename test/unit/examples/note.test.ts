/** The non-Canton-Coin example (examples/daml): its rules allow, refuse and describe the Note package's commands. */
import { describe, expect, it } from "vitest";

import {
  type CantonPrivySigningIntent,
  type Cip103Account,
  type Cip103Command,
  type Cip103DisclosedContract,
  describeCantonPrivySigningIntent,
} from "../../../src/index.js";
import {
  allowChoices,
  type CantonPrivyCommandDecision,
} from "../../../src/server.js";
import {
  MAX_NOTE_LENGTH,
  NOTE_RULES,
  NOTE_TEMPLATE,
} from "../../../examples/daml/note-policy.js";

const ALICE = `alice::1220${"a".repeat(64)}`;
const BOB = `bob::1220${"b".repeat(64)}`;
const ACCOUNT: Cip103Account = { partyId: ALICE, publicKeyDer: "unused" };
const NO_LEDGER = {
  read: async () => {
    throw new Error("not read");
  },
};

const policy = allowChoices(NOTE_RULES);

function check(
  commands: readonly Cip103Command[],
  disclosedContracts: readonly Cip103DisclosedContract[] = [],
): Promise<CantonPrivyCommandDecision> {
  return policy.check({
    operation: "prepare",
    caller: undefined,
    account: ACCOUNT,
    commands,
    disclosedContracts,
    ledger: NO_LEDGER,
  });
}

function edit(
  choiceArgument: unknown,
  templateId = NOTE_TEMPLATE,
): Cip103Command {
  return {
    ExerciseCommand: {
      templateId,
      contractId: "00n1",
      choice: "Note_Edit",
      choiceArgument,
    },
  };
}

function create(createArguments: unknown): Cip103Command {
  return { CreateCommand: { templateId: NOTE_TEMPLATE, createArguments } };
}

describe("examples/daml Note rules", () => {
  it("allow a valid Note_Edit and a create of the caller's own note", async () => {
    await expect(check([edit({ newText: "Buy milk" })])).resolves.toEqual({
      allow: true,
    });
    await expect(
      check([create({ owner: ALICE, text: "Buy milk" })]),
    ).resolves.toEqual({ allow: true });
    // The bound is in code points, as Daml's DA.Text.length counts them.
    await expect(
      check([edit({ newText: "\u{1F600}".repeat(MAX_NOTE_LENGTH) })]),
    ).resolves.toEqual({ allow: true });
  });

  it("refuse a note owned by another party (the wrong controller)", async () => {
    await expect(
      check([create({ owner: BOB, text: "Buy milk" })]),
    ).resolves.toMatchObject({ allow: false });
  });

  it("refuse an oversized, empty or malformed text, and extra fields", async () => {
    for (const choiceArgument of [
      { newText: "x".repeat(MAX_NOTE_LENGTH + 1) },
      { newText: "" },
      { newText: 42 },
      { newText: "Buy milk", owner: BOB },
      {},
      null,
    ]) {
      await expect(check([edit(choiceArgument)])).resolves.toMatchObject({
        allow: false,
      });
    }
    await expect(
      check([create({ owner: ALICE, text: "x".repeat(MAX_NOTE_LENGTH + 1) })]),
    ).resolves.toMatchObject({ allow: false });
  });

  it("refuse another choice and the package-id form of the template", async () => {
    await expect(
      check([
        {
          ExerciseCommand: {
            templateId: NOTE_TEMPLATE,
            contractId: "00n1",
            choice: "Archive",
            choiceArgument: {},
          },
        },
      ]),
    ).resolves.toMatchObject({ allow: false });
    await expect(
      check([edit({ newText: "Buy milk" }, `${"c".repeat(64)}:Note:Note`)]),
    ).resolves.toMatchObject({ allow: false });
  });

  it("refuse any disclosed contract before the ledger", async () => {
    await expect(
      check(
        [edit({ newText: "Buy milk" })],
        [
          {
            templateId: NOTE_TEMPLATE,
            contractId: "00n2",
            createdEventBlob: "YmxvYg==",
          },
        ],
      ),
    ).resolves.toMatchObject({
      allow: false,
      code: "DISCLOSED_CONTRACT_REFUSED",
    });
  });

  const intentOf = (command: Cip103Command): CantonPrivySigningIntent => ({
    kind: "transaction",
    partyId: ALICE,
    commandId: "cmd-1",
    commands: [command],
    disclosedContracts: [],
    prepared: {
      expiresAt: "2026-12-01T12:05:00.000Z",
    } as Extract<CantonPrivySigningIntent, { kind: "transaction" }>["prepared"],
  });

  it("give the app's prompt for a create, with the owner and text in full", () => {
    const described = describeCantonPrivySigningIntent(
      intentOf(create({ owner: ALICE, text: "Buy milk" })),
      { describers: NOTE_RULES },
    );
    expect(described.title).toBe("Create note");
    expect(described.buttonText).toBe("Create note");
    expect(described.lines).toEqual([
      ["Action", "Create note"],
      ["Owner", ALICE],
      ["Text", "Buy milk"],
      ["Template", NOTE_TEMPLATE],
      ["Party", ALICE],
      ["Expires", "2026-12-01T12:05:00.000Z"],
    ]);
    // Arguments that are not a note's are shown raw.
    expect(
      describeCantonPrivySigningIntent(
        intentOf(create({ owner: ALICE, text: "Buy milk", extra: BOB })),
        { describers: NOTE_RULES },
      ).title,
    ).toBe("Approve Canton transaction");
  });

  it("give the app's prompt for Note_Edit when passed as a describer", () => {
    const intent = intentOf(edit({ newText: "Buy milk" }));
    const described = describeCantonPrivySigningIntent(intent, {
      describers: NOTE_RULES,
    });
    expect(described.title).toBe("Edit note");
    expect(described.description).toContain(
      "Replace your note's text with: Buy milk",
    );
    expect(described.buttonText).toBe("Save note");
    const lines = Object.fromEntries(
      described.details.map((line) => [line.label, line.value]),
    );
    expect(lines).toMatchObject({
      "New text": "Buy milk",
      Template: NOTE_TEMPLATE,
      Choice: "Note_Edit",
      Contract: "00n1",
    });
    // Without the describer the command is shown raw.
    expect(describeCantonPrivySigningIntent(intent).title).toBe(
      "Approve Canton transaction",
    );
  });
});
