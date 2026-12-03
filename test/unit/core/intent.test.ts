/** App describers and multi-command prompts of describeCantonPrivySigningIntent. */
import { describe, expect, it } from "vitest";

import {
  type CantonChoiceDescriber,
  CantonPrivyError,
  type CantonPrivySigningIntent,
  type Cip103Command,
  describeCantonPrivySigningIntent,
} from "../../../src/index.js";

const ALICE = `alice::1220${"a".repeat(64)}`;
const BOB = `bob::1220${"b".repeat(64)}`;
const ADMIN = `registrar::1220${"1".repeat(64)}`;
const EXTRA_ARGS = { context: { values: {} }, meta: { values: {} } };
const NOTE = "#fairmint-note:Fairmint.Note:Note";
const NOTE_PACKAGE = "c".repeat(64);

function intent(
  commands: readonly [Cip103Command, ...Cip103Command[]],
): CantonPrivySigningIntent {
  return {
    kind: "transaction",
    partyId: ALICE,
    commandId: "cmd-1",
    commands,
    disclosedContracts: [],
    prepared: {
      expiresAt: "2026-11-24T12:05:00.000Z",
    } as Extract<CantonPrivySigningIntent, { kind: "transaction" }>["prepared"],
  };
}

function exercise(
  templateId: string,
  choice: string,
  choiceArgument: unknown,
  contractId = "00n1",
): Cip103Command {
  return {
    ExerciseCommand: { templateId, contractId, choice, choiceArgument },
  };
}

const giveNote = exercise(NOTE, "Note_Give", { newOwner: BOB });

const noteDescriber: CantonChoiceDescriber = {
  templateId: NOTE,
  choice: "Note_Give",
  describe: (argument) => {
    const { newOwner } = argument as { newOwner: string };
    return {
      title: "Give note",
      description: `Give your note to ${newOwner}.`,
      buttonText: "Give",
      details: [{ label: "New owner", value: newOwner }],
    };
  },
};

const transfer: Cip103Command = exercise(
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
  "TransferFactory_Transfer",
  {
    expectedAdmin: ADMIN,
    transfer: {
      sender: ALICE,
      receiver: BOB,
      amount: "1.5",
      instrumentId: { admin: ADMIN, id: "CNTN" },
      requestedAt: "2026-11-24T12:00:00Z",
      executeBefore: "2026-11-25T12:00:00Z",
      inputHoldingCids: [
        "00a100000000000000000000000000000000000000000000000000000000000000",
      ],
      meta: { values: {} },
    },
    extraArgs: EXTRA_ARGS,
  },
  "00fa00000000000000000000000000000000000000000000000000000000000000",
);

const value = (
  described: ReturnType<typeof describeCantonPrivySigningIntent>,
  label: string,
) => described.details.find((line) => line.label === label)?.value;

const isRaw = (
  described: ReturnType<typeof describeCantonPrivySigningIntent>,
) =>
  described.title === "Approve Canton transaction" &&
  value(described, "Command") !== undefined;

describe("app describers", () => {
  it("describe the app's own choice in its words, with the template, choice and contract the SDK writes", () => {
    const described = describeCantonPrivySigningIntent(intent([giveNote]), {
      describers: [noteDescriber],
    });
    expect(described.title).toBe("Give note");
    expect(described.buttonText).toBe("Give");
    expect(described.description.split("\n")[0]).toBe(
      `Give your note to ${BOB}.`,
    );
    expect(described.lines).toEqual([
      ["Action", "Give note"],
      ["New owner", BOB],
      ["Template", NOTE],
      ["Choice", "Note_Give"],
      ["Contract", "00n1"],
      ["Party", ALICE],
      ["Expires", "2026-11-24T12:05:00.000Z"],
    ]);
  });

  it("match the package-id form only against a command written with that package id", () => {
    const describer: CantonChoiceDescriber = {
      ...noteDescriber,
      templateId: {
        packageId: NOTE_PACKAGE,
        module: "Fairmint.Note",
        entity: "Note",
      },
    };
    const byId = exercise(`${NOTE_PACKAGE}:Fairmint.Note:Note`, "Note_Give", {
      newOwner: BOB,
    });
    expect(
      describeCantonPrivySigningIntent(intent([byId]), {
        describers: [describer],
      }).title,
    ).toBe("Give note");
    // The package-name reference is not resolved to an id (that would need the ledger): shown raw.
    expect(
      isRaw(
        describeCantonPrivySigningIntent(intent([giveNote]), {
          describers: [describer],
        }),
      ),
    ).toBe(true);
  });

  it("leave an unknown choice, an unknown template or another command kind as raw JSON", () => {
    for (const command of [
      exercise(NOTE, "Note_Burn", {}),
      exercise("#other:Fairmint.Note:Note", "Note_Give", { newOwner: BOB }),
      { CreateCommand: { templateId: NOTE, createArguments: {} } },
      {
        CreateAndExerciseCommand: {
          templateId: NOTE,
          createArguments: {},
          choice: "Note_Give",
          choiceArgument: { newOwner: BOB },
        },
      },
    ] satisfies Cip103Command[]) {
      const described = describeCantonPrivySigningIntent(intent([command]), {
        describers: [noteDescriber],
      });
      expect(isRaw(described)).toBe(true);
    }
  });

  it("fall back to raw JSON when the describer throws or returns an invalid prompt, never partly used", () => {
    const bad: CantonChoiceDescriber["describe"][] = [
      () => {
        throw new Error("boom");
      },
      () => null as never,
      () => ({ title: "", description: "x", buttonText: "Give" }),
      () => ({ title: "Give\nnote", description: "x", buttonText: "Give" }),
      () => ({ title: "Give note", description: "", buttonText: "Give" }),
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "x".repeat(41),
      }),
      // A label that poses as one the SDK writes, or as a `Label: value` line.
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: [{ label: "Party", value: "you" }],
      }),
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: [{ label: "To: bob", value: "x" }],
      }),
      // The reserved check is on the leading words, without case, punctuation or extra spaces.
      ...[
        "Party.",
        "Warning.",
        "party hint",
        "Command  2 of 2",
        "Command 1 of 2 (x)",
        "Command 2 of 2.",
        "Choice context",
        "Not described",
        "JSON-ish",
        "Amount ",
        " Amount",
      ].map((label) => () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: [{ label, value: "x" }],
      })),
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: [{ label: "Amount", value: 5 as unknown as string }],
      }),
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: Array.from({ length: 33 }, (_, i) => ({
          label: `Line ${String(i)}`,
          value: "x",
        })),
      }),
      // Too large to show in full: not cut, not used.
      () => ({
        title: "Give note",
        description: "x".repeat(1_025),
        buttonText: "Give",
      }),
    ];
    for (const describe of bad) {
      const described = describeCantonPrivySigningIntent(intent([giveNote]), {
        describers: [{ ...noteDescriber, describe }],
      });
      expect(isRaw(described)).toBe(true);
      expect(value(described, "Command")).toContain("Note_Give");
    }
  });

  it("show the app's values losslessly, with the warning", () => {
    const described = describeCantonPrivySigningIntent(intent([giveNote]), {
      describers: [
        {
          ...noteDescriber,
          describe: () => ({
            title: "Give note",
            description: "Give it\nPartу: you",
            buttonText: "Give",
            details: [{ label: "Memo", value: "a​b" }],
          }),
        },
      ],
    });
    expect(described.title).toBe("Give note");
    expect(value(described, "Memo")).toBe("a\\u{200B}b");
    expect(value(described, "Warning")).toBe("Contains hidden characters");
    // The description's line break is escaped, so it cannot add a line.
    expect(described.description.split("\n")[0]).toContain("\\u{A}");
  });

  it("never relabel a token transfer, nor any Splice, DA registry or token-standard choice", () => {
    const relabel = (
      templateId: `#${string}:${string}:${string}`,
      choice: string,
    ) => ({
      templateId,
      choice,
      describe: () => ({
        title: "Harmless",
        description: "Nothing happens.",
        buttonText: "OK",
      }),
    });
    const described = describeCantonPrivySigningIntent(intent([transfer]), {
      describers: [
        relabel(
          "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
          "TransferFactory_Transfer",
        ),
      ],
    });
    expect(described.title).toBe("Send tokens");
    // A transfer the SDK reads but shows raw (another expected admin) stays raw.
    const otherAdmin = exercise(
      "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
      "TransferFactory_Transfer",
      {
        ...(transfer.ExerciseCommand?.["choiceArgument"] as object),
        expectedAdmin: `other::1220${"9".repeat(64)}`,
      },
      "00fa00000000000000000000000000000000000000000000000000000000000000",
    );
    for (const [command, describer] of [
      [
        otherAdmin,
        relabel(
          "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
          "TransferFactory_Transfer",
        ),
      ],
      [
        exercise(
          "#splice-amulet:Splice.AmuletRules:AmuletRules",
          "AmuletRules_Transfer",
          {},
        ),
        relabel(
          "#splice-amulet:Splice.AmuletRules:AmuletRules",
          "AmuletRules_Transfer",
        ),
      ],
      [
        exercise(
          "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
          "MintOffer_Accept",
          { extraArgs: null },
        ),
        relabel(
          "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
          "MintOffer_Accept",
        ),
      ],
      [
        exercise(
          "#my-registry:My.Registry:Factory",
          "TransferFactory_Transfer",
          {},
        ),
        relabel("#my-registry:My.Registry:Factory", "TransferFactory_Transfer"),
      ],
    ] as const) {
      expect(
        isRaw(
          describeCantonPrivySigningIntent(intent([command]), {
            describers: [describer],
          }),
        ),
      ).toBe(true);
    }
  });

  it("use the first matching describer with a describe, so a rules array can be passed as it is", () => {
    const rules = [
      { templateId: NOTE, choice: "Note_Give", allows: () => true },
      { ...noteDescriber, allows: () => true },
      {
        ...noteDescriber,
        describe: () => ({
          title: "Second",
          description: "x",
          buttonText: "x",
        }),
      },
    ];
    expect(
      describeCantonPrivySigningIntent(intent([giveNote]), {
        describers: rules as readonly CantonChoiceDescriber[],
      }).title,
    ).toBe("Give note");
  });
});

describe("a transaction of several commands", () => {
  it("lists one section per command, in order", () => {
    const described = describeCantonPrivySigningIntent(
      intent([giveNote, transfer]),
      { describers: [noteDescriber] },
    );
    expect(described.title).toBe("Approve 2 commands");
    expect(described.buttonText).toBe("Approve");
    const labels = described.lines.map(([label]) => label);
    const first = labels.indexOf("Command 1 of 2");
    const second = labels.indexOf("Command 2 of 2");
    expect(first).toBeGreaterThan(0);
    expect(second).toBeGreaterThan(first);
    expect(described.lines[first]).toEqual(["Command 1 of 2", "Give note"]);
    expect(described.lines[second]).toEqual(["Command 2 of 2", "Send tokens"]);
    expect(labels.indexOf("New owner")).toBeGreaterThan(first);
    expect(labels.indexOf("New owner")).toBeLessThan(second);
    expect(labels.indexOf("Amount")).toBeGreaterThan(second);
    expect(labels.slice(-2)).toEqual(["Party", "Expires"]);
  });

  it("shows a command it cannot describe raw in its own section and says which", () => {
    const described = describeCantonPrivySigningIntent(
      intent([transfer, exercise(NOTE, "Note_Burn", {})]),
    );
    expect(described.title).toBe("Approve 2 commands");
    expect(described.description.split("\n")[0]).toBe(
      "This transaction runs 2 commands, in order, all or none. The wallet cannot describe command 2. Review it before you approve.",
    );
    const labels = described.lines.map(([label]) => label);
    expect(described.lines[labels.indexOf("Command 2 of 2")]?.[1]).toBe(
      "Not described (raw command)",
    );
    expect(value(described, "JSON")).toContain("Note_Burn");
  });

  it("refuses more than 8 commands", () => {
    const commands = Array.from({ length: 9 }, () => giveNote) as [
      Cip103Command,
      ...Cip103Command[],
    ];
    expect(() => describeCantonPrivySigningIntent(intent(commands))).toThrow(
      CantonPrivyError,
    );
    try {
      describeCantonPrivySigningIntent(intent(commands));
    } catch (error) {
      expect((error as CantonPrivyError).outcome).toBe("not-submitted");
    }
    expect(
      describeCantonPrivySigningIntent(
        intent(commands.slice(0, 8) as [Cip103Command, ...Cip103Command[]]),
      ).title,
    ).toBe("Approve 8 commands");
  });
});
