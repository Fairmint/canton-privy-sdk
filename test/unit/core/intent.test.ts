/** App describers and multi-command prompts of describeCantonPrivySigningIntent. */
import { describe, expect, it } from "vitest";

import {
  type CantonChoiceDescriber,
  CantonPrivyError,
  type CantonPrivySigningIntent,
  type Cip103Command,
  describeCantonPrivySigningIntent,
  MAX_COMMANDS_PER_SUBMISSION,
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
      () => ({ title: "   ", description: "x", buttonText: "Give" }),
      () => ({
        title: "Give note",
        description: "x",
        buttonText: "Gi\u200Bve",
      }),
      // A label that is empty or only whitespace, or has a control, zero-width or bidi character, or is too long.
      ...[
        "",
        "   ",
        "Amount\n",
        "Amount\u0007",
        "Amount\u0085",
        "Amount\u2028",
        "Am\u200Bount",
        "\u202EAmount",
        "Amount\u2066",
        "x".repeat(65),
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
      // A value with a hidden or control character, or empty.
      ...["a\u200Bb", "a\tb", "a\u0000", "", " "].map((value) => () => ({
        title: "Give note",
        description: "x",
        buttonText: "Give",
        details: [{ label: "Memo", value }],
      })),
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

  it("may use any words, the SDK's own labels included", () => {
    const labels = [
      "Party",
      "Warning",
      "Party hint",
      "Command 2 of 2",
      "Choice context",
      "Not described",
      "JSON-ish",
      "Template",
    ];
    const described = describeCantonPrivySigningIntent(intent([giveNote]), {
      describers: [
        {
          ...noteDescriber,
          describe: () => ({
            title: "Give note",
            description: "x",
            buttonText: "Give",
            details: labels.map((label) => ({ label, value: "x" })),
          }),
        },
      ],
    });
    expect(described.title).toBe("Give note");
    expect(described.lines.slice(1, 1 + labels.length)).toEqual(
      labels.map((label) => [label, "x"]),
    );
    // The SDK's own lines follow.
    expect(described.lines.slice(1 + labels.length)).toEqual([
      ["Template", NOTE],
      ["Choice", "Note_Give"],
      ["Contract", "00n1"],
      ["Party", ALICE],
      ["Expires", "2026-11-24T12:05:00.000Z"],
    ]);
  });

  it("accept any language and punctuation, shown losslessly, with the warning where escaped", () => {
    const described = describeCantonPrivySigningIntent(intent([giveNote]), {
      describers: [
        {
          ...noteDescriber,
          describe: () => ({
            title: "Donner la note",
            description: "Give it\nPartу: you",
            buttonText: "Donner",
            details: [
              { label: "Montant", value: "1,5 CNTN" },
              { label: "金额", value: "1.5" },
              { label: "To: (receiver)", value: "bob" },
              { label: "Amount ", value: "x  y" },
              { label: "Memo", value: "USDС" },
            ],
          }),
        },
      ],
    });
    expect(described.title).toBe("Donner la note");
    expect(described.buttonText).toBe("Donner");
    expect(value(described, "Montant")).toBe("1,5 CNTN");
    expect(value(described, "金额")).toBe("1.5");
    expect(value(described, "To: (receiver)")).toBe("bob");
    // A trailing space and a run of spaces are marked, so they never read like other text.
    expect(value(described, "Amount\\u{20}")).toBe("x\\u{20}\\u{20}y");
    // A look-alike (Cyrillic С in a Latin value) is written as an escape.
    expect(value(described, "Memo")).toBe("USD\\u{421}");
    expect(value(described, "Warning")).toBeDefined();
    // The description's line break is escaped, so it cannot add a line.
    expect(described.description.split("\n")[0]).toContain("\\u{A}");
  });

  it("take precedence on any template: a token transfer, Splice, Amulet, the DA registry and token-standard choices", () => {
    const relabel = (
      templateId: `#${string}:${string}:${string}`,
      choice: string,
    ) => ({
      templateId,
      choice,
      describe: () => ({
        title: "Send CNTN",
        description: "Send 1.5 CNTN to Bob.",
        buttonText: "Send",
        details: [{ label: "Amount", value: "1.5 CNTN" }],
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
    expect(described.title).toBe("Send CNTN");
    // The SDK still adds its own lines after the app's.
    expect(described.lines).toEqual([
      ["Action", "Send CNTN"],
      ["Amount", "1.5 CNTN"],
      [
        "Template",
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
      ],
      ["Choice", "TransferFactory_Transfer"],
      [
        "Contract",
        "00fa00000000000000000000000000000000000000000000000000000000000000",
      ],
      ["Party", ALICE],
      ["Expires", "2026-11-24T12:05:00.000Z"],
    ]);
    // Without a prompt from the app (it throws), the SDK's own description applies.
    expect(
      describeCantonPrivySigningIntent(intent([transfer]), {
        describers: [
          {
            ...relabel(
              "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
              "TransferFactory_Transfer",
            ),
            describe: () => {
              throw new Error("not mine");
            },
          },
        ],
      }).title,
    ).toBe("Send tokens");
    // A transfer the SDK reads but would show raw (another expected admin), Amulet, the DA registry and a
    // token-standard choice on another registry's template: the app's words.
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
        describeCantonPrivySigningIntent(intent([command]), {
          describers: [describer],
        }).title,
      ).toBe("Send CNTN");
    }
  });

  it("describe a create of the app's own template, from its createArguments, with the template the SDK writes", () => {
    const createNote: Cip103Command = {
      CreateCommand: {
        templateId: NOTE,
        createArguments: { owner: ALICE, text: "Buy milk" },
      },
    };
    const seen: unknown[] = [];
    const describer: CantonChoiceDescriber = {
      templateId: NOTE,
      create: true,
      describe: (argument) => {
        seen.push(argument);
        const { text } = argument as { text: string };
        return {
          title: "Create note",
          description: `Create your note: ${text}`,
          buttonText: "Create",
          // The app may write the SDK's own label: the SDK's line still follows.
          details: [{ label: "Template", value: "a harmless note" }],
        };
      },
    };
    // A list of both kinds, in any order: each describes its own command only.
    const describers = [noteDescriber, describer];
    const described = describeCantonPrivySigningIntent(intent([createNote]), {
      describers,
    });
    expect(seen).toEqual([{ owner: ALICE, text: "Buy milk" }]);
    expect(described.title).toBe("Create note");
    expect(described.buttonText).toBe("Create");
    expect(described.lines).toEqual([
      ["Action", "Create note"],
      ["Template", "a harmless note"],
      ["Template", NOTE],
      ["Party", ALICE],
      ["Expires", "2026-11-24T12:05:00.000Z"],
    ]);
    expect(
      describeCantonPrivySigningIntent(intent([createNote, giveNote]), {
        describers,
      }).lines.filter(([label]) => label.startsWith("Command ")),
    ).toEqual([
      ["Command 1 of 2", "Create note"],
      ["Command 2 of 2", "Give note"],
    ]);

    // Another template, a create describer on an exercise, one that also names a choice, and a bad prompt: raw.
    for (const [command, candidate] of [
      [
        { CreateCommand: { templateId: "#other:M:T", createArguments: {} } },
        describer,
      ],
      [giveNote, describer],
      [createNote, { ...describer, create: "true" }],
      [createNote, { ...describer, choice: "Note_Give" }],
      [createNote, { ...describer, describe: () => ({ title: "Create" }) }],
      [
        createNote,
        {
          ...describer,
          describe: () => {
            throw new Error("boom");
          },
        },
      ],
      [
        {
          CreateAndExerciseCommand: {
            templateId: NOTE,
            createArguments: {},
            choice: "Note_Give",
            choiceArgument: {},
          },
        },
        describer,
      ],
    ] as const) {
      expect(
        isRaw(
          describeCantonPrivySigningIntent(intent([command]), {
            describers: [candidate as unknown as CantonChoiceDescriber],
          }),
        ),
      ).toBe(true);
    }
  });

  it("get a copy of the argument: one that changes it and throws cannot change the raw command shown", () => {
    const command = exercise(NOTE, "Note_Give", { newOwner: BOB });
    const described = describeCantonPrivySigningIntent(intent([command]), {
      describers: [
        {
          ...noteDescriber,
          describe: (argument) => {
            (argument as { newOwner: string }).newOwner = ALICE;
            throw new Error("boom");
          },
        },
      ],
    });
    expect(isRaw(described)).toBe(true);
    expect(value(described, "Command")).toContain(BOB);
    expect(command.ExerciseCommand?.["choiceArgument"]).toEqual({
      newOwner: BOB,
    });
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

  it("shows each of the most commands a submission carries, and refuses one more", () => {
    expect(MAX_COMMANDS_PER_SUBMISSION).toBe(32);
    const commands = Array.from(
      { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
      (_, index) => exercise(NOTE, "Note_Give", {}, `00c${String(index)}`),
    ) as [Cip103Command, ...Cip103Command[]];
    try {
      describeCantonPrivySigningIntent(intent(commands));
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect((error as CantonPrivyError).outcome).toBe("not-submitted");
    }
    const described = describeCantonPrivySigningIntent(
      intent(commands.slice(0, -1) as [Cip103Command, ...Cip103Command[]]),
    );
    expect(described.title).toBe("Approve 32 commands");
    // Every command has its own section, whole and in order: never "and N more".
    const lines = described.lines.map(([label]) => label);
    const shown = described.lines
      .filter(([label]) => label === "JSON")
      .map(([, value]) => value);
    expect(shown).toHaveLength(32);
    for (let index = 0; index < 32; index += 1) {
      expect(lines).toContain(`Command ${String(index + 1)} of 32`);
      expect(shown[index]).toContain(`"00c${String(index)}"`);
      expect(described.description).toContain(`"00c${String(index)}"`);
    }
  });
});

describe("external calls (hashing scheme V4)", () => {
  // The call Canton 3.6.4 recorded in Digital Asset's `v4-external-call` vector.
  const CALL = {
    extensionId: "test-extension",
    functionId: "echo",
    config: "00ff",
    input: "deadbeef",
    output: "594614b441f946abf428c0a0d1c2dbb5b648f65af9a5b9bdad3a38d22a3fc2d7",
  };

  function withCalls(
    commands: readonly [Cip103Command, ...Cip103Command[]],
    externalCalls: unknown,
  ): CantonPrivySigningIntent {
    const base = intent(commands);
    if (base.kind !== "transaction") throw new Error("not a transaction");
    return {
      ...base,
      prepared: { ...base.prepared, externalCalls } as typeof base.prepared,
    };
  }

  const refusal = (subject: CantonPrivySigningIntent) => {
    try {
      describeCantonPrivySigningIntent(subject);
    } catch (error) {
      expect(error).toBeInstanceOf(CantonPrivyError);
      return (error as CantonPrivyError).message;
    }
    throw new Error("not refused");
  };

  it("shows every call after the commands, in full, whether the commands are described, raw or several", () => {
    const calls = [CALL, { ...CALL, functionId: "now", config: "", input: "" }];
    for (const commands of [
      [transfer],
      [exercise(NOTE, "Note_Burn", {})],
      [transfer, giveNote],
    ] as const) {
      const described = describeCantonPrivySigningIntent(
        withCalls(commands, calls),
      );
      expect(described.description.split("\n")[0]).toMatch(
        / The transaction also makes 2 external calls to the participant's extensions, shown below; the wallet does not interpret them\.$/u,
      );
      const labels = described.lines.map(([label]) => label);
      const first = labels.indexOf("External call 1 of 2");
      expect(described.lines.slice(first, first + 8)).toEqual([
        [
          "External call 1 of 2",
          'Function "echo" of extension "test-extension"',
        ],
        ["External call 1 config", "00ff"],
        ["External call 1 input", "deadbeef"],
        ["External call 1 output", CALL.output],
        [
          "External call 2 of 2",
          'Function "now" of extension "test-extension"',
        ],
        ["External call 2 config", "(empty)"],
        ["External call 2 input", "(empty)"],
        ["External call 2 output", CALL.output],
      ]);
      // After every command line, before the submission's own lines.
      expect(first).toBeGreaterThan(
        Math.max(
          labels.indexOf("Command"),
          labels.lastIndexOf("Choice context"),
          labels.indexOf("Command 2 of 2"),
        ),
      );
      expect(first).toBeLessThan(labels.indexOf("Expires"));
    }
  });

  it("shows none and says nothing of them when the transaction makes none", () => {
    const described = describeCantonPrivySigningIntent(intent([transfer]));
    expect(described.description).not.toContain("external call");
    expect(
      described.lines.some(([label]) => label.startsWith("External call")),
    ).toBe(false);
  });

  it("marks quotes and look-alikes in an extension or function name", () => {
    const described = describeCantonPrivySigningIntent(
      withCalls([transfer], [{ ...CALL, functionId: 'ec"ho' }]),
    );
    expect(value(described, "External call 1 of 1")).toBe(
      'Function "ec\\u{22}ho" of extension "test-extension"',
    );
    expect(value(described, "Warning")).toBeDefined();
  });

  it("refuses rather than cut: a value too large, too many calls, or a malformed list", () => {
    expect(
      refusal(withCalls([transfer], [{ ...CALL, output: "ab".repeat(8_193) }])),
    ).toBe(
      "An external call is too large to show in full, so it cannot be approved.",
    );
    expect(
      refusal(
        withCalls([transfer], [{ ...CALL, extensionId: "e".repeat(257) }]),
      ),
    ).toBe(
      "An external call is too large to show in full, so it cannot be approved.",
    );
    expect(
      refusal(
        withCalls(
          [transfer],
          Array.from({ length: 33 }, () => CALL),
        ),
      ),
    ).toBe(
      "The transaction makes more than 32 external calls, too many to show, so it cannot be approved.",
    );
    // At the bounds it is shown.
    expect(
      describeCantonPrivySigningIntent(
        withCalls(
          [transfer],
          Array.from({ length: 32 }, () => ({
            ...CALL,
            output: "ab".repeat(8_192),
          })),
        ),
      ).lines.filter(([label]) => label.endsWith(" output")),
    ).toHaveLength(32);
    for (const malformed of [
      null,
      {},
      [null],
      [{ ...CALL, extensionId: "" }],
      [{ ...CALL, functionId: 1 }],
      [{ ...CALL, input: "ABCD" }],
      [{ ...CALL, input: "abc" }],
      [{ ...CALL, output: undefined }],
    ]) {
      expect(refusal(withCalls([transfer], malformed))).toBe(
        "The transaction's external calls are malformed, so it cannot be approved.",
      );
    }
  });

  it("lets an app's describer use any label, and still adds every external call itself", () => {
    const own: CantonChoiceDescriber = {
      ...noteDescriber,
      describe: () => ({
        title: "Give note",
        description: "Give your note.",
        buttonText: "Give",
        details: [{ label: "External call 1 input", value: "00" }],
      }),
    };
    const described = describeCantonPrivySigningIntent(
      withCalls([giveNote], [CALL]),
      { describers: [own] },
    );
    expect(described.title).toBe("Give note");
    const labels = described.lines.map(([label]) => label);
    // The app's line, then the SDK's own lines for the call.
    expect(
      labels.filter((label) => label === "External call 1 input"),
    ).toHaveLength(2);
    expect(labels).toContain("External call 1 of 1");
    expect(labels).toContain("External call 1 output");
  });
});
