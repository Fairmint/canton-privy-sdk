/** The frozen token actions, their lists and the command union, and the signing intent's command list. */
import { describe, expect, expectTypeOf, it } from "vitest";

import {
  CNTN_TOKEN_ACTIONS,
  DEFAULT_TOKEN_ACTIONS,
  describeCantonPrivySigningIntent,
  parseCantonTokenCommand,
  type CantonPrivySigningIntent,
  type CantonTokenAction,
  type CantonTokenCommand,
  type CantonTokenCommandOf,
  type Cip103Command,
} from "../../../src/index.js";
import { tokenStandardPolicy } from "../../../src/server.js";

const ALICE = `alice::1220${"a".repeat(64)}`;
const ADMIN = `registrar::1220${"1".repeat(64)}`;
const EXTRA_ARGS = { context: { values: {} }, meta: { values: {} } };

const acceptMintOffer: Cip103Command = {
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId:
      "00d100000000000000000000000000000000000000000000000000000000000000",
    choice: "MintOffer_Accept",
    choiceArgument: { extraArgs: EXTRA_ARGS },
  },
};
const transfer: Cip103Command = {
  ExerciseCommand: {
    templateId:
      "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
    contractId:
      "00fa00000000000000000000000000000000000000000000000000000000000000",
    choice: "TransferFactory_Transfer",
    choiceArgument: {
      expectedAdmin: ADMIN,
      transfer: {
        sender: ALICE,
        receiver: `bob::1220${"b".repeat(64)}`,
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
  },
};

describe("the action lists", () => {
  it("name every CNTN action, and the default adds lock.release; neither has an allocation", () => {
    expect(CNTN_TOKEN_ACTIONS).toEqual([
      "transfer",
      "transfer.accept",
      "transfer.reject",
      "transfer.withdraw",
      "mintOffer.accept",
      "mintOffer.reject",
      "burn.request",
      "burn.cancel",
      "preapproval.create",
      "preapproval.remove",
    ]);
    expect(DEFAULT_TOKEN_ACTIONS).toEqual([
      ...CNTN_TOKEN_ACTIONS,
      "lock.release",
    ]);
    expect(Object.isFrozen(CNTN_TOKEN_ACTIONS)).toBe(true);
    expect(Object.isFrozen(DEFAULT_TOKEN_ACTIONS)).toBe(true);
    for (const list of [CNTN_TOKEN_ACTIONS, DEFAULT_TOKEN_ACTIONS]) {
      expect(list.some((action) => action.startsWith("allocation."))).toBe(
        false,
      );
    }
  });

  it("types: each list is a tuple of actions", () => {
    expectTypeOf(CNTN_TOKEN_ACTIONS[0]).toEqualTypeOf<"transfer">();
    expectTypeOf<
      (typeof DEFAULT_TOKEN_ACTIONS)[number]
    >().toMatchTypeOf<CantonTokenAction>();
    expectTypeOf<"allocation.execute">().toMatchTypeOf<CantonTokenAction>();
  });

  it("the default command policy refuses an action it has no rule for (allocations are opt-in)", () => {
    for (const action of [
      "allocation.allocate",
      "allocation.withdraw",
      "allocation.execute",
    ] as const) {
      expect(() => tokenStandardPolicy({ actions: [action] })).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
  });
});

describe("the command union", () => {
  it("types: one variant per action, narrowed by CantonTokenCommandOf", () => {
    expectTypeOf<
      CantonTokenCommandOf<"transfer.accept">["action"]
    >().toEqualTypeOf<"transfer.accept">();
    expectTypeOf<CantonTokenCommandOf<"transfer.accept">>().toHaveProperty(
      "choiceContext",
    );
    expectTypeOf<CantonTokenCommandOf<"transfer">["standard"]>().toEqualTypeOf<
      "v1" | "v2"
    >();
    expectTypeOf<
      CantonTokenCommandOf<"mintOffer.accept" | "burn.cancel">["action"]
    >().toEqualTypeOf<"mintOffer.accept" | "burn.cancel">();
    expectTypeOf<
      CantonTokenCommand["action"]
    >().toEqualTypeOf<CantonTokenAction>();
  });

  it("reads a V1 transfer as standard v1 with its expected admin", () => {
    expect(parseCantonTokenCommand(transfer)).toMatchObject({
      action: "transfer",
      standard: "v1",
      expectedAdmin: ADMIN,
      sender: ALICE,
    });
  });
});

describe("the signing intent's command list", () => {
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
      } as Extract<
        CantonPrivySigningIntent,
        { kind: "transaction" }
      >["prepared"],
    };
  }

  it("describes one command by what it does", () => {
    const described = describeCantonPrivySigningIntent(
      intent([acceptMintOffer]),
    );
    expect(described.title).toBe("Accept mint offer");
  });

  it("describes a list of commands one section per command, in order", () => {
    const described = describeCantonPrivySigningIntent(
      intent([acceptMintOffer, transfer]),
    );
    expect(described.title).toBe("Approve 2 commands");
    const sections = described.details.filter((detail) =>
      detail.label.startsWith("Command "),
    );
    expect(sections).toEqual([
      { label: "Command 1 of 2", value: "Accept mint offer" },
      { label: "Command 2 of 2", value: "Send tokens" },
    ]);
  });
});
