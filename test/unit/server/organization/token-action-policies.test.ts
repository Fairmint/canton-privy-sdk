/** `cantonPrivyOrganizationTokenActions`: one declared list of an organization's token actions, two policies built from it. */
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
  type CantonPrivySigningIntent,
} from "../../../../src/index.js";
import {
  CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS,
  cantonPrivyOrganizationTokenActions,
  type CantonPrivyCip103Read,
  type CantonPrivyOrganizationTokenAction,
} from "../../../../src/server.js";

const NOW = Date.parse("2026-11-24T12:00:00.000Z");
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const ADMIN = `registrar::1220${"1".repeat(64)}`;
const OTHER_ADMIN = `elsewhere::1220${"5".repeat(64)}`;
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const BOB = `bob::1220${"3".repeat(64)}`;
const ORG = `acme::1220${"4".repeat(64)}`;
const ACCOUNT: CantonPrivyCip103Account = {
  partyId: ORG,
  publicKeyBase64: "unused-by-the-rules",
};
const EXTRA_ARGS = { context: { values: {} }, meta: { values: {} } };

const commands = {
  acceptMintOffer: (cid = "00d1"): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
      contractId: cid,
      choice: "MintOffer_Accept",
      choiceArgument: { extraArgs: EXTRA_ARGS },
    },
  }),
  acceptTransferOffer: (cid = "00e1"): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
      contractId: cid,
      choice: "TransferInstruction_Accept",
      choiceArgument: { extraArgs: EXTRA_ARGS },
    },
  }),
  createPreapproval: (
    instrumentAdmin = ADMIN,
    receiver = ORG,
  ): CantonPrivyCip103Command => ({
    CreateCommand: {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
      createArguments: {
        operator: OPERATOR,
        receiver,
        instrumentAdmin,
        instrumentAllowances: [{ id: "CNTN" }],
      },
    },
  }),
  transfer: (sender = ORG): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
      contractId: "00fa",
      choice: "TransferFactory_Transfer",
      choiceArgument: {
        expectedAdmin: ADMIN,
        transfer: {
          sender,
          receiver: BOB,
          amount: "1.5",
          instrumentId: { admin: ADMIN, id: "CNTN" },
          requestedAt: iso(-60_000),
          executeBefore: iso(48 * 60 * 60_000),
          inputHoldingCids: ["00a1"],
          meta: { values: {} },
        },
        extraArgs: EXTRA_ARGS,
      },
    },
  }),
  releaseExpiredLock: (): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
      contractId: "00c1",
      choice: "LockedAmulet_OwnerExpireLockV2",
      choiceArgument: {},
    },
  }),
};

/** A ledger whose preapproval read finds nothing. */
function emptyLedger() {
  return {
    read: vi.fn(async (input: CantonPrivyCip103Read) =>
      input.resource === "/v2/state/ledger-end" ? { offset: 7 } : [],
    ),
  };
}

function transactionIntent(
  command: CantonPrivyCip103Command,
  overrides: Partial<
    Extract<CantonPrivySigningIntent, { kind: "transaction" }>
  > = {},
): CantonPrivySigningIntent {
  return {
    kind: "transaction",
    partyId: ORG,
    commandId: "org-1",
    command,
    disclosedContracts: [],
    prepared: {} as Extract<
      CantonPrivySigningIntent,
      { kind: "transaction" }
    >["prepared"],
    ...overrides,
  };
}

describe("cantonPrivyOrganizationTokenActions", () => {
  it("declares only CNTN token actions, in node-sdk's order", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      createTransferPreapproval: true,
      acceptMintOffer: true,
    });
    expect(actions.actions).toEqual([
      "acceptMintOffer",
      "createTransferPreapproval",
    ]);
    expect(Object.isFrozen(actions.actions)).toBe(true);
    expect(CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS).not.toContain(
      "releaseExpiredLock",
    );
    expect(CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS).toHaveLength(10);
  });

  it("refuses an empty list, an unknown action and a rule that is neither true nor a function", () => {
    const refuses = (rules: unknown) => {
      expect(() =>
        cantonPrivyOrganizationTokenActions(
          rules as Parameters<typeof cantonPrivyOrganizationTokenActions>[0],
        ),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    };
    refuses({});
    refuses(null);
    refuses({ releaseExpiredLock: true });
    refuses({ acceptMintOffer: true, acceptMintOffers: true });
    refuses({ acceptMintOffer: false });
    refuses({ acceptMintOffer: "true" });
    refuses({ acceptMintOffer: 1 });
  });

  it("types: only declared actions, and each rule sees its own command", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      createTransferPreapproval: ({ partyId, command }) =>
        // Narrowed: a preapproval create has a receiver and an instrument admin.
        command.receiver === partyId && command.instrumentAdmin === ADMIN,
      transfer: ({ command }) => command.amount !== "0",
      acceptMintOffer: true,
    });
    const declared: readonly (
      "createTransferPreapproval" | "transfer" | "acceptMintOffer"
    )[] = actions.actions;
    expect(declared).toHaveLength(3);
    const build = () => {
      // @ts-expect-error releaseExpiredLock is not an organization action.
      return cantonPrivyOrganizationTokenActions({ releaseExpiredLock: true });
    };
    expect(build).toThrow(CantonPrivyError);
    cantonPrivyOrganizationTokenActions({
      // @ts-expect-error a mint offer accept has no receiver.
      acceptMintOffer: ({ command }) => command.receiver === ORG,
    });
    const every: readonly CantonPrivyOrganizationTokenAction[] =
      CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS;
    expect(every.length).toBeGreaterThan(0);
  });

  describe("walletPolicy", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      acceptMintOffer: true,
      createTransferPreapproval: ({ partyId, command }) =>
        command.receiver === partyId && command.instrumentAdmin === ADMIN,
    });
    const policy = actions.walletPolicy({
      id: "org-policy",
      privyPolicyIds: ["policy-1"],
      partyHint: "acme",
      partyId: ORG,
    });
    const decide = (intent: CantonPrivySigningIntent) =>
      policy.authorize(intent, {});

    it("allows each declared action its rule allows, with a fresh decision ID", async () => {
      const first = await decide(transactionIntent(commands.acceptMintOffer()));
      const second = await decide(
        transactionIntent(commands.createPreapproval()),
      );
      expect(first).toMatchObject({ allow: true });
      expect(second).toMatchObject({ allow: true });
      expect(first.allow && second.allow && first.decisionId).not.toBe(
        second.allow && second.decisionId,
      );
      expect(policy).toMatchObject({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
      });
    });

    it("denies an undeclared action, a rule's refusal, another party, a package preference and every message", async () => {
      const denied = [
        transactionIntent(commands.acceptTransferOffer()),
        transactionIntent(commands.transfer()),
        transactionIntent(commands.releaseExpiredLock()),
        transactionIntent(commands.createPreapproval(OTHER_ADMIN)),
        transactionIntent(commands.acceptMintOffer(), { partyId: BOB }),
        transactionIntent(commands.acceptMintOffer(), {
          packageIdSelectionPreference: ["pkg-1"],
        }),
        { kind: "message", partyId: ORG, message: "hello" } as const,
      ];
      for (const intent of denied) {
        await expect(decide(intent)).resolves.toMatchObject({ allow: false });
      }
    });

    it("denies every transaction while the party is not known, and allows only this party's topology", async () => {
      const pending = actions.walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: null,
      });
      await expect(
        pending.authorize(transactionIntent(commands.acceptMintOffer()), {}),
      ).resolves.toMatchObject({ allow: false });
      const topology = (partyHint: string, partyId: string) =>
        ({
          kind: "party",
          partyHint,
          partyId,
          publicKeyBase64: "unused",
          prepared: {},
        }) as unknown as CantonPrivySigningIntent;
      await expect(
        pending.authorize(topology("acme", ORG), {}),
      ).resolves.toMatchObject({ allow: true });
      await expect(
        pending.authorize(topology("other", ORG), {}),
      ).resolves.toMatchObject({ allow: false });
      await expect(decide(topology("acme", ORG))).resolves.toMatchObject({
        allow: true,
      });
      await expect(decide(topology("acme", BOB))).resolves.toMatchObject({
        allow: false,
      });
    });

    it("denies when a rule throws or answers anything but exactly true", async () => {
      for (const answer of [
        "true",
        1,
        {},
        undefined,
        Promise.resolve("yes"),
      ] as unknown[]) {
        const loose = cantonPrivyOrganizationTokenActions({
          acceptMintOffer: (() => answer) as unknown as () => boolean,
        }).walletPolicy({
          id: "p",
          privyPolicyIds: ["policy-1"],
          partyHint: "acme",
          partyId: ORG,
        });
        await expect(
          loose.authorize(transactionIntent(commands.acceptMintOffer()), {}),
        ).resolves.toMatchObject({ allow: false });
      }
      const throwing = cantonPrivyOrganizationTokenActions({
        acceptMintOffer: () => {
          throw new Error("rule failed");
        },
      }).walletPolicy({
        id: "p",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: ORG,
      });
      await expect(
        throwing.authorize(transactionIntent(commands.acceptMintOffer()), {}),
      ).resolves.toMatchObject({ allow: false });
      const async = cantonPrivyOrganizationTokenActions({
        acceptMintOffer: async () => true,
      }).walletPolicy({
        id: "p",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: ORG,
      });
      await expect(
        async.authorize(transactionIntent(commands.acceptMintOffer()), {}),
      ).resolves.toMatchObject({ allow: true });
    });
  });

  describe("commandPolicy", () => {
    const rule = vi.fn(
      ({
        partyId,
        command,
      }: {
        partyId: string;
        command: { receiver: string };
      }) => command.receiver === partyId,
    );
    const actions = cantonPrivyOrganizationTokenActions({
      acceptMintOffer: true,
      transfer: true,
      createTransferPreapproval: rule,
    });

    it("allows each declared action its rule allows, for the caller's own party", async () => {
      const ledger = emptyLedger();
      const allowed = actions.commandPolicy({ ledger, now: () => NOW });
      await expect(
        allowed({
          organization: true,
          account: ACCOUNT,
          command: commands.acceptMintOffer(),
        }),
      ).resolves.toBe(true);
      await expect(
        allowed({
          organization: true,
          account: ACCOUNT,
          command: commands.transfer(),
        }),
      ).resolves.toBe(true);
      await expect(
        allowed({
          organization: true,
          account: ACCOUNT,
          command: commands.createPreapproval(),
        }),
      ).resolves.toBe(true);
      expect(rule).toHaveBeenCalledWith({
        partyId: ORG,
        command: expect.objectContaining({
          action: "createTransferPreapproval",
          receiver: ORG,
        }),
      });
      // The preapproval coverage read ran.
      expect(ledger.read).toHaveBeenCalled();
    });

    it("refuses an undeclared action, another sender, a rule's refusal and a missing account", async () => {
      const allowed = actions.commandPolicy({
        ledger: emptyLedger(),
        now: () => NOW,
      });
      for (const input of [
        { account: ACCOUNT, command: commands.acceptTransferOffer() },
        { account: ACCOUNT, command: commands.releaseExpiredLock() },
        { account: ACCOUNT, command: commands.transfer(BOB) },
        { account: ACCOUNT, command: commands.createPreapproval(ADMIN, BOB) },
        { command: commands.acceptMintOffer() },
        {
          account: ACCOUNT,
          command: commands.acceptMintOffer(),
          packageIdSelectionPreference: ["pkg-1"],
        },
      ]) {
        await expect(allowed({ ...input, organization: true })).resolves.toBe(
          false,
        );
      }
    });

    it("refuses a covered preapproval through the ledger read, and a throwing rule", async () => {
      const covered = {
        read: vi.fn(async (input: CantonPrivyCip103Read) =>
          input.resource === "/v2/state/ledger-end"
            ? { offset: 7 }
            : [
                {
                  contractEntry: {
                    JsActiveContract: {
                      createdEvent: {
                        signatories: [ORG],
                        createArgument: {
                          operator: OPERATOR,
                          receiver: ORG,
                          instrumentAdmin: ADMIN,
                          instrumentAllowances: [],
                        },
                      },
                    },
                  },
                },
              ],
        ),
      };
      await expect(
        actions.commandPolicy({ ledger: covered, now: () => NOW })({
          organization: true,
          account: ACCOUNT,
          command: commands.createPreapproval(),
        }),
      ).resolves.toBe(false);
      const throwing = cantonPrivyOrganizationTokenActions({
        acceptMintOffer: () => {
          throw new Error("rule failed");
        },
      }).commandPolicy({ ledger: emptyLedger() });
      await expect(
        throwing({
          organization: true,
          account: ACCOUNT,
          command: commands.acceptMintOffer(),
        }),
      ).resolves.toBe(false);
    });

    it("sends every other account's command to personal, and denies it without one", async () => {
      const ledger = emptyLedger();
      rule.mockClear();
      const organizationOnly = actions.commandPolicy({
        ledger,
        now: () => NOW,
      });
      // A personal account's command (no organization flag), even one the organization's list allows.
      for (const organization of [false, undefined]) {
        for (const command of [
          commands.acceptMintOffer(),
          commands.createPreapproval(),
        ]) {
          await expect(
            organizationOnly({
              ...(organization !== undefined ? { organization } : {}),
              account: ACCOUNT,
              command,
            }),
          ).resolves.toBe(false);
        }
      }
      // The organization's rules are never asked about another account's command.
      expect(rule).not.toHaveBeenCalled();
      expect(ledger.read).not.toHaveBeenCalled();
      const personal = vi.fn(
        async (input: { readonly organization?: boolean }) =>
          input.organization === false,
      );
      const both = actions.commandPolicy({ ledger, now: () => NOW, personal });
      // The organization's rules never apply to a personal account: an undeclared action is the personal policy's call.
      await expect(
        both({
          organization: false,
          account: ACCOUNT,
          command: commands.releaseExpiredLock(),
        }),
      ).resolves.toBe(true);
      expect(personal).toHaveBeenCalledTimes(1);
      // An organization operation never reaches it.
      await expect(
        both({
          organization: true,
          account: ACCOUNT,
          command: commands.releaseExpiredLock(),
        }),
      ).resolves.toBe(false);
      expect(personal).toHaveBeenCalledTimes(1);
      // Only exactly true allows.
      const truthy = actions.commandPolicy({
        ledger,
        personal: (() => "yes") as unknown as () => boolean,
      });
      await expect(
        truthy({ account: ACCOUNT, command: commands.acceptMintOffer() }),
      ).resolves.toBe(false);
      expect(() =>
        actions.commandPolicy({
          ledger,
          personal: "allow" as unknown as () => boolean,
        }),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    });

    it("needs the backend's ledger", () => {
      expect(() =>
        actions.commandPolicy(
          {} as Parameters<typeof actions.commandPolicy>[0],
        ),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    });
  });
});
