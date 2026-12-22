/** `cantonPrivyOrganizationTokenActions`: one declared list of an organization's token actions, two policies built from it. */
import { describe, expect, it, vi } from "vitest";
import { loadTokenStandardFixtures } from "../../../fixtures/token-standard/index.js";

import {
  CantonPrivyError,
  type Cip103Account,
  type Cip103Command,
  type CantonPrivySigningIntent,
  CNTN_TOKEN_ACTIONS,
} from "../../../../src/index.js";
import {
  cantonPrivyOrganizationTokenActions,
  type CantonLedgerRead,
  type CantonLedgerReader,
  type CantonPrivyCommandCheckInput,
  type CantonPrivyCommandPolicy,
  type CantonPrivyOrganizationTokenAction,
  ORGANIZATION_TOKEN_ACTIONS,
} from "../../../../src/server.js";

const NOW = Date.parse("2026-11-24T12:00:00.000Z");
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const ADMIN = `registrar::1220${"1".repeat(64)}`;
const OTHER_ADMIN = `elsewhere::1220${"5".repeat(64)}`;
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const BOB = `bob::1220${"3".repeat(64)}`;
const ORG = `acme::1220${"4".repeat(64)}`;
const ACCOUNT: Cip103Account = {
  partyId: ORG,
  publicKeyDer: "unused-by-the-rules",
};
const EXTRA_ARGS = { context: { values: {} }, meta: { values: {} } };

const commands = {
  acceptMintOffer: (
    cid = "00d100000000000000000000000000000000000000000000000000000000000000",
  ): Cip103Command => ({
    ExerciseCommand: {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
      contractId: cid,
      choice: "MintOffer_Accept",
      choiceArgument: { extraArgs: EXTRA_ARGS },
    },
  }),
  acceptTransferOffer: (
    cid = "00e100000000000000000000000000000000000000000000000000000000000000",
  ): Cip103Command => ({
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
  ): Cip103Command => ({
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
  transfer: (sender = ORG): Cip103Command => ({
    ExerciseCommand: {
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
      contractId:
        "00fa00000000000000000000000000000000000000000000000000000000000000",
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
          inputHoldingCids: [
            "00a100000000000000000000000000000000000000000000000000000000000000",
          ],
          meta: { values: {} },
        },
        extraArgs: EXTRA_ARGS,
      },
    },
  }),
  releaseExpiredLock: (): Cip103Command => ({
    ExerciseCommand: {
      templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
      contractId:
        "00c100000000000000000000000000000000000000000000000000000000000000",
      choice: "LockedAmulet_OwnerExpireLockV2",
      choiceArgument: {},
    },
  }),
};

/** A ledger whose preapproval read finds nothing. */
function emptyLedger() {
  return {
    read: vi.fn(async (input: CantonLedgerRead) =>
      input.resource === "/v2/state/ledger-end" ? { offset: 7 } : [],
    ),
  };
}

const FIXTURES = new Map(
  loadTokenStandardFixtures().map((entry) => [
    `${entry.source}:${entry.id}`,
    entry,
  ]),
);
function onlyFixtureCommand(name: string): Cip103Command {
  const [command] = FIXTURES.get(name)?.commands ?? [];
  if (command === undefined) throw new Error(`No fixture ${name}`);
  return command;
}

/** A V2 fixture's command, with these parties as its actors. */
function withActors(name: string, actors: readonly string[]): Cip103Command {
  const { ExerciseCommand } = structuredClone(onlyFixtureCommand(name)) as {
    ExerciseCommand: { choiceArgument: Record<string, unknown> };
  };
  ExerciseCommand.choiceArgument["actors"] = [...actors];
  return { ExerciseCommand } as unknown as Cip103Command;
}

function transactionIntent(
  command: Cip103Command,
  overrides: Partial<
    Extract<CantonPrivySigningIntent, { kind: "transaction" }>
  > = {},
): CantonPrivySigningIntent {
  return {
    kind: "transaction",
    partyId: ORG,
    commandId: "org-1",
    commands: [command],
    disclosedContracts: [],
    prepared: {} as Extract<
      CantonPrivySigningIntent,
      { kind: "transaction" }
    >["prepared"],
    ...overrides,
  };
}

describe("cantonPrivyOrganizationTokenActions", () => {
  it("declares CNTN token actions and lock.release, in node-sdk's order", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      "lock.release": true,
      "preapproval.create": true,
      "mintOffer.accept": true,
    });
    expect(actions.actions).toEqual([
      "mintOffer.accept",
      "preapproval.create",
      "lock.release",
    ]);
    expect(Object.isFrozen(actions.actions)).toBe(true);
    expect(CNTN_TOKEN_ACTIONS).not.toContain("lock.release");
    expect(ORGANIZATION_TOKEN_ACTIONS).toEqual([
      ...CNTN_TOKEN_ACTIONS,
      "lock.release",
    ]);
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
    // An allocation's legs decide who is paid, so the app must read them.
    refuses({ "allocation.allocate": true });
    refuses({ "allocation.cancel": () => true });
    refuses({ "mintOffer.accept": true, acceptMintOffers: true });
    refuses({ "mintOffer.accept": false });
    refuses({ "mintOffer.accept": "true" });
    refuses({ "mintOffer.accept": 1 });
  });

  it("types: only declared actions, and each rule sees its own command", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      "preapproval.create": ({ partyId, command }) =>
        // Narrowed: a preapproval create has a receiver and an instrument admin.
        command.receiver === partyId && command.instrumentAdmin === ADMIN,
      transfer: ({ command }) => command.amount !== "0",
      "mintOffer.accept": true,
    });
    const declared: readonly (
      "preapproval.create" | "transfer" | "mintOffer.accept"
    )[] = actions.actions;
    expect(declared).toHaveLength(3);
    const build = () =>
      cantonPrivyOrganizationTokenActions({
        // @ts-expect-error an allocation needs a rule function.
        "allocation.allocate": true,
      });
    expect(build).toThrow(CantonPrivyError);
    cantonPrivyOrganizationTokenActions({
      // @ts-expect-error a mint offer accept has no receiver.
      "mintOffer.accept": ({ command }) => command.receiver === ORG,
    });
    const every: readonly CantonPrivyOrganizationTokenAction[] =
      CNTN_TOKEN_ACTIONS;
    expect(every.length).toBeGreaterThan(0);
  });

  describe("allocations", () => {
    const executor = `executor::1220${"6".repeat(64)}`;
    /** A DA wallet SDK allocation fixture for the organization, with times near the suite's clock. */
    const allocation = (id: string, party = ORG): Cip103Command =>
      JSON.parse(
        JSON.stringify(onlyFixtureCommand(`da-wallet-sdk:${id}`))
          .replaceAll(`alice::1220${"4".repeat(64)}`, party)
          .replaceAll("2026-11-20T11:59:00.000Z", iso(-60_000))
          .replaceAll("2026-11-21T12:00:00.000Z", iso(48 * 60 * 60_000))
          .replaceAll("2026-11-22T12:00:00.000Z", iso(72 * 60 * 60_000)),
      ) as Cip103Command;
    /** Whether the wallet policy and the command policy allow the command: they must agree. */
    const judged = async (
      declared: Pick<
        ReturnType<typeof cantonPrivyOrganizationTokenActions>,
        "walletPolicy" | "commandPolicy"
      >,
      command: Cip103Command,
    ) => {
      const wallet = await declared
        .walletPolicy({
          id: "p",
          privyPolicyIds: ["policy-1"],
          partyHint: "acme",
          partyId: ORG,
        })
        .authorize(transactionIntent(command), {});
      const backend = await declared.commandPolicy({ now: () => NOW }).check({
        operation: "prepare",
        caller: undefined,
        account: { ...ACCOUNT, organization: true },
        commands: [command],
        disclosedContracts: [],
        ledger: emptyLedger(),
      });
      expect(wallet.allow).toBe(backend.allow);
      return wallet.allow;
    };

    it("are never in the default list, and declared after it", () => {
      expect(
        ORGANIZATION_TOKEN_ACTIONS.some((name) =>
          name.startsWith("allocation."),
        ),
      ).toBe(false);
      expect(
        cantonPrivyOrganizationTokenActions({
          "allocation.withdraw": true,
          "allocation.allocate": () => true,
          "lock.release": true,
        }).actions,
      ).toEqual(["lock.release", "allocation.allocate", "allocation.withdraw"]);
      // It needs other parties' authority too, so an organization cannot declare it.
      expect(() =>
        cantonPrivyOrganizationTokenActions({
          "allocation.execute": true,
        } as never),
      ).toThrow("allocation.execute");
    });

    it("allow only the declared ones, and nothing else when only allocations are declared", async () => {
      const withdrawOnly = cantonPrivyOrganizationTokenActions({
        "allocation.withdraw": true,
      });
      for (const [id, allow] of [
        ["v1.allocation.withdraw", true],
        ["v2.allocation.withdraw", true],
        ["v1.allocation.allocate", false],
        ["v2.allocation.allocate", false],
        ["v1.allocation.execute", false],
      ] as const) {
        await expect(judged(withdrawOnly, allocation(id)), id).resolves.toBe(
          allow,
        );
      }
      for (const command of [
        commands.transfer(),
        commands.acceptTransferOffer(),
        commands.acceptMintOffer(),
        commands.releaseExpiredLock(),
      ]) {
        await expect(judged(withdrawOnly, command)).resolves.toBe(false);
      }
      const accepting = cantonPrivyOrganizationTokenActions({
        "allocation.withdraw": true,
        "transfer.accept": true,
      });
      await expect(
        judged(accepting, commands.acceptTransferOffer()),
      ).resolves.toBe(true);
      await expect(judged(accepting, commands.transfer())).resolves.toBe(false);
    });

    it("give the rule every leg, and refuse what it refuses, another party's tokens and another actor", async () => {
      const seen: string[] = [];
      const declared = cantonPrivyOrganizationTokenActions({
        "allocation.allocate": ({ command }) => {
          const payees =
            command.standard === "v1"
              ? [command.transferLeg.receiver]
              : command.allocation.transferLegSides.map(
                  (side) => side.otherside.owner,
                );
          seen.push(...payees);
          return payees.every((payee) => payee === BOB);
        },
      });
      for (const id of ["v1.allocation.allocate", "v2.allocation.allocate"]) {
        await expect(judged(declared, allocation(id)), id).resolves.toBe(true);
        await expect(
          judged(declared, allocation(id, BOB)),
          `${id} for another party`,
        ).resolves.toBe(false);
      }
      const v2 = structuredClone(allocation("v2.allocation.allocate")) as {
        ExerciseCommand: {
          choiceArgument: {
            actors: string[];
            allocation: {
              transferLegSides: { otherside: { owner: string } }[];
            };
          };
        };
      };
      const argument = v2.ExerciseCommand.choiceArgument;
      const [leg] = argument.allocation.transferLegSides;
      if (leg === undefined) throw new Error("no leg");
      argument.allocation.transferLegSides.push({
        ...leg,
        otherside: { ...leg.otherside, owner: executor },
      });
      seen.length = 0;
      await expect(
        judged(declared, v2 as unknown as Cip103Command),
      ).resolves.toBe(false);
      expect(new Set(seen)).toEqual(new Set([BOB, executor]));
      argument.allocation.transferLegSides.pop();
      argument.actors.push(executor);
      await expect(
        judged(declared, v2 as unknown as Cip103Command),
      ).resolves.toBe(false);
    });
  });

  describe("walletPolicy", () => {
    const actions = cantonPrivyOrganizationTokenActions({
      "mintOffer.accept": true,
      "preapproval.create": ({ partyId, command }) =>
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

    it("denies an undeclared action, a rule's refusal, another party, a package preference and another party's message", async () => {
      const denied = [
        transactionIntent(commands.acceptTransferOffer()),
        transactionIntent(commands.transfer()),
        transactionIntent(commands.releaseExpiredLock()),
        transactionIntent(commands.createPreapproval(OTHER_ADMIN)),
        transactionIntent(commands.acceptMintOffer(), { partyId: BOB }),
        transactionIntent(commands.acceptMintOffer(), {
          packageIdSelectionPreference: ["pkg-1"],
        }),
        { kind: "message", partyId: BOB, message: "hello" } as const,
      ];
      for (const intent of denied) {
        await expect(decide(intent)).resolves.toMatchObject({ allow: false });
      }
    });

    it("allows the organization's own lock release only when declared", async () => {
      const withLocks = cantonPrivyOrganizationTokenActions({
        "lock.release": true,
      }).walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: ORG,
      });
      await expect(
        withLocks.authorize(
          transactionIntent(commands.releaseExpiredLock()),
          {},
        ),
      ).resolves.toMatchObject({ allow: true });
      await expect(
        withLocks.authorize(
          transactionIntent(commands.releaseExpiredLock(), { partyId: BOB }),
          {},
        ),
      ).resolves.toMatchObject({ allow: false });
      await expect(
        decide(transactionIntent(commands.releaseExpiredLock())),
      ).resolves.toMatchObject({ allow: false });
    });

    it("allows a V1 or V2 answer, V2 only when the organization is its only actor", async () => {
      const declared = cantonPrivyOrganizationTokenActions({
        "transfer.accept": true,
        "transfer.reject": true,
        "transfer.withdraw": true,
      });
      const answers = declared.walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: ORG,
      });
      for (const choice of ["accept", "reject", "withdraw"]) {
        const v1 = onlyFixtureCommand(
          `da-wallet-sdk:v1.transfer-instruction.${choice}`,
        );
        await expect(
          answers.authorize(transactionIntent(v1), {}),
        ).resolves.toMatchObject({ allow: true });
        const v2 = `da-wallet-sdk:v2.transfer-instruction.${choice}`;
        for (const [actors, allow] of [
          [[ORG], true],
          [[BOB], false],
          [[ORG, BOB], false],
          [[], false],
        ] as const) {
          await expect(
            answers.authorize(transactionIntent(withActors(v2, actors)), {}),
            `${choice} ${String(actors.length)}`,
          ).resolves.toMatchObject({ allow });
        }
      }
    });

    it("lets a rule keep an action to V1", async () => {
      const v1Only = cantonPrivyOrganizationTokenActions({
        "transfer.accept": ({ command }) => command.standard === "v1",
      }).walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId: ORG,
      });
      await expect(
        v1Only.authorize(transactionIntent(commands.acceptTransferOffer()), {}),
      ).resolves.toMatchObject({ allow: true });
      await expect(
        v1Only.authorize(
          transactionIntent(
            withActors("da-wallet-sdk:v2.transfer-instruction.accept", [ORG]),
          ),
          {},
        ),
      ).resolves.toMatchObject({ allow: false });
    });

    it("allows a list only when every command is a declared action its rule allows", async () => {
      await expect(
        decide(
          transactionIntent(commands.acceptMintOffer(), {
            commands: [
              commands.acceptMintOffer(),
              commands.createPreapproval(),
            ],
          }),
        ),
      ).resolves.toMatchObject({ allow: true });
      await expect(
        decide(
          transactionIntent(commands.acceptMintOffer(), {
            commands: [
              commands.acceptMintOffer(),
              commands.acceptTransferOffer(),
            ],
          }),
        ),
      ).resolves.toMatchObject({ allow: false });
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
          publicKeyDer: "unused",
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
          "mintOffer.accept": (() => answer) as unknown as () => boolean,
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
        "mintOffer.accept": () => {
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
        "mintOffer.accept": async () => true,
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
      "mintOffer.accept": true,
      transfer: true,
      "preapproval.create": rule,
    });

    /** One command through a policy, as the server asks it: `organization` is the account's flag. */
    const judge = async (
      policy: CantonPrivyCommandPolicy,
      input: {
        readonly organization?: boolean;
        readonly command: Cip103Command;
        readonly packageIdSelectionPreference?: readonly string[];
      },
      ledger: CantonLedgerReader = emptyLedger(),
    ): Promise<boolean> =>
      (
        await policy.check({
          operation: "prepare",
          caller: undefined,
          account: {
            ...ACCOUNT,
            ...(input.organization !== undefined
              ? { organization: input.organization }
              : {}),
          },
          commands: [input.command],
          disclosedContracts: [],
          ledger,
          ...(input.packageIdSelectionPreference !== undefined
            ? {
                packageIdSelectionPreference:
                  input.packageIdSelectionPreference,
              }
            : {}),
        })
      ).allow;

    it("allows the organization's lock release only when declared", async () => {
      const command = commands.releaseExpiredLock();
      const declared = cantonPrivyOrganizationTokenActions({
        "lock.release": true,
      }).commandPolicy({ now: () => NOW });
      await expect(
        judge(declared, { organization: true, command }),
      ).resolves.toBe(true);
      await expect(
        judge(actions.commandPolicy({ now: () => NOW }), {
          organization: true,
          command,
        }),
      ).resolves.toBe(false);
    });

    it("allows each declared action its rule allows, for the caller's own party", async () => {
      const ledger = emptyLedger();
      const allowed = actions.commandPolicy({ now: () => NOW });
      for (const command of [
        commands.acceptMintOffer(),
        commands.transfer(),
        commands.createPreapproval(),
      ]) {
        await expect(
          judge(allowed, { organization: true, command }, ledger),
        ).resolves.toBe(true);
      }
      expect(rule).toHaveBeenCalledWith({
        partyId: ORG,
        command: expect.objectContaining({
          action: "preapproval.create",
          receiver: ORG,
        }),
      });
      // The preapproval coverage read ran, through the server's ledger in the policy's input.
      expect(ledger.read).toHaveBeenCalled();
    });

    it("refuses an undeclared action, another sender, a rule's refusal and a package preference", async () => {
      const allowed = actions.commandPolicy({ now: () => NOW });
      for (const input of [
        { command: commands.acceptTransferOffer() },
        { command: commands.releaseExpiredLock() },
        { command: commands.transfer(BOB) },
        { command: commands.createPreapproval(ADMIN, BOB) },
        {
          command: commands.acceptMintOffer(),
          packageIdSelectionPreference: ["pkg-1"],
        },
      ]) {
        await expect(
          judge(allowed, { ...input, organization: true }),
        ).resolves.toBe(false);
      }
    });

    it("refuses a covered preapproval through the ledger read, and a throwing rule", async () => {
      const covered = {
        read: vi.fn(async (input: CantonLedgerRead) =>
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
        judge(
          actions.commandPolicy({ now: () => NOW }),
          { organization: true, command: commands.createPreapproval() },
          covered,
        ),
      ).resolves.toBe(false);
      const throwing = cantonPrivyOrganizationTokenActions({
        "mintOffer.accept": () => {
          throw new Error("rule failed");
        },
      }).commandPolicy();
      await expect(
        judge(throwing, {
          organization: true,
          command: commands.acceptMintOffer(),
        }),
      ).resolves.toBe(false);
    });

    it("sends every other account's command to personal, and denies it without one", async () => {
      const ledger = emptyLedger();
      rule.mockClear();
      const organizationOnly = actions.commandPolicy({ now: () => NOW });
      // A personal account's command (no organization flag), even one the organization's list allows.
      for (const organization of [false, undefined]) {
        for (const command of [
          commands.acceptMintOffer(),
          commands.createPreapproval(),
        ]) {
          await expect(
            judge(
              organizationOnly,
              {
                ...(organization !== undefined ? { organization } : {}),
                command,
              },
              ledger,
            ),
          ).resolves.toBe(false);
        }
      }
      // The organization's rules are never asked about another account's command.
      expect(rule).not.toHaveBeenCalled();
      expect(ledger.read).not.toHaveBeenCalled();
      const personalCheck = vi.fn(
        async (input: CantonPrivyCommandCheckInput) =>
          input.account.organization === false
            ? ({ allow: true } as const)
            : ({ allow: false } as const),
      );
      const both = actions.commandPolicy({
        now: () => NOW,
        personal: { check: personalCheck },
      });
      // The organization's rules never apply to a personal account: an undeclared action is the personal policy's call.
      await expect(
        judge(
          both,
          { organization: false, command: commands.releaseExpiredLock() },
          ledger,
        ),
      ).resolves.toBe(true);
      expect(personalCheck).toHaveBeenCalledTimes(1);
      // An organization operation never reaches it.
      await expect(
        judge(
          both,
          { organization: true, command: commands.releaseExpiredLock() },
          ledger,
        ),
      ).resolves.toBe(false);
      expect(personalCheck).toHaveBeenCalledTimes(1);
      expect(() =>
        actions.commandPolicy({
          personal: "allow" as unknown as CantonPrivyCommandPolicy,
        }),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    });
  });
});
