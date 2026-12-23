/**
 * Organization token actions over client-built submissions (frozen "Organization action proposal"): every CNTN action
 * proposed from node-sdk 0.0.301's own builders (test/vectors/submissions/node-sdk.json, generated, the golden vector),
 * from buildCntnRegistryCommand with DA-shaped registry answers, and wallet-sdk's transfers (da.json, hand-built)
 * passes; a submission that is not exactly the declared action for the organization's party is refused before any
 * Privy call; the approval window follows the action's deadline.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  CNTN_TOKEN_ACTIONS,
  buildCntnRegistryCommand,
  type BuildCntnRegistryCommandOptions,
  type CantonRegistryChoiceContext,
  type Cip103Command,
} from "../../src/index.js";
import type {
  CantonLedgerRead,
  CantonPrivyOrganizationTokenAction,
  CantonPrivyOrganizationTransactionTicket,
  CantonTokenActionRequest,
} from "../../src/server.js";
import { cantonPrivyOrganizationTokenActions } from "../../src/server.js";
import {
  CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
  OFFER_DEADLINE_MARGIN_MS,
} from "../../src/server/organization/token-actions.js";
import {
  loadTokenStandardFixtures,
  tokenStandardFixture,
} from "../fixtures/token-standard/index.js";
import {
  ALICE,
  CAROL,
  HOUR,
  JWTS,
  NOW,
  setup,
  type OrganizationEnv,
} from "../support/privy-organization.js";

interface Fixture {
  readonly name: CantonPrivyOrganizationTokenAction;
  readonly action: Record<string, unknown>;
  readonly submission: {
    readonly commands: readonly [Cip103Command];
    readonly disclosedContracts?: readonly {
      readonly templateId?: string;
      readonly contractId: string;
      readonly createdEventBlob: string;
      readonly synchronizerId?: string;
    }[];
  };
}

interface FixtureFile {
  readonly organization: string;
  readonly fixtures: readonly Fixture[];
}

/** A fixture file with its placeholder organization party replaced by the suite's. */
function load(name: string, partyId: string): FixtureFile {
  const text = readFileSync(
    new URL(`../vectors/submissions/${name}`, import.meta.url),
    "utf8",
  );
  const placeholder = (JSON.parse(text) as FixtureFile).organization;
  return JSON.parse(text.split(placeholder).join(partyId)) as FixtureFile;
}

const cid = (byte: string) => `00${byte.repeat(33)}`;
const DA_ADMIN = `cntn-admin::1220${"cc".repeat(32)}`;
/** A DA registry's choice-context answer: two context values, two disclosed contracts, `debug*` fields included. */
const DA_CHOICE_CONTEXT = {
  choiceContextData: {
    values: {
      "utility.digitalasset.com/instrument-configuration": {
        tag: "AV_ContractId",
        value: cid("12"),
      },
      "utility.digitalasset.com/sender-credentials": {
        tag: "AV_List",
        value: [{ tag: "AV_ContractId", value: cid("13") }],
      },
    },
  },
  disclosedContracts: [
    {
      contractId: cid("12"),
      templateId:
        "#utility-registry-v0:Utility.Registry.V0.Configuration.Instrument:InstrumentConfiguration",
      createdEventBlob: "CgMyLjESBnJlZ2lzdHJ5GgRkYXRh",
      synchronizerId: `global-domain::1220${"ee".repeat(32)}`,
      debugPackageName: "utility-registry-v0",
    },
    {
      contractId: cid("13"),
      templateId:
        "#utility-credential-v0:Utility.Credential.V0.Credential:Credential",
      createdEventBlob: "CgMyLjESCmNyZWRlbnRpYWw=",
      synchronizerId: `global-domain::1220${"ee".repeat(32)}`,
    },
  ],
} as CantonRegistryChoiceContext;

/**
 * Every CNTN action as an app on DA's wallet SDK builds it with buildCntnRegistryCommand: the declared action and the
 * builder's options, which carry the same contract, amount, instrument and deadline.
 */
function builtFixtures(partyId: string): FixtureFile {
  const instrumentId = { admin: DA_ADMIN, id: "CNTN" };
  const transferDeadline = new Date(NOW + 30 * HOUR);
  const burnDeadline = new Date(NOW + 6 * 24 * HOUR);
  const requestedAt = new Date(NOW - 90_000);
  const entries: readonly [
    Record<string, unknown>,
    BuildCntnRegistryCommandOptions,
  ][] = [
    [
      {
        type: "transfer",
        receiver: `receiver::1220${"bb".repeat(32)}`,
        amount: "125.0000000000",
        instrumentId,
        executeBefore: transferDeadline.toISOString(),
        memo: "Invoice 2026-114",
      },
      {
        type: "transfer",
        partyId,
        factoryId: cid("22"),
        expectedAdmin: DA_ADMIN,
        receiver: `receiver::1220${"bb".repeat(32)}`,
        amount: "125.0",
        instrumentId,
        inputHoldingCids: [cid("33"), cid("34")],
        requestedAt,
        executeBefore: transferDeadline,
        memo: "Invoice 2026-114",
        choiceContext: DA_CHOICE_CONTEXT,
      },
    ],
    ...(["accept", "reject", "withdraw"] as const).map(
      (verb) =>
        [
          { type: `transfer.${verb}`, contractId: cid("42") },
          {
            type: `transfer.${verb}`,
            contractId: cid("42"),
            choiceContext: DA_CHOICE_CONTEXT,
          },
        ] as [Record<string, unknown>, BuildCntnRegistryCommandOptions],
    ),
    [
      { type: "mintOffer.accept", contractId: cid("52") },
      {
        type: "mintOffer.accept",
        contractId: cid("52"),
        choiceContext: DA_CHOICE_CONTEXT,
      },
    ],
    [
      {
        type: "mintOffer.reject",
        contractId: cid("52"),
        reason: "Declined by the board",
      },
      {
        type: "mintOffer.reject",
        contractId: cid("52"),
        reason: "Declined by the board",
      },
    ],
    [
      {
        type: "burn.request",
        amount: "7",
        instrumentId,
        executeBefore: burnDeadline.toISOString(),
        reference: "redemption-0042",
      },
      {
        type: "burn.request",
        partyId,
        factoryId: cid("62"),
        expectedAdmin: DA_ADMIN,
        amount: "7.0",
        instrumentId,
        holdingCids: [cid("35")],
        reference: "redemption-0042",
        requestedAt,
        executeBefore: burnDeadline,
        choiceContext: DA_CHOICE_CONTEXT,
      },
    ],
    [
      { type: "burn.cancel", contractId: cid("72") },
      { type: "burn.cancel", contractId: cid("72") },
    ],
    [
      {
        type: "preapproval.create",
        instrumentAdmin: DA_ADMIN,
        instrumentIds: [],
      },
      {
        type: "preapproval.create",
        partyId,
        operator: `da-operator::1220${"dd".repeat(32)}`,
        instrumentAdmin: DA_ADMIN,
        instrumentIds: [],
      },
    ],
    [
      { type: "preapproval.remove", contractId: cid("82") },
      { type: "preapproval.remove", partyId, contractId: cid("82") },
    ],
  ];
  return {
    organization: partyId,
    fixtures: entries.map(([action, options]) => ({
      name: options.type,
      action,
      submission: buildCntnRegistryCommand(options),
    })),
  };
}

/** Where each source's fixtures come from, and which actions it builds. */
const SOURCES: Readonly<
  Record<
    string,
    {
      readonly fixtures: (partyId: string) => FixtureFile;
      readonly actions: readonly string[];
    }
  >
> = {
  "node-sdk 0.0.301 (node-sdk.json)": {
    fixtures: (partyId) => load("node-sdk.json", partyId),
    actions: CNTN_TOKEN_ACTIONS,
  },
  buildCntnRegistryCommand: {
    fixtures: builtFixtures,
    actions: CNTN_TOKEN_ACTIONS,
  },
  "wallet-sdk transfers (da.json)": {
    fixtures: (partyId) => load("da.json", partyId),
    actions: CNTN_TOKEN_ACTIONS.filter((action) =>
      action.startsWith("transfer"),
    ),
  },
};

/** The app's action: its `executeBefore` as a Date, as the app passes it. */
function actionOf(fixture: Fixture): CantonTokenActionRequest {
  const { executeBefore, ...rest } = fixture.action;
  return {
    ...rest,
    ...(typeof executeBefore === "string"
      ? { executeBefore: new Date(executeBefore) }
      : {}),
  } as unknown as CantonTokenActionRequest;
}

const OFFER_DEADLINE = new Date(NOW + 48 * HOUR).toISOString();

/** The participant's offers, as the ledger port reads the one accepted or rejected for its deadline. */
function offersAt(
  env: OrganizationEnv,
  deadline: string = OFFER_DEADLINE,
  options: { readonly missing?: boolean; readonly expiresAt?: unknown } = {},
) {
  env.ledger.read.mockImplementation(async (input: CantonLedgerRead) => {
    if (input.requestMethod === "get") return { offset: 5 };
    if (input.resource !== "/v2/events/events-by-contract-id") return [];
    const filter = JSON.stringify(input.body);
    if (options.missing === true) {
      throw { status: 404, cantonError: { code: "CONTRACT_EVENTS_NOT_FOUND" } };
    }
    const created = (contractId: string) =>
      filter.includes("MintOffer")
        ? {
            contractId,
            templateId: `${"ab".repeat(32)}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
            createArgument: { mint: { executeBefore: deadline } },
          }
        : {
            contractId,
            templateId: `${"ab".repeat(32)}:Utility.Registry.App.V0.Model.Transfer:TransferOffer`,
            // The participant answers the view of the interface asked for, V1 or V2.
            interfaceViews: [
              {
                interfaceId: `55ba4deb0ad4662c4168b39859738a0e91388d252286480c7331b3f71a517281:Splice.Api.Token.TransferInstruction${filter.includes("TransferInstructionV2") ? "V2" : "V1"}:TransferInstruction`,
                viewValue: {
                  transfer: { executeBefore: deadline },
                  ...("expiresAt" in options
                    ? { expiresAt: options.expiresAt }
                    : {}),
                },
              },
            ],
          };
    return {
      created: {
        createdEvent: created(input.body.contractId),
        synchronizerId: "sync::1220",
      },
    };
  });
}

/** Nothing reached Privy, the backend or the ledger's prepare. */
function expectNothingAsked(env: OrganizationEnv): void {
  expect(env.privy.adapter.findWalletByExternalId).not.toHaveBeenCalled();
  expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
}

const orgFor = (
  env: OrganizationEnv,
  userId: string,
  actions?: readonly CantonPrivyOrganizationTokenAction[],
) =>
  env.server.organization({
    wallet: env.spec,
    partyId: env.partyId,
    auth: { userId },
    ...(actions !== undefined ? { actions } : {}),
  });

describe.each(Object.keys(SOURCES))("every CNTN action from %s", (source) => {
  const { fixtures, actions } = SOURCES[source] as (typeof SOURCES)[string];
  const names = fixtures(`x::1220${"ff".repeat(32)}`).fixtures.map(
    (fixture) => fixture.name,
  );

  it("covers the source's actions", () => {
    expect([...names].sort()).toEqual([...actions].sort());
  });

  it.each(names)("proposes %s, and it executes once approved", async (name) => {
    const env = await setup({ appKeyMember: false });
    offersAt(env);
    const fixture = fixtures(env.partyId).fixtures.find(
      (candidate) => candidate.name === name,
    ) as Fixture;
    const org = orgFor(env, ALICE);
    const ticket = (await org.propose({
      kind: "transaction",
      action: actionOf(fixture),
      submission: fixture.submission,
    })) as CantonPrivyOrganizationTransactionTicket;
    expect(ticket).toMatchObject({
      version: 1,
      kind: "transaction",
      action: name,
    });
    // The window never outlives the action's deadline (accepts and rejects: a minute before the offer's).
    const expiresAt = Date.parse(ticket.prepared.expiresAt);
    if (name.endsWith(".accept") || name.endsWith(".reject")) {
      expect(expiresAt).toBeLessThanOrEqual(
        Date.parse(OFFER_DEADLINE) - OFFER_DEADLINE_MARGIN_MS,
      );
    }
    const deadline = fixture.action["executeBefore"];
    if (typeof deadline === "string") {
      expect(expiresAt).toBeLessThanOrEqual(
        Date.parse(deadline) - CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
      );
    }
    await expect(
      org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string }),
    ).resolves.toMatchObject({ state: "pending", approvals: 1 });
    await expect(
      orgFor(env, CAROL).approve(ticket, {
        userId: CAROL,
        jwt: JWTS[CAROL] as string,
      }),
    ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });
});

describe("an action proposal that is not exactly the declared action", () => {
  async function fixtureEnv(name: CantonPrivyOrganizationTokenAction) {
    const env = await setup();
    offersAt(env);
    const fixture = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === name,
    ) as Fixture;
    return { env, fixture };
  }

  /** The fixture's one command, edited through its JSON text. */
  const edited = (fixture: Fixture, from: string, to: string) => ({
    commands: [
      JSON.parse(
        JSON.stringify(fixture.submission.commands[0]).split(from).join(to),
      ) as Cip103Command,
    ] as const,
    ...(fixture.submission.disclosedContracts !== undefined
      ? { disclosedContracts: fixture.submission.disclosedContracts }
      : {}),
  });

  it.each([
    ["another receiver", "receiver::1220", "someone::1220"],
    ["another amount", '"amount":"10"', '"amount":"11"'],
    ["another instrument", '"id":"CNTN"', '"id":"USDC"'],
    ["another sender party", "organization", "x"],
  ])(
    "refuses a transfer for %s with SUBMISSION_MISMATCH before any Privy call",
    async (_label, from, to) => {
      const { env, fixture } = await fixtureEnv("transfer");
      const submission =
        from === "organization"
          ? edited(
              fixture,
              env.partyId,
              `mallory::${env.partyId.split("::")[1] as string}`,
            )
          : edited(fixture, from, to);
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          action: actionOf(fixture),
          submission,
        }),
      ).rejects.toMatchObject({
        code: "SUBMISSION_MISMATCH",
        outcome: "not-submitted",
      });
      expectNothingAsked(env);
    },
  );

  it("refuses another contract, another deadline and another action than declared", async () => {
    const { env, fixture } = await fixtureEnv("mintOffer.accept");
    const org = orgFor(env, ALICE);
    await expect(
      org.propose({
        kind: "transaction",
        action: {
          type: "mintOffer.accept",
          contractId: `00${"99".repeat(33)}`,
        },
        submission: fixture.submission,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    await expect(
      org.propose({
        kind: "transaction",
        action: {
          type: "mintOffer.reject",
          contractId: fixture.action["contractId"] as string,
        },
        submission: fixture.submission,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    const transfer = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "transfer",
    ) as Fixture;
    await expect(
      org.propose({
        kind: "transaction",
        action: {
          ...actionOf(transfer),
          executeBefore: new Date(NOW + 40 * HOUR),
        } as CantonTokenActionRequest,
        submission: transfer.submission,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    const burn = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "burn.request",
    ) as Fixture;
    await expect(
      org.propose({
        kind: "transaction",
        action: {
          ...actionOf(burn),
          reference: "another",
        } as CantonTokenActionRequest,
        submission: burn.submission,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    // Two commands for one action, or a command that is no token action at all.
    await expect(
      org.propose({
        kind: "transaction",
        action: actionOf(fixture),
        submission: {
          commands: [
            fixture.submission.commands[0],
            fixture.submission.commands[0],
          ] as unknown as readonly [Cip103Command],
        },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    await expect(
      org.propose({
        kind: "transaction",
        action: actionOf(fixture),
        submission: {
          commands: [
            {
              CreateCommand: {
                templateId: "#pkg:Module:Template",
                createArguments: { owner: env.partyId },
              },
            },
          ],
        },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    expectNothingAsked(env);
    expect(env.ledger.read).not.toHaveBeenCalled();
  });

  it("refuses an action outside the declared list with POLICY_DENIED, and a malformed action", async () => {
    const { env, fixture } = await fixtureEnv("mintOffer.accept");
    await expect(
      orgFor(env, ALICE, ["transfer.accept"]).propose({
        kind: "transaction",
        action: actionOf(fixture),
        submission: fixture.submission,
      }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      safeContext: { action: "mintOffer.accept" },
    });
    // An action left out of the declared list.
    await expect(
      orgFor(env, ALICE, CNTN_TOKEN_ACTIONS).propose({
        kind: "transaction",
        action: { type: "lock.release", contractId: cid("a7") },
        submission: { commands: [ownerExpireLock(cid("a7"))] },
      }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      safeContext: { action: "lock.release" },
    });
    for (const action of [
      { type: "allocation.allocate" },
      { type: "lock.release", contractId: cid("a7"), amount: "1" },
      { type: "mintOffer.accept", contractId: "not-hex" },
      {
        type: "mintOffer.accept",
        contractId:
          "00aa00000000000000000000000000000000000000000000000000000000000000",
        templateId: "x",
      },
      { type: "transfer", receiver: "r::1", amount: "-1" },
    ]) {
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          action: action as unknown as CantonTokenActionRequest,
          submission: fixture.submission,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expectNothingAsked(env);
  });
});

describe("a buildCntnRegistryCommand submission that is not the declared action", () => {
  it("is refused with SUBMISSION_MISMATCH before any Privy call or ledger read", async () => {
    const env = await setup();
    offersAt(env);
    const built = builtFixtures(env.partyId).fixtures;
    const declared = (name: string) =>
      actionOf(built.find((fixture) => fixture.name === name) as Fixture);
    const mallory = `mallory::${env.partyId.split("::")[1] as string}`;
    const cases: readonly [string, BuildCntnRegistryCommandOptions][] = [
      [
        "mintOffer.accept",
        {
          type: "mintOffer.accept",
          contractId: cid("51"),
          choiceContext: DA_CHOICE_CONTEXT,
        },
      ],
      [
        "mintOffer.reject",
        {
          type: "mintOffer.reject",
          contractId: cid("52"),
          reason: "Another reason",
        },
      ],
      ["burn.cancel", { type: "burn.cancel", contractId: cid("73") }],
      [
        "preapproval.remove",
        {
          type: "preapproval.remove",
          partyId: mallory,
          contractId: cid("82"),
        },
      ],
      [
        "preapproval.create",
        {
          type: "preapproval.create",
          partyId: env.partyId,
          operator: `da-operator::1220${"dd".repeat(32)}`,
          instrumentAdmin: DA_ADMIN,
          instrumentIds: ["CNTN"],
        },
      ],
      [
        "transfer",
        {
          type: "transfer",
          partyId: env.partyId,
          factoryId: cid("22"),
          expectedAdmin: DA_ADMIN,
          receiver: `receiver::1220${"bb".repeat(32)}`,
          amount: "126",
          instrumentId: { admin: DA_ADMIN, id: "CNTN" },
          inputHoldingCids: [cid("33")],
          requestedAt: new Date(NOW - 90_000),
          executeBefore: new Date(NOW + 30 * HOUR),
          memo: "Invoice 2026-114",
          choiceContext: DA_CHOICE_CONTEXT,
        },
      ],
      [
        "burn.request",
        {
          type: "burn.request",
          partyId: mallory,
          factoryId: cid("62"),
          expectedAdmin: DA_ADMIN,
          amount: "7",
          instrumentId: { admin: DA_ADMIN, id: "CNTN" },
          holdingCids: [cid("35")],
          reference: "redemption-0042",
          requestedAt: new Date(NOW - 90_000),
          executeBefore: new Date(NOW + 6 * 24 * HOUR),
          choiceContext: DA_CHOICE_CONTEXT,
        },
      ],
      // The right contract, built as another action.
      [
        "transfer.accept",
        {
          type: "transfer.reject",
          contractId: cid("42"),
          choiceContext: DA_CHOICE_CONTEXT,
        },
      ],
    ];
    for (const [name, options] of cases) {
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          action: declared(name),
          submission: buildCntnRegistryCommand(options),
        }),
        name,
      ).rejects.toMatchObject({
        code: "SUBMISSION_MISMATCH",
        outcome: "not-submitted",
      });
    }
    expectNothingAsked(env);
    expect(env.ledger.read).not.toHaveBeenCalled();
  });
});

/** The declared transfer actions, with the two policies an app builds from them. */
const TRANSFER_ACTIONS = cantonPrivyOrganizationTokenActions({
  transfer: true,
  "transfer.accept": true,
  "transfer.reject": true,
  "transfer.withdraw": true,
});

/** An organization whose wallet and command policies both come from the helper, over the V2 fixtures' registry. */
function helperEnv(actions: {
  readonly walletPolicy: (typeof TRANSFER_ACTIONS)["walletPolicy"];
  readonly commandPolicy: (typeof TRANSFER_ACTIONS)["commandPolicy"];
}) {
  return setup({
    appKeyMember: false,
    commands: actions.commandPolicy({
      now: () => NOW,
      disclosed: [
        "#fixture-registry:Fixture.Registry:TransferFactory",
        "#fixture-registry:Fixture.Registry:AllocationFactory",
        "#fixture-registry:Fixture.Registry:Rules",
      ],
    }),
    policy: (partyId) =>
      actions.walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId,
      }),
  });
}

const FIXTURE_RECEIVER = `bob::1220${"3".repeat(64)}`;
const TRANSFER_DEADLINE = new Date(NOW + 48 * HOUR);

/** A DA wallet SDK fixture as the organization's app would build it: its party, and times near the suite's clock. */
function daSubmission(id: string, partyId: string) {
  const fixture = tokenStandardFixture(`da-wallet-sdk:${id}`);
  const text = JSON.stringify({
    commands: fixture.commands,
    disclosedContracts: fixture.disclosedContracts,
  })
    .split(fixture.actAs[0] as string)
    .join(partyId)
    .split("2026-11-20T11:59:00.000Z")
    .join(new Date(NOW - 60_000).toISOString())
    .split("2026-11-21T12:00:00.000Z")
    .join(TRANSFER_DEADLINE.toISOString())
    .split("2026-11-22T12:00:00.000Z")
    .join(new Date(NOW + 72 * HOUR).toISOString())
    // The offer the ledger port serves.
    .split(`00${"f1".repeat(32)}`)
    .join(cid("42"));
  return JSON.parse(text) as {
    readonly commands: readonly [
      {
        readonly ExerciseCommand: {
          readonly choiceArgument: Record<string, unknown> & {
            readonly transfer: Record<string, unknown>;
          };
        };
      } & Cip103Command,
    ];
    readonly disclosedContracts: NonNullable<
      Fixture["submission"]["disclosedContracts"]
    >;
  };
}

/** The same submission with its choice argument edited. */
function withArgument(
  submission: ReturnType<typeof daSubmission>,
  edit: (argument: Record<string, unknown>) => Record<string, unknown>,
) {
  const [{ ExerciseCommand }] = submission.commands;
  return {
    ...submission,
    commands: [
      {
        ExerciseCommand: {
          ...ExerciseCommand,
          choiceArgument: edit(ExerciseCommand.choiceArgument),
        },
      } as unknown as Cip103Command,
    ] as const,
  };
}

const V2_TRANSFER: CantonTokenActionRequest = {
  type: "transfer",
  receiver: FIXTURE_RECEIVER,
  amount: "12.5",
  instrumentId: { admin: `registrar::1220${"1".repeat(64)}`, id: "TOKEN" },
  executeBefore: TRANSFER_DEADLINE,
  memo: "rent",
};

describe("CIP-56 V2 transfers and answers", () => {
  it.each([
    ["v2.transfer", V2_TRANSFER],
    [
      "v2.transfer-instruction.accept",
      { type: "transfer.accept", contractId: cid("42") },
    ],
    [
      "v2.transfer-instruction.reject",
      { type: "transfer.reject", contractId: cid("42") },
    ],
    [
      "v2.transfer-instruction.withdraw",
      { type: "transfer.withdraw", contractId: cid("42") },
    ],
  ] as const)(
    "proposes %s, and it executes once approved",
    async (id, action) => {
      const env = await helperEnv(TRANSFER_ACTIONS);
      offersAt(env);
      const submission = daSubmission(id, env.partyId);
      const ticket = (await orgFor(env, ALICE).propose({
        kind: "transaction",
        action: action as CantonTokenActionRequest,
        submission,
      })) as CantonPrivyOrganizationTransactionTicket;
      expect(ticket.action).toBe(action.type);
      expect(env.ledger.prepareSubmission).toHaveBeenCalledWith(
        expect.objectContaining({ commands: submission.commands }),
      );
      await expect(
        orgFor(env, ALICE).approve(ticket, {
          userId: ALICE,
          jwt: JWTS[ALICE] as string,
        }),
      ).resolves.toMatchObject({ state: "pending", approvals: 1 });
      await expect(
        orgFor(env, CAROL).approve(ticket, {
          userId: CAROL,
          jwt: JWTS[CAROL] as string,
        }),
      ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    },
  );

  it("ends an answer's window before the deadline in the offer's V2 view, and refuses when that view is not served", async () => {
    const env = await helperEnv(TRANSFER_ACTIONS);
    offersAt(env, new Date(NOW + 2 * HOUR).toISOString());
    const propose = (target: OrganizationEnv) =>
      orgFor(target, ALICE).propose({
        kind: "transaction",
        action: { type: "transfer.accept", contractId: cid("42") },
        submission: daSubmission(
          "v2.transfer-instruction.accept",
          target.partyId,
        ),
      });
    const ticket = (await propose(
      env,
    )) as CantonPrivyOrganizationTransactionTicket;
    expect(Date.parse(ticket.prepared.expiresAt)).toBe(
      NOW + 2 * HOUR - OFFER_DEADLINE_MARGIN_MS,
    );
    const asked = JSON.stringify(env.ledger.read.mock.calls[0]?.[0]);
    expect(asked).toContain("TransferInstructionV2:TransferInstruction");
    expect(asked).not.toContain("TransferInstructionV1");

    // The offer answers only its V1 view.
    const v1Only = await helperEnv(TRANSFER_ACTIONS);
    offersAt(v1Only);
    const serve = v1Only.ledger.read.getMockImplementation();
    v1Only.ledger.read.mockImplementation(
      async (input) =>
        JSON.parse(
          JSON.stringify(await serve?.(input)).replaceAll(
            "TransferInstructionV2",
            "TransferInstructionV1",
          ),
        ) as unknown,
    );
    await expect(propose(v1Only)).rejects.toMatchObject({
      code: "TRANSPORT_INVALID_RESPONSE",
      outcome: "not-submitted",
    });
    expectNothingAsked(v1Only);
    // The participant does not know the V2 package.
    const unknown = await helperEnv(TRANSFER_ACTIONS);
    unknown.ledger.read.mockRejectedValue(new Error("HTTP 404"));
    await expect(propose(unknown)).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
    });
    expectNothingAsked(unknown);
  });

  it("ends an answer's window before the offer's own expiry when a V2 registry sets one before executeBefore", async () => {
    const answer = async (deadline: string, expiresAt: unknown) => {
      const env = await helperEnv(TRANSFER_ACTIONS);
      offersAt(env, deadline, { expiresAt });
      const ticket = orgFor(env, ALICE).propose({
        kind: "transaction",
        action: { type: "transfer.accept", contractId: cid("42") },
        submission: daSubmission("v2.transfer-instruction.accept", env.partyId),
      }) as Promise<CantonPrivyOrganizationTransactionTicket>;
      return { env, ticket };
    };
    const at = (hours: number) => new Date(NOW + hours * HOUR).toISOString();
    for (const [deadline, expiresAt, hours] of [
      [at(6), at(2), 2],
      [at(2), at(6), 2],
      [at(2), null, 2],
    ] as const) {
      const { ticket } = await answer(deadline, expiresAt);
      expect(Date.parse((await ticket).prepared.expiresAt)).toBe(
        NOW + hours * HOUR - OFFER_DEADLINE_MARGIN_MS,
      );
    }
    for (const [expiresAt, code] of [
      [at(-1), "STATE_CONFLICT"],
      ["soon", "TRANSPORT_INVALID_RESPONSE"],
      [7, "TRANSPORT_INVALID_RESPONSE"],
    ] as const) {
      const { env, ticket } = await answer(at(6), expiresAt);
      await expect(ticket).rejects.toMatchObject({ code });
      expectNothingAsked(env);
    }
  });

  it("refuses other actors, accounts, receiver, amount, instrument or memo before anything is asked", async () => {
    const env = await helperEnv(TRANSFER_ACTIONS);
    const submission = daSubmission("v2.transfer", env.partyId);
    const custody = { provider: `custodian::1220${"8".repeat(64)}`, id: "c1" };
    const transfer = (fields: Record<string, unknown>) =>
      withArgument(submission, (argument) => ({
        ...argument,
        transfer: {
          ...(argument["transfer"] as Record<string, unknown>),
          ...fields,
        },
      }));
    const actors = (list: readonly string[]) =>
      withArgument(submission, (argument) => ({ ...argument, actors: list }));
    const cases: readonly [string, unknown, CantonTokenActionRequest?][] = [
      ["another actor", actors([FIXTURE_RECEIVER])],
      ["a second actor", actors([env.partyId, custody.provider])],
      ["no actor", actors([])],
      [
        "a sender account not named",
        transfer({ sender: { owner: env.partyId, ...custody } }),
      ],
      [
        "a receiver account not named",
        transfer({ receiver: { owner: FIXTURE_RECEIVER, ...custody } }),
      ],
      [
        "a named account the command does not carry",
        submission,
        {
          ...V2_TRANSFER,
          receiverAccount: custody,
        } as CantonTokenActionRequest,
      ],
      [
        "another receiver",
        transfer({
          receiver: {
            owner: `mallory::1220${"6".repeat(64)}`,
            provider: null,
            id: "",
          },
        }),
      ],
      ["another amount", transfer({ amount: "12.6" })],
      [
        "another instrument",
        transfer({
          instrumentId: { admin: `registrar::1220${"1".repeat(64)}`, id: "X" },
        }),
      ],
      ["another memo", submission, { ...V2_TRANSFER, memo: "Rent" }],
    ];
    for (const [label, changed, action = V2_TRANSFER] of cases) {
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          action,
          submission: changed as Fixture["submission"],
        }),
        label,
      ).rejects.toMatchObject({
        code: "SUBMISSION_MISMATCH",
        outcome: "not-submitted",
      });
    }
    // An account on a V1 command, which has none.
    const v1 = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "transfer",
    ) as Fixture;
    await expect(
      orgFor(env, ALICE).propose({
        kind: "transaction",
        action: {
          ...actionOf(v1),
          senderAccount: { provider: null, id: "" },
        } as CantonTokenActionRequest,
        submission: v1.submission,
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    for (const senderAccount of [
      { id: "" },
      { provider: null },
      { provider: "", id: "" },
      { provider: null, id: "", owner: env.partyId },
      "default",
    ]) {
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          action: { ...V2_TRANSFER, senderAccount } as never,
          submission,
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expectNothingAsked(env);
    expect(env.ledger.read).not.toHaveBeenCalled();
  });

  it("proposes a transfer to an account the app names, and one whose builder writes an empty memo", async () => {
    const env = await helperEnv(TRANSFER_ACTIONS);
    const custody = { provider: `custodian::1220${"8".repeat(64)}`, id: "c1" };
    const { memo: _memo, ...noMemo } = V2_TRANSFER as Extract<
      CantonTokenActionRequest,
      { type: "transfer" }
    >;
    await expect(
      orgFor(env, ALICE).propose({
        kind: "transaction",
        action: { ...noMemo, receiverAccount: custody },
        submission: withArgument(
          daSubmission("v2.transfer", env.partyId),
          (argument) => ({
            ...argument,
            transfer: {
              ...(argument["transfer"] as Record<string, unknown>),
              receiver: { owner: FIXTURE_RECEIVER, ...custody },
              meta: {
                values: { "splice.lfdecentralizedtrust.org/reason": "" },
              },
            },
          }),
        ),
      }),
    ).resolves.toMatchObject({ kind: "transaction", action: "transfer" });
  });
});

describe("declared allocations", () => {
  /** An organization that may allocate only while `allowed.now` is true, withdraw, and transfer. */
  function allocationActions(allowed: { now: boolean }) {
    return cantonPrivyOrganizationTokenActions({
      transfer: true,
      "allocation.allocate": ({ command }) =>
        allowed.now &&
        (command.standard === "v1"
          ? command.transferLeg.receiver === FIXTURE_RECEIVER
          : command.allocation.transferLegSides.every(
              (side) => side.otherside.owner === FIXTURE_RECEIVER,
            )),
      "allocation.withdraw": true,
    });
  }
  const approveBoth = async (
    env: OrganizationEnv,
    actions: readonly CantonPrivyOrganizationTokenAction[],
    ticket: CantonPrivyOrganizationTransactionTicket,
  ) => {
    await orgFor(env, ALICE, actions).approve(ticket, {
      userId: ALICE,
      jwt: JWTS[ALICE] as string,
    });
    return orgFor(env, CAROL, actions).approve(ticket, {
      userId: CAROL,
      jwt: JWTS[CAROL] as string,
    });
  };

  it.each([
    ["v1.allocation.allocate", "allocation.allocate"],
    ["v2.allocation.allocate", "allocation.allocate"],
    ["v1.allocation.withdraw", "allocation.withdraw"],
    ["v2.allocation.withdraw", "allocation.withdraw"],
  ] as const)(
    "proposes %s as the submission's only command, and it executes once approved",
    async (id, name) => {
      const declared = allocationActions({ now: true });
      const env = await helperEnv(declared);
      const ticket = (await orgFor(env, ALICE, declared.actions).propose({
        kind: "transaction",
        submission: daSubmission(id, env.partyId),
      })) as CantonPrivyOrganizationTransactionTicket;
      expect(ticket.action).toBe(name);
      await expect(
        approveBoth(env, declared.actions, ticket),
      ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    },
  );

  it("ends the window by the allocation's own deadline", async () => {
    const declared = allocationActions({ now: true });
    const env = await helperEnv(declared);
    const submission = daSubmission("v1.allocation.allocate", env.partyId);
    const soon = new Date(NOW + 2 * HOUR).toISOString();
    const ticket = (await orgFor(env, ALICE, declared.actions).propose({
      kind: "transaction",
      submission: JSON.parse(
        JSON.stringify(submission).replaceAll(
          `"allocateBefore":"${TRANSFER_DEADLINE.toISOString()}"`,
          `"allocateBefore":"${soon}"`,
        ),
      ) as typeof submission,
    })) as CantonPrivyOrganizationTransactionTicket;
    expect(ticket.prepared.expiresAt).toBe(soon);
  });

  it("asks the rule at the proposal and again at execute: its refusal stops both", async () => {
    const allowed = { now: false };
    const declared = allocationActions(allowed);
    const env = await helperEnv(declared);
    const org = orgFor(env, ALICE, declared.actions);
    const submission = daSubmission("v2.allocation.allocate", env.partyId);
    await expect(
      org.propose({ kind: "transaction", submission }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      outcome: "not-submitted",
    });
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
    allowed.now = true;
    const ticket = (await org.propose({
      kind: "transaction",
      submission,
    })) as CantonPrivyOrganizationTransactionTicket;
    allowed.now = false;
    await expect(
      approveBoth(env, declared.actions, ticket),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      outcome: "not-submitted",
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers outcome unknown for a submitted proposal whose action is no longer declared", async () => {
    const declared = allocationActions({ now: true });
    const env = await helperEnv(declared);
    const ticket = (await orgFor(env, ALICE, declared.actions).propose({
      kind: "transaction",
      submission: daSubmission("v2.allocation.allocate", env.partyId),
    })) as CantonPrivyOrganizationTransactionTicket;
    const later = orgFor(env, ALICE, ["transfer"]);
    await expect(later.status(ticket)).rejects.toMatchObject({
      code: "POLICY_DENIED",
      outcome: "unknown",
    });
    env.ledger.executeSubmissionAndWait.mockRejectedValueOnce(
      new Error("socket hang up"),
    );
    const unknown = { rpcCode: -32002, outcome: "unknown" };
    await expect(
      approveBoth(env, declared.actions, ticket),
    ).rejects.toMatchObject(unknown);
    await expect(later.status(ticket)).rejects.toMatchObject(unknown);
    await expect(
      later.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string }),
    ).rejects.toMatchObject(unknown);
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses an allocation among other commands, another party's or another actor's, before anything is asked", async () => {
    const declared = allocationActions({ now: true });
    const env = await helperEnv(declared);
    const org = orgFor(env, ALICE, declared.actions);
    const allocate = daSubmission("v2.allocation.allocate", env.partyId);
    const [command] = allocate.commands;
    const appCommand: Cip103Command = {
      CreateCommand: {
        templateId: "#acme:Acme.Note:Note",
        createArguments: { owner: env.partyId },
      },
    };
    const [transfer] = daSubmission("v2.transfer", env.partyId).commands;
    const mallory = `mallory::1220${"6".repeat(64)}`;
    for (const [label, commands] of [
      ["with a transfer", [command, transfer]],
      ["after a transfer", [transfer, command]],
      ["with an app command", [appCommand, command]],
      ["twice", [command, command]],
      [
        "of another party's V2 tokens",
        daSubmission("v2.allocation.allocate", mallory).commands,
      ],
      [
        "of another party's V1 tokens",
        daSubmission("v1.allocation.allocate", mallory).commands,
      ],
      [
        "with a second actor",
        withArgument(allocate, (argument) => ({
          ...argument,
          actors: [env.partyId, mallory],
        })).commands,
      ],
      [
        "withdrawn by another actor",
        daSubmission("v2.allocation.withdraw", mallory).commands,
      ],
    ] as const) {
      await expect(
        org.propose({
          kind: "transaction",
          submission: { commands: commands as readonly [Cip103Command] },
        }),
        label,
      ).rejects.toMatchObject({
        code: "SUBMISSION_MISMATCH",
        outcome: "not-submitted",
      });
    }
    // Not declared: refused whatever the policies say, alone or not.
    await expect(
      orgFor(env, ALICE, ["transfer"]).propose({
        kind: "transaction",
        submission: allocate,
      }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      safeContext: { action: "allocation.allocate" },
    });
    // An allocation has no action request.
    await expect(
      org.propose({
        kind: "transaction",
        action: { type: "allocation.allocate" } as never,
        submission: allocate,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expectNothingAsked(env);
  });

  it("refuses a ticket whose action was changed, and one no longer declared", async () => {
    const declared = allocationActions({ now: true });
    const env = await helperEnv(declared);
    const ticket = (await orgFor(env, ALICE, declared.actions).propose({
      kind: "transaction",
      submission: daSubmission("v2.allocation.allocate", env.partyId),
    })) as CantonPrivyOrganizationTransactionTicket;
    const { action: _action, ...stripped } = ticket;
    for (const [changed, actions, code] of [
      [
        { ...ticket, action: "allocation.withdraw" },
        declared.actions,
        "SUBMISSION_MISMATCH",
      ],
      [
        { ...ticket, action: "transfer" },
        declared.actions,
        "SUBMISSION_MISMATCH",
      ],
      [stripped, declared.actions, "SUBMISSION_MISMATCH"],
      [ticket, ["transfer"], "POLICY_DENIED"],
      [ticket, undefined, "POLICY_DENIED"],
    ] as const) {
      const org = orgFor(env, CAROL, actions);
      await expect(org.status(changed as never)).rejects.toMatchObject({
        code,
      });
      await expect(
        org.approve(changed as never, {
          userId: CAROL,
          jwt: JWTS[CAROL] as string,
        }),
      ).rejects.toMatchObject({ code });
    }
    expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  });
});

describe("an action proposal's deadlines", () => {
  it("gives the transfer and burn deadlines to build with, from the server's clock", async () => {
    const env = await setup();
    const org = orgFor(env, ALICE);
    const file = load("node-sdk.json", env.partyId);
    const deadlineOf = (name: string) =>
      file.fixtures.find((fixture) => fixture.name === name)?.action[
        "executeBefore"
      ];
    expect(org.deadline({ type: "transfer" })).toEqual({
      executeBefore: new Date(deadlineOf("transfer") as string),
      ttlMs: 24 * HOUR - 5 * 60_000,
    });
    expect(org.deadline({ type: "burn.request" })).toEqual({
      executeBefore: new Date(deadlineOf("burn.request") as string),
      ttlMs: 24 * HOUR,
    });
    expect(
      org.deadline({
        type: "transfer",
        executeBefore: new Date(NOW + 2 * HOUR),
      }),
    ).toEqual({ executeBefore: new Date(NOW + 2 * HOUR), ttlMs: HOUR });
    expect(() =>
      org.deadline({
        type: "burn.request",
        executeBefore: new Date(NOW + HOUR),
      }),
    ).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
    );
  });

  it("shortens a transfer's window to keep an hour of settlement, and refuses one that cannot", async () => {
    const env = await setup();
    const fixture = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "transfer",
    ) as Fixture;
    const org = orgFor(env, ALICE);
    // The transfer was built 23 hours ago: its requestedAt leaves 54 minutes before Splice's 24-hour limit (less 5).
    env.advance(23 * HOUR);
    const ticket = (await org.propose({
      kind: "transaction",
      action: actionOf(fixture),
      submission: fixture.submission,
    })) as CantonPrivyOrganizationTransactionTicket;
    expect(
      Date.parse(ticket.prepared.expiresAt) -
        Date.parse(ticket.prepared.issuedAt),
    ).toBe(54 * 60_000);
    for (const [hours, code] of [
      // requestedAt is now too old for any approval window.
      [24, "SIGNING_REQUEST_EXPIRED"],
      // executeBefore leaves less than a minute of approval and an hour of settlement.
      [47, "INVALID_SIGNING_REQUEST"],
    ] as const) {
      const late = await setup();
      const lateFixture = load("node-sdk.json", late.partyId).fixtures.find(
        (candidate) => candidate.name === "transfer",
      ) as Fixture;
      late.advance(hours * HOUR);
      await expect(
        orgFor(late, ALICE).propose({
          kind: "transaction",
          action: actionOf(lateFixture),
          submission: lateFixture.submission,
        }),
      ).rejects.toMatchObject({ code });
      expectNothingAsked(late);
    }
  });

  it("ends an accept's window a minute before the offer's deadline, read through the ledger port", async () => {
    const env = await setup();
    const fixture = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "mintOffer.accept",
    ) as Fixture;
    const propose = (target: OrganizationEnv) =>
      orgFor(target, ALICE).propose({
        kind: "transaction",
        action: actionOf(fixture),
        submission: load("node-sdk.json", target.partyId).fixtures.find(
          (candidate) => candidate.name === "mintOffer.accept",
        )?.submission as Fixture["submission"],
      });
    offersAt(env, new Date(NOW + 2 * HOUR).toISOString());
    const ticket = (await propose(
      env,
    )) as CantonPrivyOrganizationTransactionTicket;
    expect(Date.parse(ticket.prepared.expiresAt)).toBe(
      NOW + 2 * HOUR - OFFER_DEADLINE_MARGIN_MS,
    );
    // The one offer, by its ID: how many others the party has does not matter.
    expect(env.ledger.read).toHaveBeenCalledTimes(1);
    const read = env.ledger.read.mock.calls[0]?.[0];
    expect(read).toMatchObject({
      requestMethod: "post",
      resource: "/v2/events/events-by-contract-id",
      body: { contractId: fixture.action["contractId"] },
    });
    expect(JSON.stringify(read)).toContain(env.partyId);

    for (const [deadline, code] of [
      [new Date(NOW - 1).toISOString(), "STATE_CONFLICT"],
      [new Date(NOW + 90_000).toISOString(), "SIGNING_REQUEST_EXPIRED"],
    ] as const) {
      const other = await setup();
      offersAt(other, deadline);
      await expect(propose(other)).rejects.toMatchObject({ code });
      expectNothingAsked(other);
    }
    const missing = await setup();
    offersAt(missing, OFFER_DEADLINE, { missing: true });
    await expect(propose(missing)).rejects.toMatchObject({
      code: "STATE_CONFLICT",
    });
    const unreadable = await setup();
    unreadable.ledger.read.mockRejectedValue(new Error("HTTP 503"));
    await expect(propose(unreadable)).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
    });
    expectNothingAsked(unreadable);
  });
});

describe("the declared list at execute", () => {
  it("refuses to execute a proposal whose action left the list, and one whose ticket names another action", async () => {
    const env = await setup({ appKeyMember: false });
    offersAt(env);
    const fixture = load("node-sdk.json", env.partyId).fixtures.find(
      (candidate) => candidate.name === "mintOffer.accept",
    ) as Fixture;
    const ticket = await orgFor(env, ALICE).propose({
      kind: "transaction",
      action: actionOf(fixture),
      submission: fixture.submission,
    });
    await orgFor(env, ALICE).approve(ticket, {
      userId: ALICE,
      jwt: JWTS[ALICE] as string,
    });
    const narrowed = orgFor(env, CAROL, ["transfer.accept"]);
    await expect(
      narrowed.approve(ticket, { userId: CAROL, jwt: JWTS[CAROL] as string }),
    ).rejects.toMatchObject({
      code: "POLICY_DENIED",
      outcome: "unknown",
    });
    await expect(narrowed.status(ticket)).rejects.toMatchObject({
      code: "POLICY_DENIED",
    });
    await expect(
      orgFor(env, CAROL).approve(
        { ...ticket, action: "transfer.accept" } as never,
        { userId: CAROL, jwt: JWTS[CAROL] as string },
      ),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    // The ticket's action field is not trusted on its own: the bound command decides.
    const stripped: Record<string, unknown> = { ...ticket };
    delete stripped["action"];
    for (const tampered of [stripped, { ...ticket, action: undefined }]) {
      await expect(
        narrowed.approve(tampered as never, {
          userId: CAROL,
          jwt: JWTS[CAROL] as string,
        }),
      ).rejects.toMatchObject({ code: "POLICY_DENIED" });
      await expect(narrowed.status(tampered as never)).rejects.toMatchObject({
        code: "POLICY_DENIED",
      });
      // Still declared, a token command must still be named by its ticket.
      await expect(
        orgFor(env, CAROL).approve(tampered as never, {
          userId: CAROL,
          jwt: JWTS[CAROL] as string,
        }),
      ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    }
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // It can still be rejected, so it never executes.
    await expect(narrowed.reject(ticket)).resolves.toEqual({
      state: "rejected",
      code: "USER_REJECTED",
    });
  });
});

/** node-sdk's `ownerExpireLockCommand`: the owner releases its own expired Canton Coin lock. */
function ownerExpireLock(lockedAmuletCid: string): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
      contractId: lockedAmuletCid,
      choice: "LockedAmulet_OwnerExpireLockV2",
      choiceArgument: {},
    },
  };
}

describe("lock.release", () => {
  it("proposes the organization's own lock release by default, and it executes once approved", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = (await orgFor(env, ALICE).propose({
      kind: "transaction",
      action: { type: "lock.release", contractId: cid("a7") },
      submission: { commands: [ownerExpireLock(cid("a7"))] },
    })) as CantonPrivyOrganizationTransactionTicket;
    expect(ticket).toMatchObject({
      kind: "transaction",
      action: "lock.release",
    });
    await orgFor(env, ALICE).approve(ticket, {
      userId: ALICE,
      jwt: JWTS[ALICE] as string,
    });
    // Removing it from the list since fails the proposal still pending.
    await expect(
      orgFor(env, CAROL, CNTN_TOKEN_ACTIONS).approve(ticket, {
        userId: CAROL,
        jwt: JWTS[CAROL] as string,
      }),
    ).rejects.toMatchObject({ code: "POLICY_DENIED" });
    await expect(
      orgFor(env, CAROL).approve(ticket, {
        userId: CAROL,
        jwt: JWTS[CAROL] as string,
      }),
    ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses another locked holding, another choice, or the command as a raw submission", async () => {
    const env = await setup();
    const org = orgFor(env, ALICE);
    await expect(
      org.propose({
        kind: "transaction",
        action: { type: "lock.release", contractId: cid("a8") },
        submission: { commands: [ownerExpireLock(cid("a7"))] },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    const unlock = ownerExpireLock(cid("a7")) as {
      ExerciseCommand: Record<string, unknown>;
    };
    await expect(
      org.propose({
        kind: "transaction",
        action: { type: "lock.release", contractId: cid("a7") },
        submission: {
          commands: [
            {
              ExerciseCommand: {
                ...unlock.ExerciseCommand,
                choice: "LockedAmulet_UnlockV2",
              },
            } as unknown as Cip103Command,
          ],
        },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    await expect(
      org.propose({
        kind: "transaction",
        submission: { commands: [ownerExpireLock(cid("a7"))] },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    expectNothingAsked(env);
  });
});

describe("a raw submission that is a token action", () => {
  it.each(Object.keys(SOURCES))(
    "is refused from %s before any Privy call: POLICY_DENIED when undeclared, else proposed only as its action",
    async (source) => {
      const env = await setup({ appKeyMember: false });
      offersAt(env);
      for (const fixture of (
        SOURCES[source] as (typeof SOURCES)[string]
      ).fixtures(env.partyId).fixtures) {
        const others = CNTN_TOKEN_ACTIONS.filter(
          (action) => action !== fixture.name,
        );
        await expect(
          orgFor(env, ALICE, others).propose({
            kind: "transaction",
            submission: fixture.submission,
          }),
          fixture.name,
        ).rejects.toMatchObject({
          code: "POLICY_DENIED",
          safeContext: { action: fixture.name },
        });
        await expect(
          orgFor(env, ALICE).propose({
            kind: "transaction",
            submission: fixture.submission,
          }),
          fixture.name,
        ).rejects.toMatchObject({
          code: "SUBMISSION_MISMATCH",
        });
      }
      expectNothingAsked(env);
    },
  );

  it("refuses CIP-56 V2 commands, allocations and other Amulet lock choices too: token commands, never ordinary ones", async () => {
    const env = await setup({ appKeyMember: false });
    const da = loadTokenStandardFixtures().filter(
      (fixture) =>
        fixture.source === "da-wallet-sdk" &&
        fixture.action !== null &&
        (fixture.standard === "cip56-v2" ||
          fixture.action?.startsWith("allocation.") === true),
    );
    expect(da.map((fixture) => fixture.id).sort()).toEqual([
      "v1.allocation.allocate",
      "v1.allocation.execute",
      "v1.allocation.withdraw",
      "v2.allocation.allocate",
      "v2.allocation.withdraw",
      "v2.transfer",
      "v2.transfer-instruction.accept",
      "v2.transfer-instruction.reject",
      "v2.transfer-instruction.withdraw",
    ]);
    for (const fixture of da) {
      const [command] = fixture.commands;
      // A V2 transfer or offer answer is a declared action's command: proposed only as its action. An allocation is
      // not declared by default.
      await expect(
        orgFor(env, ALICE).propose({
          kind: "transaction",
          submission: { commands: [command as Cip103Command] },
        }),
        fixture.id,
      ).rejects.toMatchObject(
        fixture.action?.startsWith("allocation.") === true
          ? { code: "POLICY_DENIED", safeContext: { action: fixture.action } }
          : { code: "SUBMISSION_MISMATCH" },
      );
    }
    // A LockedAmulet choice the reader does not read (the holders' unlock) is a token command in another form.
    await expect(
      orgFor(env, ALICE).propose({
        kind: "transaction",
        submission: {
          commands: [
            {
              ExerciseCommand: {
                templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
                contractId: cid("a7"),
                choice: "LockedAmulet_UnlockV2",
                choiceArgument: {},
              },
            },
          ],
        },
      }),
    ).rejects.toMatchObject({ code: "SUBMISSION_MISMATCH" });
    expectNothingAsked(env);
  });
});
