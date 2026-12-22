/**
 * The browser's organization-ticket check (`verifyCantonPrivyOrganizationTicket`, `/browser`): tickets come from real
 * proposals (the backend, the fake Privy and the test participant of the organization tests), and the transactions the
 * participant prepares are real ones (`@canton-network/core-ledger-proto`, hashed with `core-tx-hashing`), with token
 * wallet roots where a test needs one.
 */
import {
  PreparedTransaction,
  type Value,
} from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import * as browser from "../../../../src/browser.js";
import {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntent,
} from "../../../../src/browser.js";
import * as root from "../../../../src/index.js";
import {
  CantonPrivyError,
  type CantonPartyHosting,
  toSafeCantonPrivyError,
  type CantonChoiceDescriber,
  type Cip103Command,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../../../src/index.js";
import { readPreparedCommands } from "../../../../src/internal/prepared-command.js";
import {
  allocationPack,
  tokenStandardPolicy,
  type CantonPrivyOrganizationPartyTicket,
  type CantonPrivyOrganizationTransactionTicket,
  type CantonTokenActionRequest,
} from "../../../../src/server.js";
import { proposeCantonPrivyOrganizationParty } from "../../../../src/server/organization/party.js";

import {
  ALICE,
  HOUR,
  NOW,
  setup,
  type OrganizationEnv,
  proposeOrganizationTransaction,
} from "../../../support/privy-organization.js";
import { CAPTURED_PREPARED_TRANSACTIONS } from "../../../vectors/prepared-transactions.js";
import {
  SYNCHRONIZER,
  TEST_EXTERNAL_CALL,
  buildPreparedTransaction,
  createEd25519Key,
  type TestHashingScheme,
} from "../../../support/index.js";
import { TEST_PARTICIPANT_UID } from "../../../support/topology.js";
import { bytesToBase64 } from "../../../../src/core/encoding.js";

const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const ISSUER = `cntn-issuer::1220${"aa".repeat(32)}`;
const OPERATOR = `da-operator::1220${"bb".repeat(32)}`;
const BOB_PARTY = `bob::1220${"cc".repeat(32)}`;
const OFFER_CID = `00${"d1".repeat(33)}`;
const FACTORY_CID = `00${"f1".repeat(33)}`;
const HOLDING_CID = `00${"e1".repeat(33)}`;

function mintOfferCommand(contractId = OFFER_CID): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

// Daml values, as a participant writes them in a prepared transaction (labelled records).
const v = {
  text: (text: string): Value => ({ sum: { oneofKind: "text", text } }),
  party: (party: string): Value => ({ sum: { oneofKind: "party", party } }),
  cid: (contractId: string): Value => ({
    sum: { oneofKind: "contractId", contractId },
  }),
  numeric: (numeric: string): Value => ({
    sum: { oneofKind: "numeric", numeric },
  }),
  int64: (int64: string): Value => ({ sum: { oneofKind: "int64", int64 } }),
  bool: (bool: boolean): Value => ({ sum: { oneofKind: "bool", bool } }),
  date: (date: number): Value => ({ sum: { oneofKind: "date", date } }),
  unit: (): Value => ({ sum: { oneofKind: "unit", unit: {} } }),
  time: (iso: string): Value => ({
    sum: {
      oneofKind: "timestamp",
      timestamp: (BigInt(Date.parse(iso)) * 1_000n).toString(),
    },
  }),
  micros: (micros: bigint): Value => ({
    sum: { oneofKind: "timestamp", timestamp: micros.toString() },
  }),
  optional: (value?: Value): Value => ({
    sum: {
      oneofKind: "optional",
      optional: value === undefined ? {} : { value },
    },
  }),
  list: (elements: Value[]): Value => ({
    sum: { oneofKind: "list", list: { elements } },
  }),
  textMap: (entries: Record<string, Value>): Value => ({
    sum: {
      oneofKind: "textMap",
      textMap: {
        entries: Object.entries(entries).map(([key, value]) => ({
          key,
          value,
        })),
      },
    },
  }),
  genMap: (entries: [Value, Value][]): Value => ({
    sum: {
      oneofKind: "genMap",
      genMap: { entries: entries.map(([key, value]) => ({ key, value })) },
    },
  }),
  variant: (constructor: string, value: Value): Value => ({
    sum: { oneofKind: "variant", variant: { constructor, value } },
  }),
  enum: (constructor: string): Value => ({
    sum: { oneofKind: "enum", enum: { constructor } },
  }),
  record: (fields: Record<string, Value>, labelled = true): Value => ({
    sum: {
      oneofKind: "record",
      record: {
        fields: Object.entries(fields).map(([label, value]) => ({
          label: labelled ? label : "",
          value,
        })),
      },
    },
  }),
};

const extraArgs = (context: Record<string, Value> = {}) =>
  v.record({
    extraArgs: v.record({
      context: v.record({ values: v.textMap(context) }),
      meta: v.record({ values: v.textMap({}) }),
    }),
  });
const instrument = (id = "CNTN") =>
  v.record({ admin: v.party(ISSUER), id: v.text(id) });

function identifier(reference: string, packageId = "ab".repeat(32)) {
  const [, moduleName = "", entityName = ""] = reference.split(":");
  return { packageId, moduleName, entityName };
}

type NodeSpec =
  | {
      readonly exercise: {
        readonly template: string;
        readonly interfaceRef?: string;
        readonly contractId: string;
        readonly choice: string;
        readonly argument: Value;
      };
    }
  | {
      readonly create: { readonly template: string; readonly argument: Value };
    };

function nodeOf(nodeId: string, spec: NodeSpec, partyId: string) {
  if ("exercise" in spec) {
    const { template, interfaceRef, contractId, choice, argument } =
      spec.exercise;
    return {
      nodeId,
      versionedNode: {
        oneofKind: "v1" as const,
        v1: {
          nodeType: {
            oneofKind: "exercise" as const,
            exercise: {
              lfVersion: "2.1",
              contractId,
              packageName: template.slice(1, template.indexOf(":")),
              templateId: identifier(template),
              signatories: [partyId],
              stakeholders: [partyId],
              actingParties: [partyId],
              ...(interfaceRef !== undefined
                ? { interfaceId: identifier(interfaceRef, "cd".repeat(32)) }
                : {}),
              choiceId: choice,
              chosenValue: argument,
              consuming: true,
              children: [],
              choiceObservers: [],
              byKey: false,
              exerciseResult: v.unit(),
              externalCallResults: [],
            },
          },
        },
      },
    };
  }
  const { template, argument } = spec.create;
  return {
    nodeId,
    versionedNode: {
      oneofKind: "v1" as const,
      v1: {
        nodeType: {
          oneofKind: "create" as const,
          create: {
            lfVersion: "2.1",
            contractId: `00${"c0".repeat(33)}`,
            packageName: template.slice(1, template.indexOf(":")),
            templateId: identifier(template),
            argument,
            signatories: [partyId],
            stakeholders: [partyId],
          },
        },
      },
    },
  };
}

type TransactionSpec = {
  readonly partyId: string;
  readonly commandId: string;
  readonly synchronizerId: string;
  readonly scheme: TestHashingScheme;
  readonly maxRecordTime?: string;
  readonly preparationTimeMs: number;
  readonly roots: readonly NodeSpec[];
  readonly inputs?: readonly {
    readonly template: string;
    readonly contractId: string;
    readonly argument: Value;
  }[];
};

/** A prepared transaction's bytes with these roots and input contracts (not hashed: any value, in range or not). */
function encodeTransaction(input: TransactionSpec): Uint8Array {
  const nodes = input.roots.map((spec, index) =>
    nodeOf(String(index), spec, input.partyId),
  );
  return PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: nodes.map((node) => node.nodeId),
        nodes,
        nodeSeeds: nodes.map((_, index) => ({
          nodeId: index,
          seed: new Uint8Array(32).fill(index + 1),
        })),
      },
      metadata: {
        submitterInfo: { actAs: [input.partyId], commandId: input.commandId },
        synchronizerId: input.synchronizerId,
        transactionUuid: "53a00b41-b390-4313-80eb-f3ae2f7112e1",
        preparationTime: BigInt(input.preparationTimeMs) * 1_000n,
        inputContracts: (input.inputs ?? []).map((contract) => ({
          contract: {
            oneofKind: "v1" as const,
            v1: {
              lfVersion: "2.1",
              contractId: contract.contractId,
              packageName: contract.template.slice(
                1,
                contract.template.indexOf(":"),
              ),
              templateId: identifier(contract.template),
              argument: contract.argument,
              signatories: [ISSUER],
              stakeholders: [ISSUER, input.partyId],
            },
          },
          createdAt: BigInt(input.preparationTimeMs - 60_000) * 1_000n,
          eventBlob: new Uint8Array(),
        })),
        ...(input.maxRecordTime !== undefined
          ? { maxRecordTime: BigInt(Date.parse(input.maxRecordTime)) * 1_000n }
          : {}),
      },
    }),
  );
}

/** A real prepared transaction (as the JSON API returns it), and its hash. */
async function buildTransaction(input: TransactionSpec) {
  const bytes = encodeTransaction(input);
  return {
    preparedTransaction: bytesToBase64(bytes),
    preparedTransactionHashHex: Buffer.from(
      await computePreparedTransactionHash(bytes, input.scheme),
    ).toString("hex"),
    hashingSchemeVersion: input.scheme,
  };
}

/** The env's participant prepares these roots (whatever command was proposed, as a lying participant could). */
function prepareRoots(
  env: OrganizationEnv,
  roots: readonly NodeSpec[],
  inputs: TransactionSpec["inputs"] = [],
) {
  env.ledger.prepareSubmission.mockImplementation(async (request) =>
    buildTransaction({
      partyId: request.partyId,
      commandId: request.commandId,
      synchronizerId: request.synchronizerId,
      scheme: request.hashingSchemeVersion,
      ...(request.hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
        ? { maxRecordTime: request.maxRecordTime }
        : {}),
      preparationTimeMs: env.now(),
      roots,
      inputs,
    }),
  );
}

async function proposeTransaction(env: OrganizationEnv) {
  const status = await proposeOrganizationTransaction({
    ...env.base(ALICE),
    ttlMs: 4 * HOUR,
    commands: [mintOfferCommand()],
    commandId: "org-accept-1",
  });
  if (status.status !== "pending") throw new Error("not pending");
  // Stored by the app server and sent to the member's browser as JSON.
  return JSON.parse(
    JSON.stringify(status.ticket),
  ) as CantonPrivyOrganizationTransactionTicket;
}

async function proposeParty(env: OrganizationEnv) {
  const status = await proposeCantonPrivyOrganizationParty({
    ...env.partyBase(ALICE),
    partyHint: "acme",
    ttlMs: 2 * 24 * HOUR,
  });
  if (status.status !== "pending") throw new Error("not pending");
  return JSON.parse(
    JSON.stringify(status.ticket),
  ) as CantonPrivyOrganizationPartyTicket;
}

/** The intent as the member's browser reads it from Privy. */
function intentOf(
  env: OrganizationEnv,
  ticket: { readonly intentId: string },
): CantonPrivyOrganizationIntent {
  const stored = env.privy.intents.get(ticket.intentId);
  if (!stored) throw new Error("no intent");
  return {
    intentId: stored.intentId,
    walletId: stored.walletId,
    hashHex: stored.hashHex,
  };
}

function base64Url(text: string): string {
  return Buffer.from(text, "utf8").toString("base64url");
}

/** The binding token's body, decoded (no MAC check, as the browser reads it). */
function tokenBody(token: string): {
  operation: Record<string, unknown>;
  state: Record<string, unknown>;
} {
  const [, body = ""] = token.split(".");
  return JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
    operation: Record<string, unknown>;
    state: Record<string, unknown>;
  };
}

/** A ticket whose binding token carries `edit`'s body (keeping the old MAC, which the browser cannot check). */
function forge<
  T extends { prepared: CantonPrivyOrganizationTransactionTicket["prepared"] },
>(
  ticket: T,
  edit: (body: ReturnType<typeof tokenBody>) => void,
  editOperation = true,
): T {
  const [prefix, , mac] = ticket.prepared.bindingToken.split(".");
  const body = tokenBody(ticket.prepared.bindingToken);
  edit(body);
  const bindingToken = `${prefix}.${base64Url(JSON.stringify(body))}.${mac}`;
  const operation = editOperation ? body.operation : {};
  return {
    ...ticket,
    prepared: { ...ticket.prepared, ...operation, bindingToken },
  };
}

async function refusal(promise: Promise<unknown>) {
  const error = await promise.then(
    () => undefined,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(CantonPrivyError);
  return error as CantonPrivyError;
}

let fetchSpy: ReturnType<typeof vi.fn>;
beforeEach(() => {
  // The check is pure: nothing reaches the network.
  fetchSpy = vi.fn();
  vi.stubGlobal("fetch", fetchSpy);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

/** Nothing was approved at Privy, signed or submitted by the check (it reads; the member approves at Privy later). */
function expectNothingWritten(env: OrganizationEnv) {
  expect(env.privy.adapter.authorizeIntent).not.toHaveBeenCalled();
  expect(env.privy.adapter.rejectIntent).not.toHaveBeenCalled();
  expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
  expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  expect(fetchSpy).not.toHaveBeenCalled();
}

describe("entries", () => {
  it("is exported by the browser entry, not the root", () => {
    expect(typeof browser.verifyCantonPrivyOrganizationTicket).toBe("function");
    expect("verifyCantonPrivyOrganizationTicket" in root).toBe(false);
  });
});

describe("transaction tickets", () => {
  it("reads a mint offer accept back from the transaction, with the offer it consumes", async () => {
    const env = await setup({ appKeyMember: false });
    prepareRoots(
      env,
      [
        {
          exercise: {
            template: MINT_OFFER,
            contractId: OFFER_CID,
            choice: "MintOffer_Accept",
            argument: extraArgs({
              "utility.digitalasset.com/instrument-configuration": v.variant(
                "AV_ContractId",
                v.cid(`00${"a5".repeat(33)}`),
              ),
            }),
          },
        },
      ],
      [
        {
          template: MINT_OFFER,
          contractId: OFFER_CID,
          argument: v.record({
            operator: v.party(OPERATOR),
            provider: v.party(OPERATOR),
            mint: v.record({
              instrumentId: instrument(),
              amount: v.numeric("100.0000000000"),
              holder: v.party(env.partyId),
              reference: v.text("mint-42"),
              requestedAt: v.time("2026-11-24T11:00:00Z"),
              executeBefore: v.time("2026-11-25T11:00:00Z"),
              meta: v.record({ values: v.textMap({}) }),
            }),
          }),
        },
      ],
    );
    const ticket = await proposeTransaction(env);
    const checked = await verifyCantonPrivyOrganizationTicket({
      ticket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      now: env.now,
    });
    expect(checked).toMatchObject({
      kind: "transaction",
      walletId: "org-wallet",
      intentId: ticket.intentId,
      partyId: env.partyId,
      commandId: "org-accept-1",
      synchronizerId: SYNCHRONIZER,
      hashHex: ticket.prepared.payloadHex,
      hashingScheme: "HASHING_SCHEME_VERSION_V3",
      expiresAtMs: Date.parse(ticket.prepared.expiresAt),
      commands: [
        {
          ExerciseCommand: {
            templateId: MINT_OFFER,
            contractId: OFFER_CID,
            choice: "MintOffer_Accept",
            choiceArgument: {
              extraArgs: {
                context: {
                  values: {
                    "utility.digitalasset.com/instrument-configuration": {
                      tag: "AV_ContractId",
                      value: `00${"a5".repeat(33)}`,
                    },
                  },
                },
                meta: { values: {} },
              },
            },
          },
        },
      ],
      tokenWalletCommand: { action: "mintOffer.accept", contractId: OFFER_CID },
    });
    if (checked.kind !== "transaction") throw new Error("not a transaction");
    // V3 by default: the transaction carries the operation's expiry as its maxRecordTime.
    expect(checked.maxRecordTimeMs).toBe(Date.parse(ticket.prepared.expiresAt));
    expect(checked.description.title).toBe("Accept mint offer");
    expect(checked.description.description).toContain(
      'Receive 100.0000000000 of instrument "CNTN".',
    );
    expect(checked.description.details).toEqual(
      expect.arrayContaining([
        { label: "Amount", value: "100.0000000000" },
        { label: "Instrument admin", value: ISSUER },
        { label: "Reference", value: "mint-42" },
        { label: "Party", value: env.partyId },
      ]),
    );
    expect(Object.isFrozen(checked)).toBe(true);
    expectNothingWritten(env);
  });

  it("shows what the transaction does, not what was proposed: a transfer through the token-standard interface", async () => {
    const env = await setup({
      appKeyMember: false,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    prepareRoots(env, [
      {
        exercise: {
          template:
            "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
          interfaceRef:
            "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
          contractId: FACTORY_CID,
          choice: "TransferFactory_Transfer",
          argument: v.record({
            expectedAdmin: v.party(ISSUER),
            transfer: v.record({
              sender: v.party(env.partyId),
              receiver: v.party(BOB_PARTY),
              amount: v.numeric("12.5000000000"),
              instrumentId: instrument(),
              requestedAt: v.time("2026-11-24T12:00:00Z"),
              executeBefore: v.micros(1_795_000_000_123_456n),
              inputHoldingCids: v.list([v.cid(HOLDING_CID)]),
              meta: v.record({
                values: v.textMap({
                  "splice.lfdecentralizedtrust.org/reason": v.text("invoice 7"),
                }),
              }),
            }),
            extraArgs: v.record({
              context: v.record({ values: v.textMap({}) }),
              meta: v.record({ values: v.textMap({}) }),
            }),
          }),
        },
      },
    ]);
    // The proposal named a mint offer accept; the participant prepared a transfer.
    const ticket = await proposeTransaction(env);
    const checked = await verifyCantonPrivyOrganizationTicket({
      ticket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      now: env.now,
    });
    if (checked.kind !== "transaction") throw new Error("not a transaction");
    expect(checked.hashingScheme).toBe("HASHING_SCHEME_VERSION_V3");
    expect(checked.maxRecordTimeMs).toBe(Date.parse(ticket.prepared.expiresAt));
    expect(checked.tokenWalletCommand).toMatchObject({
      action: "transfer",
      factoryId: FACTORY_CID,
      sender: env.partyId,
      receiver: BOB_PARTY,
      amount: "12.5000000000",
      instrumentId: { admin: ISSUER, id: "CNTN" },
      requestedAt: "2026-11-24T12:00:00Z",
      executeBefore: "2026-11-18T11:06:40.123456Z",
      inputHoldingCids: [HOLDING_CID],
      memo: "invoice 7",
    });
    expect(checked.description.title).toBe("Send tokens");
    expect(checked.description.description).toContain(
      `Send 12.5000000000 of instrument "CNTN" to ${BOB_PARTY}.`,
    );
    expectNothingWritten(env);
  });

  it("describes an incoming transfer offer and a burn cancel by the contracts the transaction consumes", async () => {
    const TRANSFER_OFFER =
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Transfer:TransferOffer";
    const BURN_REQUEST =
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest";
    const env = await setup({ appKeyMember: false });
    const inputs = [
      {
        template: TRANSFER_OFFER,
        contractId: OFFER_CID,
        argument: v.record({
          operator: v.party(OPERATOR),
          provider: v.party(OPERATOR),
          transfer: v.record({
            sender: v.party(BOB_PARTY),
            receiver: v.party(env.partyId),
            amount: v.numeric("5.0000000000"),
            instrumentId: instrument(),
            requestedAt: v.time("2026-11-24T11:00:00Z"),
            executeBefore: v.time("2026-11-25T11:00:00Z"),
            inputHoldingCids: v.list([]),
            meta: v.record({
              values: v.textMap({
                "splice.lfdecentralizedtrust.org/reason": v.text("rent"),
              }),
            }),
          }),
        }),
      },
      {
        template: BURN_REQUEST,
        contractId: HOLDING_CID,
        argument: v.record({
          operator: v.party(OPERATOR),
          provider: v.party(OPERATOR),
          burn: v.record({
            instrumentId: instrument(),
            amount: v.numeric("3.0000000000"),
            holder: v.party(env.partyId),
            reference: v.text("burn-1"),
            requestedAt: v.time("2026-11-24T11:00:00Z"),
            executeBefore: v.time("2026-11-25T11:00:00Z"),
            meta: v.record({ values: v.textMap({}) }),
          }),
          lockedHoldingCid: v.cid(FACTORY_CID),
        }),
      },
    ];
    const check = async (root: NodeSpec) => {
      env.privy.intents.clear();
      prepareRoots(env, [root], inputs);
      const ticket = await proposeTransaction(env);
      const checked = await verifyCantonPrivyOrganizationTicket({
        ticket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        now: env.now,
      });
      return checked.description.description;
    };
    expect(
      await check({
        exercise: {
          template: TRANSFER_OFFER,
          interfaceRef:
            "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
          contractId: OFFER_CID,
          choice: "TransferInstruction_Accept",
          argument: extraArgs(),
        },
      }),
    ).toContain(`Accept 5.0000000000 of instrument "CNTN" from ${BOB_PARTY}.`);
    expect(
      await check({
        exercise: {
          template: BURN_REQUEST,
          contractId: HOLDING_CID,
          choice: "BurnRequest_Cancel",
          argument: v.record({ extraArgs: v.optional() }),
        },
      }),
    ).toContain(
      'Cancel the burn of 3.0000000000 of instrument "CNTN"; the amount is unlocked.',
    );
    expectNothingWritten(env);
  });

  it("shows a V2 transfer's accounts and actors, and a V2 answer to an offer the SDK cannot read by its contract ID", async () => {
    const env = await setup({
      appKeyMember: false,
      commands: tokenStandardPolicy({ now: () => NOW }),
    });
    env.ledger.read.mockImplementation(async (input) =>
      input.requestMethod === "get"
        ? { offset: 5 }
        : [
            {
              contractEntry: {
                JsActiveContract: {
                  createdEvent: {
                    contractId: OFFER_CID,
                    interfaceViews: [
                      {
                        interfaceId: `${"cd".repeat(32)}:Splice.Api.Token.TransferInstructionV2:TransferInstruction`,
                        viewValue: {
                          transfer: { executeBefore: "2026-11-26T12:00:00Z" },
                        },
                      },
                    ],
                  },
                },
              },
            },
          ],
    );
    const propose = async (
      action: CantonTokenActionRequest,
      interfaceId: string,
      contractId: string,
      choice: string,
      choiceArgument: Record<string, unknown>,
      argument: Value,
    ) => {
      prepareRoots(env, [
        {
          exercise: {
            template: "#acme-registry:Acme.Registry:Token",
            interfaceRef: interfaceId,
            contractId,
            choice,
            argument,
          },
        },
      ]);
      const ticket = await env.server
        .organization({
          wallet: env.spec,
          partyId: env.partyId,
          auth: { userId: ALICE },
        })
        .propose({
          kind: "transaction",
          action,
          submission: {
            commands: [
              {
                ExerciseCommand: {
                  templateId: interfaceId,
                  contractId,
                  choice,
                  choiceArgument,
                },
              },
            ],
          },
        });
      const checked = await verifyCantonPrivyOrganizationTicket({
        ticket: JSON.parse(
          JSON.stringify(ticket),
        ) as CantonPrivyOrganizationTransactionTicket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        now: env.now,
      });
      return checked.description;
    };
    const custodian = `custodian::1220${"dd".repeat(32)}`;
    const noArgs = { context: { values: {} }, meta: { values: {} } };
    const noArgsValue = v.record({
      context: v.record({ values: v.textMap({}) }),
      meta: v.record({ values: v.textMap({}) }),
    });
    const account = (owner: string, id = "", provider?: string) =>
      v.record({
        owner: v.optional(v.party(owner)),
        provider: v.optional(
          provider === undefined ? undefined : v.party(provider),
        ),
        id: v.text(id),
      });
    const transfer = await propose(
      {
        type: "transfer",
        receiver: BOB_PARTY,
        amount: "12.5",
        instrumentId: { admin: ISSUER, id: "CNTN" },
        receiverAccount: { provider: custodian, id: "vault 7" },
      },
      "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferFactory",
      FACTORY_CID,
      "TransferFactory_Transfer",
      {
        actors: [env.partyId],
        transfer: {
          sender: { owner: env.partyId, provider: null, id: "" },
          receiver: { owner: BOB_PARTY, provider: custodian, id: "vault 7" },
          amount: "12.5",
          instrumentId: { admin: ISSUER, id: "CNTN" },
          requestedAt: "2026-11-24T11:59:00Z",
          executeBefore: "2026-11-26T12:00:00Z",
          inputHoldingCids: [HOLDING_CID],
          meta: { values: {} },
        },
        extraArgs: noArgs,
      },
      v.record({
        actors: v.list([v.party(env.partyId)]),
        transfer: v.record({
          sender: account(env.partyId),
          receiver: account(BOB_PARTY, "vault 7", custodian),
          amount: v.numeric("12.5000000000"),
          instrumentId: instrument(),
          requestedAt: v.time("2026-11-24T11:59:00Z"),
          executeBefore: v.time("2026-11-26T12:00:00Z"),
          inputHoldingCids: v.list([v.cid(HOLDING_CID)]),
          meta: v.record({ values: v.textMap({}) }),
        }),
        extraArgs: noArgsValue,
      }),
    );
    expect(transfer.title).toBe("Send tokens");
    expect(transfer.details).toEqual(
      expect.arrayContaining([
        { label: "From account", value: "Default account" },
        { label: "To", value: BOB_PARTY },
        { label: "To provider", value: custodian },
        { label: "To account", value: '"vault 7"' },
        { label: "Actors", value: "you" },
      ]),
    );
    for (const [verb, choice] of [
      ["accept", "TransferInstruction_Accept"],
      ["reject", "TransferInstruction_Reject"],
      ["withdraw", "TransferInstruction_Withdraw"],
    ] as const) {
      const answer = await propose(
        { type: `transfer.${verb}`, contractId: OFFER_CID },
        "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferInstruction",
        OFFER_CID,
        choice,
        { actors: [env.partyId], extraArgs: noArgs },
        v.record({
          actors: v.list([v.party(env.partyId)]),
          extraArgs: noArgsValue,
        }),
      );
      expect(answer.details, verb).toEqual(
        expect.arrayContaining([
          { label: "Offer", value: OFFER_CID },
          { label: "Actors", value: "you" },
        ]),
      );
      expect(answer.details.map((line) => line.label)).not.toContain("Amount");
    }
    expectNothingWritten(env);
  });

  it("shows a declared allocation in full: every leg, the deadline and the commitment", async () => {
    const env = await setup({
      appKeyMember: false,
      commands: tokenStandardPolicy({
        now: () => NOW,
        packs: [allocationPack],
      }),
    });
    const interfaceId =
      "#splice-api-token-allocation-instruction-v2:Splice.Api.Token.AllocationInstructionV2:AllocationFactory";
    const carol = `carol::1220${"ee".repeat(32)}`;
    const venue = `venue::1220${"ff".repeat(32)}`;
    const account = (owner: string) => ({ owner, provider: null, id: "" });
    const accountValue = (owner: string) =>
      v.record({
        owner: v.optional(v.party(owner)),
        provider: v.optional(),
        id: v.text(""),
      });
    const legs = [
      { transferLegId: "pay", side: "SenderSide", owner: BOB_PARTY },
      { transferLegId: "receive", side: "ReceiverSide", owner: carol },
    ] as const;
    const empty = v.record({ values: v.textMap({}) });
    prepareRoots(env, [
      {
        exercise: {
          template: "#acme-registry:Acme.Registry:Factory",
          interfaceRef: interfaceId,
          contractId: FACTORY_CID,
          choice: "AllocationFactory_Allocate",
          argument: v.record({
            settlement: v.record({
              executors: v.list([v.party(venue)]),
              id: v.text("trade-7"),
              cid: v.optional(),
              meta: empty,
            }),
            allocation: v.record({
              admin: v.party(ISSUER),
              authorizer: accountValue(env.partyId),
              transferLegSides: v.list(
                legs.map((leg) =>
                  v.record({
                    transferLegId: v.text(leg.transferLegId),
                    side: v.enum(leg.side),
                    otherside: accountValue(leg.owner),
                    amount: v.numeric("5.0000000000"),
                    instrumentId: v.text("CNTN"),
                    meta: empty,
                  }),
                ),
              ),
              settlementDeadline: v.optional(v.time("2026-11-26T12:00:00Z")),
              nextIterationFunding: v.optional(),
              committed: v.bool(true),
              meta: empty,
            }),
            requestedAt: v.time("2026-11-24T11:59:00Z"),
            inputHoldingCids: v.list([v.cid(HOLDING_CID)]),
            actors: v.list([v.party(env.partyId)]),
            extraArgs: v.record({
              context: v.record({ values: v.textMap({}) }),
              meta: empty,
            }),
          }),
        },
      },
    ]);
    const meta = { values: {} };
    const ticket = await env.server
      .organization({
        wallet: env.spec,
        partyId: env.partyId,
        auth: { userId: ALICE },
        actions: ["allocation.allocate"],
      })
      .propose({
        kind: "transaction",
        submission: {
          commands: [
            {
              ExerciseCommand: {
                templateId: interfaceId,
                contractId: FACTORY_CID,
                choice: "AllocationFactory_Allocate",
                choiceArgument: {
                  settlement: {
                    executors: [venue],
                    id: "trade-7",
                    cid: null,
                    meta,
                  },
                  allocation: {
                    admin: ISSUER,
                    authorizer: account(env.partyId),
                    transferLegSides: legs.map((leg) => ({
                      transferLegId: leg.transferLegId,
                      side: leg.side,
                      otherside: account(leg.owner),
                      amount: "5.0",
                      instrumentId: "CNTN",
                      meta,
                    })),
                    settlementDeadline: "2026-11-26T12:00:00Z",
                    nextIterationFunding: null,
                    committed: true,
                    meta,
                  },
                  requestedAt: "2026-11-24T11:59:00Z",
                  inputHoldingCids: [HOLDING_CID],
                  actors: [env.partyId],
                  extraArgs: { context: { values: {} }, meta },
                },
              },
            },
          ],
        },
      });
    const { description } = await verifyCantonPrivyOrganizationTicket({
      ticket: JSON.parse(
        JSON.stringify(ticket),
      ) as CantonPrivyOrganizationTransactionTicket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      now: env.now,
    });
    expect(description.title).toBe("Allocate tokens");
    expect(description.description).toContain("2 transfer legs");
    expect(description.description).toContain(
      "It is committed: it cannot be withdrawn before then.",
    );
    expect(description.details).toEqual(
      expect.arrayContaining([
        {
          label: "Leg 1",
          value: "The authorizer sends to the counterparty",
        },
        { label: "Leg 1 counterparty", value: BOB_PARTY },
        {
          label: "Leg 2",
          value: "The authorizer receives from the counterparty",
        },
        { label: "Leg 2 counterparty", value: carol },
        { label: "Executors", value: venue },
        { label: "Settlement deadline", value: "2026-11-26T12:00:00Z" },
      ]),
    );
    expectNothingWritten(env);
  });

  it("shows any other command raw (the test participant's create)", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeTransaction(env);
    const checked = await verifyCantonPrivyOrganizationTicket({
      ticket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      now: env.now,
    });
    if (checked.kind !== "transaction") throw new Error("not a transaction");
    expect(checked.commands).toEqual([
      {
        CreateCommand: {
          templateId: "#test:Test:Note",
          createArguments: { owner: env.partyId, note: "1" },
        },
      },
    ]);
    expect(checked.tokenWalletCommand).toBeNull();
    expect(checked.description.title).toBe("Approve Canton transaction");
    expect(checked.description.description).toContain("#test:Test:Note");
    expectNothingWritten(env);
  });

  it("describes the app's own commands with its describers, from the hashed bytes, and keeps the SDK's lines", async () => {
    const describers: readonly CantonChoiceDescriber[] = [
      {
        templateId: "#test:Test:Note",
        create: true,
        describe: (argument) => ({
          title: "Create note",
          description: `Create the note ${(argument as { note: string }).note}.`,
          buttonText: "Create",
        }),
      },
      {
        templateId: "#test:Test:Note",
        choice: "Echo",
        describe: (argument) => ({
          title: "Echo note",
          description: `Echo ${JSON.stringify(argument)}.`,
          buttonText: "Echo",
          details: [{ label: "Template", value: "another" }],
        }),
      },
    ];
    const env = await setup({ appKeyMember: false });
    const check = (
      ticket: CantonPrivyOrganizationTransactionTicket,
      given: unknown = describers,
    ) =>
      verifyCantonPrivyOrganizationTicket({
        ticket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        describers: given as readonly CantonChoiceDescriber[],
        now: env.now,
      });
    const create = await proposeTransaction(env);
    // The ticket's own copy of the commands is not what the describer sees: the hashed bytes are.
    const relabelled = forge(create, (body) => {
      body.state["commands"] = [
        {
          CreateCommand: {
            templateId: "#test:Test:Note",
            createArguments: { owner: env.partyId, note: "forged" },
          },
        },
      ];
    });
    const created = await check(relabelled);
    expect(created.description.title).toBe("Create note");
    expect(created.description.description.split("\n")[0]).toBe(
      "Create the note 1.",
    );
    expect(created.description.lines).toEqual(
      expect.arrayContaining([
        ["Template", "#test:Test:Note"],
        ["Party", env.partyId],
      ]),
    );
    const error = await refusal(check(create, {}));
    expect(error.code).toBe("INVALID_SIGNING_REQUEST");
    expect(error.safeContext["reason"]).toBe("input");

    env.privy.intents.clear();
    prepareRoots(env, [
      {
        exercise: {
          template: "#test:Test:Note",
          contractId: HOLDING_CID,
          choice: "Echo",
          argument: v.record({ times: v.text("2") }),
        },
      },
    ]);
    const echoed = await check(await proposeTransaction(env));
    expect(echoed.description.title).toBe("Echo note");
    expect(echoed.description.lines).toEqual(
      expect.arrayContaining([
        ["Template", "another"],
        ["Template", "#test:Test:Note"],
        ["Choice", "Echo"],
        ["Contract", HOLDING_CID],
      ]),
    );
    expectNothingWritten(env);
  });

  it("shows every external call of a V4 transaction, read from its bytes, and refuses a ticket that names others", async () => {
    const env = await setup({
      appKeyMember: false,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
    });
    env.ledger.prepareSubmission.mockImplementation(async (request) =>
      buildPreparedTransaction({
        partyId: request.partyId,
        commandId: request.commandId,
        synchronizerId: request.synchronizerId,
        scheme: request.hashingSchemeVersion,
        ...(request.maxRecordTime !== undefined
          ? { maxRecordTime: request.maxRecordTime }
          : {}),
        preparationTimeMs: env.now(),
        externalCalls: [TEST_EXTERNAL_CALL],
      }),
    );
    const ticket = await proposeTransaction(env);
    expect(ticket.prepared.externalCalls).toEqual([TEST_EXTERNAL_CALL]);
    const check = (candidate: CantonPrivyOrganizationTransactionTicket) =>
      verifyCantonPrivyOrganizationTicket({
        ticket: candidate,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        now: env.now,
      });
    const checked = await check(ticket);
    if (checked.kind !== "transaction") throw new Error("not a transaction");
    expect(checked.hashingScheme).toBe("HASHING_SCHEME_VERSION_V4");
    expect(checked.maxRecordTimeMs).toEqual(expect.any(Number));
    expect(checked.externalCalls).toEqual([TEST_EXTERNAL_CALL]);
    // The create and the calling exercise are both shown, then the call.
    expect(checked.commands).toHaveLength(2);
    expect(checked.description.lines).toEqual(
      expect.arrayContaining([
        [
          "External call 1 of 1",
          'Function "echo" of extension "test-extension"',
        ],
        ["External call 1 output", TEST_EXTERNAL_CALL.output],
      ]),
    );
    // A ticket (and its binding token) that names no call, or another, is not the transaction's.
    for (const externalCalls of [
      undefined,
      [{ ...TEST_EXTERNAL_CALL, output: "00" }],
    ]) {
      const forged = forge(ticket, (body) => {
        if (externalCalls === undefined) {
          delete body.operation["externalCalls"];
        } else {
          body.operation["externalCalls"] = externalCalls;
        }
      });
      const visible =
        externalCalls === undefined
          ? (({ externalCalls: _dropped, ...rest }) => rest)(forged.prepared)
          : forged.prepared;
      const error = await refusal(check({ ...forged, prepared: visible }));
      expect(error.code).toBe("INVALID_SIGNING_REQUEST");
      expect(error.message).toBe(
        "The ticket's external calls are not the ones its prepared transaction makes.",
      );
    }
    expectNothingWritten(env);
  });

  it("returns every command of a raw submission of several, in order, and no token action", async () => {
    for (const count of [2, MAX_COMMANDS_PER_SUBMISSION]) {
      const env = await setup({ appKeyMember: false });
      const notes = Array.from(
        { length: count },
        (_, index) => `n${String(index)}`,
      );
      prepareRoots(
        env,
        notes.map((note) => ({
          create: {
            template: "#test:Test:Note",
            argument: v.record({
              owner: v.party(env.partyId),
              note: v.text(note),
            }),
          },
        })),
      );
      const ticket = await proposeTransaction(env);
      const checked = await verifyCantonPrivyOrganizationTicket({
        ticket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        now: env.now,
      });
      if (checked.kind !== "transaction") throw new Error("not a transaction");
      expect(checked.commands).toEqual(
        notes.map((note) => ({
          CreateCommand: {
            templateId: "#test:Test:Note",
            createArguments: { owner: env.partyId, note },
          },
        })),
      );
      expect(checked.tokenWalletCommand).toBeNull();
      expectNothingWritten(env);
    }
  });

  it("accepts the intent's hash in either case, with or without 0x", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeTransaction(env);
    const intent = intentOf(env, ticket);
    for (const hashHex of [
      intent.hashHex.toUpperCase().replace("0X", "0x"),
      intent.hashHex.slice(2),
    ]) {
      await expect(
        verifyCantonPrivyOrganizationTicket({
          ticket,
          intent: { ...intent, hashHex },
          walletId: "org-wallet",
          partyId: env.partyId,
          now: env.now,
        }),
      ).resolves.toMatchObject({ kind: "transaction" });
    }
  });

  describe("refusals", () => {
    // Under V2: the forged transactions below carry no maxRecordTime.
    async function proposed() {
      const env = await setup({
        appKeyMember: false,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      });
      const ticket = await proposeTransaction(env);
      const check = (
        overrides: Partial<
          Parameters<typeof verifyCantonPrivyOrganizationTicket>[0]
        > = {},
      ) =>
        verifyCantonPrivyOrganizationTicket({
          ticket,
          intent: intentOf(env, ticket),
          walletId: "org-wallet",
          partyId: env.partyId,
          now: env.now,
          ...overrides,
        });
      return { env, ticket, check };
    }

    async function expectRefused(
      env: OrganizationEnv,
      promise: Promise<unknown>,
      code: CantonPrivyError["code"],
      reason: string,
    ) {
      const error = await refusal(promise);
      expect(error.code).toBe(code);
      expect(error.safeContext).toEqual({ reason });
      expectNothingWritten(env);
      return error;
    }

    it("reads a V2 transaction back with no maxRecordTime", async () => {
      const { check } = await proposed();
      const checked = await check();
      if (checked.kind !== "transaction") throw new Error("not a transaction");
      expect(checked.hashingScheme).toBe("HASHING_SCHEME_VERSION_V2");
      expect(checked.maxRecordTimeMs).toBeUndefined();
    });

    it("refuses another wallet (the app's, or the intent's)", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({ walletId: "other-wallet" }),
        "SIGNER_PARTY_MISMATCH",
        "wallet",
      );
      await expectRefused(
        env,
        check({
          intent: { ...intentOf(env, ticket), walletId: "other-wallet" },
        }),
        "SIGNER_PARTY_MISMATCH",
        "wallet",
      );
      await expectRefused(
        env,
        check({ ticket: { ...ticket, walletId: "other-wallet" } }),
        "SIGNER_PARTY_MISMATCH",
        "wallet",
      );
    });

    it("refuses another intent", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({ intent: { ...intentOf(env, ticket), intentId: "intent-9" } }),
        "SIGNER_PARTY_MISMATCH",
        "intent",
      );
    });

    it("refuses another party", async () => {
      const { env, check } = await proposed();
      await expectRefused(
        env,
        check({ partyId: BOB_PARTY }),
        "SIGNER_PARTY_MISMATCH",
        "party",
      );
    });

    it("refuses a token that keeps the party but swaps the operation's key (the party is not its key's)", async () => {
      const { env, ticket, check } = await proposed();
      const other = await createEd25519Key("other");
      await expectRefused(
        env,
        check({
          ticket: forge(ticket, (body) => {
            body.operation["publicKeyDer"] = other.publicKeyDer;
            body.operation["publicKeyFingerprint"] = other.fingerprint;
          }),
        }),
        "SIGNER_PARTY_MISMATCH",
        "party",
      );
      // The key kept, only its fingerprint swapped.
      await expectRefused(
        env,
        check({
          ticket: forge(ticket, (body) => {
            body.operation["publicKeyFingerprint"] = other.fingerprint;
          }),
        }),
        "SIGNER_PARTY_MISMATCH",
        "party",
      );
    });

    it("refuses an intent over another hash", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({
          intent: { ...intentOf(env, ticket), hashHex: `0x${"ab".repeat(32)}` },
        }),
        "SIGNER_PARTY_MISMATCH",
        "hash",
      );
    });

    it("refuses a ticket whose visible operation is not its binding token's", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({
          ticket: {
            ...ticket,
            prepared: {
              ...ticket.prepared,
              expiresAt: "2030-01-01T00:00:00.000Z",
            },
          },
        }),
        "INVALID_SIGNING_REQUEST",
        "ticket",
      );
    });

    it("refuses a token whose state lost the commands its execute checks again, or the signers it was prepared under", async () => {
      const { env, ticket, check } = await proposed();
      for (const key of ["commands", "disclosedContracts", "signers"]) {
        const forged = forge(ticket, (body) => {
          delete body.state[key];
        });
        await expectRefused(
          env,
          check({ ticket: forged }),
          "INVALID_SIGNING_REQUEST",
          "ticket",
        );
      }
      // An unknown state key is refused too.
      const extra = forge(ticket, (body) => {
        body.state["shown"] = "100";
      });
      await expectRefused(
        env,
        check({ ticket: extra }),
        "INVALID_SIGNING_REQUEST",
        "ticket",
      );
    });

    it("refuses a payload that is not the hash of the transaction the token carries", async () => {
      const { env, ticket, check } = await proposed();
      // A server that swaps the transaction behind a hash the members approve.
      const other = await buildTransaction({
        partyId: env.partyId,
        commandId: "org-accept-1",
        synchronizerId: SYNCHRONIZER,
        scheme: "HASHING_SCHEME_VERSION_V2",
        preparationTimeMs: NOW,
        roots: [
          {
            create: {
              template: "#test:Test:Note",
              argument: v.record({
                owner: v.party(env.partyId),
                note: v.text("x"),
              }),
            },
          },
        ],
      });
      const forged = forge(ticket, (body) => {
        body.state["preparedTransaction"] = other.preparedTransaction;
      });
      await expectRefused(
        env,
        check({ ticket: forged }),
        "SIGNER_PARTY_MISMATCH",
        "hash",
      );
    });

    it("refuses a transaction acting as another party, even when every hash agrees", async () => {
      const { env, ticket, check } = await proposed();
      const other = await buildTransaction({
        partyId: BOB_PARTY,
        commandId: "org-accept-1",
        synchronizerId: SYNCHRONIZER,
        scheme: "HASHING_SCHEME_VERSION_V2",
        preparationTimeMs: NOW,
        roots: [
          {
            exercise: {
              template: MINT_OFFER,
              contractId: OFFER_CID,
              choice: "MintOffer_Accept",
              argument: extraArgs(),
            },
          },
        ],
      });
      const payloadHex = other.preparedTransactionHashHex;
      const forged = forge(ticket, (body) => {
        body.state["preparedTransaction"] = other.preparedTransaction;
        body.operation["payloadHex"] = payloadHex;
        body.operation["payloadBase64"] = Buffer.from(
          payloadHex,
          "hex",
        ).toString("base64");
      });
      await expectRefused(
        env,
        check({
          ticket: forged,
          intent: { ...intentOf(env, ticket), hashHex: payloadHex },
        }),
        "SIGNER_PARTY_MISMATCH",
        "party",
      );
    });

    it("refuses a transaction under another command id", async () => {
      const { env, ticket, check } = await proposed();
      const other = await buildTransaction({
        partyId: env.partyId,
        commandId: "another-command",
        synchronizerId: SYNCHRONIZER,
        scheme: "HASHING_SCHEME_VERSION_V2",
        preparationTimeMs: NOW,
        roots: [
          {
            exercise: {
              template: MINT_OFFER,
              contractId: OFFER_CID,
              choice: "MintOffer_Accept",
              argument: extraArgs(),
            },
          },
        ],
      });
      const payloadHex = other.preparedTransactionHashHex;
      const forged = forge(ticket, (body) => {
        body.state["preparedTransaction"] = other.preparedTransaction;
        body.operation["payloadHex"] = payloadHex;
        body.operation["payloadBase64"] = Buffer.from(
          payloadHex,
          "hex",
        ).toString("base64");
      });
      await expectRefused(
        env,
        check({
          ticket: forged,
          intent: { ...intentOf(env, ticket), hashHex: payloadHex },
        }),
        "SIGNER_PARTY_MISMATCH",
        "ticket",
      );
    });

    it("refuses a transaction it cannot decode", async () => {
      const { env, ticket, check } = await proposed();
      const forged = forge(ticket, (body) => {
        body.state["preparedTransaction"] = bytesToBase64(
          new Uint8Array([0xff, 0xff, 0xff]),
        );
      });
      await expectRefused(
        env,
        check({ ticket: forged }),
        "INVALID_SIGNING_REQUEST",
        "transaction",
      );
    });

    it("refuses a ticket without an organization's state, or with a scheme its context does not name", async () => {
      const { env, ticket, check } = await proposed();
      for (const edit of [
        (body: ReturnType<typeof tokenBody>) => {
          delete body.state["organization"];
        },
        (body: ReturnType<typeof tokenBody>) => {
          body.state["hashingSchemeVersion"] = "HASHING_SCHEME_VERSION_V3";
        },
        (body: ReturnType<typeof tokenBody>) => {
          body.state["extra"] = 1;
        },
      ]) {
        await expectRefused(
          env,
          check({ ticket: forge(ticket, edit, false) }),
          "INVALID_SIGNING_REQUEST",
          "ticket",
        );
      }
    });

    it("refuses a party ticket's operation in a transaction ticket", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({ ticket: { ...ticket, kind: "party" } }),
        "INVALID_SIGNING_REQUEST",
        "ticket",
      );
    });

    it("refuses a malformed ticket or binding token", async () => {
      const { env, ticket, check } = await proposed();
      for (const bad of [
        null,
        "ticket",
        { ...ticket, version: 2 },
        { ...ticket, extra: true },
        { ...ticket, prepared: { ...ticket.prepared, protocol: "other" } },
        {
          ...ticket,
          prepared: { ...ticket.prepared, bindingToken: "cpb2.e30.AA" },
        },
        {
          ...ticket,
          prepared: { ...ticket.prepared, bindingToken: "cpb1.%%%.AA" },
        },
      ]) {
        await expectRefused(
          env,
          check({ ticket: bad }),
          "INVALID_SIGNING_REQUEST",
          "ticket",
        );
      }
    });

    it("refuses malformed arguments", async () => {
      const { env, ticket, check } = await proposed();
      const intent = intentOf(env, ticket);
      for (const overrides of [
        { walletId: "" },
        { partyId: ` ${env.partyId}` },
        { intent: { ...intent, hashHex: "0x1234" } },
        {
          intent: {
            ...intent,
            intentId: 7,
          } as unknown as CantonPrivyOrganizationIntent,
        },
        { intent: null as unknown as CantonPrivyOrganizationIntent },
      ]) {
        await expectRefused(
          env,
          check(overrides),
          "INVALID_SIGNING_REQUEST",
          "input",
        );
      }
    });

    it("refuses an expired proposal", async () => {
      const { env, ticket, check } = await proposed();
      await expectRefused(
        env,
        check({ now: () => Date.parse(ticket.prepared.expiresAt) }),
        "SIGNING_REQUEST_EXPIRED",
        "expired",
      );
    });

    it("refuses a transaction of too many commands, or one that does not read back", async () => {
      const exercise: NodeSpec = {
        exercise: {
          template: MINT_OFFER,
          contractId: OFFER_CID,
          choice: "MintOffer_Accept",
          argument: extraArgs(),
        },
      };
      for (const roots of [
        // More roots than any submission carries.
        Array.from({ length: MAX_COMMANDS_PER_SUBMISSION + 1 }, () => exercise),
        // A record without its labels.
        [
          {
            exercise: {
              template: MINT_OFFER,
              contractId: OFFER_CID,
              choice: "MintOffer_Accept",
              argument: v.record({ extraArgs: v.unit() }, false),
            },
          },
        ],
      ] satisfies NodeSpec[][]) {
        const env = await setup({ appKeyMember: false });
        prepareRoots(env, roots);
        const ticket = await proposeTransaction(env);
        await expectRefused(
          env,
          verifyCantonPrivyOrganizationTicket({
            ticket,
            intent: intentOf(env, ticket),
            walletId: "org-wallet",
            partyId: env.partyId,
            now: env.now,
          }),
          "INVALID_SIGNING_REQUEST",
          "command",
        );
      }
    });

    it("never carries the binding token or the transaction in its error", async () => {
      const { env, ticket, check } = await proposed();
      const error = await refusal(check({ partyId: BOB_PARTY }));
      const shown = JSON.stringify({
        ...toSafeCantonPrivyError(error),
        message: error.message,
      });
      const [, body = ""] = ticket.prepared.bindingToken.split(".");
      expect(shown).not.toContain(body.slice(0, 32));
      expect(shown).not.toContain(ticket.prepared.payloadHex);
      expectNothingWritten(env);
    });
  });
});

describe("party tickets", () => {
  it("checks the topology's multi-hash and returns the party", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    const checked = await verifyCantonPrivyOrganizationTicket({
      ticket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      participantUid: TEST_PARTICIPANT_UID,
      now: env.now,
    });
    expect(checked).toMatchObject({
      kind: "party",
      walletId: "org-wallet",
      intentId: ticket.intentId,
      partyId: env.partyId,
      partyHint: "acme",
      publicKeyDer: ticket.prepared.publicKeyDer,
      multiHashHex: ticket.prepared.payloadHex,
      expiresAtMs: Date.parse(ticket.prepared.expiresAt),
    });
    expect(checked.description.title).toBe("Create Canton party");
    expectNothingWritten(env);
  });

  it("refuses another participant, a missing one, another party or a swapped topology", async () => {
    const env = await setup({ appKeyMember: false });
    const ticket = await proposeParty(env);
    const check = (
      overrides: Partial<
        Parameters<typeof verifyCantonPrivyOrganizationTicket>[0]
      >,
    ) =>
      verifyCantonPrivyOrganizationTicket({
        ticket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        participantUid: TEST_PARTICIPANT_UID,
        now: env.now,
        ...overrides,
      });
    const cases: [
      Partial<Parameters<typeof verifyCantonPrivyOrganizationTicket>[0]>,
      CantonPrivyError["code"],
      string,
    ][] = [
      [
        { participantUid: `other::1220${"ee".repeat(32)}` },
        "SIGNER_PARTY_MISMATCH",
        "topology",
      ],
      [{ partyId: BOB_PARTY }, "SIGNER_PARTY_MISMATCH", "party"],
      [
        {
          ticket: forge(
            ticket,
            (body) => {
              body.state["topologyTransactions"] = ["AAAA"];
            },
            false,
          ),
        },
        "INVALID_SIGNING_REQUEST",
        "topology",
      ],
      [
        {
          ticket: forge(
            ticket,
            (body) => {
              body.state["partyHint"] = "other";
            },
            false,
          ),
        },
        "INVALID_SIGNING_REQUEST",
        "ticket",
      ],
      [
        {
          ticket: forge(
            ticket,
            (body) => {
              // A hint the token agrees on everywhere, but not the party's own: its ID is not hint::fingerprint.
              body.state["partyHint"] = "other";
              body.operation["context"] = {
                ...(body.operation["context"] as Record<string, unknown>),
                partyHint: "other",
              };
            },
            true,
          ),
        },
        "INVALID_SIGNING_REQUEST",
        "ticket",
      ],
      [
        {
          ticket: await (async () => {
            const other = await createEd25519Key("other");
            return forge(ticket, (body) => {
              body.operation["publicKeyDer"] = other.publicKeyDer;
              body.operation["publicKeyFingerprint"] = other.fingerprint;
            });
          })(),
        },
        "SIGNER_PARTY_MISMATCH",
        "party",
      ],
      [
        { now: () => Date.parse(ticket.prepared.expiresAt) + 1 },
        "SIGNING_REQUEST_EXPIRED",
        "expired",
      ],
    ];
    for (const [overrides, code, reason] of cases) {
      const error = await refusal(check(overrides));
      expect(error.code).toBe(code);
      expect(error.safeContext).toEqual({ reason });
    }
    // No participant: a party ticket cannot be checked without one.
    const missing = await refusal(
      verifyCantonPrivyOrganizationTicket({
        ticket,
        intent: intentOf(env, ticket),
        walletId: "org-wallet",
        partyId: env.partyId,
        now: env.now,
      }),
    );
    expect(missing.code).toBe("INVALID_SIGNING_REQUEST");
    expect(missing.safeContext).toEqual({ reason: "input" });
    // A transaction ticket's shape with a party operation.
    const { kind: _kind, ...withoutKind } = ticket;
    const error = await refusal(check({ ticket: withoutKind }));
    expect(error.safeContext).toEqual({ reason: "ticket" });
    expectNothingWritten(env);
  });

  const SECOND = `second::1220${"cd".repeat(32)}`;
  const HOSTING: CantonPartyHosting = {
    participants: [
      { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
      { participantUid: SECOND, permission: "OBSERVATION" },
    ],
    confirmationThreshold: 1,
  };
  const hostLines = (lines: readonly (readonly [string, string])[]) =>
    lines.filter(([label]) => /^(?:Host|Confirmations needed)$/u.test(label));

  it("names the hosts the topology states, with one participant or several", async () => {
    const single = await setup({ appKeyMember: false });
    const alone = await proposeParty(single);
    expect(alone.prepared).not.toHaveProperty("hosting");
    const one = await verifyCantonPrivyOrganizationTicket({
      ticket: alone,
      intent: intentOf(single, alone),
      walletId: "org-wallet",
      partyId: single.partyId,
      participantUid: TEST_PARTICIPANT_UID,
      now: single.now,
    });
    expect(hostLines(one.description.lines)).toEqual([
      ["Host", `${TEST_PARTICIPANT_UID} confirms`],
      ["Confirmations needed", "1 of 1"],
    ]);

    const env = await setup({ appKeyMember: false, partyHosting: HOSTING });
    const ticket = await proposeParty(env);
    const several = await verifyCantonPrivyOrganizationTicket({
      ticket,
      intent: intentOf(env, ticket),
      walletId: "org-wallet",
      partyId: env.partyId,
      partyHosting: HOSTING,
      now: env.now,
    });
    expect(hostLines(several.description.lines)).toEqual([
      ["Host", `${TEST_PARTICIPANT_UID} confirms`],
      ["Host", `${SECOND} observes only`],
      ["Confirmations needed", "1 of 1"],
    ]);
  });

  it("refuses another pinned hosting, both or neither option, and an operation that names other hosts", async () => {
    const env = await setup({ appKeyMember: false, partyHosting: HOSTING });
    const ticket = await proposeParty(env);
    const check = (
      pinned: Pick<
        Parameters<typeof verifyCantonPrivyOrganizationTicket>[0],
        "participantUid" | "partyHosting"
      >,
      given = ticket,
    ) =>
      refusal(
        verifyCantonPrivyOrganizationTicket({
          ticket: given,
          intent: intentOf(env, ticket),
          walletId: "org-wallet",
          partyId: env.partyId,
          now: env.now,
          ...pinned,
        }),
      );
    const [own, second] = HOSTING.participants as [
      CantonPartyHosting["participants"][number],
      CantonPartyHosting["participants"][number],
    ];
    for (const pinned of [
      { participantUid: TEST_PARTICIPANT_UID },
      {
        partyHosting: {
          ...HOSTING,
          participants: [own, { ...second, permission: "CONFIRMATION" }],
        },
      },
      {
        partyHosting: {
          ...HOSTING,
          participants: [
            own,
            { ...second, participantUid: `third::1220${"ef".repeat(32)}` },
          ],
        },
      },
    ] as const) {
      expect((await check(pinned)).safeContext).toEqual({ reason: "topology" });
    }
    for (const pinned of [
      {},
      { participantUid: TEST_PARTICIPANT_UID, partyHosting: HOSTING },
      { partyHosting: { ...HOSTING, confirmationThreshold: 2 } },
    ]) {
      expect((await check(pinned)).safeContext).toEqual({ reason: "input" });
    }
    // The topology is the pinned one, but the operation says otherwise, or says nothing.
    for (const hosting of [
      {
        participants: [
          { participantUid: TEST_PARTICIPANT_UID, permission: "CONFIRMATION" },
        ],
        threshold: 1,
      },
      undefined,
    ]) {
      const forged = forge(
        ticket,
        (body) => {
          if (hosting === undefined) delete body.operation["hosting"];
          else body.operation["hosting"] = hosting;
        },
        false,
      );
      const { hosting: _hosting, ...rest } = forged.prepared;
      const prepared = {
        ...rest,
        ...(hosting !== undefined ? { hosting } : {}),
      } as typeof forged.prepared;
      const error = await check(
        { partyHosting: HOSTING },
        { ...forged, prepared },
      );
      expect(error.safeContext).toEqual({ reason: "ticket" });
      expect(error.message).toContain("hosts");
    }
    expectNothingWritten(env);
  });
});

describe("reading a prepared transaction back", () => {
  async function read(argument: Value) {
    const bytes = encodeTransaction({
      partyId: `acme::1220${"11".repeat(32)}`,
      commandId: "c",
      synchronizerId: SYNCHRONIZER,
      scheme: "HASHING_SCHEME_VERSION_V2",
      preparationTimeMs: NOW,
      roots: [
        {
          exercise: {
            template: "#pkg:Mod:T",
            contractId: OFFER_CID,
            choice: "Go",
            argument,
          },
        },
      ],
    });
    return readPreparedCommands(bytesToBase64(bytes));
  }

  it("writes every Daml value in the Ledger JSON API's encoding", async () => {
    const result = await read(
      v.record({
        none: v.optional(),
        some: v.optional(v.text("x")),
        someNone: v.optional(v.optional()),
        someSome: v.optional(v.optional(v.int64("-5"))),
        list: v.list([v.bool(true), v.unit()]),
        genMap: v.genMap([[v.int64("1"), v.text("one")]]),
        variant: v.variant("Left", v.numeric("1.2300000000")),
        enum: v.enum("Red"),
        date: v.date(-1),
        epoch: v.micros(0n),
        before: v.micros(-1n),
        millis: v.micros(1_500_000n),
        zero: v.numeric("-0.0000000000"),
        whole: v.numeric("7"),
        proto: {
          sum: {
            oneofKind: "textMap",
            textMap: { entries: [{ key: "__proto__", value: v.text("kept") }] },
          },
        },
      }),
    );
    expect(result?.commands[0]).toEqual({
      ExerciseCommand: {
        templateId: "#pkg:Mod:T",
        contractId: OFFER_CID,
        choice: "Go",
        choiceArgument: {
          none: null,
          some: "x",
          someNone: [],
          someSome: ["-5"],
          list: [true, {}],
          genMap: [["1", "one"]],
          // Numerics exactly as the transaction writes them (canton-protocol's decoder; no trimming).
          variant: { tag: "Left", value: "1.2300000000" },
          enum: "Red",
          date: "1969-12-31",
          epoch: "1970-01-01T00:00:00Z",
          before: "1969-12-31T23:59:59.999999Z",
          millis: "1970-01-01T00:00:01.500Z",
          zero: "-0.0000000000",
          whole: "7",
          proto: JSON.parse('{"__proto__":"kept"}') as unknown,
        },
      },
    });
    const proto = (
      result?.commands[0].ExerciseCommand?.["choiceArgument"] as Record<
        string,
        unknown
      >
    )["proto"];
    expect(Object.getPrototypeOf(proto)).toBe(Object.prototype);
    expect(Object.keys(proto as object)).toEqual(["__proto__"]);
  });

  it("reads a real participant's transactions (Canton 3.5.10): labelled records, the root exercise", () => {
    for (const captured of CAPTURED_PREPARED_TRANSACTIONS) {
      const result = readPreparedCommands(captured.preparedTransaction);
      expect(result?.commands[0], captured.id).toEqual({
        ExerciseCommand: {
          templateId: "#hash-vectors:HashVectors:Plain",
          contractId: expect.stringMatching(/^00[0-9a-f]+$/u) as unknown,
          choice: "Replace",
          choiceArgument: {},
        },
      });
      expect(result?.knownContracts.mintOffers).toEqual([]);
    }
  });

  it("names an unknown interface by its package ID", async () => {
    const built = await buildTransaction({
      partyId: `acme::1220${"11".repeat(32)}`,
      commandId: "c",
      synchronizerId: SYNCHRONIZER,
      scheme: "HASHING_SCHEME_VERSION_V2",
      preparationTimeMs: NOW,
      roots: [
        {
          exercise: {
            template: "#pkg:Mod:T",
            interfaceRef: "#iface:Some.Iface:Thing",
            contractId: OFFER_CID,
            choice: "Go",
            argument: v.unit(),
          },
        },
      ],
    });
    expect(
      readPreparedCommands(built.preparedTransaction)?.commands[0]
        .ExerciseCommand?.["templateId"],
    ).toBe(`${"cd".repeat(32)}:Some.Iface:Thing`);
  });

  it("answers null for values it cannot write", async () => {
    for (const argument of [
      v.record({ a: v.text("x") }, false),
      v.record({ t: v.micros(253_402_300_800_000_000n) }),
      v.record({ d: v.date(2_932_897) }),
      {
        sum: {
          oneofKind: "textMap",
          textMap: {
            entries: [
              { key: "a", value: v.text("1") },
              { key: "a", value: v.text("2") },
            ],
          },
        },
      } satisfies Value,
      v.variant("", v.unit()),
      { sum: { oneofKind: undefined } } satisfies Value,
      Array.from({ length: 70 }).reduce<Value>(
        (inner) => v.list([inner]),
        v.unit(),
      ),
    ]) {
      expect(await read(argument)).toBeNull();
    }
    expect(readPreparedCommands("not base64!")).toBeNull();
  });
});
