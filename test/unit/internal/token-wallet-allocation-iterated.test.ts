/**
 * CIP-56 V2 allocations as DA's Utility Registry receives them on DevNet (canton-protocol 0.7.0 reads them): an
 * automated market maker's iterated-settlement allocation, with no transfer legs, `nextIterationFunding` and its own
 * metadata, committed and with no settlement deadline. The command below has exactly the shape observed on DevNet
 * (Tradecraft's AMM allocating CNTN), with fake parties, contract IDs and metadata values: nothing is copied from the
 * ledger. Also the allocation metadata of V1 and V2 (every entry shown, a V1 settlement's extra executors named) and
 * zero or no next-iteration funding.
 */
import { describe, expect, it } from "vitest";

import {
  describeCantonPrivySigningIntent,
  parseCantonTokenCommand,
  type CantonPrivySigningIntent,
  type Cip103Command,
} from "../../../src/index.js";
import {
  allocationPack,
  amuletPack,
  cntnRegistryPack,
  tokenStandardPack,
  tokenStandardPolicy,
  type CantonLedgerReader,
  type TokenStandardPolicyOptions,
} from "../../../src/server.js";
import {
  loadTokenStandardFixtures,
  type TokenStandardFixture,
} from "../../fixtures/token-standard/index.js";

const NOW = Date.parse("2026-11-20T12:00:00.000Z");
const OWNER = "amm-owner::1220" + "4".repeat(64);
const EXECUTOR = "amm-executor::1220" + "6".repeat(64);
const REGISTRAR = "registrar::1220" + "1".repeat(64);
const cid = (byte: string) => `00${byte.repeat(32)}`;
const REQUESTED_AT = new Date(NOW - 60_000).toISOString();
const INSTRUMENT_CONFIGURATION = cid("b1");
const CREDENTIAL = cid("b2");
const FACTORY = cid("a1");
const HOLDING = cid("c1");
const CREDENTIALS_KEY = `registry.app.digitalasset.com/authorizer-holder-credentials-'${OWNER}'-CNTN`;
const INSTRUMENT_KEY =
  "registry.app.digitalasset.com/instrument-configuration-CNTN";

/** DA's V2 allocation of an AMM's CNTN, in the shape DevNet's registry receives (fake parties and contracts). */
function ammAllocation(
  change: (argument: Record<string, any>) => void = () => {},
): Cip103Command {
  const choiceArgument: Record<string, any> = {
    actors: [OWNER],
    extraArgs: {
      meta: { values: {} },
      context: {
        values: {
          [INSTRUMENT_KEY]: {
            tag: "AV_ContractId",
            value: INSTRUMENT_CONFIGURATION,
          },
          [CREDENTIALS_KEY]: {
            tag: "AV_List",
            value: [{ tag: "AV_ContractId", value: CREDENTIAL }],
          },
        },
      },
    },
    allocation: {
      meta: {
        values: {
          "example.com/amm-id": "amm-0001",
          "example.com/instrument-id": "CNTN",
        },
      },
      admin: REGISTRAR,
      committed: true,
      authorizer: { id: "", owner: OWNER, provider: null },
      transferLegSides: [],
      settlementDeadline: null,
      nextIterationFunding: { CNTN: "0.1086619006" },
    },
    settlement: {
      id: "tc-settlement",
      cid: null,
      meta: { values: {} },
      executors: [EXECUTOR],
    },
    requestedAt: REQUESTED_AT,
    inputHoldingCids: [HOLDING],
  };
  change(choiceArgument);
  return {
    ExerciseCommand: {
      templateId:
        "#splice-api-token-allocation-instruction-v2:Splice.Api.Token.AllocationInstructionV2:AllocationFactory",
      contractId: FACTORY,
      choice: "AllocationFactory_Allocate",
      choiceArgument,
    },
  } as unknown as Cip103Command;
}

/** The registry's disclosures for it: the factory, the instrument configuration and the holder's credential. */
const DISCLOSED = [
  {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
    contractId: FACTORY,
    createdEventBlob: "ZmFrZQ==",
  },
  {
    templateId:
      "#utility-registry-v0:Utility.Registry.V0.Configuration.Instrument:InstrumentConfiguration",
    contractId: INSTRUMENT_CONFIGURATION,
    createdEventBlob: "ZmFrZQ==",
  },
  {
    templateId:
      "#utility-credential-v0:Utility.Credential.V0.Credential:Credential",
    contractId: CREDENTIAL,
    createdEventBlob: "ZmFrZQ==",
  },
];

const NO_LEDGER: CantonLedgerReader = {
  read: async () => {
    throw new Error("not read");
  },
};

function decide(
  options: TokenStandardPolicyOptions,
  command: Cip103Command,
  partyId = OWNER,
) {
  return tokenStandardPolicy({ ...options, now: () => NOW }).check({
    operation: "prepare",
    caller: undefined,
    account: { partyId, publicKeyDer: "unused-by-the-rules" },
    commands: [command],
    disclosedContracts: DISCLOSED,
    ledger: NO_LEDGER,
  });
}

const withAllocations: TokenStandardPolicyOptions = {
  packs: [tokenStandardPack, cntnRegistryPack, amuletPack, allocationPack],
};

function prompt(command: Cip103Command, partyId = OWNER) {
  const intent: Extract<CantonPrivySigningIntent, { kind: "transaction" }> = {
    kind: "transaction",
    partyId,
    commandId: "cmd-1",
    commands: [command],
    disclosedContracts: DISCLOSED,
    prepared: {
      expiresAt: "2026-11-20T12:05:00.000Z",
    } as Extract<CantonPrivySigningIntent, { kind: "transaction" }>["prepared"],
  };
  return describeCantonPrivySigningIntent(intent);
}

describe("an iterated-settlement V2 allocation in DA's DevNet shape", () => {
  it("reads as an allocation with no legs, its funding and its metadata", () => {
    expect(parseCantonTokenCommand(ammAllocation())).toEqual({
      action: "allocation.allocate",
      standard: "v2",
      factoryId: FACTORY,
      actors: [OWNER],
      settlement: {
        executors: [EXECUTOR],
        id: "tc-settlement",
        cid: null,
        meta: {},
      },
      allocation: {
        admin: REGISTRAR,
        authorizer: { owner: OWNER, provider: null, id: "" },
        transferLegSides: [],
        settlementDeadline: null,
        nextIterationFunding: { CNTN: "0.1086619006" },
        committed: true,
        meta: {
          "example.com/amm-id": "amm-0001",
          "example.com/instrument-id": "CNTN",
        },
      },
      requestedAt: REQUESTED_AT,
      inputHoldingCids: [HOLDING],
      choiceContext: {
        [INSTRUMENT_KEY]: {
          tag: "AV_ContractId",
          value: INSTRUMENT_CONFIGURATION,
        },
        [CREDENTIALS_KEY]: {
          tag: "AV_List",
          value: [{ tag: "AV_ContractId", value: CREDENTIAL }],
        },
      },
    });
  });

  it("is allowed with allocationPack and the registry's disclosures, and refused by default", async () => {
    await expect(decide(withAllocations, ammAllocation())).resolves.toEqual({
      allow: true,
    });
    await expect(
      decide({ packs: [allocationPack] }, ammAllocation()),
    ).resolves.toEqual({
      allow: true,
    });
    await expect(decide({}, ammAllocation())).resolves.toMatchObject({
      allow: false,
    });
  });

  it("passes the same checks as an allocation with legs: the caller's own, its only actor, fresh, deadline sane", async () => {
    const refused = [
      // Another party's allocation, or another actor beside the caller.
      ammAllocation((argument) => {
        argument["allocation"]["authorizer"]["owner"] = EXECUTOR;
      }),
      ammAllocation((argument) => {
        argument["actors"] = [OWNER, EXECUTOR];
      }),
      // A requestedAt too old to approve, or in the future.
      ammAllocation((argument) => {
        argument["requestedAt"] = new Date(
          NOW - 25 * 60 * 60_000,
        ).toISOString();
      }),
      // A deadline past, or more than a year ahead.
      ammAllocation((argument) => {
        argument["allocation"]["settlementDeadline"] = new Date(
          NOW - 60_000,
        ).toISOString();
      }),
      ammAllocation((argument) => {
        argument["allocation"]["settlementDeadline"] = new Date(
          NOW + 400 * 24 * 60 * 60_000,
        ).toISOString();
      }),
    ];
    for (const command of refused) {
      expect(parseCantonTokenCommand(command)?.action).toBe(
        "allocation.allocate",
      );
      await expect(decide(withAllocations, command)).resolves.toEqual({
        allow: false,
      });
    }
    // As the executor, it is not the caller's allocation.
    await expect(
      decide(withAllocations, ammAllocation(), EXECUTOR),
    ).resolves.toEqual({
      allow: false,
    });
    // A deadline a day ahead, {} funding, a zero amount: all allowed.
    for (const command of [
      ammAllocation((argument) => {
        argument["allocation"]["settlementDeadline"] = new Date(
          NOW + 24 * 60 * 60_000,
        ).toISOString();
      }),
      ammAllocation((argument) => {
        argument["allocation"]["nextIterationFunding"] = {};
      }),
      ammAllocation((argument) => {
        argument["allocation"]["nextIterationFunding"] = { CNTN: "0.0" };
      }),
    ]) {
      await expect(decide(withAllocations, command)).resolves.toEqual({
        allow: true,
      });
    }
  });

  it("shows the prompt: no legs yet, funding, committed with no deadline, iterated settlement, allocation metadata", () => {
    const described = prompt(ammAllocation());
    expect(described.title).toBe("Allocate tokens");
    expect(described.buttonText).toBe("Allocate");
    expect(described.description).toBe(
      [
        `Allocate your tokens to a settlement with no transfer legs yet: its executor ${EXECUTOR} adds them at settlement, funded by the amount it reserves for the next iteration (listed below). There is no settlement deadline and the allocation is committed: it cannot be withdrawn, and the tokens stay allocated until it is settled or cancelled. Iterated settlement is enabled: it can be settled in several iterations.`,
        "",
        "Action: Allocate tokens",
        "Authorizer: you",
        "Authorizer provider: None",
        "Authorizer account: Default account",
        "Actors: you",
        `Instrument admin: ${REGISTRAR}`,
        "Transfer legs: None yet: the executors add them at settlement",
        `Executors: ${EXECUTOR}`,
        'Settlement: "tc-settlement"',
        "Settlement deadline: None",
        "Iterated settlement: Enabled",
        'Next iteration funding 1: 0.1086619006 of instrument "CNTN"',
        "Committed: Yes: with no settlement deadline, it cannot be withdrawn at all",
        'Allocation metadata "example.com/amm-id": "amm-0001"',
        'Allocation metadata "example.com/instrument-id": "CNTN"',
        `Requested at: ${REQUESTED_AT}`,
        `Factory: ${FACTORY}`,
        `Input holdings: ${HOLDING}`,
        `Choice context: ${JSON.stringify({
          [INSTRUMENT_KEY]: {
            tag: "AV_ContractId",
            value: INSTRUMENT_CONFIGURATION,
          },
          [CREDENTIALS_KEY]: {
            tag: "AV_List",
            value: [{ tag: "AV_ContractId", value: CREDENTIAL }],
          },
        })}`,
        ...DISCLOSED.map(
          (contract, index) =>
            `Disclosed contract ${String(index + 1)}: ${JSON.stringify({
              contractId: contract.contractId,
              templateId: contract.templateId,
            })}`,
        ),
        `Party: ${OWNER}`,
        "Expires: 2026-11-20T12:05:00.000Z",
      ].join("\n"),
    );
  });

  it("says when no funding is reserved ({}), and shows a zero amount as signed", () => {
    const none = prompt(
      ammAllocation((argument) => {
        argument["allocation"]["nextIterationFunding"] = {};
        argument["allocation"]["committed"] = false;
        argument["settlement"]["executors"] = [EXECUTOR, REGISTRAR];
      }),
    ).description;
    expect(none).toContain(
      `Allocate your tokens to a settlement with no transfer legs yet: its executors ${EXECUTOR}, ${REGISTRAR} add them at settlement, and it reserves no funding for the next iteration. There is no settlement deadline: the tokens stay allocated until the allocation is withdrawn or settled. Iterated settlement is enabled: it can be settled in several iterations.\n`,
    );
    expect(none).toContain(
      "\nIterated settlement: Enabled\nNext iteration funding: None reserved\n",
    );
    const zero = prompt(
      ammAllocation((argument) => {
        argument["allocation"]["nextIterationFunding"] = {
          CNTN: "0.0",
          OTHER: "2.5",
        };
        argument["allocation"]["settlementDeadline"] =
          "2026-11-22T12:00:00.000Z";
      }),
    ).description;
    expect(zero).toContain(
      `its executor ${EXECUTOR} adds them at settlement before 2026-11-22T12:00:00.000Z, funded by the amounts it reserves for the next iteration (listed below). It is committed: it cannot be withdrawn before then.`,
    );
    expect(zero).toContain(
      '\nNext iteration funding 1: 0.0 of instrument "CNTN"\nNext iteration funding 2: 2.5 of instrument "OTHER"\n',
    );
  });
});

describe("allocation metadata in the approval prompt", () => {
  const FIXTURES = loadTokenStandardFixtures();
  const fixture = (id: string): TokenStandardFixture => {
    const found = FIXTURES.find(
      (entry) => entry.source === "da-wallet-sdk" && entry.id === id,
    );
    if (found === undefined) throw new Error(`No fixture ${id}`);
    return found;
  };
  const ALICE = "alice::1220" + "4".repeat(64);
  const EXTRA = "extra-executor::1220" + "8".repeat(64);
  const OTHER_EXTRA = "other-executor::1220" + "9".repeat(64);
  const changed = (
    id: string,
    change: (argument: Record<string, any>) => void,
  ) => {
    const [command] = structuredClone(fixture(id).commands) as unknown as [
      { ExerciseCommand: { choiceArgument: Record<string, any> } },
    ];
    change(command.ExerciseCommand.choiceArgument);
    return command as unknown as Cip103Command;
  };
  const describedAs = (command: Cip103Command, id: string) =>
    describeCantonPrivySigningIntent({
      kind: "transaction",
      partyId: ALICE,
      commandId: "cmd-1",
      commands: [command],
      disclosedContracts: fixture(id).disclosedContracts,
      prepared: {
        expiresAt: "2026-11-20T12:05:00.000Z",
      } as Extract<
        CantonPrivySigningIntent,
        { kind: "transaction" }
      >["prepared"],
    });

  it("names a V1 settlement's extra executors (cip-112/extra-executors) next to its executor, and shows every entry", () => {
    const executors = `${EXTRA},${OTHER_EXTRA}`;
    const described = describedAs(
      changed("v1.allocation.allocate", (argument) => {
        argument["allocation"]["settlement"]["meta"] = {
          values: {
            "cip-112/extra-executors": executors,
            "example.com/venue": "",
          },
        };
        argument["allocation"]["transferLeg"]["meta"] = {
          values: { "example.com/leg-note": "first leg" },
        };
      }),
      "v1.allocation.allocate",
    ).description;
    const EXECUTOR = "executor::1220" + "6".repeat(64);
    const BOB = "bob::1220" + "3".repeat(64);
    expect(described).toContain(
      `Lock 12.5 of instrument "TOKEN" for a settlement: its executor ${EXECUTOR}, with the extra executors its metadata names (listed below), can send it to ${BOB} until 2026-11-22T12:00:00.000Z.\n`,
    );
    expect(described).toContain(
      [
        `Executor: ${EXECUTOR}`,
        `Extra executors: ${executors}`,
        'Settlement: "fixture-settlement-1"',
        `Settlement metadata "cip-112/extra-executors": "${executors}"`,
        'Settlement metadata "example.com/venue": ""',
        "Transfer leg: leg-0",
        'Transfer leg metadata "example.com/leg-note": "first leg"',
        "Settlement requested at: ",
      ].join("\n"),
    );
    // Without the key, no extra executors are mentioned.
    const plain = describedAs(
      changed("v1.allocation.allocate", () => {}),
      "v1.allocation.allocate",
    ).description;
    expect(plain).not.toContain("extra executors");
    expect(plain).not.toContain("metadata");
  });

  it("shows a V2 allocation's settlement, leg side and own metadata, quoted and escaped like every value", () => {
    const described = describedAs(
      changed("v2.allocation.allocate", (argument) => {
        argument["settlement"]["meta"] = {
          values: { "example.com/round": "7" },
        };
        argument["allocation"]["transferLegSides"][0]["meta"] = {
          values: { "example.com/quote": 'say "hi"' },
        };
        argument["allocation"]["meta"] = {
          values: { "example.com/pool": "TOKEN/CC" },
        };
      }),
      "v2.allocation.allocate",
    ).description;
    expect(described).toContain(
      '\nLeg 1 ID: leg-0\nLeg 1 metadata "example.com/quote": "say \\u{22}hi\\u{22}"\n',
    );
    expect(described).toContain(
      '\nSettlement: "fixture-settlement-2"\nSettlement metadata "example.com/round": "7"\nSettlement deadline: ',
    );
    expect(described).toContain(
      '\nCommitted: No\nAllocation metadata "example.com/pool": "TOKEN/CC"\nRequested at: ',
    );
    expect(described).toContain("\nWarning: ");
  });

  it("refuses an allocation whose metadata, in all, is too large to show in full", () => {
    const big = (prefix: string) =>
      Object.fromEntries(
        Array.from({ length: 100 }, (_, index) => [
          `example.com/${prefix}-${String(index)}`,
          "x".repeat(512),
        ]),
      );
    // One map at the reader's bound shows in full.
    expect(() =>
      describedAs(
        changed("v2.allocation.allocate", (argument) => {
          argument["allocation"]["meta"] = { values: big("a") };
        }),
        "v2.allocation.allocate",
      ),
    ).not.toThrow();
    // Two such maps (and the leg's) exceed what one prompt shows: refused, never cut.
    const command = changed("v2.allocation.allocate", (argument) => {
      argument["allocation"]["meta"] = { values: big("a") };
      argument["settlement"]["meta"] = { values: big("s") };
    });
    expect(parseCantonTokenCommand(command)?.action).toBe(
      "allocation.allocate",
    );
    expect(() => describedAs(command, "v2.allocation.allocate")).toThrow(
      /metadata is too large to show in full/u,
    );
  });
});
