/**
 * The generated token-standard fixtures (`test/fixtures/token-standard`, `npm run fixtures:token-standard`) against the
 * token reader (`@fairmint/canton-protocol/token-standard`'s `parseCantonTokenCommand`) and the default command policy.
 *
 * Every fixture is classified once: the default policy allows it (node-sdk's 11, and CIP-56 transfers and transfer
 * instruction answers, V1 and V2), only `allocationPack` allows it (CIP-56 allocations, opt-in: owner decision D10), or
 * no token action names it. A new fixture fails the suite until it is classified.
 */
import { describe, expect, it } from "vitest";

import {
  DEFAULT_TOKEN_ACTIONS,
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
import { ruleCheck } from "../../../src/internal/rules.js";
import { MAX_TOKEN_LIST_LENGTH } from "@fairmint/canton-protocol/token-standard";
import {
  TOKEN_STANDARD_FIXTURE_FILES,
  loadTokenStandardFixtureFile,
  loadTokenStandardFixtures,
  type TokenStandardFixture,
  type TokenStandardFixtureSource,
} from "../../fixtures/token-standard/index.js";

const FIXTURES = loadTokenStandardFixtures();
const key = (fixture: TokenStandardFixture) =>
  `${fixture.source}:${fixture.id}`;
const byKey = new Map(FIXTURES.map((fixture) => [key(fixture), fixture]));
function fixture(name: string): TokenStandardFixture {
  const found = byKey.get(name);
  if (found === undefined) throw new Error(`No fixture ${name}`);
  return found;
}
function onlyCommand(entry: TokenStandardFixture): Cip103Command {
  expect(entry.commands).toHaveLength(1);
  const [command] = entry.commands;
  if (command === undefined) throw new Error(`${key(entry)}: no command`);
  return command;
}

/** The fixture's one command with its choice argument changed by `change` (on a deep copy). */
function withArgument(
  entry: TokenStandardFixture,
  change: (argument: Record<string, any>) => void,
): Cip103Command {
  const copy = structuredClone(onlyCommand(entry)) as {
    ExerciseCommand: { choiceArgument: Record<string, any> };
  };
  change(copy.ExerciseCommand.choiceArgument);
  return copy as unknown as Cip103Command;
}

/** The approval prompt of a fixture's command, signed as its first `actAs` party, expiring 5 minutes after the clock. */
function describedIntent(
  entry: TokenStandardFixture,
): Extract<CantonPrivySigningIntent, { kind: "transaction" }> {
  const party = entry.actAs[0];
  if (party === undefined) throw new Error(`${key(entry)}: no actAs`);
  return {
    kind: "transaction",
    partyId: party,
    commandId: "cmd-1",
    commands: entry.commands as [Cip103Command],
    disclosedContracts: entry.disclosedContracts,
    prepared: {
      expiresAt: "2026-11-20T12:05:00.000Z",
    } as Extract<CantonPrivySigningIntent, { kind: "transaction" }>["prepared"],
  };
}

function describe_(entry: TokenStandardFixture) {
  return describeCantonPrivySigningIntent(describedIntent(entry));
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The choice context and disclosed contracts of a fixture's canned registry answer: at its top level for a
 * choice-context endpoint, under `choiceContext` for a factory endpoint. Disclosed contracts lose `createdAt` and
 * `domainId`, which node-sdk strips before submitting. Null when there is no registry call or it answers with no
 * choice context.
 */
function registryChoiceContext(entry: TokenStandardFixture): {
  values: unknown;
  disclosedContracts: unknown[];
} | null {
  const answer = entry.registry?.answer;
  if (!isRecord(answer)) return null;
  const holder = isRecord(answer["choiceContext"])
    ? answer["choiceContext"]
    : answer;
  const data = holder["choiceContextData"];
  const disclosed = holder["disclosedContracts"];
  if (!isRecord(data) || !Array.isArray(disclosed)) return null;
  return {
    values: data["values"],
    disclosedContracts: disclosed.map((contract: unknown) => {
      if (!isRecord(contract)) return contract;
      const { createdAt: _createdAt, domainId: _domainId, ...rest } = contract;
      return rest;
    }),
  };
}

/**
 * What the reader reads, and the default policy allows acting as the fixture's party: CIP-56 V1 (Canton Coin's
 * transfer among them: Amulet's transfer factory is a CIP-56 V1 `TransferFactory`) and V2 transfers and transfer
 * instruction answers (owner decision D11), and node-sdk's 11.
 */
const DEFAULT_ALLOWS = Object.freeze([
  "da-wallet-sdk:v1.transfer",
  "da-wallet-sdk:v1.transfer.amulet",
  "da-wallet-sdk:v1.transfer-instruction.accept",
  "da-wallet-sdk:v1.transfer-instruction.reject",
  "da-wallet-sdk:v1.transfer-instruction.withdraw",
  "da-wallet-sdk:v2.transfer",
  "da-wallet-sdk:v2.transfer-instruction.accept",
  "da-wallet-sdk:v2.transfer-instruction.reject",
  "da-wallet-sdk:v2.transfer-instruction.withdraw",
  "node-sdk:transfer",
  "node-sdk:transfer-instruction.accept",
  "node-sdk:transfer-instruction.reject",
  "node-sdk:transfer-instruction.withdraw",
  "node-sdk:mint-offer.accept",
  "node-sdk:mint-offer.reject",
  "node-sdk:burn.request",
  "node-sdk:burn.cancel",
  "node-sdk:preapproval.create",
  "node-sdk:preapproval.remove",
  "node-sdk:lock.release",
]);

/** CIP-56 allocations: no default rule allows them; `allocationPack` (opt-in, owner decision D10) does. */
const ALLOCATION_PACK_ALLOWS = Object.freeze([
  "da-wallet-sdk:v1.allocation.allocate",
  "da-wallet-sdk:v1.allocation.execute",
  "da-wallet-sdk:v1.allocation.withdraw",
  "da-wallet-sdk:v2.allocation.allocate",
  "da-wallet-sdk:v2.allocation.withdraw",
]);

/** Choices with no frozen token action (allocation cancels, instruction withdrawals, allocation requests): refused. */
const NO_TOKEN_ACTION = Object.freeze([
  "da-wallet-sdk:v1.allocation.cancel",
  "da-wallet-sdk:v1.allocation-instruction.withdraw",
  "da-wallet-sdk:v1.allocation-request.reject",
  "da-wallet-sdk:v1.allocation-request.withdraw",
  "da-wallet-sdk:v2.allocation.cancel",
  "da-wallet-sdk:v2.allocation-request.accept",
  "da-wallet-sdk:v2.allocation-request.reject",
  "da-wallet-sdk:v2.allocation-request.withdraw",
]);

describe("generated token-standard fixtures", () => {
  it("name their sources at exact versions, with licenses, at one fake clock", () => {
    const headers = Object.fromEntries(
      Object.keys(TOKEN_STANDARD_FIXTURE_FILES).map((source) => [
        source,
        loadTokenStandardFixtureFile(source as TokenStandardFixtureSource)
          .header,
      ]),
    );
    expect(headers["da-wallet-sdk"]?.sources).toEqual([
      {
        package: "@canton-network/wallet-sdk",
        version: "1.7.0",
        license: "Apache-2.0",
      },
      {
        package: "@canton-network/core-token-standard-service",
        version: "2.4.0",
        license: "Apache-2.0",
      },
    ]);
    expect(headers["node-sdk"]?.sources).toEqual([
      {
        package: "@fairmint/canton-node-sdk",
        version: "0.0.301",
        license: "MIT",
      },
    ]);
    for (const header of Object.values(headers)) {
      expect(header?.clock).toBe("2026-11-20T12:00:00.000Z");
    }
  });

  it("are classified exactly once", () => {
    const classified = [
      ...DEFAULT_ALLOWS,
      ...ALLOCATION_PACK_ALLOWS,
      ...NO_TOKEN_ACTION,
    ];
    expect(new Set(classified).size).toBe(classified.length);
    expect([...classified].sort()).toEqual(FIXTURES.map(key).sort());
    expect(byKey.size).toBe(FIXTURES.length);
    for (const name of NO_TOKEN_ACTION) expect(fixture(name).action).toBe(null);
    for (const name of [...DEFAULT_ALLOWS, ...ALLOCATION_PACK_ALLOWS]) {
      expect([name, fixture(name).action]).not.toEqual([name, null]);
    }
  });

  it("use only the generator's fake parties, plain or URL-encoded", () => {
    // Every `hint::fingerprint` in the files, with registry paths' `%3A%3A` decoded, whatever its fingerprint.
    const text = JSON.stringify(FIXTURES).replace(/%3A/giu, ":");
    const parties = new Set(text.match(/[\w.-]+::\w*/gu) ?? []);
    const fake = (hint: string, digit: string) =>
      `${hint}::1220${digit.repeat(64)}`;
    expect([...parties].sort()).toEqual(
      [
        fake("registrar", "1"),
        fake("operator", "2"),
        fake("bob", "3"),
        fake("alice", "4"),
        fake("dso", "5"),
        fake("executor", "6"),
        fake("fixture-synchronizer", "7"),
      ].sort(),
    );
  });

  it("carry the registry's choice context and disclosed contracts as the command signs them", () => {
    for (const entry of FIXTURES) {
      const body = Object.values(onlyCommand(entry))[0];
      const choiceArgument = body?.["choiceArgument"];
      const extraArgs =
        typeof choiceArgument === "object" && choiceArgument !== null
          ? (choiceArgument as Record<string, unknown>)["extraArgs"]
          : undefined;
      const signed =
        typeof extraArgs === "object" && extraArgs !== null
          ? (
              (extraArgs as Record<string, unknown>)["context"] as
                Record<string, unknown> | undefined
            )?.["values"]
          : undefined;
      expect([key(entry), signed ?? null]).toEqual([
        key(entry),
        entry.choiceContext,
      ]);
      // Against the canned registry answer itself, not the generator's copy of it. With no registry call the builder
      // signs an empty context (DA) or none (node-sdk) and discloses nothing.
      const answer = registryChoiceContext(entry);
      if (entry.registry === null) {
        expect([key(entry), entry.choiceContext ?? {}]).toEqual([
          key(entry),
          {},
        ]);
      } else {
        expect([key(entry), entry.choiceContext]).toEqual([
          key(entry),
          answer?.values ?? null,
        ]);
      }
      expect([key(entry), entry.disclosedContracts]).toEqual([
        key(entry),
        answer?.disclosedContracts ?? [],
      ]);
    }
    // Only node-sdk's operator lookup answers with no choice context; every other registry call carries one.
    expect(
      FIXTURES.filter(
        (entry) =>
          entry.registry !== null && registryChoiceContext(entry) === null,
      ).map(key),
    ).toEqual(["node-sdk:preapproval.create"]);
  });

  it("cover node-sdk's 11 token-wallet actions: the default policy", () => {
    const nodeSdkActions = FIXTURES.filter(
      (entry) => entry.source === "node-sdk",
    ).map((entry) => entry.action);
    expect([...nodeSdkActions].sort()).toEqual(
      [...DEFAULT_TOKEN_ACTIONS].sort(),
    );
  });
});

describe("the token reader on the generated fixtures", () => {
  const now = () => Date.parse("2026-11-20T12:00:00.000Z");
  /** The default policy's rules: the three default packs, V1 and V2. */
  const allow = ruleCheck(
    [tokenStandardPack, cntnRegistryPack, amuletPack].flatMap(
      (pack) => pack.rules,
    ),
    { now },
  );
  const allowAllocations = ruleCheck(allocationPack.rules, { now });

  it.each(DEFAULT_ALLOWS)(
    "reads %s as its action, and the default command rules allow it",
    async (name) => {
      const entry = fixture(name);
      const command = onlyCommand(entry);
      expect(parseCantonTokenCommand(command)?.action).toBe(entry.action);
      const party = entry.actAs[0];
      if (party === undefined) throw new Error(`${name}: no actAs`);
      expect(
        await allow({
          command,
          account: { partyId: party, publicKeyDer: "unused-by-the-rules" },
          disclosedContracts: entry.disclosedContracts,
        }),
      ).toBe(true);
    },
  );

  describe("the whole default policy (command rules and the disclosed-contracts check)", () => {
    const NOW = Date.parse("2026-11-20T12:00:00.000Z");
    /** A ledger with no preapproval, for the preapproval coverage read. */
    const EMPTY_LEDGER: CantonLedgerReader = {
      read: async (input) =>
        input.resource === "/v2/state/ledger-end" ? { offset: 1 } : [],
    };
    const decide = (
      entry: TokenStandardFixture,
      disclosedContracts: TokenStandardFixture["disclosedContracts"],
    ) => {
      const party = entry.actAs[0];
      if (party === undefined) throw new Error(`${key(entry)}: no actAs`);
      return tokenStandardPolicy({ now: () => NOW }).check({
        operation: "prepare",
        caller: undefined,
        account: { partyId: party, publicKeyDer: "unused-by-the-rules" },
        commands: entry.commands,
        disclosedContracts,
        ledger: EMPTY_LEDGER,
      });
    };

    /**
     * The fixtures' registry answers are canned by the generator: most (V2 among them) disclose a placeholder registry
     * (`#fixture-registry:Fixture.Registry:*`), and node-sdk's transfer discloses
     * `Utility.Registry.App.V0.Service.TransferRule:TransferRule`, which no DevNet package defines (DA's transfer rule
     * is `#utility-registry-v0:Utility.Registry.V0.Rule.Transfer:TransferRule`). The default policy refuses those
     * disclosures, and only those: without them it allows the same commands. The Canton Coin transfer discloses
     * Scan's Amulet templates (`AMULET_REGISTRY_DISCLOSURES`), so the default policy allows it as built.
     */
    const REFUSED_FOR_DISCLOSURE = Object.freeze([
      "da-wallet-sdk:v1.transfer",
      "da-wallet-sdk:v1.transfer-instruction.accept",
      "da-wallet-sdk:v1.transfer-instruction.reject",
      "da-wallet-sdk:v1.transfer-instruction.withdraw",
      "da-wallet-sdk:v2.transfer",
      "da-wallet-sdk:v2.transfer-instruction.accept",
      "da-wallet-sdk:v2.transfer-instruction.reject",
      "da-wallet-sdk:v2.transfer-instruction.withdraw",
      "node-sdk:transfer",
      "node-sdk:transfer-instruction.accept",
      "node-sdk:transfer-instruction.reject",
      "node-sdk:transfer-instruction.withdraw",
      "node-sdk:mint-offer.accept",
    ]);

    it("classifies every fixture the current reader accepts", () => {
      const allowed = DEFAULT_ALLOWS.filter(
        (name) => !REFUSED_FOR_DISCLOSURE.includes(name),
      );
      expect(allowed).toEqual([
        "da-wallet-sdk:v1.transfer.amulet",
        "node-sdk:mint-offer.reject",
        "node-sdk:burn.request",
        "node-sdk:burn.cancel",
        "node-sdk:preapproval.create",
        "node-sdk:preapproval.remove",
        "node-sdk:lock.release",
      ]);
      for (const name of REFUSED_FOR_DISCLOSURE) {
        expect(DEFAULT_ALLOWS).toContain(name);
      }
    });

    it.each(
      DEFAULT_ALLOWS.filter((name) => !REFUSED_FOR_DISCLOSURE.includes(name)),
    )("allows %s with its disclosed contracts", async (name) => {
      await expect(
        decide(fixture(name), fixture(name).disclosedContracts),
      ).resolves.toEqual({
        allow: true,
      });
    });

    it.each(REFUSED_FOR_DISCLOSURE)(
      "refuses %s for its canned disclosures only (DISCLOSED_CONTRACT_REFUSED), and allows it without them",
      async (name) => {
        const entry = fixture(name);
        expect(entry.disclosedContracts.length).toBeGreaterThan(0);
        await expect(
          decide(entry, entry.disclosedContracts),
        ).resolves.toMatchObject({
          allow: false,
          code: "DISCLOSED_CONTRACT_REFUSED",
        });
        await expect(decide(entry, [])).resolves.toEqual({ allow: true });
      },
    );
  });

  describe("CIP-56 V2 and allocations: read with every argument bound", () => {
    const ALICE = "alice::1220" + "4".repeat(64);
    const BOB = "bob::1220" + "3".repeat(64);
    const REGISTRAR = "registrar::1220" + "1".repeat(64);
    const EXECUTOR = "executor::1220" + "6".repeat(64);
    const cid = (byte: string) => `00${byte.repeat(32)}`;
    const TOKEN = { admin: REGISTRAR, id: "TOKEN" };
    const account = (owner: string) => ({ owner, provider: null, id: "" });
    const REQUESTED_AT = "2026-11-20T11:59:00.000Z";

    /** Each fixture's read, field by field: every argument it signs, bound. */
    const READS: Readonly<
      Record<string, (entry: TokenStandardFixture) => unknown>
    > = {
      "da-wallet-sdk:v2.transfer": (entry) => ({
        action: "transfer",
        standard: "v2",
        factoryId: cid("fa"),
        actors: [ALICE],
        sender: ALICE,
        receiver: BOB,
        senderAccount: account(ALICE),
        receiverAccount: account(BOB),
        amount: "12.5",
        instrumentId: TOKEN,
        requestedAt: REQUESTED_AT,
        executeBefore: "2026-11-21T12:00:00.000Z",
        inputHoldingCids: [cid("c1"), cid("c2")],
        choiceContext: entry.choiceContext,
        memo: "rent",
        meta: { "splice.lfdecentralizedtrust.org/reason": "rent" },
      }),
      "da-wallet-sdk:v2.transfer-instruction.accept": (entry) => ({
        action: "transfer.accept",
        standard: "v2",
        contractId: cid("f1"),
        actors: [BOB],
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v2.transfer-instruction.reject": (entry) => ({
        action: "transfer.reject",
        standard: "v2",
        contractId: cid("f1"),
        actors: [BOB],
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v2.transfer-instruction.withdraw": (entry) => ({
        action: "transfer.withdraw",
        standard: "v2",
        contractId: cid("f1"),
        actors: [ALICE],
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v1.allocation.allocate": (entry) => ({
        action: "allocation.allocate",
        standard: "v1",
        factoryId: cid("a1"),
        expectedAdmin: REGISTRAR,
        settlement: {
          executor: EXECUTOR,
          settlementRef: { id: "fixture-settlement-1", cid: null },
          requestedAt: REQUESTED_AT,
          allocateBefore: "2026-11-21T12:00:00.000Z",
          settleBefore: "2026-11-22T12:00:00.000Z",
          meta: {},
        },
        transferLegId: "leg-0",
        transferLeg: {
          sender: ALICE,
          receiver: BOB,
          amount: "12.5",
          instrumentId: TOKEN,
          meta: {},
        },
        requestedAt: REQUESTED_AT,
        inputHoldingCids: [cid("c1")],
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v1.allocation.execute": (entry) => ({
        action: "allocation.execute",
        standard: "v1",
        contractId: cid("a2"),
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v1.allocation.withdraw": (entry) => ({
        action: "allocation.withdraw",
        standard: "v1",
        contractId: cid("a2"),
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v2.allocation.allocate": (entry) => ({
        action: "allocation.allocate",
        standard: "v2",
        factoryId: cid("a1"),
        actors: [ALICE],
        settlement: {
          executors: [EXECUTOR],
          id: "fixture-settlement-2",
          cid: null,
          meta: {},
        },
        allocation: {
          admin: REGISTRAR,
          authorizer: account(ALICE),
          transferLegSides: [
            {
              transferLegId: "leg-0",
              side: "SenderSide",
              otherside: account(BOB),
              amount: "12.5",
              instrumentId: "TOKEN",
              meta: {},
            },
          ],
          settlementDeadline: "2026-11-22T12:00:00.000Z",
          nextIterationFunding: null,
          committed: false,
          meta: {},
        },
        requestedAt: REQUESTED_AT,
        inputHoldingCids: [cid("c1")],
        choiceContext: entry.choiceContext,
      }),
      "da-wallet-sdk:v2.allocation.withdraw": (entry) => ({
        action: "allocation.withdraw",
        standard: "v2",
        contractId: cid("a2"),
        actors: [ALICE],
        choiceContext: entry.choiceContext,
      }),
    };

    /** The CIP-56 V2 fixtures and the allocations: every one has a field-by-field read. */
    const V2_AND_ALLOCATIONS = Object.freeze([
      ...DEFAULT_ALLOWS.filter((name) => name.startsWith("da-wallet-sdk:v2.")),
      ...ALLOCATION_PACK_ALLOWS,
    ]);

    it("has a read for every such fixture", () => {
      expect(Object.keys(READS).sort()).toEqual([...V2_AND_ALLOCATIONS].sort());
    });

    it.each(V2_AND_ALLOCATIONS)(
      "reads %s as its action with every argument bound, and describes it",
      (name) => {
        const entry = fixture(name);
        const command = onlyCommand(entry);
        const read = parseCantonTokenCommand(command);
        expect(read).toEqual(READS[name]?.(entry));
        expect(read?.action).toBe(entry.action);
        expect(read && "standard" in read ? read.standard : undefined).toBe(
          entry.standard === "cip56-v2" ? "v2" : "v1",
        );
        const described = describe_(entry);
        expect(described.title).not.toBe("Approve Canton transaction");
        expect(described.description).not.toMatch(
          /cannot describe this command/u,
        );
      },
    );
  });

  describe("the V2 and allocation rules on the generated fixtures", () => {
    const NOW = Date.parse("2026-11-20T12:00:00.000Z");
    const ALICE = "alice::1220" + "4".repeat(64);
    const BOB = "bob::1220" + "3".repeat(64);
    const EXECUTOR = "executor::1220" + "6".repeat(64);
    const DAY = 24 * 60 * 60_000;
    const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
    const NO_LEDGER: CantonLedgerReader = {
      read: async () => {
        throw new Error("not read");
      },
    };
    /** A contract of Canton Coin's registry (`AMULET_REGISTRY_DISCLOSURES`): what every V2 and allocation rule expects. */
    const AMULET_RULES_DISCLOSURE = {
      templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
      contractId: `00${"ae".repeat(32)}`,
      createdEventBlob: "ZmFrZQ==",
    };

    const changed = withArgument;

    async function decide(
      options: TokenStandardPolicyOptions,
      partyId: string,
      command: Cip103Command,
      disclosedContracts: TokenStandardFixture["disclosedContracts"] = [],
    ) {
      return tokenStandardPolicy({ ...options, now: () => NOW }).check({
        operation: "prepare",
        caller: undefined,
        account: { partyId, publicKeyDer: "unused-by-the-rules" },
        commands: [command],
        disclosedContracts,
        ledger: NO_LEDGER,
      });
    }
    /** The default policy, and the default packs plus allocationPack. */
    const byDefault: TokenStandardPolicyOptions = {};
    const withAllocations: TokenStandardPolicyOptions = {
      packs: [tokenStandardPack, cntnRegistryPack, amuletPack, allocationPack],
    };
    const allocationsOnly: TokenStandardPolicyOptions = {
      packs: [allocationPack],
    };

    /** Each V2 and allocation fixture: the policy that allows it, and how to break each check its rule makes. */
    const CASES: Readonly<
      Record<
        string,
        {
          readonly policy: TokenStandardPolicyOptions;
          /** Another party the command does not act for; none where the ledger alone checks the controller. */
          readonly stranger?: string;
          /** The command with an extra actor; none for a V1 command, which names no actors. */
          readonly extraActor?: (argument: Record<string, any>) => void;
          /** The command with a deadline the rule refuses; none for a choice with no deadline. */
          readonly badDeadlines?: readonly ((
            argument: Record<string, any>,
          ) => void)[];
        }
      >
    > = {
      "da-wallet-sdk:v2.transfer": {
        policy: byDefault,
        stranger: BOB,
        extraActor: (argument) => {
          argument["actors"] = [ALICE, BOB];
        },
        badDeadlines: [
          (argument) => {
            argument["transfer"]["executeBefore"] = iso(-60_000);
          },
          (argument) => {
            argument["transfer"]["executeBefore"] = iso(400 * DAY);
          },
          (argument) => {
            // Over 24 hours old: Splice refuses it, so it is refused before anyone approves it.
            argument["transfer"]["requestedAt"] = iso(-DAY);
          },
          (argument) => {
            argument["transfer"]["requestedAt"] = iso(10 * 60_000);
          },
        ],
      },
      "da-wallet-sdk:v2.transfer-instruction.accept": {
        policy: byDefault,
        stranger: ALICE,
        extraActor: (argument) => {
          argument["actors"] = [BOB, ALICE];
        },
      },
      "da-wallet-sdk:v2.transfer-instruction.reject": {
        policy: byDefault,
        stranger: ALICE,
        extraActor: (argument) => {
          argument["actors"] = [BOB, ALICE];
        },
      },
      "da-wallet-sdk:v2.transfer-instruction.withdraw": {
        policy: byDefault,
        stranger: BOB,
        extraActor: (argument) => {
          argument["actors"] = [ALICE, BOB];
        },
      },
      "da-wallet-sdk:v1.allocation.allocate": {
        policy: withAllocations,
        stranger: BOB,
        badDeadlines: [
          (argument) => {
            argument["allocation"]["settlement"]["allocateBefore"] =
              iso(-60_000);
          },
          (argument) => {
            argument["allocation"]["settlement"]["settleBefore"] = iso(
              400 * DAY,
            );
          },
          (argument) => {
            argument["allocation"]["settlement"]["settleBefore"] = iso(-60_000);
          },
          (argument) => {
            argument["requestedAt"] = iso(-DAY);
          },
          (argument) => {
            argument["requestedAt"] = iso(10 * 60_000);
          },
        ],
      },
      "da-wallet-sdk:v1.allocation.execute": { policy: withAllocations },
      "da-wallet-sdk:v1.allocation.withdraw": { policy: withAllocations },
      "da-wallet-sdk:v2.allocation.allocate": {
        policy: withAllocations,
        stranger: BOB,
        extraActor: (argument) => {
          argument["actors"] = [ALICE, EXECUTOR];
        },
        badDeadlines: [
          (argument) => {
            argument["allocation"]["settlementDeadline"] = iso(-60_000);
          },
          (argument) => {
            argument["allocation"]["settlementDeadline"] = iso(400 * DAY);
          },
          (argument) => {
            argument["requestedAt"] = iso(-DAY);
          },
          (argument) => {
            // No deadline, but a stale requestedAt: still refused.
            argument["allocation"]["settlementDeadline"] = null;
            argument["requestedAt"] = iso(-DAY);
          },
          (argument) => {
            argument["requestedAt"] = iso(10 * 60_000);
          },
        ],
      },
      "da-wallet-sdk:v2.allocation.withdraw": {
        policy: withAllocations,
        stranger: BOB,
        extraActor: (argument) => {
          argument["actors"] = [ALICE, BOB];
        },
      },
    };
    const NAMES = Object.keys(CASES);
    const party = (entry: TokenStandardFixture) => {
      const first = entry.actAs[0];
      if (first === undefined) throw new Error(`${key(entry)}: no actAs`);
      return first;
    };

    it("covers every V2 and allocation fixture", () => {
      expect([...NAMES].sort()).toEqual(
        [
          ...DEFAULT_ALLOWS.filter((name) =>
            name.startsWith("da-wallet-sdk:v2."),
          ),
          ...ALLOCATION_PACK_ALLOWS,
        ].sort(),
      );
    });

    it.each(NAMES)(
      "allows %s as built (V2 by default, allocations with allocationPack only), with a registry's disclosure",
      async (name) => {
        const entry = fixture(name);
        const { policy } = CASES[name] ?? { policy: byDefault };
        const command = onlyCommand(entry);
        for (const disclosed of [[], [AMULET_RULES_DISCLOSURE]]) {
          await expect(
            decide(policy, party(entry), command, disclosed),
          ).resolves.toEqual({ allow: true });
        }
        if (policy === withAllocations) {
          await expect(
            decide(byDefault, party(entry), command),
          ).resolves.toEqual({ allow: false });
          await expect(
            decide(allocationsOnly, party(entry), command),
          ).resolves.toEqual({ allow: true });
        }
      },
    );

    it.each(NAMES)(
      "refuses %s with its canned, unexpected disclosure (DISCLOSED_CONTRACT_REFUSED)",
      async (name) => {
        const entry = fixture(name);
        expect(entry.disclosedContracts.length).toBeGreaterThan(0);
        await expect(
          decide(
            CASES[name]?.policy ?? byDefault,
            party(entry),
            onlyCommand(entry),
            entry.disclosedContracts,
          ),
        ).resolves.toMatchObject({
          allow: false,
          code: "DISCLOSED_CONTRACT_REFUSED",
        });
      },
    );

    it.each(NAMES.filter((name) => CASES[name]?.stranger !== undefined))(
      "refuses %s for a caller who is not its sender, authorizer or actor",
      async (name) => {
        const entry = fixture(name);
        const { policy, stranger } = CASES[name] ?? { policy: byDefault };
        if (stranger === undefined) throw new Error("no stranger");
        await expect(
          decide(policy, stranger, onlyCommand(entry)),
        ).resolves.toEqual({ allow: false });
      },
    );

    it.each(NAMES.filter((name) => CASES[name]?.extraActor !== undefined))(
      "refuses %s when another party acts with the caller",
      async (name) => {
        const entry = fixture(name);
        const { policy, extraActor } = CASES[name] ?? { policy: byDefault };
        if (extraActor === undefined) throw new Error("no extra actor");
        await expect(
          decide(policy, party(entry), changed(entry, extraActor)),
        ).resolves.toEqual({ allow: false });
      },
    );

    it.each(NAMES.filter((name) => CASES[name]?.badDeadlines !== undefined))(
      "refuses %s with a bad deadline or requestedAt",
      async (name) => {
        const entry = fixture(name);
        const { policy, badDeadlines = [] } = CASES[name] ?? {
          policy: byDefault,
        };
        expect(badDeadlines.length).toBeGreaterThan(0);
        for (const bad of badDeadlines) {
          const command = changed(entry, bad);
          // Still a command the reader reads: the rule, not the reader, refuses it.
          expect(parseCantonTokenCommand(command)?.action).toBe(entry.action);
          await expect(decide(policy, party(entry), command)).resolves.toEqual({
            allow: false,
          });
        }
      },
    );

    it("is no stricter than the standard: a V2 allocation with no deadline, a V1 settleBefore not after allocateBefore", async () => {
      // The standard allows a V2 allocation with no settlement deadline (DA's own have none): the holdings stay
      // allocated until the allocation is withdrawn or settled, and the prompt says so.
      const v2 = fixture("da-wallet-sdk:v2.allocation.allocate");
      await expect(
        decide(
          withAllocations,
          ALICE,
          changed(v2, (argument) => {
            argument["allocation"]["settlementDeadline"] = null;
          }),
        ),
      ).resolves.toEqual({ allow: true });
      // settleBefore after allocateBefore is only a SHOULD; the settlement's requestedAt is for display.
      const v1 = fixture("da-wallet-sdk:v1.allocation.allocate");
      for (const relax of [
        (argument: Record<string, any>) => {
          argument["allocation"]["settlement"]["settleBefore"] =
            argument["allocation"]["settlement"]["allocateBefore"];
        },
        (argument: Record<string, any>) => {
          argument["allocation"]["settlement"]["requestedAt"] = iso(DAY);
        },
      ]) {
        await expect(
          decide(withAllocations, ALICE, changed(v1, relax)),
        ).resolves.toEqual({ allow: true });
      }
    });

    it("refuses a V1 allocation whose factory expects another admin, and a V2 one over the reader's leg bound", async () => {
      const v1 = fixture("da-wallet-sdk:v1.allocation.allocate");
      await expect(
        decide(
          withAllocations,
          ALICE,
          changed(v1, (argument) => {
            argument["expectedAdmin"] = BOB;
          }),
        ),
      ).resolves.toEqual({ allow: false });
      const v2 = fixture("da-wallet-sdk:v2.allocation.allocate");
      const sides = (count: number) =>
        changed(v2, (argument) => {
          const [side] = argument["allocation"]["transferLegSides"];
          argument["allocation"]["transferLegSides"] = Array.from(
            { length: count },
            (_, index) => ({ ...side, transferLegId: `leg-${String(index)}` }),
          );
        });
      // The reader's own bound (MAX_TOKEN_LIST_LENGTH): every leg side up to it is allowed and shown.
      await expect(
        decide(withAllocations, ALICE, sides(MAX_TOKEN_LIST_LENGTH)),
      ).resolves.toEqual({ allow: true });
      const described = describeCantonPrivySigningIntent({
        ...describedIntent(v2),
        commands: [sides(MAX_TOKEN_LIST_LENGTH)],
      });
      expect(described.description).toContain(
        `${String(MAX_TOKEN_LIST_LENGTH)} transfer legs (listed below)`,
      );
      expect(described.description).toContain(
        `Leg ${String(MAX_TOKEN_LIST_LENGTH)} ID: leg-${String(MAX_TOKEN_LIST_LENGTH - 1)}\n`,
      );
      const over = sides(MAX_TOKEN_LIST_LENGTH + 1);
      expect(parseCantonTokenCommand(over)).toBeNull();
      await expect(decide(withAllocations, ALICE, over)).resolves.toEqual({
        allow: false,
      });
    });

    it("keeps allocations out of the actions list: only allocationPack opts in", () => {
      expect(() =>
        tokenStandardPolicy({ actions: ["allocation.allocate"] }),
      ).toThrow(/allocationPack/u);
    });
  });

  describe("the approval prompts of V2 transfers and allocations", () => {
    const ALICE = "alice::1220" + "4".repeat(64);
    const BOB = "bob::1220" + "3".repeat(64);
    const REGISTRAR = "registrar::1220" + "1".repeat(64);
    const EXECUTOR = "executor::1220" + "6".repeat(64);
    const cid = (byte: string) => `00${byte.repeat(32)}`;
    const context = (name: string) =>
      `Choice context: {"fixture/${name}":{"tag":"AV_ContractId","value":"${cid("0c")}"}}`;
    /** The prompt's description without its `Disclosed contract` lines (the fixtures' canned registry). */
    const text = (name: string) => {
      const described = describe_(fixture(name));
      return {
        title: described.title,
        buttonText: described.buttonText,
        description: described.description
          .split("\n")
          .filter((line) => !line.startsWith("Disclosed contract "))
          .join("\n"),
      };
    };

    it("describes a V2 transfer with both accounts and its actors", () => {
      expect(text("da-wallet-sdk:v2.transfer")).toEqual({
        title: "Send tokens",
        buttonText: "Send",
        description: [
          `Send 12.5 of instrument "TOKEN" to ${BOB}.`,
          "",
          "Action: Send tokens",
          "Amount: 12.5",
          "Instrument: TOKEN",
          `Instrument admin: ${REGISTRAR}`,
          "From: you",
          "From provider: None",
          "From account: Default account",
          `To: ${BOB}`,
          "To provider: None",
          "To account: Default account",
          "Actors: you",
          "Memo: rent",
          "Requested at: 2026-11-20T11:59:00.000Z",
          "Offer expires: 2026-11-21T12:00:00.000Z",
          `Factory: ${cid("fa")}`,
          `Input holdings: ${cid("c1")}, ${cid("c2")}`,
          context("transfer-factory-v2"),
          `Party: ${ALICE}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      });
    });

    it("describes a V2 transfer instruction's answer with its actors", () => {
      expect(text("da-wallet-sdk:v2.transfer-instruction.accept")).toEqual({
        title: "Accept transfer offer",
        buttonText: "Accept",
        description: [
          "Accept a transfer offer.",
          "",
          "Action: Accept transfer offer",
          `Offer: ${cid("f1")}`,
          "Actors: you",
          context("transfer-instruction-v2-accept"),
          `Party: ${BOB}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      });
    });

    it("describes a V1 allocation: its leg, settlement and deadlines", () => {
      expect(text("da-wallet-sdk:v1.allocation.allocate")).toEqual({
        title: "Allocate tokens",
        buttonText: "Allocate",
        description: [
          `Lock 12.5 of instrument "TOKEN" for a settlement: its executor ${EXECUTOR} can send it to ${BOB} until 2026-11-22T12:00:00.000Z.`,
          "",
          "Action: Allocate tokens",
          "Amount: 12.5",
          "Instrument: TOKEN",
          `Instrument admin: ${REGISTRAR}`,
          "From: you",
          `To: ${BOB}`,
          `Executor: ${EXECUTOR}`,
          'Settlement: "fixture-settlement-1"',
          "Transfer leg: leg-0",
          "Settlement requested at: 2026-11-20T11:59:00.000Z",
          "Allocate before: 2026-11-21T12:00:00.000Z",
          "Settle before: 2026-11-22T12:00:00.000Z",
          "Requested at: 2026-11-20T11:59:00.000Z",
          `Factory: ${cid("a1")}`,
          `Input holdings: ${cid("c1")}`,
          context("allocation-factory-v1"),
          `Party: ${ALICE}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      });
    });

    it("describes a V2 allocation: the authorizer's account, each leg side, the settlement", () => {
      expect(text("da-wallet-sdk:v2.allocation.allocate")).toEqual({
        title: "Allocate tokens",
        buttonText: "Allocate",
        description: [
          `Allocate your tokens to a settlement: 1 transfer leg (listed below), settled by ${EXECUTOR} before 2026-11-22T12:00:00.000Z.`,
          "",
          "Action: Allocate tokens",
          "Authorizer: you",
          "Authorizer provider: None",
          "Authorizer account: Default account",
          "Actors: you",
          `Instrument admin: ${REGISTRAR}`,
          "Leg 1: The authorizer sends to the counterparty",
          "Leg 1 amount: 12.5",
          "Leg 1 instrument: TOKEN",
          `Leg 1 counterparty: ${BOB}`,
          "Leg 1 counterparty provider: None",
          "Leg 1 counterparty account: Default account",
          "Leg 1 ID: leg-0",
          `Executors: ${EXECUTOR}`,
          'Settlement: "fixture-settlement-2"',
          "Settlement deadline: 2026-11-22T12:00:00.000Z",
          "Iterated settlement: Disabled: settled once, with exactly these legs",
          "Committed: No",
          "Requested at: 2026-11-20T11:59:00.000Z",
          `Factory: ${cid("a1")}`,
          `Input holdings: ${cid("c1")}`,
          context("allocation-factory-v2"),
          `Party: ${ALICE}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      });
    });

    /** The prompt of DA's V2 allocation with its choice argument changed by `change`. */
    const allocationPrompt = (
      change: (argument: Record<string, any>) => void,
    ) =>
      describeCantonPrivySigningIntent({
        ...describedIntent(fixture("da-wallet-sdk:v2.allocation.allocate")),
        commands: [
          withArgument(fixture("da-wallet-sdk:v2.allocation.allocate"), change),
        ],
      }).description;
    const SETTLED = `Allocate your tokens to a settlement: 1 transfer leg (listed below), settled by ${EXECUTOR}`;

    it("says plainly when a V2 allocation has no settlement deadline, and when it is committed", () => {
      const open = allocationPrompt((argument) => {
        argument["allocation"]["settlementDeadline"] = null;
      });
      expect(open).toContain(
        `${SETTLED}. There is no settlement deadline: the tokens stay allocated until the allocation is withdrawn or settled.\n`,
      );
      expect(open).toContain("\nSettlement deadline: None\n");
      // Committed with no deadline: the standard lets it never be withdrawn, and the lines say so too.
      const locked = allocationPrompt((argument) => {
        argument["allocation"]["settlementDeadline"] = null;
        argument["allocation"]["committed"] = true;
      });
      expect(locked).toContain(
        `${SETTLED}. There is no settlement deadline and the allocation is committed: it cannot be withdrawn, and the tokens stay allocated until it is settled or cancelled.\n`,
      );
      expect(locked).toContain(
        "\nCommitted: Yes: with no settlement deadline, it cannot be withdrawn at all\n",
      );
      const committed = allocationPrompt((argument) => {
        argument["allocation"]["committed"] = true;
      });
      expect(committed).toContain(
        `${SETTLED} before 2026-11-22T12:00:00.000Z. It is committed: it cannot be withdrawn before then.\n`,
      );
      expect(committed).toContain(
        "\nCommitted: Yes: it cannot be withdrawn before the settlement deadline\n",
      );
    });

    it("shows whether iterated settlement is enabled: null disables it, any map (an empty one too) enables it", () => {
      const ITERATED =
        " Iterated settlement is enabled: it can be settled in further iterations, not only once with exactly these legs.";
      const empty = allocationPrompt((argument) => {
        argument["allocation"]["nextIterationFunding"] = {};
      });
      expect(empty).toContain(
        `${SETTLED} before 2026-11-22T12:00:00.000Z.${ITERATED}\n`,
      );
      expect(empty).toContain(
        "\nIterated settlement: Enabled\nNext iteration funding: None reserved\n",
      );
      const funded = allocationPrompt((argument) => {
        argument["allocation"]["nextIterationFunding"] = {
          TOKEN: "5.0",
          OTHER: "2.5",
        };
      });
      expect(funded).toContain(ITERATED);
      expect(funded).toContain(
        '\nIterated settlement: Enabled\nNext iteration funding 1: 5.0 of instrument "TOKEN"\nNext iteration funding 2: 2.5 of instrument "OTHER"\n',
      );
      const single = allocationPrompt(() => {});
      expect(single).not.toContain("Iterated settlement is enabled");
      expect(single).not.toContain("Next iteration funding");
    });

    it("describes an allocation's withdrawal and execution", () => {
      expect(text("da-wallet-sdk:v2.allocation.withdraw").description).toBe(
        [
          "Withdraw your allocation from its settlement; the locked tokens come back to you.",
          "",
          "Action: Withdraw allocation",
          `Allocation: ${cid("a2")}`,
          "Actors: you",
          context("allocation-v2-withdraw"),
          `Party: ${ALICE}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      );
      expect(text("da-wallet-sdk:v1.allocation.execute")).toEqual({
        title: "Execute allocation",
        buttonText: "Execute",
        description: [
          "Settle this allocation as its executor: its tokens move from the sender to the receiver.",
          "",
          "Action: Execute allocation",
          `Allocation: ${cid("a2")}`,
          context("allocation-v1-execute-transfer"),
          `Party: ${EXECUTOR}`,
          "Expires: 2026-11-20T12:05:00.000Z",
        ].join("\n"),
      });
    });

    it("shows a V2 account's provider and a non-default account ID, quoted", () => {
      const entry = fixture("da-wallet-sdk:v2.transfer");
      const command = structuredClone(onlyCommand(entry)) as {
        ExerciseCommand: {
          choiceArgument: { transfer: { receiver: Record<string, unknown> } };
        };
      };
      command.ExerciseCommand.choiceArgument.transfer.receiver = {
        owner: BOB,
        provider: REGISTRAR,
        id: "savings",
      };
      const described = describeCantonPrivySigningIntent({
        ...describedIntent(entry),
        commands: [command as unknown as Cip103Command],
      });
      expect(described.description).toContain(
        `To: ${BOB}\nTo provider: ${REGISTRAR}\nTo account: "savings"\n`,
      );
    });
  });

  it.each(NO_TOKEN_ACTION)(
    "refuses %s: no frozen token action names it, not even allocationPack's",
    async (name) => {
      const entry = fixture(name);
      const command = onlyCommand(entry);
      expect(parseCantonTokenCommand(command)).toBeNull();
      const party = entry.actAs[0];
      if (party === undefined) throw new Error(`${name}: no actAs`);
      const input = {
        command,
        account: { partyId: party, publicKeyDer: "unused-by-the-rules" },
        disclosedContracts: entry.disclosedContracts,
      };
      expect(await allow(input)).toBe(false);
      expect(await allowAllocations(input)).toBe(false);
    },
  );
});
