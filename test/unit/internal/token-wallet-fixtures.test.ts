/**
 * The generated token-standard fixtures (`test/fixtures/token-standard`, `npm run fixtures:token-standard`) against the
 * token reader (`@fairmint/canton-protocol/token-standard`'s `parseCantonTokenCommand`) and the default command policy.
 *
 * Every fixture is classified once: the default policy allows it (V1, node-sdk's 11), the reader reads it but no
 * default rule allows it (CIP-56 V2 and allocations: an app opts in, never a default), or no token action names it. A
 * new fixture fails the suite until it is classified.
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
  TOKEN_WALLET_ACTIONS,
  tokenStandardPolicy,
  type CantonLedgerReader,
} from "../../../src/server.js";
import { ruleCheck } from "../../../src/internal/rules.js";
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
 * What the current reader reads, and the default policy allows acting as the fixture's party: V1 (Canton Coin's
 * transfer among them: Amulet's transfer factory is a CIP-56 V1 `TransferFactory`) and node-sdk's 11.
 */
const CURRENT_READER_ACCEPTS = Object.freeze([
  "da-wallet-sdk:v1.transfer",
  "da-wallet-sdk:v1.transfer.amulet",
  "da-wallet-sdk:v1.transfer-instruction.accept",
  "da-wallet-sdk:v1.transfer-instruction.reject",
  "da-wallet-sdk:v1.transfer-instruction.withdraw",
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

/**
 * Commands of a frozen token action the reader reads (D8) but no default rule allows: CIP-56 V2, and allocations. The
 * default policy and the describers stay V1; a later rule pack opts in.
 */
const READ_NOT_DEFAULT = Object.freeze([
  "da-wallet-sdk:v2.transfer",
  "da-wallet-sdk:v2.transfer-instruction.accept",
  "da-wallet-sdk:v2.transfer-instruction.reject",
  "da-wallet-sdk:v2.transfer-instruction.withdraw",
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
      ...CURRENT_READER_ACCEPTS,
      ...READ_NOT_DEFAULT,
      ...NO_TOKEN_ACTION,
    ];
    expect(new Set(classified).size).toBe(classified.length);
    expect([...classified].sort()).toEqual(FIXTURES.map(key).sort());
    expect(byKey.size).toBe(FIXTURES.length);
    for (const name of NO_TOKEN_ACTION) expect(fixture(name).action).toBe(null);
    for (const name of [...CURRENT_READER_ACCEPTS, ...READ_NOT_DEFAULT]) {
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
  const allow = ruleCheck(Object.values(TOKEN_WALLET_ACTIONS), {
    now: () => Date.parse("2026-11-20T12:00:00.000Z"),
  });

  it.each(CURRENT_READER_ACCEPTS)(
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
     * The fixtures' registry answers are canned by the generator: most disclose a placeholder registry
     * (`#fixture-registry:Fixture.Registry:*`), and node-sdk's transfer discloses
     * `Utility.Registry.App.V0.Service.TransferRule:TransferRule`, which no DevNet package defines (DA's transfer rule
     * is `utility-registry-v0:Utility.Registry.V0.Rule.Transfer:TransferRule`). The default policy refuses those
     * disclosures, and only those: without them it allows the same commands. The Canton Coin transfer discloses
     * Scan's Amulet templates (`AMULET_REGISTRY_DISCLOSURES`), so the default policy allows it as built.
     */
    const REFUSED_FOR_DISCLOSURE = Object.freeze([
      "da-wallet-sdk:v1.transfer",
      "da-wallet-sdk:v1.transfer-instruction.accept",
      "da-wallet-sdk:v1.transfer-instruction.reject",
      "da-wallet-sdk:v1.transfer-instruction.withdraw",
      "node-sdk:transfer",
      "node-sdk:transfer-instruction.accept",
      "node-sdk:transfer-instruction.reject",
      "node-sdk:transfer-instruction.withdraw",
      "node-sdk:mint-offer.accept",
    ]);

    it("classifies every fixture the current reader accepts", () => {
      const allowed = CURRENT_READER_ACCEPTS.filter(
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
        expect(CURRENT_READER_ACCEPTS).toContain(name);
      }
    });

    it.each(
      CURRENT_READER_ACCEPTS.filter(
        (name) => !REFUSED_FOR_DISCLOSURE.includes(name),
      ),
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

  describe("CIP-56 V2 and allocations: read, never allowed by default", () => {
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
        },
        transferLegId: "leg-0",
        transferLeg: {
          sender: ALICE,
          receiver: BOB,
          amount: "12.5",
          instrumentId: TOKEN,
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
            },
          ],
          settlementDeadline: "2026-11-22T12:00:00.000Z",
          nextIterationFunding: null,
          committed: false,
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

    it("has a read for every such fixture", () => {
      expect(Object.keys(READS).sort()).toEqual([...READ_NOT_DEFAULT].sort());
    });

    it.each(READ_NOT_DEFAULT)(
      "reads %s as its action with every argument bound; the default command rules refuse it",
      async (name) => {
        const entry = fixture(name);
        const command = onlyCommand(entry);
        const read = parseCantonTokenCommand(command);
        expect(read).toEqual(READS[name]?.(entry));
        expect(read?.action).toBe(entry.action);
        expect(read && "standard" in read ? read.standard : undefined).toBe(
          entry.standard === "cip56-v2" ? "v2" : "v1",
        );
        const party = entry.actAs[0];
        if (party === undefined) throw new Error(`${name}: no actAs`);
        expect(
          await allow({
            command,
            account: { partyId: party, publicKeyDer: "unused-by-the-rules" },
            disclosedContracts: entry.disclosedContracts,
          }),
        ).toBe(false);
      },
    );

    it.each(READ_NOT_DEFAULT)(
      "shows %s raw: no built-in describer reads V2 or allocations yet",
      (name) => {
        const entry = fixture(name);
        const party = entry.actAs[0];
        if (party === undefined) throw new Error(`${name}: no actAs`);
        const described = describeCantonPrivySigningIntent({
          kind: "transaction",
          partyId: party,
          commandId: "cmd-1",
          commands: entry.commands as [Cip103Command],
          disclosedContracts: entry.disclosedContracts,
          prepared: {
            expiresAt: "2026-11-20T12:05:00.000Z",
          } as Extract<
            CantonPrivySigningIntent,
            { kind: "transaction" }
          >["prepared"],
        });
        expect(described.title).toBe("Approve Canton transaction");
        expect(described.description).toMatch(/cannot describe this command/u);
      },
    );
  });

  it.each(NO_TOKEN_ACTION)(
    "refuses %s: no frozen token action names it",
    async (name) => {
      const entry = fixture(name);
      const command = onlyCommand(entry);
      expect(parseCantonTokenCommand(command)).toBeNull();
      const party = entry.actAs[0];
      if (party === undefined) throw new Error(`${name}: no actAs`);
      expect(
        await allow({
          command,
          account: { partyId: party, publicKeyDer: "unused-by-the-rules" },
          disclosedContracts: entry.disclosedContracts,
        }),
      ).toBe(false);
    },
  );
});
