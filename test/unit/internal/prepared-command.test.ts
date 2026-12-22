/**
 * The prepared-transaction reader (`readPreparedCommands`) over multi-root transactions: one command per root node, in
 * order, 1 to 32 roots; a fetch or rollback root, no root or more than 32 is refused (null; the only caller today, the
 * organization ticket check, refuses it as `INVALID_SIGNING_REQUEST`). Most transactions are built with
 * `@canton-network/core-ledger-proto`'s encoders; the tests that read an accepted transaction also hash it with
 * `core-tx-hashing`, to show it is one the hash check accepts. One is a real participant's: DA's tx-hashing vector
 * `v2/v2-create-and-exercise.json` (canton-network/wallet `core/tx-hashing/vectors`, which ship in no npm package),
 * checked in at `test/vectors/prepared-transactions.ts`; the single-root ones there are read in the organization ticket
 * tests.
 */
import {
  PreparedTransaction,
  type DamlTransaction_Node,
  type Value,
} from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { describe, expect, it } from "vitest";

import { base64ToBytes, bytesToBase64 } from "../../../src/core/encoding.js";
import {
  MAX_PREPARED_ROOTS,
  readPreparedCommands,
} from "../../../src/internal/prepared-command.js";
import {
  TRANSFER_INSTRUCTION_INTERFACE,
  parseCantonTokenCommand,
} from "@fairmint/canton-protocol/token-standard";
import { tokenStandardFixture } from "../../fixtures/token-standard/index.js";
import {
  CAPTURED_MULTI_ROOT_PREPARED_TRANSACTION,
  CAPTURED_V4_PREPARED_TRANSACTIONS,
} from "../../vectors/prepared-transactions.js";

const PARTY = `alice::1220${"11".repeat(32)}`;
const SYNCHRONIZER = `global-domain::1220${"22".repeat(32)}::35-0`;
const PREPARATION_MICROS = 1_764_547_200_000_000n;
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

const text = (value: string): Value => ({
  sum: { oneofKind: "text", text: value },
});
const party = (value: string): Value => ({
  sum: { oneofKind: "party", party: value },
});
const numeric = (value: string): Value => ({
  sum: { oneofKind: "numeric", numeric: value },
});
const record = (fields: Record<string, Value>): Value => ({
  sum: {
    oneofKind: "record",
    record: {
      fields: Object.entries(fields).map(([label, value]) => ({
        label,
        value,
      })),
    },
  },
});
const unit = (): Value => ({ sum: { oneofKind: "unit", unit: {} } });

function identifier(reference: string, packageId = "ab".repeat(32)) {
  const [, moduleName = "", entityName = ""] = reference.split(":");
  return { packageId, moduleName, entityName };
}

const cid = (index: number) =>
  `00${index.toString(16).padStart(2, "0").repeat(33)}`;

type RootSpec =
  | {
      readonly exercise: {
        readonly template: string;
        readonly choice: string;
        readonly contractId: string;
        readonly argument: Value;
        readonly consuming?: boolean;
        readonly interfaceRef?: string;
      };
    }
  | { readonly create: { readonly template: string; readonly argument: Value } }
  | {
      readonly fetch: {
        readonly template: string;
        readonly contractId: string;
      };
    }
  | { readonly rollback: true };

function nodeOf(nodeId: string, spec: RootSpec): DamlTransaction_Node {
  const v1 = (nodeType: object) =>
    ({
      nodeId,
      versionedNode: { oneofKind: "v1", v1: { nodeType } },
    }) as DamlTransaction_Node;
  if ("exercise" in spec) {
    const { template, choice, contractId, argument, consuming, interfaceRef } =
      spec.exercise;
    return v1({
      oneofKind: "exercise",
      exercise: {
        lfVersion: "2.1",
        contractId,
        packageName: template.slice(1, template.indexOf(":")),
        templateId: identifier(template),
        signatories: [PARTY],
        stakeholders: [PARTY],
        actingParties: [PARTY],
        ...(interfaceRef !== undefined
          ? { interfaceId: identifier(interfaceRef, "cd".repeat(32)) }
          : {}),
        choiceId: choice,
        chosenValue: argument,
        consuming: consuming ?? true,
        children: [],
        choiceObservers: [],
        byKey: false,
        exerciseResult: unit(),
      },
    });
  }
  if ("create" in spec) {
    const { template, argument } = spec.create;
    return v1({
      oneofKind: "create",
      create: {
        lfVersion: "2.1",
        contractId: `00${"c0".repeat(33)}`,
        packageName: template.slice(1, template.indexOf(":")),
        templateId: identifier(template),
        argument,
        signatories: [PARTY],
        stakeholders: [PARTY],
      },
    });
  }
  if ("fetch" in spec) {
    const { template, contractId } = spec.fetch;
    return v1({
      oneofKind: "fetch",
      fetch: {
        lfVersion: "2.1",
        contractId,
        packageName: template.slice(1, template.indexOf(":")),
        templateId: identifier(template),
        signatories: [PARTY],
        stakeholders: [PARTY],
        actingParties: [PARTY],
      },
    });
  }
  return v1({ oneofKind: "rollback", rollback: { children: [] } });
}

/** A prepared transaction's bytes with these root nodes, in this order. */
function encode(
  roots: readonly RootSpec[],
  options: {
    readonly rootOrder?: readonly string[];
    /** Each node's ID, by position (default: its position). */
    readonly nodeIds?: readonly string[];
    readonly preparationTime?: bigint;
    readonly maxRecordTime?: bigint;
  } = {},
): Uint8Array {
  const nodes = roots.map((spec, index) =>
    nodeOf(options.nodeIds?.[index] ?? String(index), spec),
  );
  return PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: options.rootOrder
          ? [...options.rootOrder]
          : nodes.map((node) => node.nodeId),
        nodes,
        nodeSeeds: nodes.map((_, index) => ({
          nodeId: index,
          seed: new Uint8Array(32).fill(index + 1),
        })),
      },
      metadata: {
        submitterInfo: { actAs: [PARTY], commandId: "multi-root" },
        synchronizerId: SYNCHRONIZER,
        transactionUuid: "53a00b41-b390-4313-80eb-f3ae2f7112e1",
        preparationTime: options.preparationTime ?? PREPARATION_MICROS,
        ...(options.maxRecordTime !== undefined
          ? { maxRecordTime: options.maxRecordTime }
          : {}),
        inputContracts: [],
      },
    }),
  );
}

const read = (roots: readonly RootSpec[]) =>
  readPreparedCommands(bytesToBase64(encode(roots)));

/** Reads a transaction the hashing library accepts (it hashes it first). */
async function readHashed(
  bytes: Uint8Array,
  scheme:
    | "HASHING_SCHEME_VERSION_V2"
    | "HASHING_SCHEME_VERSION_V3" = "HASHING_SCHEME_VERSION_V2",
) {
  await expect(
    computePreparedTransactionHash(bytes, scheme),
  ).resolves.toHaveLength(32);
  return readPreparedCommands(bytesToBase64(bytes));
}

function exercise(
  index: number,
  overrides: Partial<Extract<RootSpec, { exercise: unknown }>["exercise"]> = {},
): RootSpec {
  return {
    exercise: {
      template: "#pkg:Mod:T",
      choice: `Go${index}`,
      contractId: cid(index),
      argument: record({ n: text(String(index)) }),
      ...overrides,
    },
  };
}

const exerciseCommand = (index: number) => ({
  ExerciseCommand: {
    templateId: "#pkg:Mod:T",
    contractId: cid(index),
    choice: `Go${index}`,
    choiceArgument: { n: String(index) },
  },
});

describe("readPreparedCommands: multi-root transactions", () => {
  it("reads two exercises as two commands, and the hashing library accepts the transaction", async () => {
    const result = await readHashed(encode([exercise(1), exercise(2)]));
    expect(result?.commands).toEqual([exerciseCommand(1), exerciseCommand(2)]);
    expect(Object.isFrozen(result?.commands)).toBe(true);
  });

  it("reads a create and an exercise (consuming or not, by interface)", async () => {
    const result = await readHashed(
      encode([
        {
          create: {
            template: "#pkg:Mod:Note",
            argument: record({ owner: party(PARTY), amount: numeric("1.50") }),
          },
        },
        exercise(2, { consuming: false }),
        exercise(3, {
          interfaceRef: TRANSFER_INSTRUCTION_INTERFACE,
          choice: "TransferInstruction_Accept",
          argument: record({}),
        }),
      ]),
    );
    expect(result?.commands).toEqual([
      {
        CreateCommand: {
          templateId: "#pkg:Mod:Note",
          createArguments: { owner: PARTY, amount: "1.50" },
        },
      },
      exerciseCommand(2),
      {
        ExerciseCommand: {
          templateId: TRANSFER_INSTRUCTION_INTERFACE,
          contractId: cid(3),
          choice: "TransferInstruction_Accept",
          choiceArgument: {},
        },
      },
    ]);
  });

  it(`reads ${MAX_PREPARED_ROOTS} roots and refuses ${MAX_PREPARED_ROOTS + 1}`, async () => {
    expect(MAX_PREPARED_ROOTS).toBe(32);
    const roots = Array.from({ length: MAX_PREPARED_ROOTS + 1 }, (_, index) =>
      exercise(index + 1),
    );
    expect(
      (await readHashed(encode(roots.slice(0, MAX_PREPARED_ROOTS))))?.commands,
    ).toEqual(
      roots
        .slice(0, MAX_PREPARED_ROOTS)
        .map((_, index) => exerciseCommand(index + 1)),
    );
    expect(read(roots)).toBeNull();
  });

  it("keeps the transaction's root order, not the node list's", async () => {
    const bytes = encode([exercise(1), exercise(2), exercise(3)], {
      rootOrder: ["2", "0", "1"],
    });
    expect((await readHashed(bytes))?.commands).toEqual([
      exerciseCommand(3),
      exerciseCommand(1),
      exerciseCommand(2),
    ]);
  });

  it("refuses a fetch or rollback root, wherever it is", () => {
    const fetch: RootSpec = {
      fetch: { template: MINT_OFFER, contractId: cid(9) },
    };
    const rollback: RootSpec = { rollback: true };
    for (const roots of [
      [fetch],
      [rollback],
      [exercise(1), fetch],
      [rollback, exercise(1)],
    ]) {
      expect(read(roots)).toBeNull();
    }
  });

  it("refuses no root, a repeated root, a root that names no node and one that names two", () => {
    expect(read([])).toBeNull();
    expect(
      readPreparedCommands(
        bytesToBase64(encode([exercise(1)], { rootOrder: ["0", "0"] })),
      ),
    ).toBeNull();
    expect(
      readPreparedCommands(
        bytesToBase64(encode([exercise(1)], { rootOrder: ["0", "7"] })),
      ),
    ).toBeNull();
    // Two nodes with the ID "0", named once among the roots.
    expect(
      readPreparedCommands(
        bytesToBase64(
          encode([exercise(1), exercise(2)], {
            nodeIds: ["0", "0"],
            rootOrder: ["0"],
          }),
        ),
      ),
    ).toBeNull();
  });

  it("refuses the whole transaction when one root's value does not read", () => {
    expect(
      read([
        exercise(1),
        exercise(2, {
          argument: {
            sum: {
              oneofKind: "record",
              record: { fields: [{ label: "", value: unit() }] },
            },
          },
        }),
      ]),
    ).toBeNull();
  });

  it("returns the metadata the hash commits to", async () => {
    expect(
      (await readHashed(encode([exercise(1), exercise(2)])))?.metadata,
    ).toEqual({
      actAs: [PARTY],
      commandId: "multi-root",
      synchronizerId: SYNCHRONIZER,
      preparationTimeMicros: PREPARATION_MICROS,
    });
  });

  it("returns a maxRecordTime when the transaction has one", async () => {
    const maxRecordTime = PREPARATION_MICROS + 60_000_000n;
    const bytes = encode([exercise(1), exercise(2)], { maxRecordTime });
    expect(
      (await readHashed(bytes, "HASHING_SCHEME_VERSION_V3"))?.metadata,
    ).toEqual({
      actAs: [PARTY],
      commandId: "multi-root",
      synchronizerId: SYNCHRONIZER,
      preparationTimeMicros: PREPARATION_MICROS,
      maxRecordTimeMicros: maxRecordTime,
    });
  });

  it("reads times as int64, as canton-protocol does: a uint64 at or above 2^63 is negative", () => {
    const metadata = readPreparedCommands(
      bytesToBase64(
        encode([exercise(1)], {
          preparationTime: 2n ** 63n + 5n,
          maxRecordTime: 2n ** 64n - 1n,
        }),
      ),
    )?.metadata;
    expect(metadata?.preparationTimeMicros).toBe(-(2n ** 63n) + 5n);
    expect(metadata?.maxRecordTimeMicros).toBe(-1n);
  });

  it("reads a real participant's V4 external call (DA's v4-external-call vector) besides its command", async () => {
    const vector = CAPTURED_V4_PREPARED_TRANSACTIONS.find(
      (candidate) => candidate.id === "v4-external-call",
    );
    if (vector === undefined) throw new Error("no vector");
    const bytes = base64ToBytes(vector.preparedTransaction);
    const hash = await computePreparedTransactionHash(bytes, vector.scheme);
    expect(Buffer.from(hash).toString("hex")).toBe(vector.expected.hash);
    const result = readPreparedCommands(vector.preparedTransaction);
    expect(result?.commands).toEqual([
      {
        ExerciseCommand: {
          templateId: "#external-calls:ExternalCalls:ExternalCaller",
          contractId:
            "00234e3f010ccc21a7b7b20f9e87bf69fbb29ec70b7cee0279988b3012110174abca121220720d8180298d55a02a4bf877e2967c7275567f37f8a598bc4c46d018df9599a4",
          choice: "Call",
          choiceArgument: {
            functionId: "echo",
            configHex: "00ff",
            inputHex: "deadbeef",
          },
        },
      },
    ]);
    expect(result?.externalCalls).toEqual([
      {
        extensionId: "test-extension",
        functionId: "echo",
        config: "00ff",
        input: "deadbeef",
        output:
          "594614b441f946abf428c0a0d1c2dbb5b648f65af9a5b9bdad3a38d22a3fc2d7",
      },
    ]);
    // A transaction that makes none reads none.
    expect(
      readPreparedCommands(
        CAPTURED_MULTI_ROOT_PREPARED_TRANSACTION.preparedTransaction,
      )?.externalCalls,
    ).toEqual([]);
  });

  it("reads a real participant's two-root transaction (DA's v2-create-and-exercise vector) command for command", async () => {
    const vector = CAPTURED_MULTI_ROOT_PREPARED_TRANSACTION;
    const bytes = base64ToBytes(vector.preparedTransaction);
    const hash = await computePreparedTransactionHash(bytes, vector.scheme);
    expect(Buffer.from(hash).toString("hex")).toBe(vector.expected.hash);
    const owner =
      "hash-vectors-owner::1220ed3b217454bb6df71539d8119d679210ef528ca8d36711779eb09d5d7337b095";
    const created =
      "00555f97a27e7e238f82cc1a6fe665790be493c14539693cea4031dcf272e3de80";
    const result = readPreparedCommands(vector.preparedTransaction);
    expect(result?.commands).toEqual([
      {
        CreateCommand: {
          templateId: "#hash-vectors:HashVectors:Plain",
          createArguments: { owner },
        },
      },
      {
        ExerciseCommand: {
          templateId: "#hash-vectors:HashVectors:Plain",
          contractId: created,
          choice: "Check",
          choiceArgument: {},
        },
      },
    ]);
    expect(result?.metadata).toEqual({
      actAs: [owner],
      commandId: "dd164e2a-a3c7-455b-a91e-9670c5ebcdae",
      synchronizerId:
        "wallet::1220e7b23ea52eb5c672fb0b1cdbc916922ffed3dd7676c223a605664315e2d43edd::35-0",
      preparationTimeMicros: 1_792_889_563_069_281n,
    });
    expect(result?.knownContracts.mintOffers).toEqual([]);
  });

  describe("the token-standard interfaces the reader knows, V1 and V2", () => {
    /**
     * A Ledger JSON API value as a Daml value that reads back to it: `{ tag, value }` a variant, `null` an empty
     * optional, an object a record (a text map reads back the same), a string text.
     */
    const valueOf = (json: unknown): Value => {
      if (json === null)
        return { sum: { oneofKind: "optional", optional: {} } };
      if (typeof json === "string") return text(json);
      if (typeof json === "boolean") {
        return { sum: { oneofKind: "bool", bool: json } };
      }
      if (Array.isArray(json)) {
        return {
          sum: { oneofKind: "list", list: { elements: json.map(valueOf) } },
        };
      }
      if (typeof json === "object") {
        const entries = Object.entries(json as Record<string, unknown>);
        const keys = entries.map(([label]) => label).sort();
        if (keys.length === 2 && keys[0] === "tag" && keys[1] === "value") {
          const { tag, value } = json as { tag: string; value: unknown };
          return {
            sum: {
              oneofKind: "variant",
              variant: { constructor: tag, value: valueOf(value) },
            },
          };
        }
        return record(
          Object.fromEntries(
            entries.map(([label, value]) => [label, valueOf(value)]),
          ),
        );
      }
      throw new Error(`No Daml value for ${typeof json}`);
    };

    it.each([
      "v2.transfer",
      "v2.transfer-instruction.accept",
      "v2.transfer-instruction.reject",
      "v2.transfer-instruction.withdraw",
      "v1.allocation.allocate",
      "v1.allocation.withdraw",
      "v1.allocation.execute",
      "v2.allocation.allocate",
      "v2.allocation.withdraw",
    ])(
      "reads DA's %s exercised by its interface back as the command the token reader reads",
      (id) => {
        const entry = tokenStandardFixture(`da-wallet-sdk:${id}`);
        const [command] = entry.commands;
        if (command === undefined || !("ExerciseCommand" in command)) {
          throw new Error(`${id}: no exercise`);
        }
        const { templateId, contractId, choice, choiceArgument } = (
          command as {
            ExerciseCommand: {
              templateId: string;
              contractId: string;
              choice: string;
              choiceArgument: unknown;
            };
          }
        ).ExerciseCommand;
        const result = read([
          {
            exercise: {
              // The implementing template, in another package: the interface names the command.
              template: "#registry-impl:Registry.Impl:Factory",
              choice,
              contractId,
              argument: valueOf(choiceArgument),
              interfaceRef: templateId,
            },
          },
        ]);
        expect(result?.commands).toEqual([command]);
        const [readBack] = result?.commands ?? [];
        expect(parseCantonTokenCommand(readBack)).toEqual(
          parseCantonTokenCommand(command),
        );
        expect(parseCantonTokenCommand(readBack)?.action).toBe(entry.action);
      },
    );
  });
});
