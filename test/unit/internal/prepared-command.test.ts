/**
 * The prepared-transaction reader (`readPreparedCommands`) over multi-root transactions: one command per root node, in
 * order, 1 to 8 roots; a fetch or rollback root, no root or more than 8 is refused (null, which signers refuse as
 * `UNSUPPORTED_TRANSACTION`). Transactions are built with `@canton-network/core-ledger-proto`'s encoders and hashed with
 * `core-tx-hashing`, so they are ones the hash check accepts. DA's tx-hashing vectors
 * (canton-network/wallet `core/tx-hashing/vectors`) ship in no npm package and have no multi-root vector among the two
 * captured in `test/vectors/prepared-transactions.ts`; the single-root ones are read in the organization ticket tests.
 */
import {
  PreparedTransaction,
  type DamlTransaction_Node,
  type Value,
} from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { describe, expect, it } from "vitest";

import { bytesToBase64 } from "../../../src/core/encoding.js";
import {
  MAX_PREPARED_ROOTS,
  readPreparedCommands,
} from "../../../src/internal/prepared-command.js";
import { TRANSFER_INSTRUCTION_INTERFACE } from "../../../src/internal/token-wallet.js";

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
  options: { readonly rootOrder?: readonly string[] } = {},
): Uint8Array {
  const nodes = roots.map((spec, index) => nodeOf(String(index), spec));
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
        preparationTime: PREPARATION_MICROS,
        inputContracts: [],
      },
    }),
  );
}

const read = (roots: readonly RootSpec[]) =>
  readPreparedCommands(bytesToBase64(encode(roots)));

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
    const bytes = encode([exercise(1), exercise(2)]);
    await expect(
      computePreparedTransactionHash(bytes, "HASHING_SCHEME_VERSION_V2"),
    ).resolves.toHaveLength(32);
    const result = readPreparedCommands(bytesToBase64(bytes));
    expect(result?.commands).toEqual([exerciseCommand(1), exerciseCommand(2)]);
    expect(Object.isFrozen(result?.commands)).toBe(true);
  });

  it("reads a create and an exercise (consuming or not, by interface)", () => {
    const result = read([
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
    ]);
    expect(result?.commands).toEqual([
      {
        CreateCommand: {
          templateId: "#pkg:Mod:Note",
          createArguments: { owner: PARTY, amount: "1.5" },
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

  it(`reads ${MAX_PREPARED_ROOTS} roots and refuses ${MAX_PREPARED_ROOTS + 1}`, () => {
    expect(MAX_PREPARED_ROOTS).toBe(8);
    const roots = Array.from({ length: MAX_PREPARED_ROOTS + 1 }, (_, index) =>
      exercise(index + 1),
    );
    expect(read(roots.slice(0, MAX_PREPARED_ROOTS))?.commands).toEqual(
      roots
        .slice(0, MAX_PREPARED_ROOTS)
        .map((_, index) => exerciseCommand(index + 1)),
    );
    expect(read(roots)).toBeNull();
  });

  it("keeps the transaction's root order, not the node list's", () => {
    const bytes = encode([exercise(1), exercise(2), exercise(3)], {
      rootOrder: ["2", "0", "1"],
    });
    expect(readPreparedCommands(bytesToBase64(bytes))?.commands).toEqual([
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

  it("refuses no root, a repeated root and a root that names no node", () => {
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

  it("returns the metadata the hash commits to", () => {
    expect(read([exercise(1), exercise(2)])?.metadata).toEqual({
      actAs: [PARTY],
      commandId: "multi-root",
      synchronizerId: SYNCHRONIZER,
      preparationTimeMicros: PREPARATION_MICROS,
    });
  });
});
