/** Fixtures for the standalone signers: prepared transactions, and a structural stand-in for DA's wallet SDK. */
import {
  DamlTransaction_Node,
  PreparedTransaction,
} from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";

import { bytesToBase64 } from "../../src/core/encoding.js";
import type {
  CantonWalletSdkPrepareOptions,
  CantonWalletSdkPrepareResponse,
  WalletSdkLike,
} from "../../src/privy-node.js";
import { SYNCHRONIZER, toHex } from "./index.js";

/**
 * A root of {@link buildRootsTransaction}: a create of a `Test:Note` owned by the party, a rollback node around one, or
 * a fetch of one.
 */
export type TestRoot = "create" | "rollback" | "fetch";

/**
 * A prepared transaction with the given roots, in order, acting as `partyId`, with its V2 hash. The signer cannot read
 * one with a `rollback` or `fetch` root as commands.
 */
export async function buildRootsTransaction(
  partyId: string,
  roots: readonly TestRoot[],
  commandId = "roots-1",
): Promise<{
  readonly preparedTransaction: string;
  readonly preparedTransactionHashHex: string;
}> {
  const templateId = {
    packageId: "ab".repeat(32),
    moduleName: "Test",
    entityName: "Note",
  };
  const create = (id: number) =>
    DamlTransaction_Node.create({
      nodeId: String(id),
      versionedNode: {
        oneofKind: "v1",
        v1: {
          nodeType: {
            oneofKind: "create",
            create: {
              lfVersion: "2.1",
              contractId: `00${id.toString(16).padStart(2, "0").repeat(33)}`,
              packageName: "test",
              templateId,
              argument: {
                sum: {
                  oneofKind: "record",
                  record: {
                    recordId: templateId,
                    fields: [
                      {
                        label: "owner",
                        value: {
                          sum: { oneofKind: "party", party: partyId },
                        },
                      },
                      {
                        label: "note",
                        value: {
                          sum: {
                            oneofKind: "text",
                            text: `note ${String(id)}`,
                          },
                        },
                      },
                    ],
                  },
                },
              },
              signatories: [partyId],
              stakeholders: [partyId],
            },
          },
        },
      },
    });
  const nodes: DamlTransaction_Node[] = [];
  const rootIds: string[] = [];
  const seeds: { nodeId: number; seed: Uint8Array }[] = [];
  let next = 0;
  for (const root of roots) {
    if (root === "create") {
      const id = next++;
      rootIds.push(String(id));
      nodes.push(create(id));
      seeds.push({ nodeId: id, seed: new Uint8Array(32).fill(id + 1) });
    } else if (root === "fetch") {
      const id = next++;
      rootIds.push(String(id));
      nodes.push(
        DamlTransaction_Node.create({
          nodeId: String(id),
          versionedNode: {
            oneofKind: "v1",
            v1: {
              nodeType: {
                oneofKind: "fetch",
                fetch: {
                  lfVersion: "2.1",
                  contractId: `00${"ee".repeat(33)}`,
                  packageName: "test",
                  templateId,
                  signatories: [partyId],
                  stakeholders: [partyId],
                  actingParties: [partyId],
                  byKey: false,
                },
              },
            },
          },
        }),
      );
    } else {
      const id = next++;
      const child = next++;
      rootIds.push(String(id));
      nodes.push(
        DamlTransaction_Node.create({
          nodeId: String(id),
          versionedNode: {
            oneofKind: "v1",
            v1: {
              nodeType: {
                oneofKind: "rollback",
                rollback: { children: [String(child)] },
              },
            },
          },
        }),
      );
      nodes.push(create(child));
      seeds.push({ nodeId: child, seed: new Uint8Array(32).fill(child + 1) });
    }
  }
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: rootIds,
        nodes,
        nodeSeeds: seeds,
      },
      metadata: {
        submitterInfo: { actAs: [partyId], commandId },
        synchronizerId: SYNCHRONIZER,
        transactionUuid: "53a00b41-b390-4313-80eb-f3ae2f7112e1",
        preparationTime: BigInt(Date.now()) * 1_000n,
        inputContracts: [],
      },
    }),
  );
  return {
    preparedTransaction: bytesToBase64(bytes),
    preparedTransactionHashHex: toHex(
      await computePreparedTransactionHash(bytes, "HASHING_SCHEME_VERSION_V2"),
    ),
  };
}

/** A transaction whose one root is a rollback node, which the signer cannot read as commands. */
export function buildRollbackTransaction(partyId: string) {
  return buildRootsTransaction(partyId, ["rollback"], "rollback-1");
}

/** DA's wallet SDK's `ledger`, structurally: prepares `prepared`, records the signature it executes with. */
export function fakeWalletSdk(
  prepared: CantonWalletSdkPrepareResponse,
  /** What the execute rejects with, instead of answering an update ID. */
  executeFailure?: unknown,
): {
  readonly sdk: WalletSdkLike;
  readonly prepares: CantonWalletSdkPrepareOptions[];
  readonly executed: { signature: string; partyId: string }[];
} {
  const prepares: CantonWalletSdkPrepareOptions[] = [];
  const executed: { signature: string; partyId: string }[] = [];
  return {
    prepares,
    executed,
    sdk: {
      ledger: {
        prepare(options) {
          prepares.push(options);
          return { preparedPromise: Promise.resolve(prepared) };
        },
        fromSignature(_response, signature) {
          return {
            async execute({ partyId }) {
              executed.push({ signature, partyId });
              if (executeFailure !== undefined) throw executeFailure;
              return { updateId: "update-1" };
            },
          };
        },
      },
    },
  };
}
