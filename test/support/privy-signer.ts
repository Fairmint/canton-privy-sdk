/**
 * Fixtures for the standalone signers (H3): prepared transactions the signer must refuse, and a structural stand-in
 * for DA's wallet SDK.
 */
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";

import { bytesToBase64 } from "../../src/core/encoding.js";
import type {
  CantonWalletSdkPrepareOptions,
  CantonWalletSdkPrepareResponse,
  WalletSdkLike,
} from "../../src/privy-node.js";
import { SYNCHRONIZER, toHex } from "./index.js";

/**
 * A prepared transaction whose one root is a rollback node (a create inside it), acting as `partyId`, with its V2 hash:
 * a transaction the signer cannot read as commands.
 */
export async function buildRollbackTransaction(partyId: string): Promise<{
  readonly preparedTransaction: string;
  readonly preparedTransactionHashHex: string;
}> {
  const templateId = {
    packageId: "ab".repeat(32),
    moduleName: "Test",
    entityName: "Note",
  };
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: ["0"],
        nodes: [
          {
            nodeId: "0",
            versionedNode: {
              oneofKind: "v1",
              v1: {
                nodeType: {
                  oneofKind: "rollback",
                  rollback: { children: ["1"] },
                },
              },
            },
          },
          {
            nodeId: "1",
            versionedNode: {
              oneofKind: "v1",
              v1: {
                nodeType: {
                  oneofKind: "create",
                  create: {
                    lfVersion: "2.1",
                    contractId: `00${"cd".repeat(33)}`,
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
          },
        ],
        nodeSeeds: [{ nodeId: 1, seed: new Uint8Array(32).fill(1) }],
      },
      metadata: {
        submitterInfo: { actAs: [partyId], commandId: "rollback-1" },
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

/** DA's wallet SDK's `ledger`, structurally: prepares `prepared`, records the signature it executes with. */
export function fakeWalletSdk(prepared: CantonWalletSdkPrepareResponse): {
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
              return { updateId: "update-1" };
            },
          };
        },
      },
    },
  };
}
