/**
 * The simulation's prepared transactions: real Canton `PreparedTransaction` protobufs (one create node acting as the
 * party), so the SDK's backend can recompute their hash as it does a participant's. The simulated command itself rides
 * in the node's `note` Text field, which execution reads back. Browser-safe (WebCrypto only).
 */
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";
import { base64ToBytes, bytesToBase64 } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyCip103HashingScheme } from "@fairmint/canton-privy-sdk/server";

const TEMPLATE_ID = {
  packageId: "ab".repeat(32),
  moduleName: "Simulation",
  entityName: "Command",
};

/**
 * The prepared transaction carrying `note`, hashed under the scheme the backend asked for, as the JSON API returns
 * them. Under V3 it carries the backend's `maxRecordTime` (the operation's expiry), as a participant does.
 */
export async function encodePreparedTransaction(input: {
  readonly partyId: string;
  readonly commandId: string;
  readonly synchronizerId: string;
  readonly note: string;
  /** When the participant prepared it (milliseconds); the backend refuses a transaction prepared outside its call. */
  readonly preparationTimeMs: number;
  /** The scheme the backend asked for; the answer names the same. */
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  /** The backend's requested `maxRecordTime` (ISO-8601), given under V3 only. */
  readonly maxRecordTime?: string;
}): Promise<{
  readonly preparedTransaction: string;
  readonly preparedTransactionHashHex: string;
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
}> {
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
                  oneofKind: "create",
                  create: {
                    lfVersion: "2.1",
                    contractId: `00${"cd".repeat(33)}`,
                    packageName: "simulation",
                    templateId: TEMPLATE_ID,
                    argument: {
                      sum: {
                        oneofKind: "record",
                        record: {
                          recordId: TEMPLATE_ID,
                          fields: [
                            {
                              label: "party",
                              value: {
                                sum: {
                                  oneofKind: "party",
                                  party: input.partyId,
                                },
                              },
                            },
                            {
                              label: "note",
                              value: {
                                sum: { oneofKind: "text", text: input.note },
                              },
                            },
                          ],
                        },
                      },
                    },
                    signatories: [input.partyId],
                    stakeholders: [input.partyId],
                  },
                },
              },
            },
          },
        ],
        nodeSeeds: [{ nodeId: 0, seed: new Uint8Array(32).fill(1) }],
      },
      metadata: {
        submitterInfo: { actAs: [input.partyId], commandId: input.commandId },
        synchronizerId: input.synchronizerId,
        transactionUuid: crypto.randomUUID(),
        preparationTime: BigInt(input.preparationTimeMs) * 1_000n,
        inputContracts: [],
        ...(input.maxRecordTime !== undefined
          ? { maxRecordTime: BigInt(Date.parse(input.maxRecordTime)) * 1_000n }
          : {}),
      },
    }),
  );
  const hash = await computePreparedTransactionHash(
    bytes,
    input.hashingSchemeVersion,
  );
  return {
    preparedTransaction: bytesToBase64(bytes),
    preparedTransactionHashHex: Array.from(hash, (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join(""),
    hashingSchemeVersion: input.hashingSchemeVersion,
  };
}

/** The `note` an {@link encodePreparedTransaction} transaction carries. */
export function decodePreparedTransactionNote(
  preparedTransaction: string,
): string {
  const decoded = PreparedTransaction.fromBinary(
    base64ToBytes(preparedTransaction),
  );
  const node = decoded.transaction?.nodes[0]?.versionedNode;
  const create =
    node?.oneofKind === "v1" && node.v1.nodeType.oneofKind === "create"
      ? node.v1.nodeType.create
      : undefined;
  const argument = create?.argument?.sum;
  const note =
    argument?.oneofKind === "record"
      ? argument.record.fields.find((field) => field.label === "note")?.value
          ?.sum
      : undefined;
  if (note?.oneofKind !== "text") {
    throw new Error("The simulated prepared transaction carries no command.");
  }
  return note.text;
}
