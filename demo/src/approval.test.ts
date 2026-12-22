import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import { type CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import { createCantonPrivyProvider } from "@fairmint/canton-privy-sdk/browser";

import { intentSummary } from "./approval";

const prepared = {
  payloadHex: "ab".repeat(32),
  expiresAt: "2030-01-01T00:05:00.000Z",
} as never;

describe("intentSummary", () => {
  it("describes a party, a message and a transaction for the app's dialog", () => {
    const party: CantonPrivySigningIntent = {
      kind: "party",
      partyId: "holder::1220ab",
      partyHint: "holder",
      publicKeyDer: "",
      prepared,
    };
    expect(intentSummary(party)).toStrictEqual({
      title: "Create your Canton party",
      rows: [
        ["Party hint", "holder"],
        ["Party", "holder::1220ab"],
        ["Expires", "2030-01-01T00:05:00.000Z"],
      ],
    });
    expect(
      intentSummary({
        ...party,
        hosting: {
          participants: [
            { participantUid: "own::1220aa", permission: "CONFIRMATION" },
            { participantUid: "other::1220bb", permission: "OBSERVATION" },
          ],
          threshold: 1,
        },
      }).rows,
    ).toEqual(
      expect.arrayContaining([
        ["Host", "own::1220aa (confirmation)"],
        ["Host", "other::1220bb (observation)"],
        ["Confirmations needed", "1"],
      ]),
    );
    expect(
      intentSummary({ kind: "message", partyId: "p::1220", message: "Hi" }),
    ).toStrictEqual({
      title: "Sign a message (not a transaction)",
      rows: [
        ["Party", "p::1220"],
        ["Message", "Hi"],
      ],
    });
    const exercise = intentSummary({
      kind: "transaction",
      partyId: "p::1220",
      commandId: "cmd-1",
      commands: [
        {
          ExerciseCommand: {
            templateId: "#pkg:Mod:Offer",
            contractId: "00offer",
            choice: "Offer_Accept",
            choiceArgument: {},
          },
        },
      ],
      disclosedContracts: [
        { contractId: "00disclosed", createdEventBlob: "blob" },
      ],
      prepared,
    });
    expect(exercise.title).toBe("Approve Offer_Accept");
    expect(Object.fromEntries(exercise.rows)).toStrictEqual({
      Template: "#pkg:Mod:Offer",
      Action: "Offer_Accept",
      Contract: "00offer",
      Party: "p::1220",
      "Command ID": "cmd-1",
      "Disclosed contracts": "1",
      Hash: `${"ab".repeat(8)}…`,
      Arguments: "{}",
    });
    const transfer = intentSummary({
      kind: "transaction",
      partyId: "p::1220",
      commandId: "cmd-3",
      commands: [
        {
          ExerciseCommand: {
            templateId: "#pkg:Mod:TransferFactory",
            contractId: "00factory",
            choice: "TransferFactory_Transfer",
            choiceArgument: {
              transfer: {
                sender: "p::1220",
                receiver: "alice::1220",
                amount: "2.5",
                instrumentId: { admin: "registrar::1220", id: "DEMO" },
                meta: {
                  values: { "splice.lfdecentralizedtrust.org/reason": "Lunch" },
                },
                inputHoldingCids: ["00h1"],
              },
            },
          },
        },
      ],
      disclosedContracts: [],
      prepared,
    });
    const transferRows = Object.fromEntries(transfer.rows);
    expect(transferRows).toMatchObject({
      Sender: "p::1220",
      Receiver: "alice::1220",
      Amount: "2.5",
      Instrument: "DEMO (admin registrar::1220)",
      Memo: "Lunch",
    });
    expect(transferRows["Arguments"]).toContain('"inputHoldingCids"');
    const create = intentSummary({
      kind: "transaction",
      partyId: "p::1220",
      commandId: "cmd-2",
      commands: [
        {
          CreateCommand: { templateId: "#pkg:Mod:Note", createArguments: {} },
        },
      ],
      disclosedContracts: [],
      prepared,
    });
    expect(create.title).toBe("Approve a create");
    expect(Object.fromEntries(create.rows)["Action"]).toBe("Create");
    expect(
      Object.fromEntries(
        intentSummary({
          kind: "transaction",
          partyId: "p::1220",
          commandId: "cmd-4",
          commands: [
            {
              CreateCommand: {
                templateId: "#pkg:Mod:Note",
                createArguments: { owner: "p::1220", text: "Hello" },
              },
            },
          ],
          disclosedContracts: [],
          prepared,
        }).rows,
      )["Arguments"],
    ).toContain('"text": "Hello"');
  });

  it("describes the grant of the app's server signer", () => {
    expect(
      intentSummary({
        kind: "delegation",
        address: "1220ab",
        signerId: "kq-app",
        policyIds: [],
      }),
    ).toStrictEqual({
      title: "Let this app sign for you",
      rows: [
        ["Wallet", "1220ab"],
        ["App signer", "kq-app"],
        ["Privy policy", "The wallet's own policies"],
      ],
    });
  });
});

describe("the app's confirmation", () => {
  it("answering false is the user declining (4001), and Privy signs nothing", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyDer = publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64");
    let signed = 0;
    const provider = await createCantonPrivyProvider({
      wallet: {
        kind: "user",
        privyWallet: {
          address: fingerprintEd25519PublicKey(publicKeyDer),
          // Privy's canton public key: 00, then the raw 32-byte key (the last 32 bytes of the SPKI DER), in hex.
          publicKey: `00${Buffer.from(publicKeyDer, "base64").subarray(-32).toString("hex")}`,
          chainType: "canton",
          walletClientType: "privy",
        },
        appConfirm: async () => false,
        signRawHash: async ({ hash }) => {
          signed += 1;
          const signature = sign(
            null,
            Buffer.from(hash.slice(2), "hex"),
            privateKey,
          );
          return { signature: `0x${signature.toString("hex")}` };
        },
      },
      audience: "approval-test",
      partyId: `holder::${fingerprintEd25519PublicKey(publicKeyDer)}`,
      networkId: "canton:local-simulation",
      // A message is signed without the backend.
      transport: {
        call: async () => {
          throw new Error("unused");
        },
      },
    });
    await expect(
      provider.request({
        method: "signMessage",
        params: { message: `Please sign this demo message. ${"x".repeat(64)}` },
      }),
    ).rejects.toMatchObject({ code: 4001 });
    expect(signed).toBe(0);
  });
});
