import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  deriveCantonEd25519PublicKeyFingerprint,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import { createCantonPrivyCip103Provider } from "@fairmint/canton-privy-sdk/browser";

import { buildApproval, intentSummary } from "./approval";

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
      publicKeyBase64: "",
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
      command: {
        ExerciseCommand: {
          templateId: "#pkg:Mod:Offer",
          contractId: "00offer",
          choice: "Offer_Accept",
          choiceArgument: {},
        },
      },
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
      command: {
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
      command: {
        CreateCommand: { templateId: "#pkg:Mod:Note", createArguments: {} },
      },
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
          command: {
            CreateCommand: {
              templateId: "#pkg:Mod:Note",
              createArguments: { owner: "p::1220", text: "Hello" },
            },
          },
          disclosedContracts: [],
          prepared,
        }).rows,
      )["Arguments"],
    ).toContain('"text": "Hello"');
  });
});

describe("buildApproval", () => {
  it("gives Privy's prompt for privy-prompt and the app's confirm for app-confirm", () => {
    const confirm = async () => true;
    expect(buildApproval("privy-prompt", confirm)).toMatchObject({
      mode: "privy-prompt",
    });
    expect(buildApproval("app-confirm", confirm)).toStrictEqual({
      mode: "app-confirm",
      confirm,
    });
  });

  it("app-confirm answering false is the user declining (4001), and nothing is signed", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyBase64 = publicKey
      .export({ type: "spki", format: "der" })
      .toString("base64");
    let signed = 0;
    const provider = await createCantonPrivyCip103Provider({
      wallet: {
        kind: "user-signed",
        privyWallet: {
          address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
          standardWallet: { name: "Privy", isPrivyWallet: true },
        },
        approval: buildApproval("app-confirm", async () => false),
        signMessage: async ({ message }) => {
          signed += 1;
          return { signature: new Uint8Array(sign(null, message, privateKey)) };
        },
      },
      audience: "approval-test",
      partyId: `holder::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`,
      networkId: "canton:local-simulation",
      // A message is signed without the backend.
      backend: {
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
