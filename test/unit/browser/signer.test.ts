/**
 * `createCantonPrivyBrowserSigner`: the user's Privy `canton` wallet as a standalone signer, with the app's
 * confirmation as its policy, under the external signer rule.
 */
import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";
import { describe, expect, it, vi } from "vitest";

import {
  createCantonPrivyBrowserSigner,
  type CantonPrivyAppConfirm,
} from "../../../src/browser.js";
import { base64ToBytes } from "../../../src/core/encoding.js";
import {
  CantonPrivyError,
  MAX_COMMANDS_PER_SUBMISSION,
} from "../../../src/index.js";
import {
  buildPreparedTransaction,
  createEd25519Key,
  fromHex,
  privyCantonWallet,
  signRawHashWith,
  TEST_PARTICIPANT_UID,
} from "../../support/index.js";
import {
  buildRollbackTransaction,
  buildRootsTransaction,
} from "../../support/privy-signer.js";
import { generatedTopology } from "../../support/topology.js";

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  const error: unknown = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(CantonPrivyError);
  return (error as CantonPrivyError).code;
}

async function setup(confirmed: unknown = true) {
  const key = await createEd25519Key("alice");
  const signRawHash = signRawHashWith(key);
  const confirm = vi.fn<CantonPrivyAppConfirm>(
    async () => confirmed as boolean,
  );
  const signer = createCantonPrivyBrowserSigner({
    wallet: privyCantonWallet(key),
    signRawHash,
    confirm,
    participantId: TEST_PARTICIPANT_UID,
  });
  return { key, signRawHash, confirm, signer };
}

describe("createCantonPrivyBrowserSigner", () => {
  it("asks confirm with the intent read from the bytes, signs, and returns a verified signature", async () => {
    const s = await setup();
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const signature = await s.signer.signPreparedTransaction({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    });
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature,
        publicKey: s.signer.publicKey.raw,
      }),
    ).resolves.toBe(true);
    expect(s.confirm.mock.calls[0]?.[0]).toMatchObject({
      kind: "transaction",
      partyId: s.key.partyId,
    });
    expect(s.signRawHash).toHaveBeenCalledWith({
      address: s.key.address,
      chainType: "canton",
      hash: `0x${tx.preparedTransactionHashHex}`,
    });
  });

  it("signs a two-root transaction, confirming both commands, and refuses one with a rollback root among them", async () => {
    const s = await setup();
    const tx = await buildRootsTransaction(s.key.partyId, ["create", "create"]);
    const signature = await s.signer.signPreparedTransaction({
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature,
        publicKey: s.signer.publicKey.raw,
      }),
    ).resolves.toBe(true);
    const intent = s.confirm.mock.calls[0]?.[0];
    expect(intent?.kind === "transaction" ? intent.commands : []).toHaveLength(
      2,
    );
    const mixed = await buildRootsTransaction(s.key.partyId, [
      "create",
      "rollback",
    ]);
    expect(
      await codeOf(
        s.signer.signPreparedTransaction({
          preparedTransaction: mixed.preparedTransaction,
          preparedTransactionHash: mixed.preparedTransactionHashHex,
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        }),
      ),
    ).toBe("UNSUPPORTED_TRANSACTION");
    expect(s.confirm).toHaveBeenCalledTimes(1);
    expect(s.signRawHash).toHaveBeenCalledTimes(1);
  });

  it("refuses a fetch root among creates and one root too many as UNSUPPORTED_TRANSACTION, before confirm or Privy", async () => {
    const s = await setup();
    for (const roots of [
      ["create", "fetch"],
      Array.from(
        { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
        () => "create" as const,
      ),
    ] as const) {
      const tx = await buildRootsTransaction(s.key.partyId, roots);
      expect(
        await codeOf(
          s.signer.signPreparedTransaction({
            preparedTransaction: tx.preparedTransaction,
            preparedTransactionHash: tx.preparedTransactionHashHex,
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          }),
        ),
      ).toBe("UNSUPPORTED_TRANSACTION");
    }
    expect(s.confirm).not.toHaveBeenCalled();
    expect(s.signRawHash).not.toHaveBeenCalled();
  });

  it("refuses another party's transaction and a rollback root before confirm or Privy", async () => {
    const s = await setup();
    const other = await createEd25519Key("bob");
    const tx = await buildPreparedTransaction({
      partyId: other.partyId,
      commandId: "cmd-1",
    });
    expect(
      await codeOf(
        s.signer.signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        }),
      ),
    ).toBe("SIGNER_PARTY_MISMATCH");
    const rollback = await buildRollbackTransaction(s.key.partyId);
    expect(
      await codeOf(
        s.signer.signPreparedTransaction({
          preparedTransaction: rollback.preparedTransaction,
          preparedTransactionHash: rollback.preparedTransactionHashHex,
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        }),
      ),
    ).toBe("UNSUPPORTED_TRANSACTION");
    expect(s.confirm).not.toHaveBeenCalled();
    expect(s.signRawHash).not.toHaveBeenCalled();
  });

  it("treats a declined confirm as USER_REJECTED, signing nothing", async () => {
    const s = await setup(false);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    expect(
      await codeOf(
        s.signer.signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        }),
      ),
    ).toBe("USER_REJECTED");
    expect(s.signRawHash).not.toHaveBeenCalled();
  });

  it("reports a confirm that throws, even with a decline code, as a failure, signing nothing", async () => {
    for (const thrown of [
      Object.assign(new Error("user rejected"), { code: 4001 }),
      Object.assign(new Error("MFA canceled"), { code: "mfa_canceled" }),
      Object.assign(new Error("MFA canceled"), { type: "client_error" }),
      new Error("app bug"),
    ]) {
      const s = await setup();
      s.confirm.mockRejectedValueOnce(thrown);
      const tx = await buildPreparedTransaction({
        partyId: s.key.partyId,
        commandId: "cmd-1",
      });
      const error: unknown = await s.signer
        .signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        })
        .catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_SIGNING_FAILED",
        outcome: "not-submitted",
      });
      expect(s.signRawHash).not.toHaveBeenCalled();
    }
  });

  it("reports Privy's MFA cancel and a wrapper's 4001 around signRawHash as USER_REJECTED", async () => {
    for (const [thrown, declinedIn] of [
      [Object.assign(new Error("x"), { code: "mfa_canceled" }), "privy-mfa"],
      [Object.assign(new Error("x"), { code: 4001 }), "app-sign-wrapper"],
    ] as const) {
      const s = await setup();
      s.signRawHash.mockRejectedValueOnce(thrown);
      const tx = await buildPreparedTransaction({
        partyId: s.key.partyId,
        commandId: "cmd-1",
      });
      await expect(
        s.signer.signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        }),
      ).rejects.toMatchObject({
        code: "USER_REJECTED",
        safeContext: { declinedIn },
      });
    }
  });

  it("refuses a signature by another key", async () => {
    const s = await setup();
    const impostor = await createEd25519Key("mallory");
    const signer = createCantonPrivyBrowserSigner({
      wallet: privyCantonWallet(s.key),
      signRawHash: signRawHashWith(impostor),
      confirm: async () => true,
    });
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    expect(
      await codeOf(
        signer.signPreparedTransaction({
          preparedTransaction: tx.preparedTransaction,
          preparedTransactionHash: tx.preparedTransactionHashHex,
          hashingSchemeVersion: tx.hashingSchemeVersion,
        }),
      ),
    ).toBe("PRIVY_SIGNATURE_INVALID");
  });

  it("signs a topology on its participant, and refuses one without a participant", async () => {
    const s = await setup();
    const topology = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    const input = {
      partyId: s.key.partyId,
      topologyTransactions: topology.topologyTransactions,
      multiHash: topology.multiHashHex,
    };
    await expect(s.signer.signTopology(input)).resolves.toBeTypeOf("string");
    const unhosted = createCantonPrivyBrowserSigner({
      wallet: privyCantonWallet(s.key),
      signRawHash: s.signRawHash,
      confirm: s.confirm,
    });
    expect(await codeOf(unhosted.signTopology(input))).toBe(
      "INVALID_SIGNING_REQUEST",
    );
  });

  it("signs a message after confirm", async () => {
    const s = await setup();
    await expect(s.signer.signMessage("hello")).resolves.toBeTypeOf("string");
    expect(s.confirm.mock.calls[0]?.[0]).toMatchObject({
      kind: "message",
      message: "hello",
    });
  });

  it("reads Privy's answer with the SDK's one reader: bytes are accepted and verified, other shapes refused", async () => {
    const key = await createEd25519Key("alice");
    const tx = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-answer",
    });
    const input = {
      preparedTransaction: tx.preparedTransaction,
      preparedTransactionHash: tx.preparedTransactionHashHex,
      hashingSchemeVersion: tx.hashingSchemeVersion,
    };
    const signerAnswering = (answer: (hashHex: string) => Promise<unknown>) =>
      createCantonPrivyBrowserSigner({
        wallet: privyCantonWallet(key),
        signRawHash: async (request) => answer(request.hash.slice(2)),
        confirm: async () => true,
        participantId: TEST_PARTICIPANT_UID,
      });
    const bytes = async (hashHex: string) =>
      fromHex(await key.signHex(hashHex));
    const signature = await signerAnswering(async (hashHex) => ({
      data: await bytes(hashHex),
    })).signPreparedTransaction(input);
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature,
        publicKey: base64ToBytes(key.publicKeyDer),
      }),
    ).resolves.toBe(true);
    expect(
      await codeOf(
        signerAnswering(async () => ({
          signature: 42,
        })).signPreparedTransaction(input),
      ),
    ).toBe("PRIVY_INVALID_RESPONSE");
    expect(
      await codeOf(
        signerAnswering(async (hashHex) =>
          (await bytes(hashHex)).slice(1),
        ).signPreparedTransaction(input),
      ),
    ).toBe("PRIVY_SIGNATURE_INVALID");
  });
});
