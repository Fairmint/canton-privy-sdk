/**
 * ENG-3268: `findPrivyIdentityLinkedCantonKey` / `assertPrivyIdentityLinkedCantonKey` with `excludedWalletAddresses`,
 * and the wallet ID they return.
 */
import { describe, expect, it } from "vitest";

import {
  assertPrivyIdentityLinkedCantonKey,
  findPrivyIdentityLinkedCantonKey,
} from "../../../src/server.js";
import { createEd25519Key } from "../../support/index.js";

function linked(address: string, id?: string) {
  return {
    type: "wallet",
    chain_type: "canton",
    wallet_client_type: "privy",
    address,
    ...(id !== undefined ? { id } : {}),
  };
}

describe("linked canton key with excludedWalletAddresses", () => {
  it("returns the wallet ID from the linked account's id, and from cantonWallets' walletId", async () => {
    const key = await createEd25519Key("own");
    expect(
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: { linked_accounts: [linked(key.address, "w-1")] },
        publicKeyDer: key.publicKeyDer,
      }),
    ).toMatchObject({ address: key.address, walletId: "w-1" });
    expect(
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: {
          cantonWallets: [{ address: key.address, walletId: "w-2" }],
        },
        publicKeyDer: key.publicKeyDer,
      }),
    ).toMatchObject({ address: key.address, walletId: "w-2" });
    const withoutId = findPrivyIdentityLinkedCantonKey({
      verifiedIdentity: { linked_accounts: [linked(key.address)] },
      publicKeyDer: key.publicKeyDer,
    });
    expect(withoutId).not.toBeNull();
    expect(withoutId).not.toHaveProperty("walletId");
  });

  it("takes an excluded key as not linked", async () => {
    const [org, own] = [
      await createEd25519Key("org"),
      await createEd25519Key("own"),
    ];
    const identity = {
      linked_accounts: [linked(org.address, "w-org"), linked(own.address)],
    };
    const excludedWalletAddresses = [org.address];
    expect(
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: identity,
        publicKeyDer: org.publicKeyDer,
        excludedWalletAddresses,
      }),
    ).toBeNull();
    expect(
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: {
          cantonWallets: [{ address: org.address, walletId: "w-org" }],
        },
        publicKeyDer: org.publicKeyDer,
        excludedWalletAddresses,
      }),
    ).toBeNull();
    expect(() =>
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: identity,
        publicKeyDer: org.publicKeyDer,
        excludedWalletAddresses,
      }),
    ).toThrow(
      expect.objectContaining({
        code: "PRIVY_LINKED_WALLET_REQUIRED",
        message:
          "The submitted Ed25519 key is not the user's own Privy canton wallet.",
        safeContext: { reason: "not-personal" },
      }),
    );
    // A key linked to no wallet of the user: the same code, told apart by the reason.
    const stranger = await createEd25519Key("stranger");
    expect(() =>
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: identity,
        publicKeyDer: stranger.publicKeyDer,
        excludedWalletAddresses,
      }),
    ).toThrow(
      expect.objectContaining({
        code: "PRIVY_LINKED_WALLET_REQUIRED",
        safeContext: { reason: "not-linked" },
      }),
    );
    // The user's own key still passes.
    expect(
      assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: identity,
        publicKeyDer: own.publicKeyDer,
        excludedWalletAddresses,
      }).address,
    ).toBe(own.address);
  });

  it("refuses an excluded list that is not an array of strings", async () => {
    const key = await createEd25519Key("own");
    expect(() =>
      findPrivyIdentityLinkedCantonKey({
        verifiedIdentity: { linked_accounts: [linked(key.address)] },
        publicKeyDer: key.publicKeyDer,
        excludedWalletAddresses: key.address as never,
      }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
  });
});
