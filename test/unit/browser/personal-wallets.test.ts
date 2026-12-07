/**
 * ENG-3268: `personalPrivyUser` and `userWallet({ excludedWalletAddresses })`. Privy lists an organization's
 * key-quorum wallet among a member's linked accounts like the member's own wallet; the app's backend names those, and
 * the browser never takes one for the user's.
 */
import { describe, expect, it, vi } from "vitest";

import { personalPrivyUser, userWallet } from "../../../src/browser.js";

const ORG = `1220${"0a".repeat(32)}`;
const OWN = `1220${"0b".repeat(32)}`;

function camel(address: string) {
  return {
    type: "wallet",
    chainType: "canton",
    walletClientType: "privy",
    address,
    publicKey: `00${"11".repeat(32)}`,
  };
}

function snake(address: string) {
  return {
    type: "wallet",
    chain_type: "canton",
    wallet_client_type: "privy",
    address,
    public_key: `00${"11".repeat(32)}`,
  };
}

describe("personalPrivyUser", () => {
  it("removes the excluded canton accounts (camelCase) and keeps the id and every other account", () => {
    const email = { type: "email", address: ORG };
    const evm = { type: "wallet", chainType: "ethereum", address: ORG };
    const own = camel(OWN);
    const user = {
      id: "did:privy:u1",
      linkedAccounts: [camel(ORG), email, evm, own],
    };
    const personal = personalPrivyUser(user, [ORG]);
    expect(personal).not.toBe(user);
    expect(personal.id).toBe("did:privy:u1");
    expect(personal.linkedAccounts).toEqual([email, evm, own]);
    // The same account objects.
    expect(personal.linkedAccounts?.[2]).toBe(own);
    // The input is not changed.
    expect(user.linkedAccounts).toHaveLength(4);
  });

  it("removes them in snake_case too", () => {
    const own = snake(OWN);
    const user = { id: "u1", linked_accounts: [snake(ORG), own] };
    const personal = personalPrivyUser(user, [ORG]);
    expect(personal.linked_accounts).toEqual([own]);
    expect(personal.linked_accounts?.[0]).toBe(own);
    expect(personal.id).toBe("u1");
  });

  it("returns the user itself when nothing is excluded or linked, and passes null through", () => {
    const user = { id: "u1", linkedAccounts: [camel(OWN)] };
    expect(personalPrivyUser(user, [])).toBe(user);
    expect(personalPrivyUser(user, [ORG])).toBe(user);
    expect(personalPrivyUser(null, [ORG])).toBeNull();
    expect(personalPrivyUser(undefined, [ORG])).toBeUndefined();
  });

  it("refuses an excluded list that is not an array of strings", () => {
    expect(() => personalPrivyUser({ id: "u1" }, ORG as never)).toThrow(
      /excludedWalletAddresses/u,
    );
    expect(() => personalPrivyUser({ id: "u1" }, [1] as never)).toThrow(
      /excludedWalletAddresses/u,
    );
  });
});

describe("userWallet excludedWalletAddresses", () => {
  const signRawHash = vi.fn(async () => ({}));
  const confirm = vi.fn(async () => true);
  const user = { id: "u1", linkedAccounts: [camel(ORG), camel(OWN)] };

  it("skips an excluded wallet in the default pick", () => {
    expect(userWallet({ user, signRawHash, confirm }).privyWallet.address).toBe(
      ORG,
    );
    expect(
      userWallet({
        user,
        signRawHash,
        confirm,
        excludedWalletAddresses: [ORG],
      }).privyWallet.address,
    ).toBe(OWN);
  });

  it("refuses an excluded address and a user whose only wallet is excluded with NO_CANTON_WALLET", () => {
    expect(() =>
      userWallet({
        user,
        signRawHash,
        confirm,
        address: ORG,
        excludedWalletAddresses: [ORG],
      }),
    ).toThrow(
      expect.objectContaining({
        code: "NO_CANTON_WALLET",
        message:
          "The Privy user has no canton embedded wallet of the user's own at this address.",
      }),
    );
    expect(() =>
      userWallet({
        user: { id: "u1", linkedAccounts: [camel(ORG)] },
        signRawHash,
        confirm,
        excludedWalletAddresses: [ORG],
      }),
    ).toThrow(expect.objectContaining({ code: "NO_CANTON_WALLET" }));
  });
});
