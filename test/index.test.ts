import { afterEach, describe, expect, test, vi } from "vitest";
import { z } from "zod";

import {
  base58ToBytes,
  base64ToBytes,
  CANTON_PRIVY_ACCESS_TOKEN_HEADER,
  CANTON_PRIVY_IDENTITY_TOKEN_HEADER,
  buildCantonExternalPartyAuthorizationMessage,
  buildCantonPartyAuthorizationMessage,
  buildCantonPartyId,
  bytesToBase58,
  bytesToBase64,
  bytesToHex,
  CANTON_PRIVY_AUTO_SIGN_UI_OPTIONS,
  canonicalizeCantonAuthorizationPayload,
  assertCantonSigningWallet,
  type CantonPrivyWalletCandidate,
  chooseCantonSigningWallet,
  chooseRecoveredCantonWalletParty,
  createCantonPrivyAuthHeaders,
  createCantonPartyIdPrefixHint,
  createSolanaPrivyCantonWalletCandidate,
  createSolanaPrivyCantonWalletCandidateForMode,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveSolanaAddressFromEd25519PublicKeyBase64,
  ed25519PublicKeyToDerX509Base64,
  extractCantonPartyIdPrefix,
  extractCantonPartyIdPublicKeyFingerprint,
  findCantonBalanceAmount,
  findPrivyLinkedSolanaWalletAccount,
  formatCantonBalance,
  getCantonPartyIdPrefixError,
  getCantonPrivySigningStatus,
  getPrivyLinkedAccounts,
  getVerifiedPrivyEmail,
  getVerifiedPrivyLinkedAccountEmail,
  hashCantonPartyAuthorizationPayload,
  hexToBytes,
  isPrivyLinkedSolanaPublicKey,
  normalizeBase64Key,
  normalizeCantonCcAmount,
  normalizeCantonPartyIdPrefix,
  normalizeCantonTransferDescription,
  normalizeEd25519PublicKeyBase64,
  normalizePrivySignatureResult,
  normalizePrivySignatureResultBytes,
  normalizePrivyUserIdentity,
  normalizePrivyUserId,
  normalizePrivyWalletExternalId,
  normalizePrivyWalletIdentity,
  parseCantonCcAmountMicros,
  recoverCantonWalletParties,
  shortenCantonIdentifier,
  shortenCantonPartyId,
  signCantonHashWithPrivy,
  solanaAddressToPublicKeyBase64,
  withPrivySigningTimeout,
} from "../src/index.js";
import {
  CANTON_WALLET_ROUTE_METHODS,
  createCantonWalletClient,
  createCantonWalletRoutePaths,
} from "../src/client.js";
import {
  createCantonWalletRouteSchemas,
  normalizeCantonWalletTransferDescription,
} from "../src/contracts.js";
import {
  assertCantonPartyMatchesPublicKey,
  assertCantonExternalPartyAuthorizationSignature,
  assertCantonExternalPartyAuthorizationSignatureAsync,
  assertCantonPartyAuthorizationSignature,
  assertCantonPartyAuthorizationSignatureAsync,
  assertPrivyIdentityLinkedSolanaPublicKey,
  assertPrivyIdentityToken,
  assertPrivyLinkedSolanaPublicKey,
  buildCantonPrivyStakeholderWalletExternalId,
  buildCantonPrivyStakeholderWalletExternalIdCandidates,
  CantonPrivyExternalPartySigningError,
  CantonPrivyServerAuthorizationError,
  createCantonPrivyExternalPartySigner,
  createCantonExternalPartyAuthorizationVerificationRequest,
  createCantonPartyAuthorizationVerificationRequest,
  decodeCantonPrivyStellarPublicKey,
  ensureCantonPrivyStakeholderWallet,
  getCantonPrivyStellarWalletPublicKeyBase64,
} from "../src/server.js";

const stellarWallet: CantonPrivyWalletCandidate = {
  address: "GABC",
  chainType: "stellar",
  publicKeyBase64: "abc===",
  signHashHex: async () => "signed-by-stellar",
};

const solanaWallet: CantonPrivyWalletCandidate = {
  address: "So111",
  chainType: "solana",
  publicKeyBase64: "def",
  signHashHex: async () => "signed-by-solana",
};

const ZERO_ED25519_PUBLIC_KEY_HEX = "00".repeat(32);
const ZERO_ED25519_PUBLIC_KEY_BASE64 = bytesToBase64(
  hexToBytes(ZERO_ED25519_PUBLIC_KEY_HEX),
);
const ZERO_ED25519_PARTY_ID = `external::${deriveCantonEd25519PublicKeyFingerprint(
  ZERO_ED25519_PUBLIC_KEY_BASE64,
)}`;

afterEach(() => {
  vi.useRealTimers();
});

describe("@fairmint/canton-privy-sdk", () => {
  test("normalizes base64 keys before comparing registered Canton signers", () => {
    expect(normalizeBase64Key(" abc==\n")).toBe("abc");
    expect(normalizeBase64Key("   ")).toBeNull();
    expect(normalizeBase64Key("not a base64 key!")).toBeNull();
  });

  test("chooses the wallet matching the registered Canton public key", () => {
    const selected = chooseCantonSigningWallet([stellarWallet, solanaWallet], {
      registeredPublicKeyBase64: "def===",
      preferredChainType: "stellar",
    });
    expect(selected).toBe(solanaWallet);
  });

  test("does not fall back to a different signer when a registered key is present", () => {
    const selected = chooseCantonSigningWallet([stellarWallet, solanaWallet], {
      registeredPublicKeyBase64: "missing",
      preferredChainType: "stellar",
    });
    expect(selected).toBeNull();
  });

  test("does not fall back when registered signer data is malformed", () => {
    const selected = chooseCantonSigningWallet([stellarWallet, solanaWallet], {
      registeredPublicKeyBase64: "not a base64 key!",
      preferredChainType: "stellar",
    });
    expect(selected).toBeNull();
  });

  test("fails closed when multiple wallets match the registered public key", () => {
    const duplicateKeyWallet: CantonPrivyWalletCandidate = {
      address: "So222",
      chainType: "solana",
      publicKeyBase64: "def===",
      signHashHex: async () => "signed-by-duplicate",
    };

    expect(
      chooseCantonSigningWallet([solanaWallet, duplicateKeyWallet], {
        registeredPublicKeyBase64: "def",
      }),
    ).toBeNull();
  });

  test("chooses a single preferred chain signer when no registered public key is known", () => {
    const selected = chooseCantonSigningWallet([stellarWallet, solanaWallet], {
      preferredChainType: "stellar",
    });
    expect(selected).toBe(stellarWallet);
    expect(chooseCantonSigningWallet([])).toBeNull();
  });

  test("fails closed when signer selection is ambiguous", () => {
    const secondStellarWallet: CantonPrivyWalletCandidate = {
      address: "GDEF",
      chainType: "stellar",
      publicKeyBase64: "ghi",
      signHashHex: async () => "signed-by-second-stellar",
    };

    expect(chooseCantonSigningWallet([stellarWallet, solanaWallet])).toBeNull();
    expect(
      chooseCantonSigningWallet([stellarWallet, secondStellarWallet], {
        preferredChainType: "stellar",
      }),
    ).toBeNull();
  });

  test("ignores wallet candidates without signing material", () => {
    const missingSigner: CantonPrivyWalletCandidate = {
      address: "GNOPE",
      chainType: "stellar",
      publicKeyBase64: "abc",
    };

    expect(
      chooseCantonSigningWallet([missingSigner, solanaWallet], {
        registeredPublicKeyBase64: "abc",
      }),
    ).toBeNull();
    expect(chooseCantonSigningWallet([missingSigner, solanaWallet])).toBe(
      solanaWallet,
    );
  });

  test("encodes and decodes Canton signing bytes for Solana wallets", () => {
    expect([...hexToBytes("0a0F")]).toEqual([10, 15]);
    expect(bytesToHex(new Uint8Array([10, 15]))).toBe("0a0f");
    expect(bytesToBase64(new Uint8Array([1, 2, 3]))).toBe("AQID");
    expect([...base64ToBytes("AQID")]).toEqual([1, 2, 3]);
    expect([...base58ToBytes("11111111111111111111111111111111")]).toEqual(
      new Array(32).fill(0),
    );
    expect([...base58ToBytes("12")]).toEqual([0, 1]);
    expect(bytesToBase58(new Uint8Array(32))).toBe(
      "11111111111111111111111111111111",
    );
    const paddedPublicKey = new Uint8Array(32);
    paddedPublicKey[31] = 1;
    const canonicalPaddedAddress = bytesToBase58(paddedPublicKey);
    expect(canonicalPaddedAddress).toBe("11111111111111111111111111111112");
    expect(solanaAddressToPublicKeyBase64(canonicalPaddedAddress)).toBe(
      bytesToBase64(paddedPublicKey),
    );
    expect(
      solanaAddressToPublicKeyBase64("11111111111111111111111111111111"),
    ).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    expect(() => solanaAddressToPublicKeyBase64("2")).toThrow(
      "Solana public keys must decode to exactly 32 bytes; got 1.",
    );
    expect(() =>
      solanaAddressToPublicKeyBase64("111111111111111111111111111111111"),
    ).toThrow("Solana public keys must decode to exactly 32 bytes; got 33.");
  });

  test("derives Canton Ed25519 public key fingerprints without a node call", () => {
    expect(
      deriveCantonEd25519PublicKeyFingerprint(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ),
    ).toBe(
      "1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d",
    );
  });

  test("normalizes raw and DER-wrapped Ed25519 public keys", () => {
    const rawPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const derPublicKey = ed25519PublicKeyToDerX509Base64(rawPublicKey);
    expect(normalizeEd25519PublicKeyBase64(derPublicKey)).toBe(rawPublicKey);
    expect(deriveCantonEd25519PublicKeyFingerprint(derPublicKey)).toBe(
      deriveCantonEd25519PublicKeyFingerprint(rawPublicKey),
    );
  });

  test("converts Ed25519 public keys back to Solana addresses", () => {
    expect(
      deriveSolanaAddressFromEd25519PublicKeyBase64(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ),
    ).toBe("11111111111111111111111111111111");
  });

  test("builds backend authorization messages signed by Privy", () => {
    expect(
      buildCantonPartyAuthorizationMessage({
        userId: "app-user-1",
        privyId: "did:privy:user-1",
        provider: "5n",
        network: "devnet",
        partyId: "party::fingerprint",
        action: "active-contracts",
        payload: { limit: 20, templateIds: [], includeCreatedEventBlob: true },
      }),
    ).toBe(
      [
        "Canton wallet authorization",
        "version:2",
        "action:active-contracts",
        "provider:5n",
        "network:devnet",
        "party:party::fingerprint",
        "user:app-user-1",
        "privy:did:privy:user-1",
        `payloadSha256:${hashCantonPartyAuthorizationPayload({
          limit: 20,
          templateIds: [],
          includeCreatedEventBlob: true,
        })}`,
      ].join("\n"),
    );
  });

  test("builds external-party onboarding authorization messages signed by Privy", () => {
    expect(
      buildCantonExternalPartyAuthorizationMessage({
        userId: "app-user-1",
        privyId: "did:privy:user-1",
        provider: "5n",
        network: "devnet",
        externalParty: "Nick",
        action: "external-party-prepare",
        payload: { partyName: "Nick", publicKeyBase64: "pub-key" },
      }),
    ).toBe(
      [
        "Canton wallet authorization",
        "version:2",
        "action:external-party-prepare",
        "provider:5n",
        "network:devnet",
        "externalParty:Nick",
        "user:app-user-1",
        "privy:did:privy:user-1",
        `payloadSha256:${hashCantonPartyAuthorizationPayload({
          partyName: "Nick",
          publicKeyBase64: "pub-key",
        })}`,
      ].join("\n"),
    );
  });

  test("rejects line breaks in legacy authorization-message fields", () => {
    const input = {
      userId: "app-user-1",
      privyId: "did:privy:user-1",
      provider: "5n",
      network: "devnet",
      partyId: "party::fingerprint",
      action: "balance",
      payload: { note: "payloads may contain\nline breaks" },
    };

    expect(buildCantonPartyAuthorizationMessage(input)).toContain(
      "action:balance\nprovider:5n",
    );
    for (const invalidInput of [
      { ...input, action: "balance\nprovider:attacker" },
      { ...input, provider: "5n\rnetwork:attacker" },
      { ...input, network: "devnet\nparty:attacker" },
      { ...input, partyId: "party::fingerprint\ruser:attacker" },
      { ...input, userId: "app-user-1\nprivy:attacker" },
      { ...input, privyId: "did:privy:user-1\rpayloadSha256:attacker" },
      { ...input, messageTitle: "Canton wallet authorization\nversion:3" },
    ]) {
      expect(() => buildCantonPartyAuthorizationMessage(invalidInput)).toThrow(
        "must not contain carriage returns or newlines",
      );
    }
    expect(() =>
      buildCantonExternalPartyAuthorizationMessage({
        ...input,
        externalParty: "external\nuser:attacker",
      }),
    ).toThrow("must not contain carriage returns or newlines");
  });

  test("hashes Canton authorization payloads canonically", () => {
    expect(
      canonicalizeCantonAuthorizationPayload({ b: 2, a: { d: 4, c: 3 } }),
    ).toBe('{"a":{"c":3,"d":4},"b":2}');
    expect(
      hashCantonPartyAuthorizationPayload({ b: 2, a: { d: 4, c: 3 } }),
    ).toBe(hashCantonPartyAuthorizationPayload({ a: { c: 3, d: 4 }, b: 2 }));
    expect(hashCantonPartyAuthorizationPayload({ amount: 1 })).not.toBe(
      hashCantonPartyAuthorizationPayload({ amount: 2 }),
    );
  });

  test("adapts a Privy Solana wallet to sign Canton hashes after browser approval", async () => {
    const wallet = {
      address: "11111111111111111111111111111111",
      standardWallet: { name: "Privy" },
    };
    const calls: {
      message: Uint8Array;
      options?: { uiOptions?: { showWalletUIs?: boolean; title?: string } };
      wallet: typeof wallet;
    }[] = [];
    const candidate = createSolanaPrivyCantonWalletCandidate(
      wallet,
      async (input) => {
        calls.push(input);
        return { signature: new Uint8Array([222, 173, 190, 239]) };
      },
    );

    await expect(candidate.signHashHex?.("deadbeef")).resolves.toBe("3q2+7w==");
    expect(candidate.publicKeyBase64).toBe(
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    );
    expect(candidate.label).toBe("Privy");
    const firstCall = calls[0];
    expect(firstCall).toBeDefined();
    if (!firstCall) throw new Error("Expected first Privy signing call.");
    expect([...firstCall.message]).toEqual([222, 173, 190, 239]);
    expect(firstCall.wallet).toBe(wallet);
    expect(firstCall.options?.uiOptions).toMatchObject({
      showWalletUIs: true,
      title: "Approve Canton signature",
    });
    await expect(
      candidate.signHashHex?.("feedface", {
        buttonText: "Sign and send CC",
        description: "Approve sending 1 CC.",
        title: "Send CC",
      }),
    ).resolves.toBe("3q2+7w==");
    const secondCall = calls[1];
    expect(secondCall).toBeDefined();
    if (!secondCall) throw new Error("Expected second Privy signing call.");
    expect(secondCall.options?.uiOptions).toMatchObject({
      buttonText: "Sign and send CC",
      description: "Approve sending 1 CC.",
      showWalletUIs: true,
      title: "Send CC",
    });
    expect(calls).toHaveLength(2);
  });

  test("asserts and signs with Canton signing wallet candidates", async () => {
    const signHashHex = vi.fn(async () => "c2lnbmF0dXJl");
    const wallet: CantonPrivyWalletCandidate = {
      address: "So111",
      chainType: "solana",
      publicKeyBase64: "pub",
      signHashHex,
    };

    expect(assertCantonSigningWallet(wallet)).toBe(wallet);
    await expect(
      signCantonHashWithPrivy(wallet, "deadbeef", { title: "Send CC" }),
    ).resolves.toEqual({
      publicKeyBase64: "pub",
      signatureBase64: "c2lnbmF0dXJl",
    });
    expect(signHashHex).toHaveBeenCalledWith("deadbeef", { title: "Send CC" });
    expect(() =>
      assertCantonSigningWallet({
        address: "So222",
        chainType: "solana",
        publicKeyBase64: null,
      }),
    ).toThrow("Select a Canton signing wallet");
  });

  test("normalizes Privy signature results from common return shapes", () => {
    expect(
      normalizePrivySignatureResult({ signature: new Uint8Array([1, 2, 3]) }),
    ).toBe("AQID");
    expect(normalizePrivySignatureResult([255, 0])).toBe("/wA=");
    expect(normalizePrivySignatureResult("AQID")).toBe("AQID");
    expect([
      ...normalizePrivySignatureResultBytes(
        new Uint8Array([222, 173, 190, 239]).buffer,
      ),
    ]).toEqual([222, 173, 190, 239]);
    expect(() => normalizePrivySignatureResult({})).toThrow(
      "Privy signature result did not include signature bytes.",
    );
  });

  test("passes Privy auto-sign UI options through to Solana signing", async () => {
    const wallet = {
      address: "11111111111111111111111111111111",
      standardWallet: { name: "Privy" },
    };
    const calls: {
      message: Uint8Array;
      options?: { uiOptions?: { showWalletUIs?: boolean; title?: string } };
      wallet: typeof wallet;
    }[] = [];
    const candidate = createSolanaPrivyCantonWalletCandidate(
      wallet,
      async (input) => {
        calls.push(input);
        return { signature: new Uint8Array([222, 173, 190, 239]) };
      },
      {
        defaultUiOptions: CANTON_PRIVY_AUTO_SIGN_UI_OPTIONS,
      },
    );

    await expect(
      candidate.signHashHex?.("deadbeef", {
        title: "Approve without wallet modal",
      }),
    ).resolves.toBe("3q2+7w==");
    const firstCall = calls[0];
    expect(firstCall).toBeDefined();
    if (!firstCall) throw new Error("Expected first Privy signing call.");
    expect([...firstCall.message]).toEqual([222, 173, 190, 239]);
    expect(firstCall.options?.uiOptions).toMatchObject({
      showWalletUIs: false,
      title: "Approve without wallet modal",
    });
  });

  test("adapts a Privy Solana wallet by signing mode", async () => {
    const wallet = {
      address: "11111111111111111111111111111111",
      standardWallet: { name: "Privy" },
    };
    const calls: {
      options?: { uiOptions?: { showWalletUIs?: boolean; title?: string } };
    }[] = [];
    const candidate = createSolanaPrivyCantonWalletCandidateForMode(
      wallet,
      async (input) => {
        calls.push(input);
        return { signature: new Uint8Array([1, 2, 3]) };
      },
      {
        signingMode: "auto",
        defaultUiOptions: { title: "Auto Canton approval" },
      },
    );

    await expect(candidate.signHashHex?.("deadbeef")).resolves.toBe("AQID");
    expect(calls[0]?.options?.uiOptions).toMatchObject({
      showWalletUIs: false,
      title: "Auto Canton approval",
    });
    expect(
      getCantonPrivySigningStatus("the prepared transfer hash", "auto"),
    ).toBe(
      "Auto-signing the prepared transfer hash with the logged-in Privy wallet.",
    );
    expect(
      getCantonPrivySigningStatus("the prepared transfer hash", "prompt"),
    ).toBe("Open Privy to approve the prepared transfer hash.");
  });

  test("normalizes Canton party prefixes and display labels", () => {
    expect(
      createCantonPartyIdPrefixHint({
        namespace: "fairmint",
        walletAddress: "Diz3 ajBku/NFDNYsCXwitEopUqzm8gwYkhjgLTuv5rrqK",
        label: "ignored@example.com",
      }),
    ).toBe("fairmint-Diz3-ajBku-NFDNYsCXwitEopUqzm8gwYkhjgLTuv5rrqK");
    expect(
      createCantonPartyIdPrefixHint({ label: "Nick+demo@example.com" }),
    ).toBe("Nick-demo-example-com");
    expect(
      createCantonPartyIdPrefixHint({ maxLength: 5, fallback: "fallback" }),
    ).toBe("fallb");
    expect(getCantonPartyIdPrefixError("bad::prefix")).toContain("reserved");
    expect(normalizeCantonPartyIdPrefix("  test-prefix ")).toBe("test-prefix");
    expect(() => normalizeCantonPartyIdPrefix(" ")).toThrow(
      "Enter a Party ID prefix",
    );
    expect(() => normalizeCantonPartyIdPrefix("bad::prefix")).toThrow(
      "reserved",
    );
    expect(extractCantonPartyIdPrefix("privy-test::1220abcd")).toBe(
      "privy-test",
    );
    expect(
      extractCantonPartyIdPublicKeyFingerprint("privy-test::1220abcd"),
    ).toBe("1220abcd");
    expect(extractCantonPartyIdPublicKeyFingerprint("missing")).toBeNull();
    expect(extractCantonPartyIdPrefix("missing-separator")).toBeNull();
    expect(buildCantonPartyId(" privy-test ", "1220abcd")).toBe(
      "privy-test::1220abcd",
    );
    expect(shortenCantonIdentifier("1234567890abcdef")).toBe("123456...abcdef");
    expect(shortenCantonPartyId("privy-test::12206f95ba6241f17199")).toBe(
      "privy-test::...7199",
    );
  });

  test("normalizes CC amounts and transfer descriptions", () => {
    expect(normalizeCantonCcAmount(" 5.123456 ")).toBe("5.123456");
    expect(parseCantonCcAmountMicros("5.1")).toBe(5_100_000n);
    expect(parseCantonCcAmountMicros("0")).toBe(0n);
    expect(
      normalizeCantonCcAmount("5", {
        maxAmount: "10",
      }),
    ).toBe("5");
    expect(() =>
      normalizeCantonCcAmount("10.000001", {
        maxAmount: "10",
        maxAmountFailureMessage: "Too much CC.",
      }),
    ).toThrow("Too much CC.");
    expect(() => normalizeCantonCcAmount("0")).toThrow(
      "Enter a positive CC amount",
    );
    expect(() => normalizeCantonCcAmount("1.1234567")).toThrow(
      "Enter a positive CC amount",
    );
    expect(normalizeCantonTransferDescription(" memo ")).toBe("memo");
    expect(normalizeCantonTransferDescription("   ")).toBeNull();
    expect(normalizeCantonTransferDescription(undefined)).toBeNull();
  });

  test("times out stalled Privy signing prompts", async () => {
    vi.useFakeTimers();

    const signaturePromise = withPrivySigningTimeout(
      new Promise<never>(() => {}),
      5_000,
    );
    const assertion = expect(signaturePromise).rejects.toThrow(
      "Privy signing did not complete. Check for the Privy prompt, approve or cancel it, then retry.",
    );
    await vi.advanceTimersByTimeAsync(5_000);

    await assertion;
  });

  test("checks whether a public key belongs to a linked Privy Solana wallet", () => {
    const linkedAccounts = [
      { type: "wallet", chain_type: "ethereum", address: "0x123" },
      {
        type: "wallet",
        chain_type: "solana",
        address: "11111111111111111111111111111111",
      },
    ];
    const identity = {
      linked_accounts: JSON.stringify(linkedAccounts),
    };

    expect(getPrivyLinkedAccounts(identity)).toEqual(linkedAccounts);
    expect(
      isPrivyLinkedSolanaPublicKey(
        identity,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      ),
    ).toBe(true);
    expect(
      findPrivyLinkedSolanaWalletAccount(
        identity,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      )?.address,
    ).toBe("11111111111111111111111111111111");
    expect(
      isPrivyLinkedSolanaPublicKey(
        identity,
        bytesToBase64(new Uint8Array(32).fill(1)),
      ),
    ).toBe(false);
    expect(isPrivyLinkedSolanaPublicKey(identity, "not a base64 key!")).toBe(
      false,
    );
  });

  test("extracts verified Privy linked account emails", () => {
    const verifiedEmailAccount = {
      type: "email",
      address: " Nick@Fairmint.CO ",
      email_verified: true,
    };
    const verifiedOAuthAccount = {
      type: "google_oauth",
      email: "investor@example.com",
      lv: "172800",
    };
    const unverifiedEmailAccount = {
      type: "email",
      address: "unverified@fairmint.co",
    };
    const identity = {
      linked_accounts: JSON.stringify([
        unverifiedEmailAccount,
        verifiedEmailAccount,
        verifiedOAuthAccount,
      ]),
    };

    expect(getVerifiedPrivyLinkedAccountEmail(verifiedEmailAccount)).toBe(
      "nick@fairmint.co",
    );
    expect(getVerifiedPrivyLinkedAccountEmail(verifiedOAuthAccount)).toBe(
      "investor@example.com",
    );
    expect(
      getVerifiedPrivyLinkedAccountEmail(unverifiedEmailAccount),
    ).toBeNull();
    expect(getVerifiedPrivyEmail(identity)).toBe("nick@fairmint.co");
    expect(
      getVerifiedPrivyEmail(identity, { allowedDomain: "@example.com" }),
    ).toBe("investor@example.com");
    expect(
      getVerifiedPrivyEmail(identity, { allowedDomain: " FAIRmint.co " }),
    ).toBe("nick@fairmint.co");
    expect(
      getVerifiedPrivyEmail(
        {
          linked_accounts: [
            {
              type: "email",
              address: "attacker@evilfairmint.co",
              email_verified: true,
            },
          ],
        },
        { allowedDomain: "fairmint.co" },
      ),
    ).toBeNull();
    expect(
      getVerifiedPrivyEmail(identity, { allowedDomain: "@missing.example" }),
    ).toBeNull();
  });

  test("creates Privy auth headers and normalizes user identities", () => {
    expect(
      createCantonPrivyAuthHeaders({
        accessToken: " access-token ",
        identityToken: " identity-token ",
      }),
    ).toEqual({
      [CANTON_PRIVY_ACCESS_TOKEN_HEADER]: "access-token",
      [CANTON_PRIVY_IDENTITY_TOKEN_HEADER]: "identity-token",
    });
    expect(
      createCantonPrivyAuthHeaders({
        accessToken: "access-token",
        identityToken: " ",
      }),
    ).toEqual({
      [CANTON_PRIVY_ACCESS_TOKEN_HEADER]: "access-token",
    });
    expect(() => createCantonPrivyAuthHeaders({ accessToken: " " })).toThrow(
      "Privy access token is required",
    );

    const linkedAccounts = [{ type: "wallet", chain_type: "solana" }];
    expect(normalizePrivyUserId(" did:privy:user-1 ")).toBe("did:privy:user-1");
    expect(normalizePrivyWalletExternalId(" external-id ")).toBe("external-id");
    expect(
      normalizePrivyUserIdentity({
        id: " did:privy:user-1 ",
        linkedAccounts,
        custom_metadata: { role: "demo" },
      }),
    ).toEqual({
      id: "did:privy:user-1",
      linked_accounts: linkedAccounts,
      custom_metadata: { role: "demo" },
    });
    expect(
      normalizePrivyUserIdentity({ privy_id: " did:privy:user-2 " }),
    ).toEqual({
      id: "did:privy:user-2",
      linked_accounts: [],
    });
    expect(normalizePrivyUserIdentity({ id: "" })).toBeNull();
    expect(
      normalizePrivyWalletIdentity({
        id: " wallet-1 ",
        address: " GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ",
        chainType: " Stellar ",
        externalId: " external-1 ",
        publicKey: " pub-key ",
      }),
    ).toEqual({
      id: "wallet-1",
      address: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      chain_type: "stellar",
      external_id: "external-1",
      public_key: "pub-key",
    });
  });

  test("extracts raw validator balance amounts for display", () => {
    expect(findCantonBalanceAmount({ effective_unlocked_qty: " 5.25 " })).toBe(
      "5.25",
    );
    expect(
      findCantonBalanceAmount({
        raw: { walletBalance: { totalUnlockedCoin: 3 } },
      }),
    ).toBe("3");
    expect(formatCantonBalance({ balance: { unlockedQty: "2" } })).toBe("2 CC");
    expect(
      formatCantonBalance(
        { balance: { unlockedQty: "2" } },
        { symbol: "Amulet" },
      ),
    ).toBe("2 Amulet");
    expect(findCantonBalanceAmount({ amount: "not-supported" })).toBeNull();
    expect(formatCantonBalance(null)).toBeNull();
  });

  test("merges stored and recovered Canton wallet parties", () => {
    const recovered = recoverCantonWalletParties({
      publicKeyFingerprint: "1220primary",
      storedWallets: [
        {
          partyId: "stored-other::1220other",
          createdAt: "2026-06-01T00:00:00.000Z",
        },
        {
          partyId: " stored-primary::1220primary ",
          createdAt: "2026-06-02T00:00:00.000Z",
        },
        { partyId: "invalid", createdAt: "2026-06-03T00:00:00.000Z" },
      ],
      cantonPartyIds: [
        "stored-primary::1220primary",
        "canton-only::1220x",
        "invalid-canton-party",
      ],
    });
    expect(recovered).toEqual([
      {
        partyId: "stored-primary::1220primary",
        publicKeyFingerprint: "1220primary",
        source: "stored+canton",
        createdAt: "2026-06-02T00:00:00.000Z",
      },
      {
        partyId: "canton-only::1220x",
        publicKeyFingerprint: "1220x",
        source: "canton",
        createdAt: null,
      },
      {
        partyId: "stored-other::1220other",
        publicKeyFingerprint: "1220other",
        source: "stored",
        createdAt: "2026-06-01T00:00:00.000Z",
      },
    ]);
    expect(
      chooseRecoveredCantonWalletParty(
        { publicKeyFingerprint: "1220primary", parties: recovered },
        { partyPrefix: " stored-primary " },
      )?.partyId,
    ).toBe("stored-primary::1220primary");
    expect(
      chooseRecoveredCantonWalletParty({
        publicKeyFingerprint: "1220primary",
        parties: recovered.slice(0, 1),
      })?.partyId,
    ).toBe("stored-primary::1220primary");
    expect(
      chooseRecoveredCantonWalletParty({
        publicKeyFingerprint: "1220primary",
        parties: recovered,
      }),
    ).toBeNull();
  });

  test("shares Canton wallet route schemas across backend and browser clients", () => {
    const providerSchema = z.enum(["5n", "intellect"]).default("5n");
    const schemas = createCantonWalletRouteSchemas({
      providerSchema,
      providerTransferMaxAmount: "10",
    });
    type Provider = z.infer<typeof schemas.providerSchema>;
    const provider: Provider = schemas.connectedSynchronizersInputSchema.parse(
      {},
    ).provider;
    const exactProvider: "5n" | "intellect" = provider;
    expect(exactProvider).toBe("5n");

    expect(
      schemas.externalPartyPrepareInputSchema.parse({
        partyName: " privy-test ",
        publicKeyBase64: " pub ",
      }),
    ).toEqual({
      provider: "5n",
      partyName: "privy-test",
      publicKeyBase64: "pub",
    });
    expect(
      schemas.providerTransferPrepareInputSchema.safeParse({
        provider: "5n",
        receiverPartyId: "party::fingerprint",
        amount: "10.000001",
        publicKeyBase64: "pub",
      }).success,
    ).toBe(false);
    expect(
      schemas.externalPartySubmitInputSchema.safeParse({
        provider: "5n",
        partyId: "party::1220abcd",
        publicKeyBase64: "pub",
        multiHashHex: "not-hex",
        synchronizerId: "sync::id",
        topologyTransactions: ["topology-transaction"],
        multiHashSignatureBase64: "c2ln",
      }).success,
    ).toBe(false);
    expect(
      schemas.externalPartySubmitInputSchema.safeParse({
        provider: "5n",
        partyId: "party::1220abcd",
        publicKeyBase64: "pub",
        multiHashHex: "deadbeef",
        synchronizerId: "sync::id",
        topologyTransactions: [],
        multiHashSignatureBase64: "c2ln",
      }).success,
    ).toBe(false);
    expect(
      schemas.ccTransferSubmitInputSchema.safeParse({
        provider: "5n",
        senderPartyId: "sender::1220abcd",
        receiverPartyId: "receiver::1220abcd",
        amount: "1",
        publicKeyBase64: "pub",
        preparedTransaction: "dHg=",
        preparedTransactionHashHex: "abc",
        transferCommandContractIdPrefix: "transfer-command-prefix",
        nonce: 0,
        expiresAt: "2026-06-25T00:00:00.000Z",
        prepareToken: "prepare-token",
        signatureBase64: "not base64!",
      }).success,
    ).toBe(false);
    expect(
      schemas.transferPreapprovalPrepareInputSchema.parse({
        provider: "5n",
        partyId: "party::1220abcd",
        publicKeyBase64: "pub",
      }).partyId,
    ).toBe("party::1220abcd");
    expect(
      schemas.transferPreapprovalSubmitInputSchema.safeParse({
        provider: "5n",
        partyId: "party::1220abcd",
        publicKeyBase64: "pub",
        setupProposalContractId: "proposal-contract-id",
        preparedTransaction: "dHg=",
        preparedTransactionHashHex: "abc",
        signatureBase64: "c2ln",
      }).success,
    ).toBe(false);
    expect(
      schemas.externalPartyPrepareOutputSchema.parse({
        partyId: "party::1220abcd",
        publicKeyFingerprint: "1220abcd",
        multiHashHex: "deadbeef",
        synchronizerId: "sync::id",
        topologyTransactions: ["topology-transaction"],
        publicKeyFormat: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
        signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
      }).multiHashHex,
    ).toBe("deadbeef");
    expect(normalizeCantonWalletTransferDescription(" memo ")).toBe("memo");
    expect(normalizeCantonWalletTransferDescription("   ")).toBeUndefined();
    expect(
      schemas.sessionOutputSchema.parse({
        userId: "user-1",
        privyId: "did:privy:user-1",
        network: "devnet",
        provider: "5n",
        canPrepareProviderTransfers: true,
        validatorConfigured: false,
      }).provider,
    ).toBe("5n");
    expect(() =>
      createCantonWalletRouteSchemas({
        providerTransferMaxAmount: "not an amount",
      }),
    ).toThrow();
  });

  test("creates a reusable Canton wallet route client", async () => {
    const calls: {
      path: string;
      options: { method?: string; body?: unknown } | undefined;
    }[] = [];
    const client = createCantonWalletClient(
      async (path, options) => {
        calls.push({ path, options });
        return { path } as never;
      },
      { basePath: "/api/investor" },
    );

    await expect(client.fetchCantonWalletSession("5n")).resolves.toEqual({
      path: "/api/investor/canton-wallet/session?provider=5n",
    });
    await client.prepareCantonExternalParty({
      provider: "5n",
      partyName: "privy-test",
      publicKeyBase64: "pub",
    });

    expect(calls).toEqual([
      {
        path: "/api/investor/canton-wallet/session?provider=5n",
        options: { method: "GET" },
      },
      {
        path: "/api/investor/canton-wallet/external-party-prepare",
        options: {
          method: "POST",
          body: {
            provider: "5n",
            partyName: "privy-test",
            publicKeyBase64: "pub",
          },
        },
      },
    ]);
  });

  test("uses GET query parameters for read-only Canton wallet routes", async () => {
    const calls: {
      path: string;
      options: { method?: string; body?: unknown } | undefined;
    }[] = [];
    const client = createCantonWalletClient(
      async (path, options) => {
        calls.push({ path, options });
        return { path } as never;
      },
      { basePath: "/api/onchain/canton", routeBasePath: "/wallet" },
    );

    await client.fetchCantonConnectedSynchronizers({ provider: "5n" });
    await client.fetchCantonWalletParties({
      provider: "intellect",
      publicKeyBase64: "pub+/=",
      partyName: "privy-test",
    });

    expect(CANTON_WALLET_ROUTE_METHODS).toMatchObject({
      connectedSynchronizers: "GET",
      externalPartyPrepare: "POST",
      parties: "GET",
      session: "GET",
      transferPreapprovalPrepare: "POST",
      transferPreapprovalSubmit: "POST",
    });
    expect(calls).toEqual([
      {
        path: "/api/onchain/canton/wallet/connected-synchronizers?provider=5n",
        options: { method: "GET" },
      },
      {
        path: "/api/onchain/canton/wallet/parties?provider=intellect&publicKeyBase64=pub%2B%2F%3D&partyName=privy-test",
        options: { method: "GET" },
      },
    ]);
  });

  test("mounts the Canton wallet route client under an integration path", async () => {
    expect(createCantonWalletRoutePaths("/wallet/").session).toBe(
      "/wallet/session",
    );
    expect(createCantonWalletRoutePaths("/").session).toBe("/session");

    const calls: {
      path: string;
      options: { method?: string; body?: unknown } | undefined;
    }[] = [];
    const client = createCantonWalletClient(
      async (path, options) => {
        calls.push({ path, options });
        return { path } as never;
      },
      { basePath: "/api/onchain/canton", routeBasePath: "/wallet" },
    );

    await expect(client.fetchCantonWalletSession("5n")).resolves.toEqual({
      path: "/api/onchain/canton/wallet/session?provider=5n",
    });
    await client.prepareCantonProviderTransfer({
      provider: "5n",
      receiverPartyId: "privy-test::fingerprint",
      amount: "1",
      publicKeyBase64: "pub",
    });
    await client.prepareCantonTransferPreapproval({
      provider: "5n",
      partyId: "privy-test::fingerprint",
      publicKeyBase64: "pub",
    });
    await client.submitCantonTransferPreapproval({
      provider: "5n",
      partyId: "privy-test::fingerprint",
      publicKeyBase64: "pub",
      setupProposalContractId: "setup-proposal-contract-id",
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: "deadbeef",
      signatureBase64: "c2ln",
    });

    expect(calls).toEqual([
      {
        path: "/api/onchain/canton/wallet/session?provider=5n",
        options: { method: "GET" },
      },
      {
        path: "/api/onchain/canton/wallet/provider-transfer-prepare",
        options: {
          method: "POST",
          body: {
            provider: "5n",
            receiverPartyId: "privy-test::fingerprint",
            amount: "1",
            publicKeyBase64: "pub",
          },
        },
      },
      {
        path: "/api/onchain/canton/wallet/transfer-preapproval-prepare",
        options: {
          method: "POST",
          body: {
            provider: "5n",
            partyId: "privy-test::fingerprint",
            publicKeyBase64: "pub",
          },
        },
      },
      {
        path: "/api/onchain/canton/wallet/transfer-preapproval-submit",
        options: {
          method: "POST",
          body: {
            provider: "5n",
            partyId: "privy-test::fingerprint",
            publicKeyBase64: "pub",
            setupProposalContractId: "setup-proposal-contract-id",
            preparedTransaction: "dHg=",
            preparedTransactionHashHex: "deadbeef",
            signatureBase64: "c2ln",
          },
        },
      },
    ]);
  });

  test("builds reusable server-side Privy authorization verification requests", async () => {
    const publicKeyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const partyId =
      "privy-test::1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d";
    const authorizationContext = {
      userId: "app-user-1",
      privyId: "did:privy:user-1",
      provider: "5n",
      network: "devnet",
    };
    const identity = {
      linked_accounts: [
        {
          type: "wallet",
          chain_type: "solana",
          address: "11111111111111111111111111111111",
        },
      ],
    };

    expect(
      assertPrivyLinkedSolanaPublicKey({
        identityOrAccounts: identity,
        publicKeyBase64,
      }).address,
    ).toBe("11111111111111111111111111111111");
    expect(
      assertPrivyIdentityLinkedSolanaPublicKey({
        identity,
        publicKeyBase64,
      }).address,
    ).toBe("11111111111111111111111111111111");
    expect(assertPrivyIdentityToken(identity)).toBe(identity);
    expect(
      assertCantonPartyMatchesPublicKey({ partyId, publicKeyBase64 }),
    ).toBe(
      "1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d",
    );

    const verification = createCantonPartyAuthorizationVerificationRequest({
      partyId,
      publicKeyBase64,
      ...authorizationContext,
      action: "balance",
      payload: { publicKeyBase64 },
    });
    expect(verification.publicKeyFingerprint).toBe(
      "1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d",
    );
    expect(verification.message).toBe(
      buildCantonPartyAuthorizationMessage({
        partyId,
        ...authorizationContext,
        action: "balance",
        payload: { publicKeyBase64 },
      }),
    );
    expect(verification.message).toContain(
      `payloadSha256:${hashCantonPartyAuthorizationPayload({
        publicKeyBase64,
      })}`,
    );
    expect(new TextDecoder().decode(verification.payload)).toBe(
      verification.message,
    );

    const externalPartyVerification =
      createCantonExternalPartyAuthorizationVerificationRequest({
        publicKeyBase64,
        ...authorizationContext,
        externalParty: "privy-test",
        action: "external-party-prepare",
        payload: { partyName: "privy-test", publicKeyBase64 },
      });
    expect(externalPartyVerification.message).toBe(
      buildCantonExternalPartyAuthorizationMessage({
        ...authorizationContext,
        externalParty: "privy-test",
        action: "external-party-prepare",
        payload: { partyName: "privy-test", publicKeyBase64 },
      }),
    );

    const verifySignature = vi.fn();
    expect(
      assertCantonPartyAuthorizationSignature({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        payload: { publicKeyBase64 },
        authorizationSignatureBase64: "party-signature",
        verifySignature,
      }),
    ).toBe(
      "1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d",
    );
    expect(verifySignature).toHaveBeenCalledWith({
      publicKeyBase64,
      payload: expect.any(Uint8Array),
      signatureBase64: "party-signature",
      failureMessage: "Invalid Canton party authorization signature.",
    });
    const partySignatureCall = verifySignature.mock.calls[0]?.[0];
    expect(partySignatureCall).toBeDefined();
    expect(new TextDecoder().decode(partySignatureCall?.payload)).toContain(
      "party:privy-test::",
    );

    assertCantonExternalPartyAuthorizationSignature({
      publicKeyBase64,
      ...authorizationContext,
      externalParty: "privy-test",
      action: "external-party-prepare",
      payload: { partyName: "privy-test", publicKeyBase64 },
      authorizationSignatureBase64: "external-signature",
      signatureFailureMessage: "Custom failure.",
      verifySignature,
    });
    expect(verifySignature).toHaveBeenLastCalledWith({
      publicKeyBase64,
      payload: expect.any(Uint8Array),
      signatureBase64: "external-signature",
      failureMessage: "Custom failure.",
    });

    expect(() =>
      assertPrivyLinkedSolanaPublicKey({
        identityOrAccounts: { linked_accounts: [] },
        publicKeyBase64,
      }),
    ).toThrow(CantonPrivyServerAuthorizationError);
    expect(() =>
      assertPrivyLinkedSolanaPublicKey({
        identityOrAccounts: { linked_accounts: [] },
        publicKeyBase64,
        failureMessage: "Custom linked wallet failure.",
      }),
    ).toThrow("Custom linked wallet failure.");
    expect(() => assertPrivyIdentityToken(null)).toThrow(
      "Privy identity token is required for Canton wallet actions.",
    );
    expect(() =>
      assertPrivyIdentityLinkedSolanaPublicKey({
        identity: null,
        publicKeyBase64,
        identityRequiredMessage: "Custom identity failure.",
      }),
    ).toThrow("Custom identity failure.");
    expect(() =>
      assertPrivyIdentityLinkedSolanaPublicKey({
        identity: { linked_accounts: [] },
        publicKeyBase64,
        linkedPublicKeyRequiredMessage: "Custom linked wallet failure.",
      }),
    ).toThrow("Custom linked wallet failure.");
    expect(() =>
      assertCantonPartyMatchesPublicKey({
        partyId: "privy-test::bad",
        publicKeyBase64,
      }),
    ).toThrow(CantonPrivyServerAuthorizationError);
    expect(() =>
      createCantonPartyAuthorizationVerificationRequest({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        publicKeyFingerprint: "1220bad",
        payload: { publicKeyBase64 },
      }),
    ).toThrow(CantonPrivyServerAuthorizationError);
  });

  test("builds deterministic stakeholder Privy wallet external IDs", () => {
    expect(
      buildCantonPrivyStakeholderWalletExternalId({
        network: "devnet",
        provider: "5n",
        ownerId: "00000000-0000-4000-8000-000000000101",
      }),
    ).toBe("canton_kq2_devnet_5n_00000000000040008000000000000101");
    expect(
      buildCantonPrivyStakeholderWalletExternalId({
        network: "devnet",
        provider: "5n",
        ownerId: "00000000-0000-4000-8000-000000000101",
        nonce: "retry1",
      }),
    ).toBe("canton_kq2_devnet_5n_00000000000040008000000000000101_retry1");
    expect(
      buildCantonPrivyStakeholderWalletExternalIdCandidates({
        network: "devnet",
        provider: "5n",
        ownerId: "owner-1",
        recoveryNonces: ["retry1"],
      }),
    ).toEqual([
      "canton_kq2_devnet_5n_owner1",
      "canton_kq2_devnet_5n_owner1_retry1",
    ]);
    expect(() =>
      buildCantonPrivyStakeholderWalletExternalId({
        network: "devnet",
        provider: "5n",
        ownerId: "owner-1",
        nonce: "retry1",
        maxLength: 7,
      }),
    ).toThrow("maxLength must be greater than nonce suffix length");
  });

  test("decodes Privy Stellar wallet public keys from address, public_key, and raw encodings", () => {
    const zeroPublicKeyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const zeroStellarAddress =
      "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    expect(
      bytesToBase64(decodeCantonPrivyStellarPublicKey("00".repeat(32))),
    ).toBe(zeroPublicKeyBase64);
    expect(
      bytesToBase64(decodeCantonPrivyStellarPublicKey(zeroPublicKeyBase64)),
    ).toBe(zeroPublicKeyBase64);
    expect(
      bytesToBase64(decodeCantonPrivyStellarPublicKey(zeroStellarAddress)),
    ).toBe(zeroPublicKeyBase64);
    expect(
      getCantonPrivyStellarWalletPublicKeyBase64({
        id: "wallet-1",
        address: zeroStellarAddress,
        chain_type: "stellar",
        public_key: "0x" + "00".repeat(32),
      }),
    ).toBe(zeroPublicKeyBase64);
    expect(() =>
      getCantonPrivyStellarWalletPublicKeyBase64({
        id: "wallet-1",
        address: zeroStellarAddress,
        chain_type: "stellar",
        public_key: "11".repeat(32),
      }),
    ).toThrow(CantonPrivyExternalPartySigningError);
    expect(() =>
      getCantonPrivyStellarWalletPublicKeyBase64({
        id: "wallet-1",
        chain_type: "solana",
        public_key: "00".repeat(32),
      }),
    ).toThrow("must be a Stellar wallet");
  });

  test("creates an idempotent Privy rawSign adapter for Canton external parties", async () => {
    const publicKeyHex =
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const publicKeyBase64 = bytesToBase64(hexToBytes(publicKeyHex));
    const publicKeyFingerprint =
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
    const partyId = `external::${publicKeyFingerprint}`;
    const idempotencyKeys: string[] = [];
    const rawSign = vi.fn(
      async (
        _walletId: string,
        request: { readonly idempotency_key: string },
      ) => {
        idempotencyKeys.push(request.idempotency_key);
        return {
          signature:
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
          encoding: "hex",
        };
      },
    );
    const signer = createCantonPrivyExternalPartySigner({
      wallet: {
        id: "wallet-1",
        chain_type: "stellar",
        public_key: publicKeyHex,
        authorization_context: {
          authorization_private_keys: [" auth-private-key "],
        },
      },
      wallets: { rawSign },
    });

    expect(signer).toMatchObject({
      walletId: "wallet-1",
      publicKeyBase64,
    });
    await expect(
      signer.signMultiHash({
        partyId,
        publicKeyFingerprint,
        multiHashHex: "0x72",
      }),
    ).resolves.toEqual({
      signatureHex:
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    });
    expect(rawSign).toHaveBeenCalledWith("wallet-1", {
      params: { hash: "0x72" },
      idempotency_key: expect.stringMatching(/^canton_party_v2_[0-9a-f]{48}$/),
      authorization_context: {
        authorization_private_keys: ["auth-private-key"],
      },
    });

    await signer.signMultiHash({ partyId, multiHashHex: "72" });
    await expect(
      signer.signMultiHash({ partyId, multiHashHex: "73" }),
    ).rejects.toMatchObject({ code: "PRIVY_RAW_SIGN_INVALID_SIGNATURE" });
    expect(idempotencyKeys[0]).toBe(idempotencyKeys[1]);
    expect(idempotencyKeys[2]).not.toBe(idempotencyKeys[0]);
  });

  test("binds managed Privy signing to the wallet key, fingerprint, and party", async () => {
    const rawSign = vi.fn(async () => ({
      signature: "ab".repeat(64),
      encoding: "hex",
    }));
    const signer = createCantonPrivyExternalPartySigner({
      wallet: {
        id: "wallet-1",
        chain_type: "stellar",
        public_key: ZERO_ED25519_PUBLIC_KEY_HEX,
      },
      wallets: { rawSign },
    });

    await expect(
      signer.signMultiHash({
        partyId: "external::wrong-fingerprint",
        multiHashHex: "deadbeef",
      }),
    ).rejects.toMatchObject({ code: "CANTON_PARTY_PUBLIC_KEY_MISMATCH" });
    await expect(
      signer.signMultiHash({
        partyId: ZERO_ED25519_PARTY_ID,
        publicKeyFingerprint: "wrong-fingerprint",
        multiHashHex: "deadbeef",
      }),
    ).rejects.toMatchObject({ code: "CANTON_PARTY_PUBLIC_KEY_MISMATCH" });
    expect(rawSign).not.toHaveBeenCalled();
  });

  test("sanitizes Privy rawSign failures from the external-party signer", async () => {
    const onSigningError = vi.fn();
    const signer = createCantonPrivyExternalPartySigner({
      wallet: {
        id: "wallet-1",
        chain_type: "stellar",
        public_key: "00".repeat(32),
      },
      wallets: {
        rawSign: vi.fn(async () => {
          throw new Error("secret Privy failure details");
        }),
      },
      onSigningError,
    });

    await expect(
      signer.signMultiHash({
        partyId: ZERO_ED25519_PARTY_ID,
        multiHashHex: "deadbeef",
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_RAW_SIGN_FAILED",
      message: "Privy raw_sign failed: external signing request failed.",
      context: {
        walletId: "wallet-1",
        walletChainType: "stellar",
        multiHashBytes: 4,
      },
    });
    await expect(
      signer.signMultiHash({
        partyId: ZERO_ED25519_PARTY_ID,
        multiHashHex: "deadbeef",
      }),
    ).rejects.not.toThrow("secret Privy failure details");
    expect(onSigningError).toHaveBeenCalledWith({
      walletId: "wallet-1",
      walletChainType: "stellar",
      multiHashBytes: 4,
    });
  });

  test("rejects invalid Privy rawSign signatures before submitting to Canton", async () => {
    const signer = createCantonPrivyExternalPartySigner({
      wallet: {
        id: "wallet-1",
        chain_type: "stellar",
        public_key: "00".repeat(32),
      },
      wallets: {
        rawSign: vi.fn(async () => ({ signature: "abcd", encoding: "hex" })),
      },
    });

    await expect(
      signer.signMultiHash({
        partyId: ZERO_ED25519_PARTY_ID,
        multiHashHex: "deadbeef",
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_RAW_SIGN_INVALID_SIGNATURE",
      message: "Privy raw_sign must return a 64-byte Ed25519 signature.",
    });
  });

  test("reuses an existing stakeholder Privy wallet without creating key quorum resources", async () => {
    const externalId = buildCantonPrivyStakeholderWalletExternalId({
      network: "devnet",
      provider: "5n",
      ownerId: "owner-1",
    });
    const wallets = {
      list: vi.fn(async function* () {
        yield {
          id: " wallet-existing ",
          address: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          chain_type: "stellar",
          external_id: externalId,
          authorization_context: {
            authorization_private_keys: [" existing-auth-private-key "],
          },
        };
      }),
      create: vi.fn(),
    };
    const keyQuorums = {
      create: vi.fn(),
    };

    const result = await ensureCantonPrivyStakeholderWallet({
      stakeholder: {
        stakeholderId: " stakeholder-1 ",
        ownerId: " owner-1 ",
        email: " Nick@Fairmint.CO ",
      },
      network: "devnet",
      provider: "5n",
      privyUserId: " did:privy:user-1 ",
      privyClient: {
        wallets: () => wallets,
        keyQuorums: () => keyQuorums,
      },
    });

    expect(wallets.list).toHaveBeenCalledWith({
      chain_type: "stellar",
      external_id: externalId,
    });
    expect(keyQuorums.create).not.toHaveBeenCalled();
    expect(wallets.create).not.toHaveBeenCalled();
    expect(result).toMatchObject({
      stakeholder: {
        stakeholderId: "stakeholder-1",
        ownerId: "owner-1",
        email: "nick@fairmint.co",
      },
      user: {
        id: "did:privy:user-1",
        source: "provided",
      },
      wallet: {
        id: "wallet-existing",
        source: "existing",
        externalId,
        authorizationPrivateKey: "existing-auth-private-key",
      },
    });
  });

  test("creates a stakeholder Privy user and wallet with idempotent wallet requests", async () => {
    const authKeyPair = {
      publicKey: "authorization-public-key",
      privateKey: "authorization-private-key",
    };
    const externalId = buildCantonPrivyStakeholderWalletExternalId({
      network: "devnet",
      provider: "5n",
      ownerId: "owner-1",
    });
    const createUser = vi
      .fn()
      .mockResolvedValue({ userId: " did:privy:created-user " });
    const wallets = {
      list: vi.fn(async function* () {}),
      create: vi.fn().mockResolvedValue({
        id: "wallet-created",
        address: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        chain_type: "stellar",
        external_id: externalId,
      }),
    };
    const keyQuorums = {
      create: vi.fn().mockResolvedValue({ id: "key-quorum-1" }),
    };

    const result = await ensureCantonPrivyStakeholderWallet({
      stakeholder: {
        stakeholderId: "stakeholder-1",
        ownerId: "owner-1",
        displayName: "Stakeholder One",
      },
      network: "devnet",
      provider: "5n",
      createUser,
      privyClient: {
        wallets: () => wallets,
        keyQuorums: () => keyQuorums,
      },
      wallet: {
        displayName: "Fairmint Canton settlement",
        authorizationKeyPair: authKeyPair,
      },
    });

    expect(createUser).toHaveBeenCalledWith({
      stakeholder: {
        stakeholderId: "stakeholder-1",
        ownerId: "owner-1",
        displayName: "Stakeholder One",
      },
      idempotencyKey: "privy_user_owner-1_stakeholder-1",
    });
    expect(keyQuorums.create).toHaveBeenCalledWith({
      authorization_threshold: 1,
      display_name: "Fairmint Canton settlement",
      public_keys: ["authorization-public-key"],
      user_ids: ["did:privy:created-user"],
    });
    expect(wallets.create).toHaveBeenCalledWith({
      chain_type: "stellar",
      display_name: "Fairmint Canton settlement",
      external_id: externalId,
      idempotency_key: externalId,
      owner_id: "key-quorum-1",
    });
    expect(result.user.source).toBe("created");
    expect(result.wallet).toMatchObject({
      id: "wallet-created",
      source: "created",
      keyQuorumId: "key-quorum-1",
      authorizationPrivateKey: "authorization-private-key",
    });
  });

  test("fails closed when required authorization private key cannot be returned", async () => {
    const wallets = {
      list: vi.fn(async function* () {}),
      create: vi.fn(),
    };
    const keyQuorums = {
      create: vi.fn(),
    };

    await expect(
      ensureCantonPrivyStakeholderWallet({
        stakeholder: {
          stakeholderId: "stakeholder-1",
          ownerId: "owner-1",
        },
        network: "devnet",
        provider: "5n",
        privyUserId: "did:privy:user-1",
        privyClient: {
          wallets: () => wallets,
          keyQuorums: () => keyQuorums,
        },
        wallet: {
          createAuthorizationKeyQuorum: false,
          requireAuthorizationPrivateKey: true,
        },
      }),
    ).rejects.toThrow("Privy wallet authorization private key is required");
    expect(wallets.create).not.toHaveBeenCalled();
    expect(keyQuorums.create).not.toHaveBeenCalled();
  });

  test("fails closed when deterministic stakeholder Privy wallets cannot be reused", async () => {
    const externalId = buildCantonPrivyStakeholderWalletExternalId({
      network: "devnet",
      provider: "5n",
      ownerId: "owner-1",
    });
    const wallets = {
      list: vi.fn(async function* (query: { external_id: string }) {
        if (query.external_id === externalId) {
          yield {
            id: "wallet-stranded",
            chain_type: "stellar",
            external_id: externalId,
          };
        }
      }),
      create: vi.fn(),
    };
    const keyQuorums = {
      create: vi.fn(),
    };

    await expect(
      ensureCantonPrivyStakeholderWallet({
        stakeholder: {
          stakeholderId: "stakeholder-1",
          ownerId: "owner-1",
        },
        network: "devnet",
        provider: "5n",
        privyUserId: "did:privy:user-1",
        privyClient: {
          wallets: () => wallets,
          keyQuorums: () => keyQuorums,
        },
        wallet: {
          authorizationKeyPair: {
            publicKey: "authorization-public-key",
            privateKey: "authorization-private-key",
          },
        },
      }),
    ).rejects.toThrow(
      "Existing Privy wallet(s) wallet-stranded cannot be reused",
    );
    expect(wallets.create).not.toHaveBeenCalled();
    expect(keyQuorums.create).not.toHaveBeenCalled();
  });

  test("supports asynchronous server-side signature verification variants", async () => {
    const publicKeyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const partyId =
      "privy-test::1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d";
    const authorizationContext = {
      userId: "app-user-1",
      privyId: "did:privy:user-1",
      provider: "5n",
      network: "devnet",
    };
    const verifySignature = vi.fn(async () => {
      await Promise.resolve();
      throw new Error("async signature rejected");
    });

    await expect(
      assertCantonPartyAuthorizationSignatureAsync({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        payload: { publicKeyBase64 },
        authorizationSignatureBase64: "party-signature",
        verifySignature,
      }),
    ).rejects.toThrow("async signature rejected");

    expect(verifySignature).toHaveBeenCalledOnce();

    await expect(
      assertCantonExternalPartyAuthorizationSignatureAsync({
        publicKeyBase64,
        ...authorizationContext,
        externalParty: "privy-test",
        action: "external-party-prepare",
        payload: { partyName: "privy-test", publicKeyBase64 },
        authorizationSignatureBase64: "external-signature",
        verifySignature: async () => {
          await Promise.resolve();
        },
      }),
    ).resolves.toBeUndefined();
  });

  test("fails closed when signature verifiers explicitly return false", async () => {
    const publicKeyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const partyId =
      "privy-test::1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d";
    const authorizationContext = {
      userId: "app-user-1",
      privyId: "did:privy:user-1",
      provider: "5n",
      network: "devnet",
    };

    expect(() =>
      assertCantonPartyAuthorizationSignature({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        authorizationSignatureBase64: "party-signature",
        signatureFailureMessage: "Sync party signature rejected.",
        verifySignature: () => false,
      }),
    ).toThrow("Sync party signature rejected.");
    expect(() =>
      assertCantonExternalPartyAuthorizationSignature({
        publicKeyBase64,
        ...authorizationContext,
        externalParty: "privy-test",
        action: "external-party-prepare",
        authorizationSignatureBase64: "external-signature",
        signatureFailureMessage: "Sync external signature rejected.",
        verifySignature: () => false,
      }),
    ).toThrow("Sync external signature rejected.");
    await expect(
      assertCantonPartyAuthorizationSignatureAsync({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        authorizationSignatureBase64: "party-signature",
        signatureFailureMessage: "Async party signature rejected.",
        verifySignature: async () => false as never,
      }),
    ).rejects.toThrow("Async party signature rejected.");
    await expect(
      assertCantonExternalPartyAuthorizationSignatureAsync({
        publicKeyBase64,
        ...authorizationContext,
        externalParty: "privy-test",
        action: "external-party-prepare",
        authorizationSignatureBase64: "external-signature",
        signatureFailureMessage: "Async external signature rejected.",
        verifySignature: async () => false as never,
      }),
    ).rejects.toThrow("Async external signature rejected.");
  });

  test("keeps sync signature helpers from silently accepting async verifiers", () => {
    const publicKeyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const partyId =
      "privy-test::1220ea618da83b6c6b2c4557ffa17d722045169f52b8f50f3b31fc867e266de7e53d";
    const authorizationContext = {
      userId: "app-user-1",
      privyId: "did:privy:user-1",
      provider: "5n",
      network: "devnet",
    };

    expect(() =>
      assertCantonPartyAuthorizationSignature({
        partyId,
        publicKeyBase64,
        ...authorizationContext,
        action: "balance",
        payload: { publicKeyBase64 },
        authorizationSignatureBase64: "party-signature",
        verifySignature: async () => {
          await Promise.resolve();
        },
      }),
    ).toThrow(
      "verifySignature returned a Promise; use assertCantonPartyAuthorizationSignatureAsync",
    );
  });
});
