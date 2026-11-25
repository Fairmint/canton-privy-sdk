/** Test fixtures shared by the provider, onboarding and managed-wallet suites. */
import { createHash } from "node:crypto";

import { vi } from "vitest";

import {
  bytesToBase64,
  base64ToBytes,
  deriveCantonEd25519PublicKeyFingerprint,
  type CantonPrivyCip103Account,
} from "../src/index.js";
import {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103Ledger,
  type CantonPrivyCip103Op,
  type CantonPrivyManagedWallet,
  type CantonPrivyPartyLedger,
  type PrivyManagedCantonPolicy,
  type PrivyManagedWalletRecord,
  type PrivyManagedWalletAdapter,
} from "../src/server.js";

export const SECRET = "test-binding-secret-with-32-bytes!!";
export const AUDIENCE = "explorer";
export const SYNCHRONIZER = "global-domain::1220abcd";

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function fromHex(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

export async function createEd25519Key(hint = "alice") {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKeyBase64 = bytesToBase64(
    new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
  );
  const sign = async (message: Uint8Array) =>
    new Uint8Array(
      await crypto.subtle.sign(
        { name: "Ed25519" },
        pair.privateKey,
        Uint8Array.from(message),
      ),
    );
  return {
    publicKeyBase64,
    /** Privy's `canton` address: the key's Canton fingerprint. */
    address: deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    /** Privy's `canton` public key: hex, `00` and the 32-byte key. */
    privyPublicKey: `00${toHex(base64ToBytes(publicKeyBase64))}`,
    fingerprint: deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    partyId: `${hint}::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`,
    sign,
    signHex: async (payloadHex: string) =>
      toHex(await sign(fromHex(payloadHex))),
  };
}

export type TestKey = Awaited<ReturnType<typeof createEd25519Key>>;

/** The key as a Privy `canton` embedded wallet, the linked account `usePrivy().user.linkedAccounts` lists. */
export function privyCantonWallet(key: TestKey) {
  return {
    type: "wallet",
    chainType: "canton",
    walletClientType: "privy",
    address: key.address,
    publicKey: key.privyPublicKey,
  } as const;
}

/** Privy's `useSignRawHash().signRawHash` over the key: `{ signature: "0x<128 hex>" }` for `0x<hash>`. */
export function signRawHashWith(key: TestKey) {
  return vi.fn(
    async (input: {
      readonly address: string;
      readonly chainType: string;
      readonly hash: `0x${string}`;
    }): Promise<{ signature: `0x${string}` }> => ({
      signature: `0x${await key.signHex(input.hash.slice(2))}`,
    }),
  );
}

export async function createAuthorizationKey() {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  return {
    keyRef: "ssm://stage/canton-key",
    publicKeyDerBase64: bytesToBase64(
      new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)),
    ),
  };
}

export function createTestLedger() {
  let hashes = 0;
  const prepareSubmission = vi.fn<CantonPrivyCip103Ledger["prepareSubmission"]>(
    async () => {
      hashes += 1;
      return {
        preparedTransaction: bytesToBase64(new TextEncoder().encode("tx")),
        preparedTransactionHashHex: hashes.toString(16).padStart(64, "0"),
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      };
    },
  );
  const executeSubmissionAndWait = vi.fn<
    CantonPrivyCip103Ledger["executeSubmissionAndWait"]
  >(async () => ({ updateId: "update-1", completionOffset: 42 }));
  const read = vi.fn<CantonPrivyCip103Ledger["read"]>(async () => ({
    offset: 5,
  }));
  return { prepareSubmission, executeSubmissionAndWait, read };
}

/**
 * A participant's party onboarding in memory. `allocate` is idempotent. The multi-hash is fresh per call unless
 * `deterministicMultiHash`, when it is the same for the same party (as Canton may give for the same key, hint and
 * synchronizer), so a repeat onboarding is the same operation. With `lookup`, it also implements `findParty` (an rc.6
 * participant port); without it, the backend answers `findParty` with -32601, as an rc.5 port.
 */
export function createTestPartyLedger(
  options: {
    readonly deterministicMultiHash?: boolean;
    readonly lookup?: boolean;
    /** Parties the participant already has. */
    readonly existing?: readonly string[];
    /** `hostedHere` of every party found; defaults to true. */
    readonly hostedHere?: boolean;
    /** Offer `listParties` (every known party in the key's namespace); `complete` defaults to true. */
    readonly list?: boolean | { readonly complete: boolean };
    /** Parties the participant knows but does not host. */
    readonly notHosted?: readonly string[];
  } = {},
) {
  const parties = new Set<string>(options.existing ?? []);
  let generated = 0;
  const generateTopology = vi.fn<CantonPrivyPartyLedger["generateTopology"]>(
    async (input) => {
      generated += 1;
      const partyId = `${input.partyHint}::${input.publicKeyFingerprint}`;
      const digest = options.deterministicMultiHash
        ? createHash("sha256").update(partyId).digest("hex")
        : generated.toString(16).padStart(64, "0");
      return {
        partyId,
        // Starts with 0x12 0x20, as Canton's SHA-256 topology multi-hash does.
        multiHashHex: `1220${digest}`,
        topologyTransactions: ["dG9wb2xvZ3k="],
      };
    },
  );
  const allocate = vi.fn<CantonPrivyPartyLedger["allocate"]>(async (input) => {
    const existed = parties.has(input.partyId);
    parties.add(input.partyId);
    return { outcome: existed ? "already-existed" : "created" };
  });
  const findParty = vi.fn<NonNullable<CantonPrivyPartyLedger["findParty"]>>(
    async (input) =>
      parties.has(input.partyId)
        ? { exists: true, hostedHere: options.hostedHere ?? true }
        : { exists: false },
  );
  const notHosted = new Set<string>(options.notHosted ?? []);
  const listParties = vi.fn<NonNullable<CantonPrivyPartyLedger["listParties"]>>(
    async (input) => ({
      parties: [
        ...[...parties].map((partyId) => ({
          partyId,
          hostedHere: options.hostedHere ?? true,
        })),
        ...[...notHosted].map((partyId) => ({ partyId, hostedHere: false })),
      ].filter((party) =>
        party.partyId.endsWith(`::${input.publicKeyFingerprint}`),
      ),
      complete: typeof options.list === "object" ? options.list.complete : true,
    }),
  );
  return {
    generateTopology,
    allocate,
    ...(options.lookup ? { findParty } : {}),
    ...(options.list ? { listParties } : {}),
    parties,
    findPartyMock: findParty,
    listPartiesMock: listParties,
  };
}

export type TestAuth =
  | { readonly type: "session"; readonly publicKeyBase64?: string }
  | { readonly type: "managed"; readonly publicKeyBase64: string };

/** A backend whose callers are trusted for any account (the tests check the SDK, not the app's identity rules). */
export async function createTestBackend(
  options: {
    readonly now?: () => number;
    readonly ledger?: ReturnType<typeof createTestLedger>;
    readonly partyLedger?: ReturnType<typeof createTestPartyLedger>;
    readonly resolveAccount?: (
      auth: TestAuth,
      claimed: CantonPrivyCip103Account,
      context: { readonly op: CantonPrivyCip103Op },
    ) => Promise<CantonPrivyCip103Account | null>;
    readonly authorizeCommand?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["authorizeCommand"];
    readonly onError?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["onError"];
    readonly ttlMs?: number;
    /** Use the backend's default command policy instead of the token-wallet rules alone. */
    readonly defaultPolicy?: boolean;
    readonly tokenWallet?: Parameters<
      typeof createCantonPrivyCip103Backend<TestAuth>
    >[0]["tokenWallet"];
  } = {},
) {
  const ledger = options.ledger ?? createTestLedger();
  const partyLedger = options.partyLedger ?? createTestPartyLedger();
  const backend = await createCantonPrivyCip103Backend<TestAuth>({
    audience: AUDIENCE,
    secret: SECRET,
    replayStore: createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ledger,
    resolveAccount:
      options.resolveAccount ?? (async (_auth, claimed) => claimed),
    ...(options.defaultPolicy
      ? {}
      : {
          authorizeCommand:
            options.authorizeCommand ??
            allowCantonPrivyCip103Choices(
              CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
            ),
        }),
    ...(options.onError ? { onError: options.onError } : {}),
    ...(options.tokenWallet !== undefined
      ? { tokenWallet: options.tokenWallet }
      : {}),
    ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    synchronizerId: SYNCHRONIZER,
    onboarding: { ledger: partyLedger, authorizeParty: () => true },
  });
  return { backend, ledger, partyLedger };
}

/** Privy's managed-wallet API in memory: one wallet per external ID, keyed by `key`. */
export function createManagedAdapter(
  key: TestKey,
  authorizationKey: { readonly publicKeyDerBase64: string },
  options: {
    readonly walletId?: string;
    readonly existing?: boolean;
    readonly policyIds?: readonly [string, ...string[]];
  } = {},
) {
  const wallets = new Map<string, PrivyManagedWalletRecord>();
  const walletFor = (externalId: string): PrivyManagedWalletRecord => ({
    walletId: options.walletId ?? "wallet-1",
    externalId,
    chainType: "canton",
    address: key.address,
    publicKeyBase64: key.publicKeyBase64,
    ownerAuthorizationPublicKeyDerBase64: authorizationKey.publicKeyDerBase64,
    policyIds: options.policyIds ?? ["policy-1"],
  });
  const findWalletByExternalIds = vi.fn<
    PrivyManagedWalletAdapter["findWalletByExternalIds"]
  >(async ({ externalIds }) => {
    if (options.existing) return walletFor(externalIds[0]);
    for (const externalId of externalIds) {
      const wallet = wallets.get(externalId);
      if (wallet) return wallet;
    }
    return null;
  });
  const createWallet = vi.fn<PrivyManagedWalletAdapter["createWallet"]>(
    async (input) => {
      const wallet = walletFor(input.externalId);
      wallets.set(input.externalId, wallet);
      return wallet;
    },
  );
  const rawSign = vi.fn<PrivyManagedWalletAdapter["rawSign"]>(
    async ({ payloadHex }) => ({ signatureHex: await key.signHex(payloadHex) }),
  );
  return { findWalletByExternalIds, createWallet, rawSign };
}

export function allowAllPolicy(
  overrides: Partial<PrivyManagedCantonPolicy> = {},
): PrivyManagedCantonPolicy {
  return {
    id: "managed-canton",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<PrivyManagedCantonPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "decision-1",
    })),
    ...overrides,
  };
}

export function managedWallet(
  authorizationKey: {
    readonly keyRef: string;
    readonly publicKeyDerBase64: string;
  },
  privy: PrivyManagedWalletAdapter,
  overrides: Partial<CantonPrivyManagedWallet> = {},
): CantonPrivyManagedWallet {
  return {
    kind: "privy-managed",
    resourceKey: "devnet/5n/user-1",
    chainType: "canton",
    displayName: "User 1 Canton wallet",
    authorizationKey,
    privy,
    policy: allowAllPolicy(),
    ...overrides,
  };
}
