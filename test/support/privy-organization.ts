/**
 * Shared by the organization tests: a fake of Privy's organization wallet API (no live credentials) that counts quorum
 * approvals exactly as its API does for `rawSign` with an authorization context, and runs raw-sign intents through
 * pending, executed (with the wallet's signature), rejected and expired; and a backend with `organization`.
 */
import { vi } from "vitest";

import {
  allowCantonPrivyCip103Choices,
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyManagedWallet,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyReplayStore,
  type PrivyIntentRecord,
  type PrivyKeyQuorumOwner,
  type PrivyManagedCantonPolicy,
  type PrivyManagedWalletAdapter,
  type PrivyManagedWalletRecord,
} from "../../src/server.js";
import type { CantonPrivyCip103Account } from "../../src/index.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  createAuthorizationKey,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  type TestKey,
} from "./index.js";

export const NOW = Date.parse("2026-11-24T12:00:00.000Z");
export const HOUR = 60 * 60_000;
export const ALICE = "did:privy:alice";
export const BOB = "did:privy:bob";
export const CAROL = "did:privy:carol";
export const MALLORY = "did:privy:mallory";
export const JWTS: Readonly<Record<string, string>> = {
  [ALICE]: "jwt.alice.signature",
  [BOB]: "jwt.bob.signature",
  [CAROL]: "jwt.carol.signature",
  [MALLORY]: "jwt.mallory.signature",
};

export type Auth = { readonly userId: string };

type BackendOptions = Parameters<
  typeof createCantonPrivyCip103Backend<Auth>
>[0];

/** One intent as the fake Privy keeps it. */
export interface StoredIntent {
  intentId: string;
  /** `RAW_SIGN` (the default), a key-quorum update, or any other intent (`privyIntentType`). */
  type?: "RAW_SIGN" | "KEY_QUORUM" | "OTHER";
  /** The resource: the wallet for a raw sign, the key quorum for an update, anything for another intent. */
  walletId: string;
  hashHex: string;
  /** A key-quorum update's end state. */
  update?: {
    readonly threshold: number;
    readonly userIds: readonly string[];
    readonly authorizationPublicKeysDerBase64: readonly string[];
  };
  privyIntentType?: string;
  status: PrivyIntentRecord["status"];
  expiresAtMs: number;
  /** When the fake Privy created it (its clock). */
  createdAtMs: number;
  /** When a key-quorum update executed (its clock). */
  executedAtMs?: number;
  signers: Set<string>;
  signatureHex?: string;
  actionStatusCode?: number;
}

/**
 * Privy's organization wallet API in memory. The wallet is owned by `quorum`; `rawSign` signs only when its
 * authorization context meets the threshold with members, and intents execute once enough members authorized them.
 */
export function createFakePrivyOrganization(input: {
  readonly key: TestKey;
  readonly appKey: {
    readonly keyRef: string;
    readonly publicKeyDerBase64: string;
  };
  readonly quorum: PrivyKeyQuorumOwner;
  readonly clock: () => number;
}) {
  const { key, appKey, clock } = input;
  let quorum: PrivyKeyQuorumOwner & { nestedKeyQuorumIds?: readonly string[] } =
    input.quorum;
  let additionalSignerIds: readonly string[] = [];
  /** Signs with this key instead of the wallet's (a compromised or confused Privy). */
  let signingKey: TestKey = key;
  const memberCount = (approvers: {
    readonly keyRefs: readonly string[];
    readonly jwts: readonly string[];
  }): number => {
    const keyMember = quorum.authorizationPublicKeysDerBase64.includes(
      appKey.publicKeyDerBase64,
    );
    const users = new Set(
      approvers.jwts
        .map((jwt) => Object.keys(JWTS).find((id) => JWTS[id] === jwt))
        .filter((id): id is string => id !== undefined)
        .filter((id) => quorum.userIds.includes(id)),
    );
    const keys = approvers.keyRefs.filter(
      (ref) => ref === appKey.keyRef && keyMember,
    ).length;
    return users.size + keys;
  };
  const record = (externalId: string): PrivyManagedWalletRecord => ({
    walletId: "org-wallet",
    externalId,
    address: key.address,
    publicKeyBase64: key.publicKeyBase64,
    ownerKeyQuorum: { ...quorum },
    additionalSignerIds: [...additionalSignerIds],
    policyIds: ["policy-1"],
  });
  const intents = new Map<string, StoredIntent>();
  const view = (intent: StoredIntent): PrivyIntentRecord => {
    if (intent.status === "pending" && clock() >= intent.expiresAtMs) {
      intent.status = "expired";
    }
    const approvals = [
      {
        threshold: quorum.threshold,
        approved: intent.signers.size,
        keyQuorumId: quorum.keyQuorumId,
        signedUserIds: [...intent.signers].filter(
          (signer) => signer !== "app-key",
        ),
        signedAuthorizationPublicKeysDerBase64: intent.signers.has("app-key")
          ? [appKey.publicKeyDerBase64]
          : [],
      },
    ];
    if (intent.type === "OTHER") {
      return {
        intentId: intent.intentId,
        intentType: "OTHER",
        privyIntentType: intent.privyIntentType ?? "WALLET",
        resourceId: intent.walletId,
        status: intent.status,
        expiresAtMs: intent.expiresAtMs,
        createdAtMs: intent.createdAtMs,
      };
    }
    if (intent.type === "KEY_QUORUM") {
      return {
        intentId: intent.intentId,
        intentType: "KEY_QUORUM",
        keyQuorumId: intent.walletId,
        update: { ...intent.update },
        status: intent.status,
        expiresAtMs: intent.expiresAtMs,
        createdAtMs: intent.createdAtMs,
        ...(intent.actionStatusCode !== undefined
          ? { actionStatusCode: intent.actionStatusCode }
          : {}),
        ...(intent.executedAtMs !== undefined
          ? { executedAtMs: intent.executedAtMs }
          : {}),
        approvals,
      };
    }
    return {
      intentId: intent.intentId,
      intentType: "RAW_SIGN",
      walletId: intent.walletId,
      hashHex: intent.hashHex,
      status: intent.status,
      expiresAtMs: intent.expiresAtMs,
      createdAtMs: intent.createdAtMs,
      ...(intent.signatureHex !== undefined
        ? { signatureHex: intent.signatureHex }
        : {}),
      approvals,
    };
  };
  const find = (intentId: string): StoredIntent => {
    const intent = intents.get(intentId);
    if (!intent) throw new Error("404 intent not found");
    return intent;
  };
  const adapter = {
    findWalletByExternalId: vi.fn<
      PrivyManagedWalletAdapter["findWalletByExternalId"]
    >(async ({ externalId }) => record(externalId)),
    createWallet: vi.fn<PrivyManagedWalletAdapter["createWallet"]>(async () => {
      throw new Error("not a single-key wallet");
    }),
    /** Creates the wallet as Privy would: owned by the named quorum, with exactly the signers and policies asked for. */
    createKeyQuorumWallet: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["createKeyQuorumWallet"]>
    >(async (input) => ({
      walletId: "org-wallet",
      externalId: input.externalId,
      address: key.address,
      publicKeyBase64: key.publicKeyBase64,
      ownerKeyQuorum: { ...quorum, keyQuorumId: input.ownerKeyQuorumId },
      additionalSignerIds: [...input.additionalSignerIds],
      policyIds: [...input.policyIds],
    })),
    rawSign: vi.fn<PrivyManagedWalletAdapter["rawSign"]>(async (request) => {
      if (
        !request.quorum ||
        memberCount({
          keyRefs: request.quorum.authorizationKeyRefs,
          jwts: request.quorum.userJwts,
        }) < quorum.threshold
      ) {
        throw new Error("401 insufficient authorization signatures");
      }
      return {
        signatureHex: `0x${await signingKey.signHex(request.payloadHex)}`,
      };
    }),
    createRawSignIntent: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["createRawSignIntent"]>
    >(async (request) => {
      const intentId = `intent-${String(intents.size + 1)}`;
      const intent: StoredIntent = {
        intentId,
        walletId: request.walletId,
        hashHex: `0x${request.payloadHex}`,
        status: "pending",
        expiresAtMs: Date.parse(request.expiresAt),
        createdAtMs: clock(),
        signers: new Set(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    getIntent: vi.fn<NonNullable<PrivyManagedWalletAdapter["getIntent"]>>(
      async ({ intentId }) => view(find(intentId)),
    ),
    authorizeIntent: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["authorizeIntent"]>
    >(async (request) => {
      const intent = find(request.intentId);
      view(intent);
      if (intent.status !== "pending") throw new Error("409 not pending");
      const signer =
        request.userJwt !== undefined
          ? Object.keys(JWTS).find((id) => JWTS[id] === request.userJwt)
          : request.authorizationKeyRef === appKey.keyRef &&
              quorum.authorizationPublicKeysDerBase64.includes(
                appKey.publicKeyDerBase64,
              )
            ? "app-key"
            : undefined;
      if (
        signer === undefined ||
        (signer !== "app-key" && !quorum.userIds.includes(signer))
      ) {
        throw new Error("401 not a member");
      }
      intent.signers.add(signer);
      if (intent.signers.size >= quorum.threshold) {
        intent.status = "executed";
        if (intent.type === "KEY_QUORUM" && intent.update) {
          // Privy applies the PATCH: the quorum (and so the wallet's owner) is now the update's end state.
          intent.actionStatusCode = 200;
          intent.executedAtMs = clock();
          quorum = {
            keyQuorumId: quorum.keyQuorumId,
            threshold: intent.update.threshold,
            userIds: [...intent.update.userIds],
            authorizationPublicKeysDerBase64: [
              ...intent.update.authorizationPublicKeysDerBase64,
            ],
          };
        } else {
          intent.signatureHex = `0x${await signingKey.signHex(intent.hashHex.slice(2))}`;
        }
      }
      return view(intent);
    }),
    rejectIntent: vi.fn<NonNullable<PrivyManagedWalletAdapter["rejectIntent"]>>(
      async ({ intentId }) => {
        const intent = find(intentId);
        if (intent.status === "pending") intent.status = "rejected";
        return view(intent);
      },
    ),
    createKeyQuorumUpdateIntent: vi.fn<
      NonNullable<PrivyManagedWalletAdapter["createKeyQuorumUpdateIntent"]>
    >(async (request) => {
      const intentId = `intent-${String(intents.size + 1)}`;
      const intent: StoredIntent = {
        intentId,
        type: "KEY_QUORUM",
        walletId: request.keyQuorumId,
        hashHex: "",
        update: {
          threshold: request.threshold,
          userIds: [...request.userIds],
          authorizationPublicKeysDerBase64: [
            ...request.authorizationPublicKeysDerBase64,
          ],
        },
        status: "pending",
        expiresAtMs: Date.parse(request.expiresAt),
        createdAtMs: clock(),
        signers: new Set(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    listIntents: vi.fn<NonNullable<PrivyManagedWalletAdapter["listIntents"]>>(
      async ({ resourceId, status, intentType }) =>
        [...intents.values()]
          .map(view)
          .filter(
            (record) =>
              (record.intentType === "RAW_SIGN"
                ? record.walletId
                : record.intentType === "KEY_QUORUM"
                  ? record.keyQuorumId
                  : record.resourceId) === resourceId &&
              (status === undefined || record.status === status) &&
              (intentType === undefined || record.intentType === intentType),
          ),
    ),
  };
  return {
    adapter,
    intents,
    /** Privy's key quorum now. */
    quorum: () => quorum,
    /** Adds an intent the SDK did not create (another proposal, or one opened at Privy directly). */
    addIntent: (
      intent: Omit<StoredIntent, "signers" | "createdAtMs"> & {
        readonly createdAtMs?: number;
      },
    ) => {
      intents.set(intent.intentId, {
        ...intent,
        createdAtMs: intent.createdAtMs ?? clock(),
        signers: new Set(),
      });
    },
    setQuorum: (next: typeof quorum) => {
      quorum = next;
    },
    setAdditionalSigners: (next: readonly string[]) => {
      additionalSignerIds = next;
    },
    setSigningKey: (next: TestKey) => {
      signingKey = next;
    },
  };
}

export async function setup(
  options: {
    /** Members: the app key (default true) and these users; threshold. */
    readonly appKeyMember?: boolean;
    readonly users?: readonly string[];
    readonly threshold?: number;
    /** Who may act; defaults to the quorum's users and the "job" that resumes. */
    readonly authorizeActor?: (
      input: CantonPrivyOrganizationActorInput<Auth>,
    ) => boolean;
    readonly replayStore?: CantonPrivyReplayStore;
    readonly authorizeCommand?: BackendOptions["authorizeCommand"];
    /** The backend's `authorize` hook. */
    readonly authorize?: BackendOptions["authorize"];
    /** The backend's command policy over its ledger (instead of `authorizeCommand`). */
    readonly commandPolicy?: (
      ledger: ReturnType<typeof createTestLedger>,
    ) => NonNullable<BackendOptions["authorizeCommand"]>;
    /** The wallet's policy for the organization's party; defaults to one that allows everything. */
    readonly policy?: (partyId: string) => PrivyManagedCantonPolicy;
    readonly hashingSchemeVersion?:
      "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3";
    /** The backend's `organization.maxPartyTtlMs`. */
    readonly maxPartyTtlMs?: number;
    /** The backend's `resolveAccount`; defaults to admitting the claimed account, unmarked. */
    readonly resolveAccount?: Parameters<
      typeof createCantonPrivyCip103Backend<Auth>
    >[0]["resolveAccount"];
    /** The backend's `onboarding.allocate` hook (the app's critical section around the allocation). */
    readonly onboardingAllocate?: NonNullable<
      Parameters<typeof createCantonPrivyCip103Backend<Auth>>[0]["onboarding"]
    >["allocate"];
  } = {},
) {
  let clock = NOW;
  const now = () => clock;
  const key = await createEd25519Key("acme");
  const appKey = await createAuthorizationKey();
  const users = options.users ?? [ALICE, BOB, CAROL];
  const quorum: PrivyKeyQuorumOwner = {
    keyQuorumId: "kq-acme",
    threshold: options.threshold ?? 2,
    userIds: users,
    authorizationPublicKeysDerBase64:
      options.appKeyMember === false ? [] : [appKey.publicKeyDerBase64],
  };
  const privy = createFakePrivyOrganization({
    key,
    appKey,
    quorum,
    clock: now,
  });
  const ledger = createTestLedger({ now });
  // The real topology Canton generates, so the same multi-hash for every generation of the same party, as Canton's.
  const partyLedger = createTestPartyLedger();
  const authorizeParty = vi.fn(() => true);
  const resolveAccount = vi.fn(
    options.resolveAccount ??
      (async (_auth: Auth, claimed: CantonPrivyCip103Account) => claimed),
  );
  const authorizeActor = vi.fn(
    options.authorizeActor ??
      ((input: CantonPrivyOrganizationActorInput<Auth>) =>
        users.includes(input.auth.userId) || input.auth.userId === "job"),
  );
  /** The app's declaration of the signers, as the backend's `organization.keyQuorum` reads it: Privy's, by default. */
  let declared: PrivyKeyQuorumOwner | undefined;
  const keyQuorum = vi.fn(
    (): PrivyKeyQuorumOwner => declared ?? privy.quorum(),
  );
  const makeBackend = (replayStore?: CantonPrivyReplayStore) =>
    createCantonPrivyCip103Backend<Auth>({
      audience: AUDIENCE,
      secret: SECRET,
      replayStore: replayStore ?? createInMemoryCantonPrivyReplayStore(),
      now,
      ledger,
      resolveAccount,
      authorizeCommand:
        options.commandPolicy?.(ledger) ??
        options.authorizeCommand ??
        allowCantonPrivyCip103Choices(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES),
      ...(options.authorize !== undefined
        ? { authorize: options.authorize }
        : {}),
      synchronizerId: SYNCHRONIZER,
      onboarding: {
        ledger: partyLedger,
        authorizeParty,
        ...(options.onboardingAllocate !== undefined
          ? { allocate: options.onboardingAllocate }
          : {}),
      },
      organization: {
        authorizeActor,
        keyQuorum,
        ...(options.maxPartyTtlMs !== undefined
          ? { maxPartyTtlMs: options.maxPartyTtlMs }
          : {}),
      },
      ...(options.hashingSchemeVersion !== undefined
        ? { hashingSchemeVersion: options.hashingSchemeVersion }
        : {}),
    });
  const backend = await makeBackend(options.replayStore);
  const partyId = `acme::${key.fingerprint}`;
  const policy = options.policy?.(partyId) ?? allowAllPolicy();
  const wallet: CantonPrivyManagedWallet = {
    kind: "privy-managed",
    resourceKey: "devnet/org/acme",
    displayName: "Acme treasury",
    authorizationKey: appKey,
    privy: privy.adapter,
    policy,
    keyQuorum: quorum,
  };
  const base = (userId: string, backendOverride = backend) => ({
    wallet,
    audience: AUDIENCE,
    partyId,
    backend: backendOverride,
    auth: { userId },
    now,
  });
  /** The organization party functions' options: no partyId (a party ticket names its party). */
  const partyBase = (userId: string, backendOverride = backend) => ({
    wallet,
    audience: AUDIENCE,
    backend: backendOverride,
    auth: { userId },
    now,
  });
  return {
    key,
    appKey,
    quorum,
    privy,
    ledger,
    partyLedger,
    backend,
    makeBackend,
    authorizeActor,
    authorizeParty,
    resolveAccount,
    /** The backend's `organization.keyQuorum` hook. */
    keyQuorum,
    /** Sets the signers the backend's app declares (instead of following Privy's). */
    declare: (next: PrivyKeyQuorumOwner) => {
      declared = next;
    },
    policy,
    wallet,
    partyId,
    base,
    partyBase,
    advance: (ms: number) => {
      clock += ms;
    },
    now,
  };
}

export type OrganizationEnv = Awaited<ReturnType<typeof setup>>;
