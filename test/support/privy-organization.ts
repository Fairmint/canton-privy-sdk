/**
 * Shared by the organization tests: a fake of Privy's organization wallet API (no live credentials) that counts quorum
 * approvals exactly as its API does for `rawSign` with an authorization context, and runs raw-sign intents through
 * pending, executed (with the wallet's signature), rejected and expired; and a backend with `organization`.
 */
import { vi } from "vitest";
import type { OrganizationTransactionStatus } from "../../src/server/organization/status.js";
import {
  type CantonPrivyOrganizationTransactionOptions,
  openCantonPrivyOrganizationIntent,
  prepareCantonPrivyOrganizationTransaction,
} from "../../src/server/organization/transaction.js";

import {
  allowChoices,
  TOKEN_WALLET_ACTIONS,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCommandPolicy,
  type CantonPrivyOrganizationActorInput,
  type CantonPrivyPartyAllocateInput,
  type CantonPrivyPolicy,
  type CantonPrivyReplayStore,
  type CantonPrivyServerOptions,
  type PrivyIntentRecord,
  type PrivyKeyQuorumOwner,
  type PrivyResourceChange,
  type PrivyServerWalletPolicy,
  type CantonPrivyServerWalletAdapter,
  type PrivyServerWalletRecord,
} from "../../src/server.js";
import type {
  CantonPartyHosting,
  Cip103Account,
  Cip103Command,
} from "../../src/index.js";
import { privyChangeRequest } from "../../src/server/managed/change.js";
import type {
  CantonPrivyOrganizationWalletSpec,
  ServerWalletConfig,
} from "../../src/server/managed/types.js";
import {
  AUDIENCE,
  NETWORK_ID,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  backendOf,
  createAuthorizationKey,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
  type TestHashingScheme,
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

/** An app's own template (not a CNTN token action), proposed as a raw submission judged by command policy only. */
export const APP_TEMPLATE = "#acme-app-v1:Acme.App.Note:Note";

/** One exercise of the app's own template: a raw submission's command (a token command must be proposed as its action). */
export function appCommand(
  contractId = "00a100000000000000000000000000000000000000000000000000000000000000",
): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: APP_TEMPLATE,
      contractId,
      choice: "Note_Archive",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

/** The server's default `policy.commands` in these tests: the token-wallet rules, plus the app's own template. */
function defaultCommands(now: () => number): CantonPrivyCommandPolicy<Auth> {
  const tokens = allowChoices(Object.values(TOKEN_WALLET_ACTIONS), { now });
  return {
    check: async (input) =>
      input.commands.length > 0 &&
      input.commands.every(
        (command) =>
          "ExerciseCommand" in command &&
          command.ExerciseCommand.templateId === APP_TEMPLATE,
      )
        ? { allow: true }
        : tokens.check(input),
  };
}

/** The resource an intent record acts on. */
function resourceOf(record: PrivyIntentRecord): string {
  switch (record.intentType) {
    case "RAW_SIGN":
      return record.walletId;
    case "KEY_QUORUM":
      return record.keyQuorumId;
    case "CHANGE":
    case "OTHER":
      return record.resourceId;
  }
}

/** Privy's own intent type of a record, as its listing filters by `intent_type`. */
function typeOf(record: PrivyIntentRecord): string {
  return record.intentType === "CHANGE" || record.intentType === "OTHER"
    ? record.privyIntentType
    : record.intentType;
}

/** One intent as the fake Privy keeps it. */
export interface StoredIntent {
  intentId: string;
  /** `RAW_SIGN` (the default), a key-quorum update, or any other intent (`privyIntentType`). */
  type?: "RAW_SIGN" | "KEY_QUORUM" | "CHANGE" | "OTHER";
  /** A wallet, policy or rule change's request. */
  change?: PrivyResourceChange;
  /** The resource: the wallet for a raw sign, the key quorum for an update, anything for another intent. */
  walletId: string;
  hashHex: string;
  /** A key-quorum update's end state. */
  update?: {
    readonly threshold: number;
    readonly userIds: readonly string[];
    readonly authorizationPublicKeysDer: readonly string[];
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
  /**
   * The quorum Privy asked when the intent was opened: Privy keeps an intent's members as they were then (a member
   * removed since is still listed, seen live on DevNet). Defaults to the quorum at creation.
   */
  members?: {
    readonly threshold: number;
    readonly userIds: readonly string[];
    readonly authorizationPublicKeysDer: readonly string[];
  };
}

/** What a member signs to approve an intent by signature in this fake: the intent ID and the timestamp. */
export function fakeApprovalSignature(
  userId: string,
  intentId: string,
  timestamp: number,
): string {
  return btoa(`${userId}|${intentId}|${String(timestamp)}`);
}

/**
 * Privy's organization wallet API in memory. The wallet is owned by `quorum`; `rawSign` signs only when its
 * authorization context meets the threshold with members, and intents execute once enough members authorized them.
 */
export function createFakePrivyOrganization(input: {
  readonly key: TestKey;
  readonly appKey: {
    readonly keyRef: string;
    readonly publicKeyDer: string;
  };
  readonly quorum: PrivyKeyQuorumOwner;
  readonly clock: () => number;
}) {
  const { key, appKey, clock } = input;
  let quorum: PrivyKeyQuorumOwner & { nestedKeyQuorumIds?: readonly string[] } =
    input.quorum;
  let additionalSignerIds: readonly string[] = [];
  /** Other key quorums Privy holds (an owner change's target), by ID. */
  const otherQuorums = new Map<string, PrivyKeyQuorumOwner>();
  /** The policy and rule changes Privy applied, in order. */
  const appliedChanges: PrivyResourceChange[] = [];
  /** Each policy's owner (a key quorum ID): the wallet's policy is the organization quorum's. */
  const policyOwners = new Map<string, string | undefined>([
    ["policy-1", input.quorum.keyQuorumId],
  ]);
  /** Signs with this key instead of the wallet's (a compromised or confused Privy). */
  let signingKey: TestKey = key;
  const memberCount = (approvers: {
    readonly keyRefs: readonly string[];
    readonly jwts: readonly string[];
  }): number => {
    const keyMember = quorum.authorizationPublicKeysDer.includes(
      appKey.publicKeyDer,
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
  const record = (externalId: string): PrivyServerWalletRecord => ({
    walletId: "org-wallet",
    externalId,
    address: key.address,
    publicKeyDer: key.publicKeyDer,
    ownerKeyQuorum: { ...quorum },
    additionalSignerIds: [...additionalSignerIds],
    policyIds: ["policy-1"],
  });
  const intents = new Map<string, StoredIntent>();
  const pageSize = { value: 100 };
  const view = (intent: StoredIntent): PrivyIntentRecord => {
    if (intent.status === "pending" && clock() >= intent.expiresAtMs) {
      intent.status = "expired";
    }
    const members = intent.members ?? quorum;
    const approvals = [
      {
        threshold: members.threshold,
        approved: intent.signers.size,
        // As Privy lists them: no key_quorum_id, and user IDs without did:privy: (live fact 1).
        signedUserIds: [...intent.signers]
          .filter((signer) => signer !== "app-key")
          .map((id) => id.replace(/^did:privy:/u, "")),
        signedAuthorizationPublicKeysDer: intent.signers.has("app-key")
          ? [appKey.publicKeyDer]
          : [],
        // As Privy lists them: user IDs without did:privy: (seen live on DevNet).
        memberUserIds: members.userIds.map((id) =>
          id.replace(/^did:privy:/u, ""),
        ),
        memberAuthorizationPublicKeysDer: [
          ...members.authorizationPublicKeysDer,
        ],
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
    if (intent.type === "CHANGE" && intent.change) {
      const request = privyChangeRequest(intent.change);
      return {
        intentId: intent.intentId,
        intentType: "CHANGE",
        privyIntentType: request.privyIntentType,
        resourceId: intent.walletId,
        change: intent.change,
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
      ...(intent.actionStatusCode !== undefined
        ? { actionStatusCode: intent.actionStatusCode }
        : {}),
      approvals,
    };
  };
  const snapshot = () => ({
    threshold: quorum.threshold,
    userIds: [...quorum.userIds],
    authorizationPublicKeysDer: [...quorum.authorizationPublicKeysDer],
  });
  const find = (intentId: string): StoredIntent => {
    const intent = intents.get(intentId);
    if (!intent) throw new Error("404 intent not found");
    return intent;
  };
  const adapter = {
    /** The app's key, as privyServerWallets names it: the facades read it from here, never from the spec. */
    appAuthorizationKey: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["appAuthorizationKey"]>
    >(async () => ({ ...appKey })),
    findWalletByExternalId: vi.fn<
      CantonPrivyServerWalletAdapter["findWalletByExternalId"]
    >(async ({ externalId }) => record(externalId)),
    createWallet: vi.fn<CantonPrivyServerWalletAdapter["createWallet"]>(
      async () => {
        throw new Error("not a single-key wallet");
      },
    ),
    /** Creates the wallet as Privy would: owned by the named quorum, with exactly the signers and policies asked for. */
    createKeyQuorumWallet: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["createKeyQuorumWallet"]>
    >(async (input) => ({
      walletId: "org-wallet",
      externalId: input.externalId,
      address: key.address,
      publicKeyDer: key.publicKeyDer,
      ownerKeyQuorum: { ...quorum, keyQuorumId: input.ownerKeyQuorumId },
      additionalSignerIds: [...input.additionalSignerIds],
      policyIds: [...input.policyIds],
    })),
    rawSign: vi.fn<CantonPrivyServerWalletAdapter["rawSign"]>(
      async (request) => {
        // The app's key alone, as Privy counts it against the wallet's owner quorum.
        if (
          memberCount({ keyRefs: [request.authorizationKeyRef], jwts: [] }) <
          quorum.threshold
        ) {
          throw new Error("401 insufficient authorization signatures");
        }
        return {
          signatureHex: `0x${await signingKey.signHex(request.payloadHex)}`,
        };
      },
    ),
    createRawSignIntent: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["createRawSignIntent"]>
    >(async (request) => {
      const intentId = `intent-${String(intents.size + 1)}`;
      const intent: StoredIntent = {
        intentId,
        walletId: request.walletId,
        hashHex: `0x${request.payloadHex}`,
        status: "pending",
        expiresAtMs: request.expiresAtMs,
        createdAtMs: clock(),
        signers: new Set(),
        members: snapshot(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    getKeyQuorum: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["getKeyQuorum"]>
    >(async ({ keyQuorumId }) => {
      const held =
        keyQuorumId === quorum.keyQuorumId
          ? quorum
          : otherQuorums.get(keyQuorumId);
      return held === undefined ? null : { ...held };
    }),
    getPolicy: vi.fn<NonNullable<CantonPrivyServerWalletAdapter["getPolicy"]>>(
      async ({ policyId }) => {
        if (!policyOwners.has(policyId)) return null;
        const ownerId = policyOwners.get(policyId);
        return { policyId, ...(ownerId !== undefined ? { ownerId } : {}) };
      },
    ),
    getIntent: vi.fn<NonNullable<CantonPrivyServerWalletAdapter["getIntent"]>>(
      async ({ intentId }) => view(find(intentId)),
    ),
    // Privy's access-token verification: the user a token names (`sub`, with `did:privy:` as Privy writes it).
    verifyUserJwt: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["verifyUserJwt"]>
    >(async ({ jwt }) => {
      const userId = Object.keys(JWTS).find((id) => JWTS[id] === jwt);
      if (userId === undefined) throw new Error("invalid access token");
      return { userId };
    }),
    authorizeIntent: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["authorizeIntent"]>
    >(async (request) => {
      const intent = find(request.intentId);
      view(intent);
      if (intent.status !== "pending") throw new Error("409 not pending");
      const signer =
        request.signature !== undefined
          ? Object.keys(JWTS).find(
              (id) =>
                fakeApprovalSignature(
                  id,
                  request.intentId,
                  request.signature!.timestamp,
                ) === request.signature!.signature,
            )
          : request.userJwt !== undefined
            ? Object.keys(JWTS).find((id) => JWTS[id] === request.userJwt)
            : request.authorizationKeyRef === appKey.keyRef &&
                quorum.authorizationPublicKeysDer.includes(appKey.publicKeyDer)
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
            authorizationPublicKeysDer: [
              ...intent.update.authorizationPublicKeysDer,
            ],
          };
        } else if (intent.type === "CHANGE" && intent.change) {
          // Privy runs the request: the wallet's owner or additional signers change; a policy change is recorded.
          const change = intent.change;
          intent.actionStatusCode = 200;
          intent.executedAtMs = clock();
          if (change.type === "wallet.owner") {
            const next = otherQuorums.get(change.keyQuorumId);
            if (next === undefined) throw new Error("404 key quorum not found");
            otherQuorums.set(quorum.keyQuorumId, quorum);
            quorum = next;
          } else if (change.type === "wallet.additionalSigners") {
            additionalSignerIds = [...change.signerIds];
          } else if (change.type === "policy.owner") {
            policyOwners.set(change.policyId, change.keyQuorumId);
            appliedChanges.push(change);
          } else {
            appliedChanges.push(change);
          }
        } else {
          intent.signatureHex = `0x${await signingKey.signHex(intent.hashHex.slice(2))}`;
        }
      }
      return view(intent);
    }),
    rejectIntent: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["rejectIntent"]>
    >(async ({ intentId }) => {
      const intent = find(intentId);
      if (intent.status === "pending") intent.status = "rejected";
      return view(intent);
    }),
    createKeyQuorumUpdateIntent: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["createKeyQuorumUpdateIntent"]>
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
          authorizationPublicKeysDer: [...request.authorizationPublicKeysDer],
        },
        status: "pending",
        expiresAtMs: request.expiresAtMs,
        createdAtMs: clock(),
        signers: new Set(),
        members: snapshot(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    createChangeIntent: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["createChangeIntent"]>
    >(async (request) => {
      const intentId = `intent-${String(intents.size + 1)}`;
      const { change } = request;
      const intent: StoredIntent = {
        intentId,
        type: "CHANGE",
        change,
        walletId: "walletId" in change ? change.walletId : change.policyId,
        hashHex: "",
        status: "pending",
        expiresAtMs: request.expiresAtMs,
        createdAtMs: clock(),
        signers: new Set(),
        members: snapshot(),
      };
      intents.set(intentId, intent);
      return view(intent);
    }),
    listIntents: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["listIntents"]>
    >(async ({ resourceId, status, intentType }) =>
      [...intents.values()]
        .map(view)
        .filter(
          (record) =>
            resourceOf(record) === resourceId &&
            (status === undefined || record.status === status) &&
            (intentType === undefined || typeOf(record) === intentType),
        ),
    ),
    /** Pages of `pageSize`, newest first, the cursor an offset. */
    listIntentPage: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["listIntentPage"]>
    >(async ({ resourceId, status, intentType, cursor }) => {
      const matching = [...intents.values()]
        .map(view)
        .filter(
          (record) =>
            resourceOf(record) === resourceId &&
            (status === undefined || record.status === status) &&
            (intentType === undefined || typeOf(record) === intentType),
        )
        .reverse();
      const start = Number(cursor ?? "0");
      const next = start + pageSize.value;
      return {
        intents: matching.slice(start, next),
        ...(next < matching.length ? { next: String(next) } : {}),
      };
    }),
    /** The request as Privy's would read (a fake URL and body), with an opaque payload. */
    intentAuthorizationRequest: vi.fn<
      NonNullable<CantonPrivyServerWalletAdapter["intentAuthorizationRequest"]>
    >(async ({ intentId, timestamp }) => {
      const intent = find(intentId);
      const record = view(intent);
      if (intent.type === "CHANGE" && intent.change) {
        const change = privyChangeRequest(intent.change);
        const input = {
          version: 1 as const,
          method: change.method,
          url: `https://privy.test${change.path}`,
          body: change.body,
          timestamp,
          intent_id: intentId,
          headers: {
            "privy-app-id": "test-app",
            "privy-request-expiry": String(intent.expiresAtMs),
          },
        };
        return {
          intent: record,
          request: {
            intentId,
            input,
            payloadBase64: btoa(JSON.stringify(input)),
            signBeforeMs: timestamp + 5 * 60_000,
          },
        };
      }
      const body =
        intent.type === "KEY_QUORUM" && intent.update
          ? {
              authorization_threshold: intent.update.threshold,
              user_ids: [...intent.update.userIds],
              public_keys: [...intent.update.authorizationPublicKeysDer],
              key_quorum_ids: [],
            }
          : { params: { hash: intent.hashHex } };
      const input = {
        version: 1 as const,
        method:
          intent.type === "KEY_QUORUM" ? ("PATCH" as const) : ("POST" as const),
        url:
          intent.type === "KEY_QUORUM"
            ? `https://privy.test/v1/key_quorums/${intent.walletId}`
            : `https://privy.test/v1/wallets/${intent.walletId}/raw_sign`,
        body,
        timestamp,
        intent_id: intentId,
        headers: {
          "privy-app-id": "test-app",
          "privy-request-expiry": String(intent.expiresAtMs),
        },
      };
      return {
        intent: record,
        request: {
          intentId,
          input,
          payloadBase64: btoa(JSON.stringify(input)),
          signBeforeMs: timestamp + 5 * 60_000,
        },
      };
    }),
  };
  return {
    adapter,
    intents,
    /** How many intents one `listIntentPage` page holds. */
    pageSize,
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
        members: intent.members ?? snapshot(),
      });
    },
    setQuorum: (next: typeof quorum) => {
      quorum = next;
    },
    setAdditionalSigners: (next: readonly string[]) => {
      additionalSignerIds = next;
    },
    /** Adds a key quorum Privy holds besides the wallet's owner (an owner change's target). */
    addQuorum: (next: PrivyKeyQuorumOwner) => {
      otherQuorums.set(next.keyQuorumId, next);
    },
    /** The policy and rule changes Privy applied. */
    appliedChanges,
    /** Each policy's owner at Privy (a key quorum ID; undefined: none). */
    policyOwners,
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
    /** The server's `policy.commands`; defaults to the token-wallet rules plus the app's own template. */
    readonly commands?: CantonPrivyCommandPolicy<Auth>;
    /** The wallet's policy for the organization's party; defaults to one that allows everything. */
    readonly policy?: (partyId: string) => PrivyServerWalletPolicy;
    readonly hashingSchemeVersion?: TestHashingScheme;
    /** The backend's `organization.maxPartyTtlMs`. */
    readonly maxPartyTtlMs?: number;
    /** The server's `partyHosting`. */
    readonly partyHosting?: CantonPartyHosting;
    /** The server's `policy.account`; defaults to admitting the claimed account, unmarked. */
    readonly resolveAccount?: CantonPrivyPolicy<Auth>["account"];
    /** The server's `onError` observer. */
    readonly onError?: CantonPrivyServerOptions<Auth>["onError"];
    /** The server's `policy.party.allocate` hook (the app's critical section around the allocation). */
    readonly onboardingAllocate?: (
      input: CantonPrivyPartyAllocateInput<Auth>,
    ) => Promise<void> | void;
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
    authorizationPublicKeysDer:
      options.appKeyMember === false ? [] : [appKey.publicKeyDer],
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
      (async (_auth: Auth, claimed: Cip103Account) => claimed),
  );
  const authorizeActor = vi.fn(
    options.authorizeActor ??
      ((input: CantonPrivyOrganizationActorInput<Auth>) =>
        users.includes(input.caller.userId) || input.caller.userId === "job"),
  );
  /** The app's declaration of the signers, as the backend's `organization.keyQuorum` reads it: Privy's, by default. */
  let declared: PrivyKeyQuorumOwner | undefined;
  const keyQuorum = vi.fn(
    (): PrivyKeyQuorumOwner => declared ?? privy.quorum(),
  );
  const makeServer = (
    replayStore?: CantonPrivyReplayStore,
    partyHosting = options.partyHosting,
  ) =>
    createCantonPrivyServer<Auth>({
      audience: AUDIENCE,
      networkId: NETWORK_ID,
      secret: SECRET,
      replayStore: replayStore ?? createInMemoryCantonPrivyReplayStore(),
      now,
      ledger,
      parties: partyLedger,
      privy: privy.adapter,
      policy: {
        writes: () => true,
        account: resolveAccount,
        commands: options.commands ?? defaultCommands(now),
        party: {
          allow: authorizeParty,
          ...(options.onboardingAllocate !== undefined
            ? { allocate: options.onboardingAllocate }
            : {}),
        },
        organization: { actor: authorizeActor },
      },
      synchronizerId: SYNCHRONIZER,
      ...(partyHosting !== undefined ? { partyHosting } : {}),
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      organization: {
        keyQuorum,
        ...(options.maxPartyTtlMs !== undefined
          ? { maxPartyTtlMs: options.maxPartyTtlMs }
          : {}),
      },
      ...(options.hashingSchemeVersion !== undefined
        ? { hashingSchemeVersion: options.hashingSchemeVersion }
        : {}),
    });
  const makeBackend = async (
    replayStore?: CantonPrivyReplayStore,
    partyHosting?: CantonPartyHosting,
  ) => backendOf(await makeServer(replayStore, partyHosting));
  const server = await makeServer(options.replayStore);
  const backend = backendOf(server);
  const partyId = `acme::${key.fingerprint}`;
  const policy = options.policy?.(partyId) ?? allowAllPolicy();
  const wallet: ServerWalletConfig = {
    kind: "server",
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
  /** The spec the server's facades take: the wallet without its adapter (the server's `privy` option supplies it). */
  const spec: CantonPrivyOrganizationWalletSpec = {
    resourceKey: wallet.resourceKey,
    displayName: wallet.displayName,
    policy,
    keyQuorum: quorum,
  };
  /** What the `/node-sdk` organization token wallet takes: the server and the spec instead of a backend. */
  const serverBase = (userId: string) => ({
    server,
    wallet: spec,
    partyId,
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
    server,
    spec,
    serverBase,
    makeBackend,
    makeServer,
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

/**
 * Proposes a transaction as the facade's `propose({ kind: "transaction" })` does: prepare, then open the intent over the
 * draft.
 */
export async function proposeOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<OrganizationTransactionStatus> {
  const draft = await prepareCantonPrivyOrganizationTransaction(options);
  return openCantonPrivyOrganizationIntent({ ...options, draft });
}
