/**
 * The app's server: the Canton node that hosts its users' parties. The CIP-0103 backend every provider reaches, the
 * `privy-managed` wallet kind (a wallet Privy holds and signs with for the server, under the app's policy), and the
 * identity checks for `user-signed` callers.
 */
import type {
  CantonPrivyCip103Account,
  CantonPrivyCip103Command,
  CantonPrivyCip103DisclosedContract,
} from "./core/cip103-types.js";
import { base64ToBytes, bytesToBase64 } from "./core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
} from "./core/errors.js";
import type { CantonPrivySigningIntent } from "./core/intent.js";
import type { CantonPrivyPartyResult } from "./core/party.js";
import { deriveCantonPrivyStableId } from "./core/privy-keys.js";
import {
  CantonPrivyCip103Error,
  type CantonPrivyCip103ErrorCategory,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  isCantonPrivyCip103ErrorCode,
} from "./core/rpc-errors.js";
import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  type CantonPrivyCip103Client,
  type CantonPrivyCip103Wire,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
  type CantonPrivySignedSubmission,
} from "./core/wire.js";
import { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "./internal/schemas.js";
import {
  type CantonPrivyTokenWalletCommand,
  parseCantonPrivyTokenWalletCommand,
} from "./internal/token-wallet.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
  withInputErrors,
} from "./internal/keys.js";
import { verifyHashSignature } from "./internal/signature.js";
import {
  boundedText,
  cip103CommandParts,
  decodeCip103Response,
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
  validatePreparedOperation,
} from "./internal/cip103.js";
import {
  parseCantonPrivyOperationReceipt,
  parseCantonPrivyPreparedOperation,
} from "./internal/operation.js";
import {
  createCantonPrivyOperationIssuer,
  sameKey,
  type CantonPrivyJsonValue,
  type CantonPrivyOperationIssuer,
  type VerifiedCantonPrivySubmission,
} from "./internal/issuer.js";
import {
  bytesToHex,
  createCip103ProviderCore,
  requireWalletKind,
  runOnboardingCore,
  throwIfAborted,
  throwIfAbortedBeforeDispatch,
  wasAbortedBeforeDispatch,
  validateIdentifier,
  type CantonPrivyCip103Provider,
  type Cip103SigningSeam,
} from "./internal/provider.js";

import {
  buildExternalPartyId,
  discoverExternalParties,
  isCantonProtocolError,
  isPartyHint,
  parsePartyId,
  readPartyNamespace,
  type ExternalPartyDiscovery,
  type ExternalPartyListAnswer,
  type ExternalPartyLookupAnswer,
} from "@fairmint/canton-protocol/party";
import type { PreparedTransactionMetadata } from "@fairmint/canton-protocol/transaction";
import { classifyLedgerFailure } from "./internal/ledger-errors.js";
import {
  CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  CANTON_PRIVY_MAX_PREPARED_TTL_MS,
} from "./internal/lifetime.js";
import {
  checkPreparedTransaction,
  checkPreparedTransactionTimes,
  microsOf,
} from "./server/prepared-hash.js";
import { checkPartyTopology } from "./server/party-topology.js";
import {
  HASHING_SCHEMES,
  UNSERVED_HTTP_STATUSES,
  validateRequiredString,
} from "./server/ledger-shared.js";
import { readCip103Reason } from "./internal/reason.js";
import {
  cantonPrivyPolicyRefusalCause,
  cantonPrivyTokenWalletPolicy,
  type CantonPrivyBurnPolicy,
  type CantonPrivyCip103Read,
} from "./internal/rules.js";
import {
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
} from "./internal/token-wallet.js";

export type { CantonPrivyCip103Provider };

/** A Privy `canton` embedded wallet linked to a verified Privy identity. */
export interface PrivyLinkedCantonWallet {
  /** The wallet's Canton fingerprint (Privy's `canton` address). */
  readonly address: string;
  readonly raw: unknown;
}

/**
 * The verified identity's linked Privy `canton` embedded wallet whose address is the key's Canton fingerprint, or null:
 * a linked account of type `wallet`, chain type `canton` and wallet client `privy` (snake or camel case, as
 * `@privy-io/node` and `@privy-io/server-auth` return them) whose address is exactly
 * `fingerprintEd25519PublicKey(publicKeyBase64)` (`@fairmint/canton-protocol/party`).
 */
export function findPrivyIdentityLinkedCantonKey(input: {
  readonly verifiedIdentity: unknown;
  readonly publicKeyBase64: string;
}): PrivyLinkedCantonWallet | null {
  const expectedAddress = cantonPublicKeyFingerprint(input.publicKeyBase64);
  for (const account of readLinkedAccounts(input.verifiedIdentity)) {
    if (!isRecord(account)) continue;
    const type = readString(account, "type")?.toLowerCase();
    const chainType = (
      readString(account, "chain_type") ?? readString(account, "chainType")
    )?.toLowerCase();
    const walletClientType = (
      readString(account, "wallet_client_type") ??
      readString(account, "walletClientType")
    )?.toLowerCase();
    const address = readString(account, "address");
    if (
      type === "wallet" &&
      chainType === "canton" &&
      walletClientType === "privy" &&
      address === expectedAddress
    ) {
      return { address, raw: account };
    }
  }
  return null;
}

/**
 * {@link findPrivyIdentityLinkedCantonKey}, or throws: `PRIVY_IDENTITY_REQUIRED` without an identity,
 * `PRIVY_LINKED_WALLET_REQUIRED` when no linked `canton` embedded wallet has the key's fingerprint.
 */
export function assertPrivyIdentityLinkedCantonKey(input: {
  readonly verifiedIdentity: unknown | null | undefined;
  readonly publicKeyBase64: string;
}): PrivyLinkedCantonWallet {
  if (input.verifiedIdentity == null) {
    throw new CantonPrivyError(
      "PRIVY_IDENTITY_REQUIRED",
      "identity",
      "A verified Privy identity is required.",
    );
  }
  const linked = findPrivyIdentityLinkedCantonKey({
    verifiedIdentity: input.verifiedIdentity,
    publicKeyBase64: input.publicKeyBase64,
  });
  if (!linked) {
    throw new CantonPrivyError(
      "PRIVY_LINKED_WALLET_REQUIRED",
      "identity",
      "The submitted Ed25519 key is not a Privy canton wallet linked to the verified Privy identity.",
    );
  }
  return linked;
}

export type NonEmptyStrings = readonly [string, ...string[]];

export interface PrivyManagedAuthorizationKeyRef {
  readonly keyRef: string;
  readonly publicKeyDerBase64: string;
}

/**
 * The wallet record a {@link PrivyManagedWalletAdapter} returns from Privy: a Privy `canton` wallet (the adapter refuses
 * any other chain). Not the provider's wallet config, which is {@link CantonPrivyManagedWallet}.
 */
export interface PrivyManagedWalletRecord {
  readonly walletId: string;
  readonly externalId: string;
  /** Privy's `address`: the key's Canton fingerprint (checked exactly). */
  readonly address: string;
  /**
   * The wallet's Ed25519 key, raw or DER base64. Privy's `public_key` is hex (`00` and the 32-byte key):
   * `privyCantonPublicKeyToBase64(wallet.public_key)` (root entry) converts it.
   */
  readonly publicKeyBase64: string;
  /**
   * The owner when it is one P-256 authorization key (the app's): its SPKI DER, base64. Absent for a wallet owned by a
   * key quorum ({@link ownerKeyQuorum}). Exactly one of the two.
   */
  readonly ownerAuthorizationPublicKeyDerBase64?: string;
  /** The owner when it is a Privy key quorum (an organization wallet): Privy's `owner_id` quorum, read with its members. */
  readonly ownerKeyQuorum?: PrivyKeyQuorumRecord;
  /**
   * Privy's `additional_signers` (their `signer_id`s), `[]` when there are none. Required for every wallet: a signer can
   * sign without the owner, so the set must be exactly the configured one.
   */
  readonly additionalSignerIds: readonly string[];
  readonly policyIds: NonEmptyStrings;
}

/**
 * The key quorum an organization wallet must be owned by (`wallet.keyQuorum`): Privy's quorum ID, its m-of-n
 * threshold, and every member, exactly. Nested quorums are not supported.
 */
export interface PrivyKeyQuorumOwner {
  /** Privy's key quorum ID (the wallet's `owner_id`). */
  readonly keyQuorumId: string;
  /** How many members must approve each signature (Privy's `authorization_threshold`). */
  readonly threshold: number;
  /** The Privy user IDs (DIDs) that are members. */
  readonly userIds: readonly string[];
  /** The P-256 authorization keys that are members, SPKI DER base64 (the app's own key, when it is one). */
  readonly authorizationPublicKeysDerBase64: readonly string[];
}

/** A key quorum as Privy reports it (`key-quorums.get`): {@link PrivyKeyQuorumOwner} plus any nested quorums. */
export interface PrivyKeyQuorumRecord extends PrivyKeyQuorumOwner {
  /** Privy's `key_quorum_ids`. Must be empty: a nested quorum's members cannot be checked here. */
  readonly nestedKeyQuorumIds?: readonly string[];
}

/** The approvals a synchronous key-quorum signature carries, beyond the app's own key. */
export interface PrivyKeyQuorumApprovals {
  /**
   * Members approving with their Privy access token (JWT), which Privy exchanges for their signing key. `userId` must
   * be a member; the JWT goes to the adapter's `rawSign` only, never into an error or event.
   */
  readonly users?: readonly {
    readonly userId: string;
    readonly jwt: string;
  }[];
}

/** The status of a Privy intent (`intents.get`). */
export type PrivyIntentStatus =
  | "pending"
  | "processing"
  | "executed"
  | "failed"
  | "expired"
  | "rejected"
  | "dismissed";

/**
 * One quorum Privy asks to approve an intent (`authorization_details`): its threshold, how many of its members approved
 * so far, and which. The core counts `signedUserIds` and `signedAuthorizationPublicKeysDerBase64` against the wallet's
 * current key quorum before it executes a signed intent, so an adapter must report them (empty when nobody signed).
 */
export interface PrivyIntentApproval {
  readonly threshold: number;
  readonly approved: number;
  /** The key quorum this entry is, when Privy names it (the wallet's owner quorum or one of its additional signers). */
  readonly keyQuorumId?: string;
  /** The user members that approved (a `signed_at`). */
  readonly signedUserIds: readonly string[];
  /** The key members that approved (a `signed_at`), P-256 SPKI DER base64. */
  readonly signedAuthorizationPublicKeysDerBase64: readonly string[];
}

/** A Privy raw-sign intent, as a {@link PrivyManagedWalletAdapter} maps Privy's `RawSignIntentResponse`. */
export interface PrivyRawSignIntentRecord {
  /** `intent_id`. */
  readonly intentId: string;
  readonly intentType: "RAW_SIGN";
  /** `resource_id`: the wallet the intent signs with. */
  readonly walletId: string;
  /** `request_details.body.params.hash`, hex (with or without `0x`): the exact bytes the wallet signs. */
  readonly hashHex: string;
  readonly status: PrivyIntentStatus;
  /** `expires_at`, milliseconds since the epoch. */
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
  /** `action_result.response_body.data.signature` once `executed`. */
  readonly signatureHex?: string;
  /**
   * `authorization_details`, per quorum, with who signed. Required: a signed intent executes only once the core counted
   * these against the wallet's current signers, and an answer without them is `PRIVY_INVALID_RESPONSE`.
   */
  readonly approvals: readonly PrivyIntentApproval[];
}

/**
 * A Privy key-quorum update intent (`intent_type: "KEY_QUORUM"`, a `PATCH` of the quorum), as a
 * {@link PrivyManagedWalletAdapter} maps Privy's `KeyQuorumUpdateIntentResponse`. A key-quorum delete intent is a
 * {@link PrivyOtherIntentRecord}.
 */
export interface PrivyKeyQuorumUpdateIntentRecord {
  readonly intentId: string;
  readonly intentType: "KEY_QUORUM";
  /** `resource_id`: the key quorum the intent updates. */
  readonly keyQuorumId: string;
  /**
   * `request_details.body`: the fields the update sets (`authorization_threshold`, `user_ids`, `public_keys`,
   * `key_quorum_ids`, `display_name`). A field the body does not carry is absent here.
   */
  readonly update: {
    readonly threshold?: number;
    readonly userIds?: readonly string[];
    /** P-256 SPKI DER base64. */
    readonly authorizationPublicKeysDerBase64?: readonly string[];
    readonly nestedKeyQuorumIds?: readonly string[];
    readonly displayName?: string;
  };
  readonly status: PrivyIntentStatus;
  /** `expires_at`, milliseconds since the epoch. */
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
  /** `action_result.status_code` once Privy ran the update (`executed` or `failed`). */
  readonly actionStatusCode?: number;
  /**
   * `action_result.executed_at` once Privy ran the update, milliseconds since the epoch. Adopting the change supersedes
   * only the intents created before it (an intent created later was opened under the new signers); without it, every
   * pending intent is superseded.
   */
  readonly executedAtMs?: number;
  /** `authorization_details`, per quorum, with who signed. Required, as for a raw-sign intent. */
  readonly approvals: readonly PrivyIntentApproval[];
}

/**
 * Any other Privy intent (a wallet or policy intent, a key-quorum delete, a type this SDK does not read): only what
 * superseding it needs. It never matches a ticket.
 */
export interface PrivyOtherIntentRecord {
  readonly intentId: string;
  readonly intentType: "OTHER";
  /** Privy's own `intent_type`. */
  readonly privyIntentType: string;
  /** `resource_id`. */
  readonly resourceId: string;
  readonly status: PrivyIntentStatus;
  readonly expiresAtMs: number;
  /** `created_at`, milliseconds since the epoch. */
  readonly createdAtMs: number;
}

/** A Privy intent, as a {@link PrivyManagedWalletAdapter} maps Privy's `IntentResponse`. */
export type PrivyIntentRecord =
  | PrivyRawSignIntentRecord
  | PrivyKeyQuorumUpdateIntentRecord
  | PrivyOtherIntentRecord;

/**
 * The app's port to Privy's managed-wallet API. A ready-made one over `@privy-io/node` is
 * `createPrivyNodeManagedWalletAdapter` in `@fairmint/canton-privy-sdk/privy-node`.
 */
export interface PrivyManagedWalletAdapter {
  /** The `canton` wallet whose external ID is exactly `externalId` (archived ones included), or null. */
  readonly findWalletByExternalId: (input: {
    readonly externalId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyManagedWalletRecord | null>;
  /** Creates a Privy `canton` wallet. */
  readonly createWallet: (input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerAuthorizationPublicKeyDerBase64: string;
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyManagedWalletRecord>;
  readonly rawSign: (input: {
    readonly walletId: string;
    readonly authorizationKeyRef: string;
    readonly payloadHex: string;
    readonly idempotencyKey: string;
    readonly expiresAt: string;
    readonly signal?: AbortSignal;
    /**
     * A key-quorum wallet's approvals: sign with exactly these as Privy's `authorization_context`
     * (`authorization_private_keys` for the key refs, `user_jwts` for the tokens), and not with `authorizationKeyRef`
     * alone. Absent for a single-key wallet.
     */
    readonly quorum?: {
      readonly authorizationKeyRefs: readonly string[];
      readonly userJwts: readonly string[];
    };
  }) => Promise<{ readonly signatureHex: string }>;
  /**
   * Creates a `canton` wallet owned by a key quorum (`owner_id`), for {@link createCantonPrivyOrganizationWallet}.
   * Optional: without it, an organization wallet must already exist.
   */
  readonly createKeyQuorumWallet?: (input: {
    readonly externalId: string;
    readonly displayName: string;
    readonly ownerKeyQuorumId: string;
    readonly additionalSignerIds: readonly string[];
    readonly policyIds: NonEmptyStrings;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyManagedWalletRecord>;
  /**
   * Organization approval over time (Privy intents), for `proposeCantonPrivyOrganizationTransaction` and the calls that
   * follow it. `createRawSignIntent` is `intents.rawSign(walletId, { params: { hash: "0x" + payloadHex },
   * request_expiry })`; Privy offers no idempotency key for intents, so a retry may create a second intent for the same
   * bytes (harmless: both sign one operation, which executes once).
   */
  readonly createRawSignIntent?: (input: {
    readonly walletId: string;
    readonly payloadHex: string;
    /** The prepared operation's expiry: the intent's custom expiry. */
    readonly expiresAt: string;
    readonly idempotencyKey: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /** `intents.get(intentId)`: any intent type. */
  readonly getIntent?: (input: {
    readonly intentId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * `intents.authorize(intentId, { authorization_context })` for one member: the app's key (`authorizationKeyRef`) or
   * a member's access token (`userJwt`), exactly one.
   */
  readonly authorizeIntent?: (input: {
    readonly intentId: string;
    readonly authorizationKeyRef?: string;
    readonly userJwt?: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /** `intents.reject(intentId)` with the app secret: any intent type. */
  readonly rejectIntent?: (input: {
    readonly intentId: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * A signers change of an organization wallet ({@link proposeCantonPrivyOrganizationSigners}):
   * `intents.updateKeyQuorum(keyQuorumId, { authorization_threshold, user_ids, public_keys, key_quorum_ids: [],
   * request_expiry })`, always the quorum's whole end state and never `display_name`.
   */
  readonly createKeyQuorumUpdateIntent?: (input: {
    readonly keyQuorumId: string;
    readonly threshold: number;
    readonly userIds: readonly string[];
    /** P-256 SPKI DER base64. */
    readonly authorizationPublicKeysDerBase64: readonly string[];
    /** The intent's custom expiry. */
    readonly expiresAt: string;
    readonly signal?: AbortSignal;
  }) => Promise<PrivyIntentRecord>;
  /**
   * `intents.list({ resource_id, status, intent_type })`, every page: the intents on one resource (a wallet, a key
   * quorum or a policy). For superseding the intents opened under an organization's old signers and recovering a signers
   * change the app did not record.
   */
  readonly listIntents?: (input: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: "RAW_SIGN" | "KEY_QUORUM";
    readonly signal?: AbortSignal;
  }) => Promise<readonly PrivyIntentRecord[]>;
}

export type PrivyManagedPolicyDecision =
  | { readonly allow: true; readonly decisionId: string }
  | { readonly allow: false; readonly reason: string };

/**
 * The app's policy for a managed wallet: there is no user in the loop, so it approves every signature. It judges the
 * intent (the prepared transaction, the party topology, or the message) and must deny anything it does not recognize.
 */
export interface PrivyManagedCantonPolicy {
  readonly id: string;
  /** The Privy policy IDs the wallet must carry, exactly. */
  readonly privyPolicyIds: NonEmptyStrings;
  readonly authorize: (
    intent: CantonPrivySigningIntent,
    options: { readonly signal?: AbortSignal },
  ) => Promise<PrivyManagedPolicyDecision>;
}

/**
 * A wallet Privy holds and signs with for the app's server (`kind: "privy-managed"`), under the app's policy and
 * authorization key, with no user in the loop.
 */
export interface CantonPrivyManagedWallet {
  readonly kind: "privy-managed";
  /**
   * The app's stable key for this wallet's owner: one Privy `canton` wallet per resource key, whose external ID is
   * derived from it alone.
   */
  readonly resourceKey: string;
  readonly displayName: string;
  /** A pre-resolved application authorization key, normally shared by one deployment stage. */
  readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
  readonly privy: PrivyManagedWalletAdapter;
  readonly policy: PrivyManagedCantonPolicy;
  /**
   * An organization wallet: owned by this Privy key quorum instead of `authorizationKey` alone, and checked against it
   * exactly (quorum ID, threshold, user and key members). `authorizationKey` is still the app's key: it approves as
   * one member when its public key is among `authorizationPublicKeysDerBase64`, and never otherwise.
   */
  readonly keyQuorum?: PrivyKeyQuorumOwner;
  /** The wallet's additional signers (Privy key quorum IDs), exactly. Defaults to none. */
  readonly additionalSignerIds?: readonly string[];
}

/**
 * The backend `auth` a managed provider passes for its party, or a function of the account that returns it. The
 * function is called only after the managed wallet passed every check, so it may carry the key that was checked
 * against Privy. Never derive it from request input.
 */
export type CantonPrivyManagedAuth<TAuth> =
  TAuth | ((account: CantonPrivyCip103Account) => TAuth);

/**
 * A CIP-0103 provider whose party's key is a Privy-managed wallet (`wallet.kind: "privy-managed"`). Server only. It
 * runs the same path as the user-signed provider, calling `backend` in-process with `auth`: backend `prepare`, the
 * policy's approval of the prepared operation, Privy raw signing (verified here), backend `execute`.
 *
 * It never creates a wallet (a missing one is `MANAGED_WALLET_REQUIRES_RECOVERY`: onboard first), and `partyId`'s
 * namespace must be the wallet key's fingerprint (`WALLET_PUBLIC_KEY_MISMATCH` otherwise). A policy denial is 4001
 * with `data.backendCode: "MANAGED_POLICY_DENIED"`; a policy failure is -32000.
 */
export async function createCantonPrivyCip103Provider<TAuth>(options: {
  readonly wallet: CantonPrivyManagedWallet;
  /** The backend's binding audience. */
  readonly audience: string;
  readonly partyId: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  readonly backend: CantonPrivyCip103Backend<TAuth>;
  readonly auth: CantonPrivyManagedAuth<TAuth>;
  /** Required to sign any message: a managed wallet signs none by default. */
  readonly allowMessage?: (message: string) => boolean;
  /**
   * A `keyQuorum` wallet's approvals for every signature this provider makes, with the app's key when it is a member:
   * together they must meet the threshold, or a signature is refused before the policy or Privy is asked (-32000 with
   * `data.backendCode: "QUORUM_APPROVALS_INSUFFICIENT"`). When they cannot, use
   * {@link proposeCantonPrivyOrganizationTransaction}.
   */
  readonly approvals?: PrivyKeyQuorumApprovals;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  /** Aborting it disconnects the provider. */
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyCip103Provider> {
  requireWalletKind(options.wallet, "privy-managed");
  const spec = validateManagedSpec(options.wallet);
  const quorumApprovals = validateQuorumApprovals(spec, options.approvals);
  const backend = validateBackend(options.backend);
  const now = options.now ?? Date.now;
  const resolved = await resolveManagedWallet(spec, {
    allowCreate: false,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const { wallet, authorizationKeyRef } = resolved;
  const publicKeyBase64 = canonicalCantonPublicKey(wallet.publicKeyBase64);
  if (
    typeof options.partyId !== "string" ||
    readPartyNamespace(options.partyId) !==
      cantonPublicKeyFingerprint(publicKeyBase64)
  ) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "partyId's namespace is not the managed wallet key's fingerprint.",
    );
  }
  const auth = resolveManagedAuth(options.auth, {
    partyId: options.partyId,
    publicKeyBase64,
  });
  const provider = createCip103ProviderCore({
    seam: createManagedSeam(
      spec,
      wallet,
      authorizationKeyRef,
      now,
      withAppKeyApproval(quorumApprovals, resolved),
    ),
    audience: options.audience,
    partyId: options.partyId,
    networkId: options.networkId,
    client: createInProcessCip103Client(
      backend,
      auth,
      spec.keyQuorum !== undefined ? {} : undefined,
    ),
    ...(options.allowMessage !== undefined
      ? { allowMessage: options.allowMessage }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
  });
  const signal = options.signal;
  if (signal) {
    const disconnect = () => {
      void provider.request({ method: "disconnect" });
    };
    if (signal.aborted) disconnect();
    else signal.addEventListener("abort", disconnect, { once: true });
  }
  return provider;
}

/**
 * Creates or recovers the external party whose key is a Privy-managed wallet (`wallet.kind: "privy-managed"`), finding
 * the wallet or, only when `allowCreate` is true, creating it. Server only. `partyHint` is required and checked before
 * any Privy, policy or ledger call. Calls `backend` in-process with `auth`:
 * backend `findParty` first, and a party the participant already has is returned as `recovered` with no policy call
 * and no Privy signature. Otherwise backend `prepareParty`, the policy's approval of the topology, Privy raw signing
 * (verified here), backend `allocateParty`.
 *
 * A `keyQuorum` (organization) wallet's party, when every approval is at hand in this one call, is onboarded as an
 * organization's: `prepareParty` and `allocateParty` are marked `organization`, so the backend (which needs
 * `organization`, and so an explicit replay store) asks `organization.authorizeActor` for `propose` and then `execute`
 * (kind `party`) exactly as for {@link proposeCantonPrivyOrganizationParty}, and claims the allocation once: a lost
 * allocation answer is -32002, and onboarding again recovers the party. Such a wallet is never created here
 * (`allowCreate: true` with `keyQuorum` is `INVALID_SIGNING_REQUEST` before Privy is asked): create it with
 * {@link createCantonPrivyOrganizationWallet}.
 */
export async function onboardCantonPrivyParty<TAuth>(options: {
  readonly wallet: CantonPrivyManagedWallet;
  /**
   * Required. True only for a new lifecycle: a wallet that is not found is created. False for an existing or uncertain
   * resource: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced. Always false for a `keyQuorum`
   * wallet, which {@link createCantonPrivyOrganizationWallet} creates.
   */
  readonly allowCreate: boolean;
  readonly audience: string;
  readonly backend: CantonPrivyCip103Backend<TAuth>;
  readonly auth: CantonPrivyManagedAuth<TAuth>;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /**
   * Required: the party ID's hint, the part before `::`. It is public and permanent on the Canton ledger: use an app
   * label (`"treasury"`), never personal data.
   */
  readonly partyHint: string;
  /** A `keyQuorum` wallet's approvals for the topology signature (see the provider's `approvals`). */
  readonly approvals?: PrivyKeyQuorumApprovals;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  requireWalletKind(options.wallet, "privy-managed");
  if (typeof options.allowCreate !== "boolean") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "allowCreate must be true or false.",
    );
  }
  const spec = validateManagedSpec(options.wallet);
  if (options.allowCreate && spec.keyQuorum !== undefined) {
    // An organization's wallet is created on its own, by the app's decision, before any party or proposal exists.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "allowCreate must be false for a keyQuorum wallet: create it with createCantonPrivyOrganizationWallet.",
    );
  }
  const quorumApprovals = validateQuorumApprovals(spec, options.approvals);
  const backend = validateBackend(options.backend);
  const now = options.now ?? Date.now;
  // Before any Privy, policy or ledger call: a managed party has no user to list or choose for.
  const partyHint = readManagedPartyHint(options.partyHint);
  const resolved = await resolveManagedWallet(spec, {
    allowCreate: options.allowCreate,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const { wallet, authorizationKeyRef } = resolved;
  const publicKeyBase64 = canonicalCantonPublicKey(wallet.publicKeyBase64);
  const auth = resolveManagedAuth(options.auth, {
    partyId: `${partyHint}::${cantonPublicKeyFingerprint(publicKeyBase64)}`,
    publicKeyBase64,
  });
  return runOnboardingCore({
    seam: createManagedSeam(
      spec,
      wallet,
      authorizationKeyRef,
      now,
      withAppKeyApproval(quorumApprovals, resolved),
    ),
    audience: options.audience,
    // An organization's party: the backend asks its actor hook and claims the allocation, as for a proposal.
    client: createInProcessCip103Client(
      backend,
      auth,
      spec.keyQuorum !== undefined ? {} : undefined,
    ),
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    partyHint,
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/** A canonical Canton hash that stands in for a key not looked up yet, so `buildExternalPartyId` checks only the hint. */
const HINT_CHECK_PLACEHOLDER_FINGERPRINT = `1220${"0".repeat(64)}`;

/**
 * A managed party's required hint, checked against every rule the party ID will be held to (characters, no `::`, no
 * trailing `:`, length), none of which needs the key: a hint the party ID would refuse must not first find or create a
 * Privy wallet. `INVALID_SIGNING_REQUEST`.
 */
function readManagedPartyHint(value: unknown): string {
  if (value === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint is required: the managed party's hint, the part of its party ID before ::.",
    );
  }
  const partyHint = validateIdentifier(value, "partyHint");
  if (partyHint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  // canton-protocol's own hint rules and messages, run with a placeholder fingerprint since there is no key yet: its
  // refusal is the one the party ID would get, carried as the cause.
  withInputErrors(() =>
    buildExternalPartyId(partyHint, HINT_CHECK_PLACEHOLDER_FINGERPRINT),
  );
  return partyHint;
}

// ---------------------------------------------------------------------------
// Organization wallets: a `canton` wallet owned by a Privy key quorum, approved over time through Privy intents.

/** The organization wallet {@link createCantonPrivyOrganizationWallet} found or created, checked. */
export interface CantonPrivyOrganizationWallet {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** The wallet's Ed25519 key, base64: every party of the organization is in its namespace. */
  readonly publicKeyBase64: string;
  /** The key's Canton fingerprint (`1220…`), the namespace of the organization's party IDs (`partyHint::fingerprint`). */
  readonly publicKeyFingerprint: string;
}

/**
 * Finds or creates an organization's wallet: a Privy `canton` wallet owned by `wallet.keyQuorum`, with exactly
 * `additionalSignerIds` and the policy's Privy policies (the adapter's `createKeyQuorumWallet`). Server only. Call it
 * once the app decided to create the organization (its members, threshold, signers and policies come from the app's
 * server configuration, never from request input), then store the result and propose the party
 * ({@link proposeCantonPrivyOrganizationParty}), which never creates a wallet.
 *
 * Safe to repeat: the wallet is found by the external ID the SDK derives from `resourceKey` (never derive it yourself),
 * and a create carries an idempotency key derived from it, so a retry after a lost answer or a crash finds or gets the
 * same wallet. Whether found or created, the wallet is checked exactly (key and address, external ID, owner quorum,
 * signers, policies): a difference is `WALLET_OWNERSHIP_MISMATCH` or `WALLET_POLICY_MISMATCH`. It asks no backend, no
 * policy and no hook: there is no party yet, and nothing is signed. `INVALID_SIGNING_REQUEST` without `keyQuorum` or
 * without the adapter's `createKeyQuorumWallet`, before Privy is asked.
 */
export async function createCantonPrivyOrganizationWallet(options: {
  /** A `privy-managed` wallet with `keyQuorum`, and an adapter with `createKeyQuorumWallet`. */
  readonly wallet: CantonPrivyManagedWallet;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyOrganizationWallet> {
  requireWalletKind(options.wallet, "privy-managed");
  const spec = validateManagedSpec(options.wallet);
  if (spec.keyQuorum === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "An organization wallet needs keyQuorum.",
    );
  }
  if (typeof spec.privy.createKeyQuorumWallet !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privy must implement createKeyQuorumWallet.",
    );
  }
  const { wallet } = await resolveManagedWallet(spec, {
    allowCreate: true,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  const publicKeyBase64 = canonicalCantonPublicKey(wallet.publicKeyBase64);
  return Object.freeze({
    walletId: wallet.walletId,
    publicKeyBase64,
    publicKeyFingerprint: cantonPublicKeyFingerprint(publicKeyBase64),
  });
}

/**
 * What a proposal leaves with the app, to store (in its own database, next to the proposal) and pass back to
 * {@link resumeCantonPrivyOrganizationTransaction} from any instance. It holds no secret: the prepared operation is the
 * backend's signed binding token (which carries the prepared transaction), and every field is checked again on resume,
 * against the backend's secret, the wallet and Privy's intent.
 */
export interface CantonPrivyOrganizationTicket {
  readonly version: 1;
  readonly walletId: string;
  /** Privy's raw-sign intent for the prepared hash. */
  readonly intentId: string;
  readonly prepared: CantonPrivyPreparedOperation;
}

/** Where an organization's transaction stands. A rejected, expired or failed one is thrown instead (see below). */
export type CantonPrivyOrganizationStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationTicket;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (signing). */
      readonly intentStatus: "pending" | "processing";
      /** When the prepared operation (and Privy's intent) expire. */
      readonly expiresAt: string;
      /** Per quorum Privy asks, its threshold and the approvals it has so far. */
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
    }
  | {
      readonly status: "executed";
      readonly ticket: CantonPrivyOrganizationTicket;
      readonly commandId: string;
      readonly updateId: string;
      readonly completionOffset: number;
    };

/** What every organization call takes: the wallet (with `keyQuorum`), the party and the backend, and the caller. */
export interface CantonPrivyOrganizationOptions<TAuth> {
  /** A `privy-managed` wallet with `keyQuorum`, and an adapter with the intent methods. */
  readonly wallet: CantonPrivyManagedWallet;
  readonly audience: string;
  /** The organization's party: its namespace must be the wallet key's fingerprint. */
  readonly partyId: string;
  readonly backend: CantonPrivyCip103Backend<TAuth>;
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the backend's
   * `resolveAccount` and `organization.authorizeActor` see it. Never derive it from request input.
   */
  readonly auth: CantonPrivyManagedAuth<TAuth>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/** The shortest approval window a proposal may ask for. */
const MIN_ORGANIZATION_TTL_MS = 60_000;

/**
 * A prepared organization transaction with no Privy intent yet: what {@link prepareCantonPrivyOrganizationTransaction}
 * returns, to persist (with the app's own proposal row and locks) before {@link openCantonPrivyOrganizationIntent}
 * creates the intent. It holds no secret: the prepared operation is the backend's signed binding token, checked again
 * when the intent is opened. A draft that is never opened can never execute.
 */
export interface CantonPrivyOrganizationDraft {
  readonly version: 1;
  readonly walletId: string;
  readonly prepared: CantonPrivyPreparedOperation;
}

/** What {@link prepareCantonPrivyOrganizationTransaction} (and so {@link proposeCantonPrivyOrganizationTransaction}) takes. */
export type CantonPrivyOrganizationTransactionOptions<TAuth> =
  CantonPrivyOrganizationOptions<TAuth> & {
    /** How long the members have to approve: the prepared operation's lifetime and the intent's expiry. */
    readonly ttlMs: number;
    /** Exactly one Ledger API command, acting as the organization's party. */
    readonly command: CantonPrivyCip103Command;
    /** Defaults to a random ID. */
    readonly commandId?: string;
    readonly disclosedContracts?: readonly CantonPrivyCip103DisclosedContract[];
    readonly synchronizerId?: string;
    readonly packageIdSelectionPreference?: readonly string[];
  };

/**
 * Proposes a transaction for an organization wallet's party: {@link prepareCantonPrivyOrganizationTransaction}, then
 * {@link openCantonPrivyOrganizationIntent}. Server only.
 *
 * Returns `pending` with the ticket to store. Nothing is signed or submitted yet. To store the proposal (and take the
 * app's own locks) before any Privy intent exists, call the two steps yourself.
 */
export async function proposeCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<CantonPrivyOrganizationStatus> {
  const draft = await prepareCantonPrivyOrganizationTransaction(options);
  return openCantonPrivyOrganizationIntent({ ...options, draft });
}

/**
 * Prepares a transaction for an organization wallet's party, with no Privy write (Privy is only read, to check the wallet): backend
 * `prepare` (as an organization operation, asking `organization.authorizeActor` for `propose`, with the command policy
 * as always) with a lifetime of `ttlMs`, then the wallet's policy over the exact prepared operation. Server only.
 *
 * Returns the draft to persist before {@link openCantonPrivyOrganizationIntent}. `ttlMs` is required (from 1 minute to
 * the backend's `organization.maxTtlMs`, at most 24 hours; a token-wallet command's `executeBefore` shortens it), and
 * is also the intent's expiry.
 */
export async function prepareCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationTransactionOptions<TAuth>,
): Promise<CantonPrivyOrganizationDraft> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalid("ttlMs must be an integer from 1 minute to 24 hours.");
  }
  const command = parseCip103Command(options.command);
  if (!command)
    throw invalid("command must be exactly one Ledger API command.");
  const disclosedContracts =
    options.disclosedContracts === undefined
      ? []
      : parseCip103DisclosedContracts(options.disclosedContracts);
  if (!disclosedContracts) throw invalid("disclosedContracts is invalid.");
  const commandId = options.commandId ?? globalThis.crypto.randomUUID();
  if (!isCip103CommandId(commandId)) throw invalid("commandId is invalid.");
  const { synchronizerId, packageIdSelectionPreference } = options;
  if (synchronizerId !== undefined && !isBoundedIdentifier(synchronizerId)) {
    throw invalid("synchronizerId is invalid.");
  }
  if (
    packageIdSelectionPreference !== undefined &&
    (!Array.isArray(packageIdSelectionPreference) ||
      packageIdSelectionPreference.length > 100 ||
      !packageIdSelectionPreference.every(isBoundedIdentifier))
  ) {
    throw invalid(
      "packageIdSelectionPreference must be a list of package IDs.",
    );
  }
  const preference =
    packageIdSelectionPreference === undefined
      ? undefined
      : Object.freeze([...packageIdSelectionPreference]);
  // The adapter must be able to open the intent later; checked now, so a draft is never stored for a wallet that cannot.
  const org = await openOrganization(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const preparedRaw = await org.client.call(
    "prepare",
    org.account,
    {
      commandId,
      command,
      ...(disclosedContracts.length > 0 ? { disclosedContracts } : {}),
      ...(synchronizerId !== undefined ? { synchronizerId } : {}),
      ...(preference !== undefined
        ? { packageIdSelectionPreference: preference }
        : {}),
      organization: { ttlMs },
    },
    options.signal ? { signal: options.signal } : {},
  );
  throwIfAborted(options.signal, "raw-sign");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = validatePreparedOperation(preparedRaw, {
      audience: org.audience,
      publicKeyBase64: org.account.publicKeyBase64,
      maxTtlMs: ttlMs,
      now: org.now,
      purpose: "interactive-submission",
      requestId: commandId,
      partyId: org.account.partyId,
    });
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The backend returned a different operation; nothing was submitted.",
      { cause },
    );
  }
  const { bindingToken: _bindingToken, ...shown } = prepared;
  // The wallet's policy judges the exact prepared operation, as for a synchronous signature.
  await authorizeManagedIntent(
    org.spec,
    Object.freeze({
      kind: "transaction",
      partyId: org.account.partyId,
      commandId,
      command,
      disclosedContracts,
      ...(synchronizerId !== undefined ? { synchronizerId } : {}),
      ...(preference !== undefined
        ? { packageIdSelectionPreference: preference }
        : {}),
      prepared: Object.freeze(shown),
    } as const),
    options.signal,
  );
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    prepared,
  });
}

/**
 * Opens the Privy raw-sign intent for a stored draft (from {@link prepareCantonPrivyOrganizationTransaction}), which
 * the quorum's members then approve in their own time (Privy's dashboard, or
 * {@link approveCantonPrivyOrganizationTransaction}). Server only; any instance holding the backend's secret can open
 * any draft.
 *
 * The draft is checked first, as a ticket is: its wallet, party, key and audience, then the backend authenticates its
 * binding token and the draft must hold exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise). An operation that
 * already expired is `SIGNING_REQUEST_EXPIRED`, and one already closed or submitted -32002, both before Privy is asked.
 * Returns `pending` with the ticket to store (or `executed`, should the intent come back signed).
 *
 * Privy offers no idempotency key for intents: opening the same draft twice opens two intents over the same hash. Both
 * sign the same operation, which executes at most once, but approvals may be split between them, so open a draft once
 * and store the ticket.
 */
export async function openCantonPrivyOrganizationIntent<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth> & {
    readonly draft: CantonPrivyOrganizationDraft;
  },
): Promise<CantonPrivyOrganizationStatus> {
  const org = await openOrganization(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const stored = parseOrganizationDraft(options.draft, org);
  // `inspect` asks no one (the proposal was authorized at prepare) and reports an operation already claimed (-32002).
  const {
    ticket: { prepared },
  } = await authenticateOrganizationTicket(
    org,
    stored,
    "inspect",
    options.signal,
  );
  if (org.now() >= Date.parse(prepared.expiresAt)) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "raw-sign",
      "The organization's draft expired before its intent was opened; nothing was submitted, and it can no longer be.",
    );
  }
  const record = await callIntentAdapter(
    () =>
      org.adapter.createRawSignIntent!.call(org.spec.privy, {
        walletId: org.wallet.walletId,
        payloadHex: prepared.payloadHex,
        expiresAt: prepared.expiresAt,
        idempotencyKey: deriveCantonPrivyStableId("privy_raw_sign_intent", [
          org.wallet.walletId,
          prepared.operationId,
          org.spec.policyId,
          prepared.payloadHex,
          prepared.expiresAt,
        ]),
        ...(options.signal ? { signal: options.signal } : {}),
      }),
    options.signal,
    "The Privy intent could not be created.",
  );
  const ticket: CantonPrivyOrganizationTicket = Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    intentId: record.intentId,
    prepared,
  });
  return organizationStatus(org, ticket, record, options.signal);
}

/**
 * Reads the organization's transaction from Privy and, once the quorum approved it and Privy signed it, executes it:
 * the signature is verified against the party's key over the exact prepared hash, then backend `execute` (asking
 * `organization.authorizeActor` for `execute`) submits the prepared transaction the binding token carries, once. The
 * execute names the operation an organization's, so a ticket built from a plain `prepare` is refused (-32602,
 * `submitted: false`) and never skips the hook; a ticket whose payload was swapped executes nothing, since the backend
 * verifies Privy's signature against the payload its binding token authenticates.
 * Server only; any instance holding the backend's secret can resume any ticket.
 *
 * Returns `pending` until then, or `executed`. Throws `USER_REJECTED` when the intent was rejected,
 * `SIGNING_REQUEST_EXPIRED` when it (or the prepared operation) expired unsigned, and `PRIVY_SIGNING_FAILED` when Privy
 * failed or dismissed it: none of these submitted anything, so the organization may propose again. Once executed, a
 * second resume is the backend's -32002 (already submitted): look the command up by `ticket.prepared.requestId`.
 *
 * An intent signed with approvals the wallet's current signers do not meet (its signers changed since it was
 * proposed), or prepared under signers the backend's `organization.keyQuorum` no longer declares, is never submitted:
 * the backend closes its operation, and only that first claim answers `STATE_CONFLICT` (nothing submitted, propose it
 * again). An operation already claimed (it executed before the change, its answer lost) is -32002 instead.
 */
export async function resumeCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTicket;
  },
): Promise<CantonPrivyOrganizationStatus> {
  const org = await openOrganization(options, ["getIntent"]);
  // The operation as the binding token authenticates it (expired or not): every later decision reads it, never the
  // ticket's own fields.
  const { ticket } = await authenticateOrganizationTicket(
    org,
    parseOrganizationTicket(options.ticket, org),
    "inspect",
    options.signal,
  );
  const record = await readIntent(org, ticket, options.signal);
  return organizationStatus(org, ticket, record, options.signal);
}

/**
 * One member's approval of a proposed transaction, then {@link resumeCantonPrivyOrganizationTransaction}'s answer (so
 * the approval that meets the threshold also executes it). The backend's `organization.authorizeActor` must allow
 * `approve` for `auth` first, and returns the operation the ticket's binding token authenticates: the ticket must hold
 * exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise), and the intent is read and checked against it (wallet and
 * exact hash) before Privy is asked to count the approval. An intent that ended unsigned closes the operation, which
 * asks the hook for `close` while the operation has not expired. Server only.
 *
 * `approval` is the app's own key (`{ authorizationKey: true }`, only when it is a quorum member) or a member's Privy
 * access token (`{ userId, jwt }`; Privy checks the token is that member's). The token goes to the adapter only.
 */
export async function approveCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  },
): Promise<CantonPrivyOrganizationStatus> {
  const org = await openOrganization(options, ["getIntent", "authorizeIntent"]);
  const stored = parseOrganizationTicket(options.ticket, org);
  const approver = readApprover(org, options.approval);
  const { ticket } = await authenticateOrganizationTicket(
    org,
    stored,
    "approve",
    options.signal,
  );
  // Read first: the member approves exactly this wallet's intent for exactly the authenticated hash, never another.
  const current = await readIntent(org, ticket, options.signal);
  if (current.status !== "pending") {
    return organizationStatus(org, ticket, current, options.signal);
  }
  const record = await authorizeIntentFor(
    org,
    ticket,
    approver,
    options.signal,
  );
  return organizationStatus(org, ticket, record, options.signal);
}

/** One member's approval: the app's key (only when it is a quorum member) or a member's Privy access token. */
export type CantonPrivyOrganizationApproval =
  | { readonly authorizationKey: true }
  | { readonly userId: string; readonly jwt: string };

/** Checks an approval before anything is asked: the app's key must be a member, a user a distinct member. */
function readApprover(
  org: OrganizationContext,
  value: unknown,
): { readonly authorizationKeyRef: string } | { readonly userJwt: string } {
  if (
    isRecord(value) &&
    hasOnlyKeys(value, ["authorizationKey"]) &&
    value["authorizationKey"] === true
  ) {
    if (!org.appKeyIsQuorumMember) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The app's authorization key is not a member of the wallet's key quorum.",
      );
    }
    // The validated (trimmed) reference, as raw signing uses it.
    return { authorizationKeyRef: org.authorizationKeyRef };
  }
  const users = validateQuorumApprovalUsers(org.spec, [value]);
  return { userJwt: users.userJwts[0] as string };
}

/** Asks Privy to count one approval of the ticket's intent, and checks the intent it answers with. */
async function authorizeIntentFor(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  approver: ReturnType<typeof readApprover>,
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      org.adapter.authorizeIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...approver,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not record the approval.",
  );
  assertIntentMatches(record, org, ticket);
  return record;
}

/**
 * Rejects a proposed transaction at Privy, so it can never be signed, and closes the operation at the backend, so it can
 * never be executed either. -32002 (outcome unknown) when the intent was already signed, or the operation was already
 * closed or submitted; a dangling `pending` intent of such an operation is still rejected at Privy first. The backend's `organization.authorizeActor` must
 * allow `reject` for `auth` first (and `close`, to close the operation once Privy rejected the intent), the ticket must hold exactly the operation its binding token authenticates, and the
 * intent must be that operation's (wallet and exact hash). Server only.
 */
export async function rejectCantonPrivyOrganizationTransaction<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationTicket;
  },
): Promise<void> {
  const org = await openOrganization(options, ["getIntent", "rejectIntent"]);
  const { ticket, claimed } = await authenticateOrganizationTicket(
    org,
    parseOrganizationTicket(options.ticket, org),
    "reject",
    options.signal,
  );
  await rejectAuthenticated(
    org,
    ticket,
    claimed,
    options.signal,
    "transaction",
  );
}

/**
 * Rejects an authenticated ticket's intent at Privy and closes its operation at the backend (see
 * {@link rejectCantonPrivyOrganizationTransaction}).
 */
async function rejectAuthenticated(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  claimed: boolean,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<void> {
  const { operationId } = ticket.prepared;
  const current = await readIntent(org, ticket, signal);
  // Signed: the transaction may have been submitted, whatever the store can tell. Never a plain conflict.
  if (current.status === "executed") throw signedAlready(operationId);
  if (current.status === "rejected") {
    if (claimed) throw closedOrSubmitted(operationId);
    await closeOrganizationOperation(org, ticket, current, signal, kind);
    return;
  }
  if (current.status !== "pending") {
    if (claimed) throw closedOrSubmitted(operationId);
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${current.status} and can no longer be rejected.`,
    );
  }
  const record = await callIntentAdapter(
    () =>
      org.adapter.rejectIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not reject the intent.",
  );
  assertIntentMatches(record, org, ticket);
  if (record.status === "executed") throw signedAlready(operationId);
  if (record.status !== "rejected") {
    // Closed or submitted already: -32002 whatever Privy now reports, never a plain conflict.
    if (claimed) throw closedOrSubmitted(operationId);
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `The Privy intent is ${record.status} and was not rejected.`,
    );
  }
  // A dangling intent of an operation already closed or submitted is rejected all the same, and the answer is -32002.
  if (claimed) throw closedOrSubmitted(operationId);
  // Closed too, so no other signature of the same payload (a duplicate intent) can execute it.
  await closeOrganizationOperation(org, ticket, record, signal, kind);
}

/** -32002 for a rejection that found the intent already signed: the transaction may have been submitted. */
function signedAlready(operationId: string): CantonPrivyCip103Error {
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "The Privy intent was already signed, so the transaction may have been submitted; its outcome is unknown.",
    { operationId },
  );
}

// ---------------------------------------------------------------------------
// Organization parties: an organization wallet's own party, created once its members approved the topology through a
// Privy intent, at whatever times they sign in.

/**
 * What a party proposal leaves with the app, to store next to the proposal and pass back to
 * {@link approveCantonPrivyOrganizationParty}, {@link resumeCantonPrivyOrganizationParty} or
 * {@link rejectCantonPrivyOrganizationParty} from any instance. It holds no secret: the prepared topology is the
 * backend's signed binding token, and every field is checked again on every call, against the backend's secret, the
 * wallet and Privy's intent. The party is `ticket.prepared.partyId`.
 */
export interface CantonPrivyOrganizationPartyTicket {
  readonly version: 1;
  readonly kind: "party";
  readonly walletId: string;
  /** Privy's raw-sign intent for the topology's multi-hash. */
  readonly intentId: string;
  /** The prepared party topology (purpose `external-party-topology`). */
  readonly prepared: CantonPrivyPreparedOperation;
}

/** Where an organization's party proposal stands. A rejected, expired or failed one is thrown instead. */
export type CantonPrivyOrganizationPartyStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationPartyTicket;
      readonly partyId: string;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (signing). */
      readonly intentStatus: "pending" | "processing";
      /** When the proposal (and Privy's intent) expire. */
      readonly expiresAt: string;
      /** Per quorum Privy asks, its threshold and the approvals it has so far. */
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
    }
  | {
      readonly status: "allocated";
      readonly partyId: string;
      /** The party's key, base64 DER. */
      readonly publicKeyBase64: string;
      /**
       * `created` or `already-existed`: this call allocated the party (the ledger's answer). `recovered`: this call
       * allocated nothing, and the participant has the party (a proposal found it already there, or a later call found
       * the proposal already allocated or closed and the party on the participant).
       */
      readonly outcome: "created" | "already-existed" | "recovered";
      /** The proposal's ticket; absent when a proposal found the party already there and proposed nothing. */
      readonly ticket?: CantonPrivyOrganizationPartyTicket;
      /** The backend's allocation receipt, when this call allocated the party. */
      readonly receipt?: CantonPrivyOperationReceipt;
    };

/** What every organization party call takes: the wallet (with `keyQuorum`), the backend, and the caller. */
export interface CantonPrivyOrganizationPartyOptions<TAuth> {
  /** A `privy-managed` wallet with `keyQuorum`, and an adapter with the intent methods. */
  readonly wallet: CantonPrivyManagedWallet;
  readonly audience: string;
  /** A backend with `onboarding` and `organization`. */
  readonly backend: CantonPrivyCip103Backend<TAuth>;
  /**
   * The caller acting now (the proposer, the approving member or delegate, or the job that resumes), as the backend's
   * `resolveAccount`, `onboarding.authorizeParty` and `organization.authorizeActor` see it. Never derive it from request
   * input.
   */
  readonly auth: CantonPrivyManagedAuth<TAuth>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/**
 * Proposes the organization wallet's party for its members' approval over time: backend `findParty` first (a party the
 * participant already has is returned `allocated` with outcome `recovered`, and nothing is proposed), then backend
 * `prepareParty` as an organization's proposal (asking `organization.authorizeActor` for `propose`, kind `party`, and
 * `onboarding.authorizeParty`) with a lifetime of `ttlMs`, the wallet's policy (a `party` intent), and a Privy raw-sign
 * intent for the topology's exact multi-hash. Members approve it in their own time
 * ({@link approveCantonPrivyOrganizationParty}, or Privy's dashboard); the approval that meets the threshold also
 * allocates the party. Server only.
 *
 * Returns `pending` with the ticket to store. `ttlMs` is required, from 1 minute to the backend's
 * `organization.maxPartyTtlMs` (7 days at most), and is also the intent's expiry. Canton sets no deadline on a party
 * topology, so the bound is only how long the members may take. Nothing is signed or allocated yet.
 *
 * The wallet must exist: create it first with {@link createCantonPrivyOrganizationWallet}. A missing one is
 * `MANAGED_WALLET_REQUIRES_RECOVERY`, and nothing is created.
 */
export async function proposeCantonPrivyOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    /** How long the members have to approve: the proposal's lifetime and the intent's expiry. */
    readonly ttlMs: number;
    /**
     * Required: the party ID's hint, the part before `::`, checked before any Privy, policy or ledger call. It is public
     * and permanent on the Canton ledger: use an app label (`"treasury"`), never personal data.
     */
    readonly partyHint: string;
    /** Defaults to a random ID. Give each proposal its own. */
    readonly requestId?: string;
  },
): Promise<CantonPrivyOrganizationPartyStatus> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalid("ttlMs must be an integer from 1 minute to 7 days.");
  }
  // Before any Privy, policy or ledger call, as for a synchronous managed onboarding.
  const partyHint = readManagedPartyHint(options.partyHint);
  const requestId = validateIdentifier(
    options.requestId ?? globalThis.crypto.randomUUID(),
    "requestId",
  );
  const opened = await openOrganizationWallet(options, [
    "createRawSignIntent",
    "getIntent",
  ]);
  const org = organizationContext(
    opened,
    `${partyHint}::${cantonPublicKeyFingerprint(opened.publicKeyBase64)}`,
    options.auth,
  );
  const { partyId, publicKeyBase64 } = org.account;
  // Recovery proposes nothing: no policy, no intent, no allocation.
  if (
    (await lookupOrganizationParty(org, partyHint, options.signal)) === "found"
  ) {
    return Object.freeze({
      status: "allocated",
      partyId,
      publicKeyBase64,
      outcome: "recovered",
    });
  }
  const preparedRaw = await org.client.call(
    "prepareParty",
    org.account,
    { requestId, partyHint, organization: { ttlMs } },
    options.signal ? { signal: options.signal } : {},
  );
  throwIfAborted(options.signal, "raw-sign");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = validatePreparedOperation(preparedRaw, {
      audience: org.audience,
      publicKeyBase64,
      maxTtlMs: ttlMs,
      now: org.now,
      purpose: "external-party-topology",
      requestId,
      partyId,
      partyHint,
    });
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The backend returned a different party topology; nothing was allocated.",
      { cause },
    );
  }
  const { bindingToken: _bindingToken, ...shown } = prepared;
  // The wallet's policy judges the exact topology, as for a synchronous onboarding.
  await authorizeManagedIntent(
    org.spec,
    Object.freeze({
      kind: "party",
      partyId,
      partyHint,
      publicKeyBase64,
      prepared: Object.freeze(shown),
    } as const),
    options.signal,
  );
  const record = await callIntentAdapter(
    () =>
      org.adapter.createRawSignIntent!.call(org.spec.privy, {
        walletId: org.wallet.walletId,
        payloadHex: prepared.payloadHex,
        expiresAt: prepared.expiresAt,
        idempotencyKey: deriveCantonPrivyStableId(
          "privy_raw_sign_party_intent",
          [
            org.wallet.walletId,
            prepared.operationId,
            prepared.requestId,
            org.spec.policyId,
            prepared.payloadHex,
            prepared.expiresAt,
          ],
        ),
        ...(options.signal ? { signal: options.signal } : {}),
      }),
    options.signal,
    "The Privy intent could not be created.",
  );
  const ticket: CantonPrivyOrganizationPartyTicket = Object.freeze({
    version: 1,
    kind: "party",
    walletId: org.wallet.walletId,
    intentId: record.intentId,
    prepared,
  });
  return organizationPartyStatus(org, ticket, record, options.signal);
}

/**
 * Reads the organization's party proposal from Privy and, once the quorum approved it and Privy signed it, allocates
 * the party: the signature is verified against the wallet's key over the exact topology multi-hash, then backend
 * `allocateParty` (asking `organization.authorizeActor` for `execute`, kind `party`) allocates it, claiming the
 * proposal in the replay store so it is allocated at most once. Server only; any instance holding the backend's
 * secret can resume any ticket.
 *
 * Returns `pending` until then, or `allocated`. Throws `USER_REJECTED`, `SIGNING_REQUEST_EXPIRED` or
 * `PRIVY_SIGNING_FAILED` as {@link resumeCantonPrivyOrganizationTransaction} does: nothing was allocated by this
 * proposal, and it can no longer be, so the organization may propose again. A resume after the allocation never
 * allocates again: the proposal is already claimed, so it is `allocated` with outcome `recovered` when the backend's
 * `findParty` finds the party on the participant, and -32002 (outcome unknown) when the lookup fails or does not find
 * it.
 */
export async function resumeCantonPrivyOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  },
): Promise<CantonPrivyOrganizationPartyStatus> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
  ]);
  return recoverOrganizationParty(org, stored, options.signal, async () => {
    const { ticket } = await authenticateOrganizationTicket(
      org,
      stored,
      "inspect",
      options.signal,
      "party",
    );
    const record = await readIntent(org, ticket, options.signal);
    return organizationPartyStatus(org, ticket, record, options.signal);
  });
}

/**
 * One member's approval of a party proposal, then {@link resumeCantonPrivyOrganizationParty}'s answer (so the
 * approval that meets the threshold also allocates the party). The backend's `organization.authorizeActor` must allow
 * `approve` (kind `party`) for `auth` first, and returns the topology the ticket's binding token authenticates: the
 * ticket must hold exactly that operation (`SIGNER_PARTY_MISMATCH` otherwise), and the intent is read and checked
 * against it (wallet and exact multi-hash) before Privy is asked to count the approval. Server only.
 */
export async function approveCantonPrivyOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  },
): Promise<CantonPrivyOrganizationPartyStatus> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
    "authorizeIntent",
  ]);
  const approver = readApprover(org, options.approval);
  return recoverOrganizationParty(org, stored, options.signal, async () => {
    const { ticket } = await authenticateOrganizationTicket(
      org,
      stored,
      "approve",
      options.signal,
      "party",
    );
    // Read first: the member approves exactly this wallet's intent for exactly the authenticated hash, never another.
    const current = await readIntent(org, ticket, options.signal);
    if (current.status !== "pending") {
      return organizationPartyStatus(org, ticket, current, options.signal);
    }
    const record = await authorizeIntentFor(
      org,
      ticket,
      approver,
      options.signal,
    );
    return organizationPartyStatus(org, ticket, record, options.signal);
  });
}

/**
 * Rejects a party proposal at Privy, so it can never be signed, and closes it at the backend, so it can never be
 * allocated either. As {@link rejectCantonPrivyOrganizationTransaction}: -32002 when the intent was already signed or
 * the proposal was already closed or allocated (a dangling `pending` intent is still rejected at Privy first). The
 * backend's `organization.authorizeActor` must allow `reject` (kind `party`) for `auth` first. Server only.
 */
export async function rejectCantonPrivyOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  },
): Promise<void> {
  const { org, ticket: stored } = await openOrganizationParty(options, [
    "getIntent",
    "rejectIntent",
  ]);
  const { ticket, claimed } = await authenticateOrganizationTicket(
    org,
    stored,
    "reject",
    options.signal,
    "party",
  );
  await rejectAuthenticated(org, ticket, claimed, options.signal, "party");
}

/** Opens the wallet and the party a stored party ticket names, and checks the ticket against them. */
async function openOrganizationParty<TAuth>(
  options: CantonPrivyOrganizationPartyOptions<TAuth> & {
    readonly ticket: CantonPrivyOrganizationPartyTicket;
  },
  methods: readonly IntentAdapterMethod[],
): Promise<{
  readonly org: OrganizationContext;
  readonly ticket: CantonPrivyOrganizationPartyTicket;
}> {
  const value = options.ticket as unknown;
  const prepared =
    isRecord(value) && isRecord(value["prepared"])
      ? value["prepared"]
      : undefined;
  const org = organizationContext(
    await openOrganizationWallet(options, methods),
    prepared?.["partyId"],
    options.auth,
  );
  return { org, ticket: parseOrganizationPartyTicket(value, org) };
}

/**
 * A stored party ticket, checked again: its shape, the wallet, and that the prepared operation is this audience's, this
 * party's and key's topology within the longest party proposal lifetime. Its expiry is judged with the intent's
 * status, and its binding token by the backend.
 */
function parseOrganizationPartyTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationPartyTicket {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "prepared",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "party"
  ) {
    throw invalid("The organization party ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalid("The organization party ticket names another wallet.");
  }
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = parseCantonPrivyPreparedOperation(value["prepared"]);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The organization party ticket's prepared topology is invalid.",
      { cause },
    );
  }
  const lifetime =
    Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
  if (
    prepared.audience !== org.audience ||
    prepared.purpose !== "external-party-topology" ||
    prepared.partyId !== org.account.partyId ||
    !sameKey(prepared.publicKeyBase64, org.account.publicKeyBase64) ||
    !Number.isFinite(lifetime) ||
    lifetime <= 0 ||
    lifetime > CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalid(
      "The organization party ticket's prepared topology is not this wallet's party.",
    );
  }
  return Object.freeze({
    version: 1,
    kind: "party",
    walletId: org.wallet.walletId,
    intentId,
    prepared,
  });
}

/**
 * The backend's exact lookup of the party (`findParty`, which every onboarding backend offers): `found` or `not-found`.
 * A refusal or failure is thrown, never read as either. A lookup creates nothing.
 */
async function lookupOrganizationParty(
  org: OrganizationContext,
  partyHint: string,
  signal: AbortSignal | undefined,
): Promise<"found" | "not-found"> {
  const found: unknown = await org.client.call(
    "findParty",
    org.account,
    { partyHint },
    signal ? { signal } : {},
  );
  if (
    !isRecord(found) ||
    found["partyId"] !== org.account.partyId ||
    typeof found["exists"] !== "boolean"
  ) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend's party lookup does not match the party.",
    );
  }
  return found["exists"] ? "found" : "not-found";
}

/**
 * Runs a party call, and reads an outcome-unknown answer (-32002: the proposal was already allocated or closed, or its
 * allocation's answer was lost) against the participant: when the backend's `findParty` finds the party, the answer is
 * `allocated` with outcome `recovered` (this call allocated nothing). Otherwise, or after a cancellation, the -32002
 * stands. Every other answer stands as it is.
 */
async function recoverOrganizationParty(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationPartyTicket,
  signal: AbortSignal | undefined,
  run: () => Promise<CantonPrivyOrganizationPartyStatus>,
): Promise<CantonPrivyOrganizationPartyStatus> {
  try {
    return await run();
  } catch (error) {
    if (
      !(error instanceof CantonPrivyCip103Error) ||
      error.code !== CODES.resourceUnavailable ||
      signal?.aborted
    ) {
      throw error;
    }
    const partyHint = parsePartyId(ticket.prepared.partyId)?.partyHint;
    if (partyHint === undefined) throw error;
    let found: "found" | "not-found";
    try {
      found = await lookupOrganizationParty(org, partyHint, signal);
    } catch {
      throw error;
    }
    if (found !== "found") throw error;
    return Object.freeze({
      status: "allocated",
      partyId: org.account.partyId,
      publicKeyBase64: org.account.publicKeyBase64,
      outcome: "recovered",
      ticket,
    });
  }
}

/** The status the party proposal's intent stands at: pending, or allocated (allocating it now), or the refusal. */
async function organizationPartyStatus(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationPartyTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationPartyStatus> {
  assertIntentMatches(record, org, ticket);
  const { prepared } = ticket;
  // As for a transaction: an unsigned end is reported only once the backend closed the proposal (its replay claim was
  // the first, so it was never allocated and never can be); otherwise the close is -32002 (outcome unknown).
  switch (record.status) {
    case "pending":
    case "processing":
      if (org.now() >= Date.parse(prepared.expiresAt)) {
        await closeOrganizationOperation(org, ticket, record, signal, "party");
        throw new CantonPrivyError(
          "SIGNING_REQUEST_EXPIRED",
          "raw-sign",
          "The organization did not approve its party in time; nothing was allocated, and this proposal can no longer be.",
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        partyId: prepared.partyId,
        intentStatus: record.status,
        expiresAt: prepared.expiresAt,
        approvals: approvalCounts(record.approvals),
      });
    case "rejected":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw new CantonPrivyError(
        "USER_REJECTED",
        "raw-sign",
        "The organization rejected its party; nothing was allocated, and this proposal can no longer be.",
      );
    case "expired":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw new CantonPrivyError(
        "SIGNING_REQUEST_EXPIRED",
        "raw-sign",
        "The organization did not approve its party in time; nothing was allocated, and this proposal can no longer be.",
      );
    case "failed":
    case "dismissed":
      await closeOrganizationOperation(org, ticket, record, signal, "party");
      throw new CantonPrivyError(
        "PRIVY_SIGNING_FAILED",
        "raw-sign",
        `Privy ${record.status === "failed" ? "failed to sign" : "dismissed"} the party topology; nothing was allocated, and this proposal can no longer be.`,
      );
    case "executed":
      break;
  }
  if (record.signatureHex === undefined) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy reported the intent executed without its signature.",
    );
  }
  // Only the wallet's current signers' approval allocates (a signers change since the proposal supersedes it).
  if (!currentSignersApproved(org, record)) {
    return refuseUnapprovedSigners(org, ticket, record, signal, "party");
  }
  const signatureBase64 = bytesToBase64(
    signatureHexToBytes(record.signatureHex),
  );
  // Verified here against the wallet's key over the exact multi-hash, and again by the backend.
  if (
    !(await verifyHashSignature({
      publicKeyBase64: org.account.publicKeyBase64,
      payloadHex: prepared.payloadHex,
      signatureBase64,
    }))
  ) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
      { safeContext: { operationId: prepared.operationId } },
    );
  }
  throwIfAborted(signal, "raw-sign");
  let allocated: unknown;
  try {
    allocated = await org.client.call(
      "allocateParty",
      org.account,
      {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyBase64: org.account.publicKeyBase64,
        signatureBase64,
        // Only an organization's proposal, so the backend asks `organization.authorizeActor` and claims it once.
        organization: true,
      },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (isSupersededRefusal(error)) {
      throw signersSuperseded(prepared.operationId, "party");
    }
    throw organizationAllocationFailure(error, prepared.partyId);
  }
  let receipt: CantonPrivyOperationReceipt | undefined;
  try {
    receipt = parseCantonPrivyOperationReceipt(allocated);
  } catch {
    receipt = undefined;
  }
  if (
    receipt === undefined ||
    receipt.operationId !== prepared.operationId ||
    receipt.requestId !== prepared.requestId ||
    receipt.partyId !== prepared.partyId
  ) {
    throw new CantonPrivyCip103Error(
      CODES.resourceUnavailable,
      "The backend returned an invalid allocation receipt; the outcome is unknown.",
      { partyId: prepared.partyId },
    );
  }
  return Object.freeze({
    status: "allocated",
    partyId: prepared.partyId,
    publicKeyBase64: org.account.publicKeyBase64,
    outcome: receipt.outcome,
    ticket,
    receipt,
  });
}

/**
 * A failed organization `allocateParty`, as the caller should read it. It stays as it is when nothing was sent (the
 * client found the abort before dispatch), when it is already -32002, or when the backend refused it before the ledger
 * (`submitted: false`). Anything else, a cancellation or transport failure after dispatch included, may have allocated
 * the party: -32002, outcome unknown.
 */
function organizationAllocationFailure(
  error: unknown,
  partyId: string,
): unknown {
  if (wasAbortedBeforeDispatch(error)) return error;
  if (
    error instanceof CantonPrivyCip103Error &&
    (error.code === CODES.resourceUnavailable ||
      error.data?.["submitted"] === false)
  ) {
    return error;
  }
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "The party allocation's outcome is unknown: it may have been allocated.",
    { partyId },
  );
}

// ---------------------------------------------------------------------------
// Organization signers: change who approves for an organization wallet (its key quorum's users, keys and threshold),
// approved by the current signers through a Privy key-quorum update intent. The wallet, its key and so its party stay
// the same.

/**
 * The key quorum an organization moves to: its whole end state, every user and key member and the threshold (the
 * quorum ID stays the same). The SDK enforces no signer policy: whether a single signer, a threshold of one or the
 * app's key as a member is acceptable is the app's call, through `authorizeActor`. A single signer (or a threshold
 * every member must meet) is discouraged: losing one signer then loses the wallet, its party and everything it holds,
 * since the party's key can never be rotated.
 */
export interface CantonPrivyOrganizationSigners {
  /** How many members must approve each signature (Privy's `authorization_threshold`), from 1 to the member count. */
  readonly threshold: number;
  /** The Privy user IDs (DIDs) that are members. */
  readonly userIds: readonly string[];
  /** The P-256 authorization keys that are members, SPKI DER base64 (the app's own key, when it is one). */
  readonly authorizationPublicKeysDerBase64: readonly string[];
}

/**
 * What a signers proposal leaves with the app, to store next to the proposal and pass back from any instance. It holds
 * no secret. `from` is the key quorum the app declared when it proposed, `to` the one it moves to (same quorum ID).
 */
export interface CantonPrivyOrganizationSignersTicket {
  readonly version: 1;
  readonly kind: "signers";
  readonly walletId: string;
  /** Privy's key-quorum update intent. */
  readonly intentId: string;
  readonly from: PrivyKeyQuorumOwner;
  readonly to: PrivyKeyQuorumOwner;
}

/** Where a signers change stands. A rejected, expired, failed or dismissed one is thrown instead. */
export type CantonPrivyOrganizationSignersStatus =
  | {
      readonly status: "pending";
      readonly ticket: CantonPrivyOrganizationSignersTicket;
      /** Privy's status: `pending` (waiting for approvals) or `processing` (applying the update). */
      readonly intentStatus: "pending" | "processing";
      /** When Privy's intent expires. */
      readonly expiresAt: string;
      /** Per quorum Privy asks, its threshold and the approvals it has so far. */
      readonly approvals: readonly {
        readonly threshold: number;
        readonly approved: number;
      }[];
    }
  | {
      readonly status: "executed";
      readonly ticket: CantonPrivyOrganizationSignersTicket;
      /**
       * `ticket.to`, read back from Privy through the wallet: from now on the wallet's `keyQuorum`. Store it as the
       * organization's declaration (and only after this answer).
       */
      readonly keyQuorum: PrivyKeyQuorumOwner;
      /**
       * The pending intents this adoption rejected at Privy because they were opened under the old signers (on the
       * wallet, its key quorum and its policies): other proposals of the organization, which must be proposed again.
       * Empty when the app's declaration was already `to`.
       */
      readonly supersededIntentIds: readonly string[];
    };

/** What a caller does to an organization's signers change, as `authorizeActor` is asked. */
export type CantonPrivyOrganizationSignersAction =
  "propose" | "approve" | "reject" | "resume";

/** What a signers change's `authorizeActor` judges. */
export interface CantonPrivyOrganizationSignersActorInput {
  readonly action: CantonPrivyOrganizationSignersAction;
  readonly walletId: string;
  /** The signers now (for `propose`, the app's declaration). */
  readonly from: PrivyKeyQuorumOwner;
  /** The signers proposed. */
  readonly to: PrivyKeyQuorumOwner;
  /** Privy's intent, for every action but `propose`. */
  readonly intentId?: string;
  /** For `approve`: whose approval it is, a member of `from` (never the token). */
  readonly approval?:
    { readonly userId: string } | { readonly authorizationKey: true };
}

/** What every signers call takes. */
export interface CantonPrivyOrganizationSignersOptions {
  /**
   * A `privy-managed` wallet whose `keyQuorum` is the app's current declaration of the organization's signers, and an
   * adapter with the intent methods (`createKeyQuorumUpdateIntent`, `getIntent`, `authorizeIntent`, `rejectIntent`,
   * `listIntents`, as each call needs them).
   */
  readonly wallet: CantonPrivyManagedWallet;
  /**
   * Required, deny by default: may the caller acting now take `action`? The app's own signer policy goes here (who may
   * propose, approve or reject, a minimum threshold, a backup signer, whether a member may veto their own removal).
   * Asked before any Privy write; only exactly true allows, and false or a throw is `MANAGED_POLICY_DENIED`. Privy
   * checks only that each approval is a member's.
   */
  readonly authorizeActor: (
    input: CantonPrivyOrganizationSignersActorInput,
    options: { readonly signal?: AbortSignal },
  ) => boolean | Promise<boolean>;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}

/**
 * The longest a signers change may wait for approval: 7 days. Nothing on the ledger bounds it; Privy's longest
 * `request_expiry` for a key-quorum intent is unverified (`scripts/live-check-signers.mjs` measures it).
 */
export const CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS =
  7 * 24 * 60 * 60_000;

/**
 * Proposes a change of an organization wallet's signers (users, keys and threshold): checks Privy holds the app's
 * declaration (`wallet.keyQuorum`) now, asks `authorizeActor` for `propose`, then creates Privy's key-quorum update
 * intent with the whole end state, which the current signers approve in their own time (Privy's dashboard, or
 * {@link approveCantonPrivyOrganizationSigners}). Server only.
 *
 * `ttlMs` (from 1 minute to 7 days) is the intent's expiry. Refused before Privy is asked: a `to` equal to the current
 * signers, invalid members or threshold, and a quorum of exactly one key and no users at threshold 1 (Privy's wallet
 * then reads as a single-key owner, which an organization wallet can never adopt). Returns `pending` with the ticket to
 * store; the change applies at Privy once the current quorum's threshold approved it. Keep the declaration (`from`)
 * until a call answers `executed`.
 */
export async function proposeCantonPrivyOrganizationSigners(
  options: CantonPrivyOrganizationSignersOptions & {
    readonly to: CantonPrivyOrganizationSigners;
    readonly ttlMs: number;
  },
): Promise<CantonPrivyOrganizationSignersStatus> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const ctx = openSigners(options, [
    "createKeyQuorumUpdateIntent",
    "getIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const { ttlMs } = options;
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < MIN_ORGANIZATION_TTL_MS ||
    ttlMs > CANTON_PRIVY_ORGANIZATION_SIGNERS_MAX_TTL_MS
  ) {
    throw invalid("ttlMs must be an integer from 1 minute to 7 days.");
  }
  const to: unknown = options.to;
  if (
    !isRecord(to) ||
    !hasOnlyKeys(to, [
      "threshold",
      "userIds",
      "authorizationPublicKeysDerBase64",
    ])
  ) {
    throw invalid(
      "to must be { threshold, userIds, authorizationPublicKeysDerBase64 }.",
    );
  }
  const from = ctx.spec.keyQuorum;
  const target = validateKeyQuorumOwner(
    { ...to, keyQuorumId: from.keyQuorumId },
    "to",
  );
  if (
    target.userIds.length === 0 &&
    target.authorizationPublicKeysDerBase64.length === 1 &&
    target.threshold === 1
  ) {
    throw invalid(
      "to must not be exactly one key and no users at threshold 1: Privy's wallet would read as a single-key owner, never an organization's.",
    );
  }
  if (sameQuorum(target, from)) {
    throw invalid("to is the wallet's current signers.");
  }
  const { signal } = options;
  // Privy holds the declaration now (WALLET_OWNERSHIP_MISMATCH otherwise), before the actor is asked or any intent made.
  const { wallet } = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  await authorizeSignersActor(
    ctx,
    { action: "propose", walletId: wallet.walletId, from, to: target },
    signal,
  );
  const expiresAt = new Date(ctx.now() + ttlMs).toISOString();
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.createKeyQuorumUpdateIntent!.call(ctx.spec.privy, {
        keyQuorumId: target.keyQuorumId,
        threshold: target.threshold,
        userIds: [...target.userIds],
        authorizationPublicKeysDerBase64: [
          ...target.authorizationPublicKeysDerBase64,
        ],
        expiresAt,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy key-quorum intent could not be created.",
    "wallet",
  );
  const ticket: CantonPrivyOrganizationSignersTicket = Object.freeze({
    version: 1,
    kind: "signers",
    walletId: wallet.walletId,
    intentId: record.intentId,
    from,
    to: target,
  });
  try {
    assertSignersIntentMatches(record, ticket);
  } catch (error) {
    // Not the change asked for: it must never be approved. Best effort; the refusal stands either way.
    try {
      await ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
        intentId: record.intentId,
      });
    } catch {
      // The intent stays as Privy has it; the app never received a ticket for it.
    }
    throw error;
  }
  return signersStatus(ctx, ticket, record, signal);
}

/**
 * One current signer's approval of a signers change, then {@link resumeCantonPrivyOrganizationSigners}'s answer (so the
 * approval that meets the threshold also adopts the change). `approval` is a member of `ticket.from`: a user's Privy
 * access token (`{ userId, jwt }`; a member being added cannot approve their own addition) or the app's key
 * (`{ authorizationKey: true }`, only when it is a member). `authorizeActor` is asked for `approve` before Privy is
 * asked anything; the intent is read and must be exactly the ticket's change (`SIGNER_PARTY_MISMATCH` otherwise)
 * before the approval is counted. The token goes to the adapter only. Server only.
 */
export async function approveCantonPrivyOrganizationSigners(
  options: CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
    readonly approval: CantonPrivyOrganizationApproval;
  },
): Promise<CantonPrivyOrganizationSignersStatus> {
  const ctx = openSigners(options, [
    "getIntent",
    "authorizeIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const ticket = parseSignersTicket(options.ticket, ctx, true);
  const approval = readSignersApproval(ctx, ticket.from, options.approval);
  const { signal } = options;
  await authorizeSignersActor(
    ctx,
    {
      action: "approve",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
      approval:
        "userId" in approval
          ? { userId: approval.userId }
          : { authorizationKey: true },
    },
    signal,
  );
  const current = await readSignersIntent(ctx, ticket, signal);
  if (current.status !== "pending") {
    return signersStatus(ctx, ticket, current, signal);
  }
  if (!sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The wallet's declared signers are not the ticket's from: an approval counts only while the change is pending under them.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  // Privy holds `from` now, and the wallet is the ticket's, before the approval is counted.
  const resolved = await resolveManagedWallet(ctx.spec, {
    allowCreate: false,
    ...(signal ? { signal } : {}),
  });
  assertSignersWallet(resolved.wallet, ticket);
  let approver:
    { readonly authorizationKeyRef: string } | { readonly userJwt: string };
  if ("userId" in approval) {
    approver = { userJwt: approval.jwt };
  } else {
    if (!resolved.appKeyIsQuorumMember) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The app's authorization key is not a member of the wallet's key quorum.",
      );
    }
    approver = { authorizationKeyRef: resolved.authorizationKeyRef };
  }
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.authorizeIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...approver,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not record the approval.",
    "wallet",
  );
  return signersStatus(ctx, ticket, record, signal);
}

/**
 * Reads a signers change from Privy and, once it executed, adopts it: Privy's update must have succeeded and the
 * wallet, read back from Privy, must be owned by exactly `ticket.to` (every other wallet check as on opening). Server
 * only; any instance can resume any ticket. `authorizeActor` is asked for `resume` first.
 *
 * Adopting from the old declaration (`wallet.keyQuorum` equal to `ticket.from`) first rejects at Privy every pending
 * intent on the wallet, its key quorum and its policies (`supersededIntentIds`), since whether Privy still counts an
 * approval a removed member gave an earlier intent is unverified; the wallet is then read back again. Store `keyQuorum`
 * only after this answer. A resume with `wallet.keyQuorum` already `ticket.to` answers `executed` again (idempotent).
 *
 * Returns `pending` until then (only while the declaration is `ticket.from`), or `executed`. Throws `USER_REJECTED`,
 * `SIGNING_REQUEST_EXPIRED` or `PRIVY_SIGNING_FAILED` (`failed` or `dismissed`) for an intent that ended unapplied: the
 * signers are unchanged, keep `from`. Executed while Privy still reports `from` is `PRIVY_INVALID_RESPONSE`
 * (retryable); a wallet owned by neither is `WALLET_OWNERSHIP_MISMATCH` and is never adopted. A declaration that is
 * neither `from` nor `to` is `STATE_CONFLICT`.
 */
export async function resumeCantonPrivyOrganizationSigners(
  options: CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
  },
): Promise<CantonPrivyOrganizationSignersStatus> {
  const ctx = openSigners(options, [
    "getIntent",
    "rejectIntent",
    "listIntents",
  ]);
  const ticket = parseSignersTicket(options.ticket, ctx, true);
  const { signal } = options;
  await authorizeSignersActor(
    ctx,
    {
      action: "resume",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
    },
    signal,
  );
  const record = await readSignersIntent(ctx, ticket, signal);
  return signersStatus(ctx, ticket, record, signal);
}

/**
 * Rejects a pending signers change at Privy (with the app secret), so it can never apply. `authorizeActor` is asked for
 * `reject` first (who may reject, and whether one member may veto alone, is the app's call: Privy lets the app secret
 * reject any pending intent). The ticket's intent must be exactly its change on the declared quorum; the declaration may
 * have moved on, so a stale proposal can still be cleaned up. An executed change is `STATE_CONFLICT` (already applied:
 * resume it to adopt), as is any other end. Server only.
 */
export async function rejectCantonPrivyOrganizationSigners(
  options: CantonPrivyOrganizationSignersOptions & {
    readonly ticket: CantonPrivyOrganizationSignersTicket;
  },
): Promise<void> {
  const ctx = openSigners(options, ["getIntent", "rejectIntent"]);
  const ticket = parseSignersTicket(options.ticket, ctx, false);
  const { signal } = options;
  await authorizeSignersActor(
    ctx,
    {
      action: "reject",
      walletId: ticket.walletId,
      from: ticket.from,
      to: ticket.to,
      intentId: ticket.intentId,
    },
    signal,
  );
  const current = await readSignersIntent(ctx, ticket, signal);
  const ended = (status: PrivyIntentStatus) =>
    new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      status === "executed"
        ? "The signers change was already applied at Privy; resume it to adopt it."
        : `The Privy intent is ${status} and can no longer be rejected.`,
      { safeContext: { intentId: ticket.intentId } },
    );
  if (current.status !== "pending") throw ended(current.status);
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "Privy could not reject the intent.",
    "wallet",
  );
  assertSignersIntentMatches(record, ticket);
  if (record.status !== "rejected") throw ended(record.status);
}

/**
 * Finds the signers changes the app has no ticket for (an intent created but never stored, or a change Privy applied
 * that the app never recorded), as tickets to resume or reject. Reads only: no `authorizeActor`, since every call that
 * acts on a ticket asks it. Server only.
 *
 * The wallet is found and checked as on opening, except its owner quorum, which must be the declared quorum ID. When
 * Privy's signers are the declaration, the answer is every pending (or processing) whole-state update intent on that
 * quorum. When they differ, it is the executed update whose end state is Privy's signers now (`from` is the
 * declaration): resume it to adopt them, which supersedes the rest; no such update is `WALLET_OWNERSHIP_MISMATCH`, a
 * change made outside this SDK, for a person to look at.
 */
export async function recoverCantonPrivyOrganizationSigners(options: {
  readonly wallet: CantonPrivyManagedWallet;
  readonly signal?: AbortSignal;
}): Promise<readonly CantonPrivyOrganizationSignersTicket[]> {
  requireWalletKind(options.wallet, "privy-managed");
  const spec = organizationSpec(options.wallet, ["listIntents"]);
  const declared = spec.keyQuorum;
  const { signal } = options;
  const found = await findManagedWallet(spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  const owner = wallet.ownerKeyQuorum;
  let current: PrivyKeyQuorumOwner | undefined;
  if (
    owner !== undefined &&
    owner.keyQuorumId === declared.keyQuorumId &&
    (owner.nestedKeyQuorumIds ?? []).length === 0
  ) {
    try {
      current = validateKeyQuorumOwner({
        keyQuorumId: owner.keyQuorumId,
        threshold: owner.threshold,
        userIds: owner.userIds,
        authorizationPublicKeysDerBase64:
          owner.authorizationPublicKeysDerBase64,
      });
    } catch {
      current = undefined;
    }
  }
  if (current === undefined) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The organization wallet is not owned by the declared key quorum.",
    );
  }
  assertManagedWallet(wallet, {
    externalId: found.externalId,
    authorizationKey: found.authorizationKey,
    policyIds: spec.policyIds,
    keyQuorum: current,
    additionalSignerIds: spec.additionalSignerIds,
  });
  const unchanged = sameQuorum(current, declared);
  const records = await listIntents(
    spec,
    {
      resourceId: declared.keyQuorumId,
      intentType: "KEY_QUORUM",
      status: unchanged ? "pending" : "executed",
    },
    signal,
  );
  const tickets: CantonPrivyOrganizationSignersTicket[] = [];
  for (const record of records) {
    if (
      record.intentType !== "KEY_QUORUM" ||
      record.keyQuorumId !== declared.keyQuorumId
    ) {
      continue;
    }
    const target = updateTarget(record);
    if (target === undefined || sameQuorum(target, declared)) continue;
    const ticket: CantonPrivyOrganizationSignersTicket = Object.freeze({
      version: 1,
      kind: "signers",
      walletId: wallet.walletId,
      intentId: record.intentId,
      from: declared,
      to: target,
    });
    if (unchanged) {
      if (record.status === "pending" || record.status === "processing") {
        tickets.push(ticket);
      }
    } else if (record.status === "executed" && sameQuorum(target, current)) {
      return Object.freeze([ticket]);
    }
  }
  if (!unchanged) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "Privy's signers differ from the declaration, and no executed signers change explains it.",
    );
  }
  return Object.freeze(tickets);
}

interface SignersContext {
  readonly spec: ManagedSpec & { readonly keyQuorum: PrivyKeyQuorumOwner };
  readonly adapter: PrivyManagedWalletAdapter;
  readonly authorizeActor: CantonPrivyOrganizationSignersOptions["authorizeActor"];
  readonly now: () => number;
}

/** The wallet (it must have `keyQuorum`) and the adapter's methods, checked before Privy is asked anything. */
function organizationSpec(
  wallet: CantonPrivyManagedWallet,
  methods: readonly IntentAdapterMethod[],
): SignersContext["spec"] {
  const spec = validateManagedSpec(wallet);
  if (spec.keyQuorum === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "An organization operation needs a wallet with keyQuorum.",
    );
  }
  const missing = methods.filter(
    (method) => typeof spec.privy[method] !== "function",
  );
  if (missing.length > 0) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `wallet.privy must implement ${missing.join(", ")}.`,
    );
  }
  return spec as SignersContext["spec"];
}

function openSigners(
  options: CantonPrivyOrganizationSignersOptions,
  methods: readonly IntentAdapterMethod[],
): SignersContext {
  requireWalletKind(options.wallet, "privy-managed");
  const spec = organizationSpec(options.wallet, methods);
  if (typeof options.authorizeActor !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "authorizeActor is required: the app's own decision who may change the organization's signers.",
    );
  }
  return {
    spec,
    adapter: spec.privy,
    authorizeActor: options.authorizeActor,
    now: options.now ?? Date.now,
  };
}

/** The app's `authorizeActor`: exactly true, or `MANAGED_POLICY_DENIED` (its own error is not carried). */
async function authorizeSignersActor(
  ctx: SignersContext,
  input: CantonPrivyOrganizationSignersActorInput,
  signal: AbortSignal | undefined,
): Promise<void> {
  const denied = () =>
    new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The caller may not change this organization's signers.",
      { safeContext: { action: input.action } },
    );
  throwIfAborted(signal, "policy");
  let allowed: unknown;
  try {
    allowed = await raceAbortSignal(
      () =>
        ctx.authorizeActor(
          Object.freeze({ ...input }),
          signal ? { signal } : {},
        ),
      signal,
      "policy",
    );
  } catch {
    throwIfAborted(signal, "policy");
    throw denied();
  }
  throwIfAborted(signal, "policy");
  if (allowed !== true) throw denied();
}

/**
 * A stored signers ticket, checked again: its shape, both quorums (valid, the declared quorum ID, and different), and,
 * when `declared` is true, that the app's declaration is `from` or `to` (`STATE_CONFLICT` otherwise).
 */
function parseSignersTicket(
  value: unknown,
  ctx: SignersContext,
  declared: boolean,
): CantonPrivyOrganizationSignersTicket {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "version",
      "kind",
      "walletId",
      "intentId",
      "from",
      "to",
    ]) ||
    value["version"] !== 1 ||
    value["kind"] !== "signers"
  ) {
    throw invalid("The organization signers ticket is invalid.");
  }
  const walletId = validateRequiredString(value["walletId"], "ticket.walletId");
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  const from = validateKeyQuorumOwner(value["from"], "ticket.from");
  const to = validateKeyQuorumOwner(value["to"], "ticket.to");
  const declaration = ctx.spec.keyQuorum;
  if (
    from.keyQuorumId !== declaration.keyQuorumId ||
    to.keyQuorumId !== declaration.keyQuorumId
  ) {
    throw invalid("The organization signers ticket names another key quorum.");
  }
  if (sameQuorum(from, to)) {
    throw invalid("The organization signers ticket changes nothing.");
  }
  if (
    declared &&
    !sameQuorum(declaration, from) &&
    !sameQuorum(declaration, to)
  ) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The wallet's declared signers are neither the ticket's from nor its to.",
      { safeContext: { intentId } },
    );
  }
  return Object.freeze({
    version: 1,
    kind: "signers",
    walletId,
    intentId,
    from,
    to,
  });
}

/** One approval of a signers change: the app's key, or a distinct member of `from` with a JWT (never quoted). */
function readSignersApproval(
  ctx: SignersContext,
  from: PrivyKeyQuorumOwner,
  value: unknown,
):
  | { readonly authorizationKey: true }
  | { readonly userId: string; readonly jwt: string } {
  if (
    isRecord(value) &&
    hasOnlyKeys(value, ["authorizationKey"]) &&
    value["authorizationKey"] === true
  ) {
    return { authorizationKey: true };
  }
  const users = validateQuorumApprovalUsers({ ...ctx.spec, keyQuorum: from }, [
    value,
  ]);
  return {
    userId: users.userIds[0] as string,
    jwt: users.userJwts[0] as string,
  };
}

async function readSignersIntent(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  signal: AbortSignal | undefined,
): Promise<PrivyKeyQuorumUpdateIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      ctx.adapter.getIntent!.call(ctx.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
    "wallet",
  );
  assertSignersIntentMatches(record, ticket);
  return record;
}

/**
 * The intent must be the ticket's change: the same ID, a key-quorum update of the ticket's quorum whose body sets
 * exactly `to` (threshold, users, keys, no nested quorums, no display name). `SIGNER_PARTY_MISMATCH` otherwise, before
 * anything is approved, rejected or adopted.
 */
function assertSignersIntentMatches(
  record: PrivyIntentRecord,
  ticket: CantonPrivyOrganizationSignersTicket,
): asserts record is PrivyKeyQuorumUpdateIntentRecord {
  const target =
    record.intentType === "KEY_QUORUM" ? updateTarget(record) : undefined;
  if (
    record.intentType !== "KEY_QUORUM" ||
    record.intentId !== ticket.intentId ||
    target === undefined ||
    !sameQuorum(target, ticket.to)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "wallet",
      "The Privy intent is not this key quorum's update to the ticket's signers.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
}

/**
 * The key quorum a whole-state update intent moves to (threshold, users and keys all set, no nested quorums, no display
 * name), checked as a configured quorum; undefined for any other update.
 */
function updateTarget(
  record: PrivyKeyQuorumUpdateIntentRecord,
): PrivyKeyQuorumOwner | undefined {
  const { update } = record;
  if (
    update.threshold === undefined ||
    update.userIds === undefined ||
    update.authorizationPublicKeysDerBase64 === undefined ||
    (update.nestedKeyQuorumIds ?? []).length > 0 ||
    update.displayName !== undefined
  ) {
    return undefined;
  }
  try {
    return validateKeyQuorumOwner({
      keyQuorumId: record.keyQuorumId,
      threshold: update.threshold,
      userIds: update.userIds,
      authorizationPublicKeysDerBase64: update.authorizationPublicKeysDerBase64,
    });
  } catch {
    return undefined;
  }
}

/**
 * A key quorum's digest (SHA-256 hex over its ID, threshold and members, keys canonical and members sorted): what an
 * organization operation's binding token keeps of the signers it was prepared under.
 */
async function keyQuorumDigest(quorum: PrivyKeyQuorumOwner): Promise<string> {
  const canonical = JSON.stringify([
    quorum.keyQuorumId,
    quorum.threshold,
    [...quorum.userIds].sort(),
    quorum.authorizationPublicKeysDerBase64
      .map((key) => canonicalP256Spki(key) ?? key)
      .sort(),
  ]);
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return bytesToHex(new Uint8Array(digest));
}

/** Two quorums with the same ID, threshold and members (keys compared canonically), neither nesting quorums. */
function sameQuorum(
  left: PrivyKeyQuorumOwner & {
    readonly nestedKeyQuorumIds?: readonly string[];
  },
  right: PrivyKeyQuorumOwner & {
    readonly nestedKeyQuorumIds?: readonly string[];
  },
): boolean {
  const keys = (quorum: PrivyKeyQuorumOwner) =>
    quorum.authorizationPublicKeysDerBase64.map(
      (key) => canonicalP256Spki(key) ?? key,
    );
  return (
    left.keyQuorumId === right.keyQuorumId &&
    left.threshold === right.threshold &&
    (left.nestedKeyQuorumIds ?? []).length === 0 &&
    (right.nestedKeyQuorumIds ?? []).length === 0 &&
    sameStrings(left.userIds, right.userIds) &&
    sameStrings(keys(left), keys(right))
  );
}

function requireFoundWallet(
  wallet: PrivyManagedWalletRecord | null,
): PrivyManagedWalletRecord {
  if (wallet === null) {
    throw new CantonPrivyError(
      "MANAGED_WALLET_REQUIRES_RECOVERY",
      "wallet",
      "The organization wallet does not exist; create it first with createCantonPrivyOrganizationWallet.",
    );
  }
  return wallet;
}

function assertSignersWallet(
  wallet: PrivyManagedWalletRecord,
  ticket: CantonPrivyOrganizationSignersTicket,
): void {
  if (wallet.walletId !== ticket.walletId) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The organization signers ticket names another wallet.",
    );
  }
}

/** The status a signers change's intent stands at: pending, or executed (adopting it now), or the refusal. */
async function signersStatus(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationSignersStatus> {
  assertSignersIntentMatches(record, ticket);
  switch (record.status) {
    case "pending":
    case "processing":
      if (!sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The signers change is still pending at Privy, but the wallet's declared signers are its to.",
          { safeContext: { intentId: ticket.intentId } },
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        intentStatus: record.status,
        expiresAt: new Date(record.expiresAtMs).toISOString(),
        approvals: approvalCounts(record.approvals),
      });
    case "rejected":
      throw new CantonPrivyError(
        "USER_REJECTED",
        "wallet",
        "The signers change was rejected; the signers are unchanged.",
        { safeContext: { intentId: ticket.intentId } },
      );
    case "expired":
      throw new CantonPrivyError(
        "SIGNING_REQUEST_EXPIRED",
        "wallet",
        "The signers change was not approved in time; the signers are unchanged.",
        { safeContext: { intentId: ticket.intentId } },
      );
    case "failed":
    case "dismissed":
      throw new CantonPrivyError(
        "PRIVY_SIGNING_FAILED",
        "wallet",
        `Privy ${record.status === "failed" ? "failed to apply" : "dismissed"} the signers change; the signers are unchanged.`,
        { safeContext: { intentId: ticket.intentId } },
      );
    case "executed":
      break;
  }
  const code = record.actionStatusCode;
  if (code === undefined || code < 200 || code > 299) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reported the signers change executed without a successful update.",
      { safeContext: { intentId: ticket.intentId } },
    );
  }
  const wallet = await readBackSigners(ctx, ticket, signal);
  let supersededIntentIds: readonly string[] = Object.freeze([]);
  // Adopting from the old declaration: the app has not stored `to` yet, so this is the adoption.
  if (sameQuorum(ctx.spec.keyQuorum, ticket.from)) {
    supersededIntentIds = await supersedeOldIntents(
      ctx,
      ticket,
      wallet,
      record.executedAtMs,
      signal,
    );
    // Nothing the superseding raced (another update, a wallet change) may have moved Privy off `to`.
    await readBackSigners(ctx, ticket, signal);
  }
  return Object.freeze({
    status: "executed",
    ticket,
    keyQuorum: ticket.to,
    supersededIntentIds,
  });
}

/**
 * The wallet read back from Privy after its signers change executed: owned by exactly `ticket.to`, and every other check
 * as on opening. Still `from` is Privy lagging (`PRIVY_INVALID_RESPONSE`, retryable); anything else is
 * `WALLET_OWNERSHIP_MISMATCH`, never adopted.
 */
async function readBackSigners(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  signal: AbortSignal | undefined,
): Promise<PrivyManagedWalletRecord> {
  const found = await findManagedWallet(ctx.spec, signal);
  const wallet = requireFoundWallet(found.wallet);
  const owner = wallet.ownerKeyQuorum;
  if (owner !== undefined && sameQuorum(owner, ticket.to)) {
    assertManagedWallet(wallet, {
      externalId: found.externalId,
      authorizationKey: found.authorizationKey,
      policyIds: ctx.spec.policyIds,
      keyQuorum: ticket.to,
      additionalSignerIds: ctx.spec.additionalSignerIds,
    });
    assertSignersWallet(wallet, ticket);
    return wallet;
  }
  if (owner !== undefined && sameQuorum(owner, ticket.from)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy reports the signers change executed but still holds the old signers; try again.",
      { retryable: true, safeContext: { intentId: ticket.intentId } },
    );
  }
  throw new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "wallet",
    "The organization wallet is owned by neither the ticket's from nor its to; it is not adopted.",
    { safeContext: { intentId: ticket.intentId } },
  );
}

/**
 * Rejects at Privy every pending intent opened under the old signers: on the wallet, its key quorum and each of its
 * policies, but the change's own. An intent Privy created after the change executed (`executedAtMs`, Privy's own
 * clock) was opened under the new signers and is left alone, so a resume with a stale declaration never rejects a
 * proposal made since; without `executedAtMs`, every pending intent is superseded (the safe side: proposing again). A
 * rejection Privy refuses is read again: an intent that is no longer pending is left as it is, one still pending fails
 * the adoption (retry it).
 */
async function supersedeOldIntents(
  ctx: SignersContext,
  ticket: CantonPrivyOrganizationSignersTicket,
  wallet: PrivyManagedWalletRecord,
  executedAtMs: number | undefined,
  signal: AbortSignal | undefined,
): Promise<readonly string[]> {
  const superseded: string[] = [];
  const resources = [
    wallet.walletId,
    ticket.to.keyQuorumId,
    ...ctx.spec.policyIds,
  ];
  for (const resourceId of resources) {
    const records = await listIntents(
      ctx.spec,
      { resourceId, status: "pending" },
      signal,
    );
    for (const record of records) {
      if (
        record.intentId === ticket.intentId ||
        record.status !== "pending" ||
        (executedAtMs !== undefined && record.createdAtMs > executedAtMs)
      ) {
        continue;
      }
      let answer: PrivyIntentRecord;
      try {
        answer = await callIntentAdapter(
          () =>
            ctx.adapter.rejectIntent!.call(ctx.spec.privy, {
              intentId: record.intentId,
              ...(signal ? { signal } : {}),
            }),
          signal,
          "Privy could not reject an intent opened under the old signers.",
          "wallet",
        );
      } catch (error) {
        const reread = await callIntentAdapter(
          () =>
            ctx.adapter.getIntent!.call(ctx.spec.privy, {
              intentId: record.intentId,
              ...(signal ? { signal } : {}),
            }),
          signal,
          "The Privy intent could not be read.",
          "wallet",
        );
        if (
          reread.intentId !== record.intentId ||
          reread.status === "pending"
        ) {
          throw error;
        }
        answer = reread;
      }
      if (answer.intentId !== record.intentId || answer.status === "pending") {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "wallet",
          "Privy did not reject an intent opened under the old signers; try again.",
          { retryable: true, safeContext: { intentId: record.intentId } },
        );
      }
      if (answer.status === "rejected") superseded.push(record.intentId);
    }
  }
  return Object.freeze(superseded);
}

/** The adapter's listing of one resource's intents, checked: each on that resource, at most 1,000. */
async function listIntents(
  spec: ManagedSpec,
  query: {
    readonly resourceId: string;
    readonly status?: PrivyIntentStatus;
    readonly intentType?: "RAW_SIGN" | "KEY_QUORUM";
  },
  signal: AbortSignal | undefined,
): Promise<readonly PrivyIntentRecord[]> {
  const raw = await callIntentAdapterRaw(
    () =>
      spec.privy.listIntents!.call(spec.privy, {
        ...query,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intents could not be listed.",
    "wallet",
  );
  if (!Array.isArray(raw) || raw.length > MAX_LISTED_INTENTS) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid intent listing.",
    );
  }
  const records = raw.map((entry: unknown) =>
    parseIntentRecord(entry, "wallet"),
  );
  if (
    records.some(
      (record) =>
        intentResourceId(record) !== query.resourceId ||
        (query.status !== undefined && record.status !== query.status),
    )
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy's intent listing names another resource or status.",
    );
  }
  return records;
}

type IntentAdapterMethod =
  | "createRawSignIntent"
  | "createKeyQuorumUpdateIntent"
  | "getIntent"
  | "authorizeIntent"
  | "rejectIntent"
  | "listIntents";

interface OrganizationContext {
  readonly spec: ManagedSpec & { readonly keyQuorum: PrivyKeyQuorumOwner };
  readonly adapter: PrivyManagedWalletAdapter;
  readonly wallet: PrivyManagedWalletRecord;
  /** The app's validated (trimmed) authorization key reference. */
  readonly authorizationKeyRef: string;
  /** Whether the app's validated authorization key is a member of the wallet's key quorum. */
  readonly appKeyIsQuorumMember: boolean;
  readonly audience: string;
  readonly account: CantonPrivyCip103Account;
  readonly client: CantonPrivyCip103Client;
  readonly now: () => number;
}

/** An organization wallet found and checked at Privy, before its party is known. */
interface OrganizationWallet<TAuth> {
  readonly spec: OrganizationContext["spec"];
  readonly wallet: PrivyManagedWalletRecord;
  readonly authorizationKeyRef: string;
  readonly appKeyIsQuorumMember: boolean;
  readonly publicKeyBase64: string;
  readonly backend: CantonPrivyCip103Backend<TAuth>;
  readonly audience: string;
  readonly now: () => number;
}

/**
 * Checks the wallet (it must have `keyQuorum`) and the adapter, and finds and checks the wallet at Privy. It never
 * creates one: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY` ({@link createCantonPrivyOrganizationWallet}
 * creates it).
 */
async function openOrganizationWallet<TAuth>(
  options: {
    readonly wallet: CantonPrivyManagedWallet;
    readonly audience: string;
    readonly backend: CantonPrivyCip103Backend<TAuth>;
    readonly now?: () => number;
    readonly signal?: AbortSignal;
  },
  methods: readonly IntentAdapterMethod[],
): Promise<OrganizationWallet<TAuth>> {
  requireWalletKind(options.wallet, "privy-managed");
  const spec = organizationSpec(options.wallet, methods);
  const backend = validateBackend(options.backend);
  const audience = validateIdentifier(options.audience, "audience");
  const now = options.now ?? Date.now;
  const { wallet, authorizationKeyRef, appKeyIsQuorumMember } =
    await resolveManagedWallet(spec, {
      allowCreate: false,
      ...(options.signal ? { signal: options.signal } : {}),
    });
  return {
    spec,
    wallet,
    authorizationKeyRef,
    appKeyIsQuorumMember,
    publicKeyBase64: canonicalCantonPublicKey(wallet.publicKeyBase64),
    backend,
    audience,
    now,
  };
}

/** The organization context for `partyId`, whose namespace must be the wallet key's fingerprint. */
function organizationContext<TAuth>(
  opened: OrganizationWallet<TAuth>,
  partyId: unknown,
  auth: CantonPrivyManagedAuth<TAuth>,
): OrganizationContext {
  if (
    typeof partyId !== "string" ||
    !isBoundedIdentifier(partyId) ||
    readPartyNamespace(partyId) !==
      cantonPublicKeyFingerprint(opened.publicKeyBase64)
  ) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "partyId's namespace is not the organization wallet key's fingerprint.",
    );
  }
  const account = Object.freeze({
    partyId,
    publicKeyBase64: opened.publicKeyBase64,
  });
  return {
    spec: opened.spec,
    adapter: opened.spec.privy,
    wallet: opened.wallet,
    authorizationKeyRef: opened.authorizationKeyRef,
    appKeyIsQuorumMember: opened.appKeyIsQuorumMember,
    audience: opened.audience,
    account,
    client: createInProcessCip103Client(
      opened.backend,
      resolveManagedAuth(auth, account),
    ),
    now: opened.now,
  };
}

/** Checks the wallet (it must have `keyQuorum`) and the adapter, finds and checks the wallet at Privy, and the party. */
async function openOrganization<TAuth>(
  options: CantonPrivyOrganizationOptions<TAuth>,
  methods: readonly IntentAdapterMethod[],
): Promise<OrganizationContext> {
  return organizationContext(
    await openOrganizationWallet(options, methods),
    options.partyId,
    options.auth,
  );
}

/**
 * A stored ticket, checked again: its shape, the wallet, and that the prepared operation is this audience's, this
 * party's and key's transaction within the longest organization lifetime. Its expiry is judged with the intent's status,
 * and its binding token by the backend.
 */
function parseOrganizationTicket(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationTicket {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["version", "walletId", "intentId", "prepared"]) ||
    value["version"] !== 1
  ) {
    throw invalidOrganizationRecord("The organization ticket is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalidOrganizationRecord(
      "The organization ticket names another wallet.",
    );
  }
  const intentId = validateRequiredString(value["intentId"], "ticket.intentId");
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    intentId,
    prepared: parseOrganizationPrepared(value["prepared"], org, "ticket"),
  });
}

/** A stored draft, checked as a ticket is (see {@link parseOrganizationTicket}), before its intent is opened. */
function parseOrganizationDraft(
  value: unknown,
  org: OrganizationContext,
): CantonPrivyOrganizationDraft {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["version", "walletId", "prepared"]) ||
    value["version"] !== 1
  ) {
    throw invalidOrganizationRecord("The organization draft is invalid.");
  }
  if (value["walletId"] !== org.wallet.walletId) {
    throw invalidOrganizationRecord(
      "The organization draft names another wallet.",
    );
  }
  return Object.freeze({
    version: 1,
    walletId: org.wallet.walletId,
    prepared: parseOrganizationPrepared(value["prepared"], org, "draft"),
  });
}

function invalidOrganizationRecord(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/** A stored prepared operation: this audience's, this party's and key's transaction, within the longest lifetime. */
function parseOrganizationPrepared(
  value: unknown,
  org: OrganizationContext,
  label: "ticket" | "draft",
): CantonPrivyPreparedOperation {
  let prepared: CantonPrivyPreparedOperation;
  try {
    prepared = parseCantonPrivyPreparedOperation(value);
  } catch (cause) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `The organization ${label}'s prepared operation is invalid.`,
      { cause },
    );
  }
  const lifetime =
    Date.parse(prepared.expiresAt) - Date.parse(prepared.issuedAt);
  if (
    prepared.audience !== org.audience ||
    prepared.purpose !== "interactive-submission" ||
    prepared.partyId !== org.account.partyId ||
    !sameKey(prepared.publicKeyBase64, org.account.publicKeyBase64) ||
    !Number.isFinite(lifetime) ||
    lifetime <= 0 ||
    lifetime > CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalidOrganizationRecord(
      `The organization ${label}'s prepared operation is not this party's.`,
    );
  }
  return prepared;
}

/**
 * Asks the backend (`organizationAction`) whether the caller may `action` the ticket's operation (`inspect`, for a
 * resume, asks no one and accepts an expired operation), and returns the ticket with the operation the binding token
 * authenticates. Every field of the stored ticket's operation must be that
 * operation's: a ticket that kept a valid binding token but swapped its payload (and its intent) for another proposal's
 * is `SIGNER_PARTY_MISMATCH`, before Privy is asked anything, so an approval or a rejection only ever reaches the intent
 * over the authenticated hash.
 */
async function authenticateOrganizationTicket<
  TTicket extends { readonly prepared: CantonPrivyPreparedOperation },
>(
  org: OrganizationContext,
  ticket: TTicket,
  action: "approve" | "reject" | "inspect",
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind = "transaction",
): Promise<{
  readonly ticket: TTicket;
  /** The store's read-only check reported the operation already claimed (only a rejection gets this far with it). */
  readonly claimed: boolean;
}> {
  const result = await org.client.call(
    "organizationAction",
    org.account,
    {
      action,
      ...(kind === "party" ? { kind } : {}),
      operationId: ticket.prepared.operationId,
      requestId: ticket.prepared.requestId,
      bindingToken: ticket.prepared.bindingToken,
    },
    signal ? { signal } : {},
  );
  let authenticated: CantonPrivyPreparedOperation | undefined;
  try {
    authenticated = isRecord(result)
      ? parseCantonPrivyPreparedOperation(result["operation"])
      : undefined;
  } catch {
    authenticated = undefined;
  }
  if (authenticated === undefined) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend did not return the authenticated operation.",
    );
  }
  if (!sameJson(authenticated, ticket.prepared)) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The organization ticket is not the operation its binding token authenticates.",
      { safeContext: { operationId: authenticated.operationId } },
    );
  }
  // Already closed (another intent's unsigned end) or submitted, as the store's read-only check reports: never
  // `pending`, and no further approval is recorded. A rejection still goes ahead (it ends a dangling intent).
  const claimed = isRecord(result) && result["claimed"] === true;
  if (claimed && action !== "reject") {
    throw closedOrSubmitted(authenticated.operationId);
  }
  return {
    ticket: Object.freeze({ ...ticket, prepared: authenticated }),
    claimed,
  };
}

/** -32002 for an operation already closed or submitted: the replay store cannot tell which. */
function closedOrSubmitted(operationId: string): CantonPrivyCip103Error {
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "This operation was already closed or submitted; its outcome is unknown.",
    { operationId },
  );
}

/** Deep equality of two JSON values, whatever their object key order (a stored ticket may come back reordered). */
function sameJson(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) {
    return (
      Array.isArray(left) &&
      Array.isArray(right) &&
      left.length === right.length &&
      left.every((item, index) => sameJson(item, right[index]))
    );
  }
  if (isRecord(left) || isRecord(right)) {
    if (!isRecord(left) || !isRecord(right)) return false;
    const keys = Object.keys(left);
    return (
      keys.length === Object.keys(right).length &&
      keys.every(
        (key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]),
      )
    );
  }
  return Object.is(left, right);
}

async function readIntent(
  org: OrganizationContext,
  ticket: {
    readonly intentId: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
  signal: AbortSignal | undefined,
): Promise<PrivyRawSignIntentRecord> {
  const record = await callIntentAdapter(
    () =>
      org.adapter.getIntent!.call(org.spec.privy, {
        intentId: ticket.intentId,
        ...(signal ? { signal } : {}),
      }),
    signal,
    "The Privy intent could not be read.",
  );
  assertIntentMatches(record, org, ticket);
  return record;
}

/** Calls one intent method of the adapter: its answer parsed, or `PRIVY_UNAVAILABLE` with the cause. */
async function callIntentAdapter(
  call: () => Promise<PrivyIntentRecord>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet" = "raw-sign",
): Promise<PrivyIntentRecord> {
  return parseIntentRecord(
    await callIntentAdapterRaw(call, signal, message, phase),
    phase,
  );
}

/** Calls one intent method of the adapter: its raw answer, or `PRIVY_UNAVAILABLE` with the cause. */
async function callIntentAdapterRaw(
  call: () => Promise<unknown>,
  signal: AbortSignal | undefined,
  message: string,
  phase: "raw-sign" | "wallet",
): Promise<unknown> {
  throwIfAborted(signal, phase);
  let raw: unknown;
  try {
    raw = await raceAbortSignal(call, signal, phase);
  } catch (cause) {
    throwIfAborted(signal, phase);
    throw wrapManagedError(cause, "PRIVY_UNAVAILABLE", phase, message, true);
  }
  throwIfAborted(signal, phase);
  return raw;
}

const INTENT_STATUSES: ReadonlySet<string> = new Set<PrivyIntentStatus>([
  "pending",
  "processing",
  "executed",
  "failed",
  "expired",
  "rejected",
  "dismissed",
]);

/** The most intents one listing may hold: more is refused rather than read in part. */
const MAX_LISTED_INTENTS = 1_000;

/**
 * An adapter's intent answer, checked: the fields every intent has, then the type's own (`RAW_SIGN`, `KEY_QUORUM` or
 * `OTHER`). `PRIVY_INVALID_RESPONSE` for anything else.
 */
function parseIntentRecord(
  value: unknown,
  phase: "raw-sign" | "wallet" = "raw-sign",
): PrivyIntentRecord {
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      phase,
      "Privy returned an invalid intent.",
    );
  if (!isRecord(value)) throw invalid();
  const text = (field: unknown): string => {
    if (
      typeof field !== "string" ||
      !field.trim() ||
      field.length > 512 ||
      /[\r\n]/u.test(field)
    ) {
      throw invalid();
    }
    return field.trim();
  };
  const ids = (field: unknown): readonly string[] => {
    if (!Array.isArray(field) || field.length > 1_000) throw invalid();
    return Object.freeze(field.map(text));
  };
  const time = (field: unknown): number => {
    if (typeof field !== "number" || !Number.isFinite(field)) throw invalid();
    return field;
  };
  const status = value["status"];
  if (typeof status !== "string" || !INTENT_STATUSES.has(status)) {
    throw invalid();
  }
  const common = {
    intentId: text(value["intentId"]),
    status: status as PrivyIntentStatus,
    expiresAtMs: time(value["expiresAtMs"]),
    createdAtMs: time(value["createdAtMs"]),
  };
  // Who approved, per quorum: required for a raw-sign or key-quorum intent (the core counts it against the current
  // signers before it executes a signed intent), so an adapter that leaves it out is refused here, never read as
  // "nobody approved".
  const readApprovals = (): readonly PrivyIntentApproval[] => {
    const approvalsValue = value["approvals"];
    if (
      !Array.isArray(approvalsValue) ||
      approvalsValue.length > MAX_QUORUM_MEMBERS
    ) {
      throw invalid();
    }
    return Object.freeze(
      approvalsValue.map((entry: unknown): PrivyIntentApproval => {
        if (
          !isRecord(entry) ||
          !Number.isSafeInteger(entry["threshold"]) ||
          !Number.isSafeInteger(entry["approved"]) ||
          (entry["threshold"] as number) < 0 ||
          (entry["approved"] as number) < 0
        ) {
          throw invalid();
        }
        const keyQuorumId = entry["keyQuorumId"];
        return Object.freeze({
          threshold: entry["threshold"] as number,
          approved: entry["approved"] as number,
          ...(keyQuorumId !== undefined
            ? { keyQuorumId: text(keyQuorumId) }
            : {}),
          signedUserIds: ids(entry["signedUserIds"]),
          signedAuthorizationPublicKeysDerBase64: ids(
            entry["signedAuthorizationPublicKeysDerBase64"],
          ),
        });
      }),
    );
  };
  switch (value["intentType"]) {
    case "RAW_SIGN": {
      const signatureHex = value["signatureHex"];
      if (signatureHex !== undefined && typeof signatureHex !== "string") {
        throw invalid();
      }
      return Object.freeze({
        ...common,
        intentType: "RAW_SIGN",
        walletId: text(value["walletId"]),
        hashHex: text(value["hashHex"]),
        ...(signatureHex !== undefined ? { signatureHex } : {}),
        approvals: readApprovals(),
      });
    }
    case "KEY_QUORUM": {
      const update = value["update"];
      if (
        !isRecord(update) ||
        !hasOnlyKeys(update, [
          "threshold",
          "userIds",
          "authorizationPublicKeysDerBase64",
          "nestedKeyQuorumIds",
          "displayName",
        ])
      ) {
        throw invalid();
      }
      const threshold = update["threshold"];
      if (
        threshold !== undefined &&
        (typeof threshold !== "number" || !Number.isSafeInteger(threshold))
      ) {
        throw invalid();
      }
      const displayName = update["displayName"];
      if (displayName !== undefined && typeof displayName !== "string") {
        throw invalid();
      }
      const actionStatusCode = value["actionStatusCode"];
      if (
        actionStatusCode !== undefined &&
        (typeof actionStatusCode !== "number" ||
          !Number.isSafeInteger(actionStatusCode))
      ) {
        throw invalid();
      }
      const executedAtMs = value["executedAtMs"];
      const optional = (key: string) =>
        update[key] === undefined ? {} : { [key]: ids(update[key]) };
      return Object.freeze({
        ...common,
        intentType: "KEY_QUORUM",
        keyQuorumId: text(value["keyQuorumId"]),
        update: Object.freeze({
          ...(threshold !== undefined ? { threshold } : {}),
          ...optional("userIds"),
          ...optional("authorizationPublicKeysDerBase64"),
          ...optional("nestedKeyQuorumIds"),
          ...(displayName !== undefined ? { displayName } : {}),
        }),
        ...(actionStatusCode !== undefined ? { actionStatusCode } : {}),
        ...(executedAtMs !== undefined
          ? { executedAtMs: time(executedAtMs) }
          : {}),
        approvals: readApprovals(),
      });
    }
    case "OTHER":
      return Object.freeze({
        ...common,
        intentType: "OTHER",
        privyIntentType: text(value["privyIntentType"]),
        resourceId: text(value["resourceId"]),
      });
    default:
      throw invalid();
  }
}

/** The resource an intent acts on: the wallet, the key quorum, or whatever Privy names. */
function intentResourceId(record: PrivyIntentRecord): string {
  switch (record.intentType) {
    case "RAW_SIGN":
      return record.walletId;
    case "KEY_QUORUM":
      return record.keyQuorumId;
    case "OTHER":
      return record.resourceId;
  }
}

/** Privy's approvals as a status shows them: per quorum, its threshold and how many approved. */
function approvalCounts(
  approvals: readonly PrivyIntentApproval[],
): readonly { readonly threshold: number; readonly approved: number }[] {
  return Object.freeze(
    approvals.map(({ threshold, approved }) =>
      Object.freeze({ threshold, approved }),
    ),
  );
}

/**
 * The intent must be the ticket's: the same ID, a raw-sign intent on this wallet, over exactly the prepared hash. A
 * mismatch is refused before anything is approved, rejected or executed.
 */
function assertIntentMatches(
  record: PrivyIntentRecord,
  org: OrganizationContext,
  ticket: {
    readonly intentId?: string;
    readonly prepared: CantonPrivyPreparedOperation;
  },
): asserts record is PrivyRawSignIntentRecord {
  const mismatch = () =>
    new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "raw-sign",
      "The Privy intent is not this wallet's signature of the prepared operation.",
      { safeContext: { operationId: ticket.prepared.operationId } },
    );
  if (record.intentType !== "RAW_SIGN") throw mismatch();
  const hash = record.hashHex.toLowerCase().replace(/^0x/u, "");
  if (
    (ticket.intentId !== undefined && record.intentId !== ticket.intentId) ||
    record.walletId !== org.wallet.walletId ||
    hash !== ticket.prepared.payloadHex.toLowerCase()
  ) {
    throw mismatch();
  }
}

/**
 * Did the wallet's key quorum, as the app declares it now (and Privy confirmed it on opening the wallet), approve this
 * signed intent? Its user and key members who signed must meet its threshold, or one of the wallet's additional signers
 * must have met its own. After a signers change, an intent approved under the old signers (a removed member's approval
 * included, whether or not Privy still counts it) is not: it is closed and refused (see
 * {@link refuseUnapprovedSigners}), never executed.
 */
function currentSignersApproved(
  org: OrganizationContext,
  record: PrivyRawSignIntentRecord,
): boolean {
  const quorum = org.spec.keyQuorum;
  const { approvals } = record;
  const bySigner = approvals.some(
    (entry) =>
      entry.keyQuorumId !== undefined &&
      org.spec.additionalSignerIds.includes(entry.keyQuorumId) &&
      entry.threshold > 0 &&
      entry.approved >= entry.threshold,
  );
  if (bySigner) return true;
  const users = new Set(approvals.flatMap((entry) => entry.signedUserIds));
  const keys = new Set(
    approvals.flatMap((entry) =>
      entry.signedAuthorizationPublicKeysDerBase64.map(
        (key) => canonicalP256Spki(key) ?? "",
      ),
    ),
  );
  const approved =
    quorum.userIds.filter((userId) => users.has(userId)).length +
    quorum.authorizationPublicKeysDerBase64.filter((key) => keys.has(key))
      .length;
  return approved >= quorum.threshold;
}

/**
 * A signed intent the current signers did not approve: the backend closes its operation (`close` with the executed
 * intent), and only that first claim reports `STATE_CONFLICT`, nothing submitted, propose it again. An operation already
 * claimed (it executed before the signers changed, its answer lost) is the backend's -32002, never "not submitted"; a
 * close the backend refuses (its `authorizeActor` for `close`, when the organization's signers did not change) is
 * thrown as it is, and the operation stays open and unsubmitted.
 */
async function refuseUnapprovedSigners(
  org: OrganizationContext,
  ticket: { readonly prepared: CantonPrivyPreparedOperation },
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<never> {
  await closeOrganizationOperation(org, ticket, record, signal, kind);
  throw signersSuperseded(ticket.prepared.operationId, kind);
}

/** `STATE_CONFLICT` for an operation closed because the current signers did not (or could not) approve it. */
function signersSuperseded(
  operationId: string,
  kind: CantonPrivyOrganizationOperationKind,
): CantonPrivyError {
  return new CantonPrivyError(
    "STATE_CONFLICT",
    "raw-sign",
    kind === "party"
      ? "The wallet's current signers did not approve this party proposal, or they changed since it was proposed; nothing was allocated, and this proposal can no longer be. Propose the party again."
      : "The wallet's current signers did not approve this intent, or they changed since it was proposed; nothing was submitted, and it can no longer be. Propose it again.",
    { safeContext: { operationId } },
  );
}

/** The backend closed the operation because the organization's signers changed since prepare (`superseded: true`). */
function isSupersededRefusal(error: unknown): boolean {
  return (
    error instanceof CantonPrivyCip103Error &&
    error.data?.["superseded"] === true &&
    error.data["submitted"] === false
  );
}

/**
 * Asks the backend to close the ticket's operation after its intent ended unsigned (`organizationAction` `close`, with
 * the hash the intent was over). Returns once the backend's replay claim was the first; any other answer (-32002 when
 * the operation was already claimed, -32602 when the intent is not over its payload) is thrown as it is.
 */
async function closeOrganizationOperation(
  org: OrganizationContext,
  ticket: { readonly prepared: CantonPrivyPreparedOperation },
  record: PrivyRawSignIntentRecord,
  signal: AbortSignal | undefined,
  kind: CantonPrivyOrganizationOperationKind = "transaction",
): Promise<void> {
  throwIfAborted(signal, "raw-sign");
  await org.client.call(
    "organizationAction",
    org.account,
    {
      action: "close",
      ...(kind === "party" ? { kind } : {}),
      operationId: ticket.prepared.operationId,
      requestId: ticket.prepared.requestId,
      bindingToken: ticket.prepared.bindingToken,
      payloadHex: record.hashHex.toLowerCase().replace(/^0x/u, ""),
      // An unsigned intent, or an executed one the current signers did not approve (never submitted by this SDK).
      intentStatus: record.status,
    },
    signal ? { signal } : {},
  );
}

/** The status the intent stands at: pending, or executed (submitting it now), or the refusal for any other end. */
async function organizationStatus(
  org: OrganizationContext,
  ticket: CantonPrivyOrganizationTicket,
  record: PrivyIntentRecord,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyOrganizationStatus> {
  assertIntentMatches(record, org, ticket);
  const { prepared } = ticket;
  // One intent's unsigned end does not prove the operation was never submitted: another signature of the same
  // payload (a duplicate intent) may have executed it, and a pending answer may be stale. Each such end is reported
  // only once the backend closed the operation (its replay claim was the first, so no execute was ever accepted and
  // none can be); otherwise the close is -32002 (outcome unknown).
  switch (record.status) {
    case "pending":
    case "processing":
      if (org.now() >= Date.parse(prepared.expiresAt)) {
        await closeOrganizationOperation(org, ticket, record, signal);
        throw new CantonPrivyError(
          "SIGNING_REQUEST_EXPIRED",
          "raw-sign",
          "The organization did not approve the transaction in time; nothing was submitted, and it can no longer be.",
        );
      }
      return Object.freeze({
        status: "pending",
        ticket,
        intentStatus: record.status,
        expiresAt: prepared.expiresAt,
        approvals: approvalCounts(record.approvals),
      });
    case "rejected":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw new CantonPrivyError(
        "USER_REJECTED",
        "raw-sign",
        "The organization rejected the transaction; nothing was submitted, and it can no longer be.",
      );
    case "expired":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw new CantonPrivyError(
        "SIGNING_REQUEST_EXPIRED",
        "raw-sign",
        "The organization did not approve the transaction in time; nothing was submitted, and it can no longer be.",
      );
    case "failed":
    case "dismissed":
      await closeOrganizationOperation(org, ticket, record, signal);
      throw new CantonPrivyError(
        "PRIVY_SIGNING_FAILED",
        "raw-sign",
        `Privy ${record.status === "failed" ? "failed to sign" : "dismissed"} the transaction; nothing was submitted, and it can no longer be.`,
      );
    case "executed":
      break;
  }
  if (record.signatureHex === undefined) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy reported the intent executed without its signature.",
    );
  }
  // Only the wallet's current signers' approval executes (a signers change since the proposal supersedes it).
  if (!currentSignersApproved(org, record)) {
    return refuseUnapprovedSigners(org, ticket, record, signal, "transaction");
  }
  const signatureBase64 = bytesToBase64(
    signatureHexToBytes(record.signatureHex),
  );
  // Verified here against the party's key over the exact prepared hash, and again by the backend.
  if (
    !(await verifyHashSignature({
      publicKeyBase64: org.account.publicKeyBase64,
      payloadHex: prepared.payloadHex,
      signatureBase64,
    }))
  ) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
      { safeContext: { operationId: prepared.operationId } },
    );
  }
  throwIfAborted(signal, "raw-sign");
  let executed: unknown;
  try {
    executed = await org.client.call(
      "execute",
      org.account,
      {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyBase64: org.account.publicKeyBase64,
        signatureBase64,
        // Only an organization operation's token, so the backend asks `organization.authorizeActor` for `execute`.
        organization: true,
      },
      signal ? { signal } : {},
    );
  } catch (error) {
    // The backend's own check: the organization's signers changed since prepare, and it closed the operation.
    if (isSupersededRefusal(error)) {
      throw signersSuperseded(prepared.operationId, "transaction");
    }
    throw organizationExecuteFailure(error, prepared.operationId);
  }
  const updateId = isRecord(executed) ? executed["updateId"] : undefined;
  const completionOffset = isRecord(executed)
    ? executed["completionOffset"]
    : undefined;
  const commandId = isRecord(executed) ? executed["commandId"] : undefined;
  if (
    typeof commandId !== "string" ||
    typeof updateId !== "string" ||
    updateId.length === 0 ||
    typeof completionOffset !== "number" ||
    !Number.isSafeInteger(completionOffset) ||
    completionOffset < 0
  ) {
    throw new CantonPrivyCip103Error(
      CODES.resourceUnavailable,
      "The backend returned an invalid execution result; the outcome is unknown.",
    );
  }
  return Object.freeze({
    status: "executed",
    ticket,
    commandId,
    updateId,
    completionOffset,
  });
}

/**
 * A failed organization `execute`, as the caller should read it. It stays as it is when nothing was sent (the client
 * found the abort before dispatch), when the ledger rejected it (-32003), or when the backend refused it before the
 * ledger (`submitted: false`). Anything else, a cancellation or transport failure after dispatch included, may have
 * submitted the transaction, so it is -32002 outcome unknown and must not be proposed again automatically.
 */
function organizationExecuteFailure(
  error: unknown,
  operationId: string,
): unknown {
  if (wasAbortedBeforeDispatch(error)) return error;
  if (error instanceof CantonPrivyCip103Error) {
    if (
      error.code === CODES.resourceUnavailable ||
      error.code === CODES.transactionRejected ||
      error.data?.["submitted"] === false
    ) {
      return error;
    }
  }
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "The transaction outcome is unknown; do not automatically resubmit.",
    { operationId },
  );
}

interface ManagedSpec {
  readonly resourceKey: string;
  readonly displayName: string;
  readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
  readonly privy: PrivyManagedWalletAdapter;
  readonly policy: PrivyManagedCantonPolicy;
  readonly policyId: string;
  readonly policyIds: NonEmptyStrings;
  readonly keyQuorum?: PrivyKeyQuorumOwner;
  readonly additionalSignerIds: readonly string[];
}

/** The most members a configured key quorum may have. */
const MAX_QUORUM_MEMBERS = 64;
const P256_SPKI_PREFIX_BASE64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE";

const MANAGED_WALLET_KEYS = [
  "kind",
  "resourceKey",
  "displayName",
  "authorizationKey",
  "privy",
  "policy",
  "keyQuorum",
  "additionalSignerIds",
] as const;

function validateManagedSpec(wallet: CantonPrivyManagedWallet): ManagedSpec {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  // Unknown fields are refused, not ignored: a field that no longer exists (or a misspelt one) must not quietly
  // select a new wallet and so a new party.
  if (!isRecord(wallet) || !hasOnlyKeys(wallet, MANAGED_WALLET_KEYS)) {
    throw invalid(`wallet takes only ${MANAGED_WALLET_KEYS.join(", ")}.`);
  }
  const { privy, policy } = wallet;
  if (
    !isRecord(privy) ||
    typeof privy.findWalletByExternalId !== "function" ||
    typeof privy.createWallet !== "function" ||
    typeof privy.rawSign !== "function"
  ) {
    throw invalid(
      "wallet.privy must implement findWalletByExternalId, createWallet and rawSign.",
    );
  }
  if (!isRecord(policy) || typeof policy.authorize !== "function") {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "wallet.policy.authorize must be a function.",
    );
  }
  return {
    resourceKey: validateRequiredString(wallet.resourceKey, "resourceKey"),
    displayName: validateRequiredString(wallet.displayName, "displayName"),
    authorizationKey: wallet.authorizationKey,
    privy,
    policy,
    policyId: validateRequiredString(policy.id, "policy.id"),
    policyIds: normalizeNonEmptyStrings(
      policy.privyPolicyIds,
      "policy.privyPolicyIds",
      { code: "MANAGED_POLICY_INVALID", phase: "policy" },
    ),
    ...(wallet.keyQuorum !== undefined
      ? { keyQuorum: validateKeyQuorumOwner(wallet.keyQuorum) }
      : {}),
    additionalSignerIds: validateIdList(
      wallet.additionalSignerIds ?? [],
      "wallet.additionalSignerIds",
    ),
  };
}

/** A configured key quorum, checked and normalized: unique members, keys as canonical P-256 SPKI, 1 <= m <= n. */
function validateKeyQuorumOwner(
  value: unknown,
  label = "wallet.keyQuorum",
): PrivyKeyQuorumOwner {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "keyQuorumId",
      "threshold",
      "userIds",
      "authorizationPublicKeysDerBase64",
    ])
  ) {
    throw invalid(
      `${label} must be { keyQuorumId, threshold, userIds, authorizationPublicKeysDerBase64 }.`,
    );
  }
  const keyQuorumId = validateRequiredString(
    value["keyQuorumId"],
    `${label}.keyQuorumId`,
  );
  const userIds = validateIdList(value["userIds"], `${label}.userIds`);
  const keys = value["authorizationPublicKeysDerBase64"];
  if (!Array.isArray(keys)) {
    throw invalid(`${label}.authorizationPublicKeysDerBase64 must be a list.`);
  }
  const authorizationPublicKeysDerBase64 = keys.map((key) => {
    const canonical = canonicalP256Spki(key);
    if (canonical === null) {
      throw invalid(
        `${label}.authorizationPublicKeysDerBase64 must hold P-256 SPKI public keys.`,
      );
    }
    return canonical;
  });
  if (new Set(authorizationPublicKeysDerBase64).size !== keys.length) {
    throw invalid(`${label}.authorizationPublicKeysDerBase64 repeats a key.`);
  }
  const members = userIds.length + authorizationPublicKeysDerBase64.length;
  const threshold = value["threshold"];
  if (members === 0 || members > MAX_QUORUM_MEMBERS) {
    throw invalid(
      `${label} must have 1 to ${String(MAX_QUORUM_MEMBERS)} members.`,
    );
  }
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > members
  ) {
    throw invalid(
      `${label}.threshold must be an integer from 1 to the number of members.`,
    );
  }
  return Object.freeze({
    keyQuorumId,
    threshold,
    userIds: Object.freeze([...userIds]),
    authorizationPublicKeysDerBase64: Object.freeze(
      authorizationPublicKeysDerBase64,
    ),
  });
}

/** A list of distinct bounded IDs (user IDs, key quorum IDs); a repeat or an invalid entry is refused. */
function validateIdList(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} must be a list.`,
    );
  }
  const ids = value.map((id) => validateRequiredString(id, label));
  if (new Set(ids).size !== ids.length || ids.length > MAX_QUORUM_MEMBERS) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} must hold at most ${String(MAX_QUORUM_MEMBERS)} distinct IDs.`,
    );
  }
  return ids;
}

/** A P-256 SPKI public key as canonical base64 (Privy may wrap it in lines), or null for anything else. */
function canonicalP256Spki(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let der: Uint8Array;
  try {
    der = base64ToBytes(value.replace(/\s/gu, ""));
  } catch {
    return null;
  }
  const prefix = base64ToBytes(P256_SPKI_PREFIX_BASE64);
  if (
    der.length !== 91 ||
    !prefix.every((byte, index) => der[index] === byte)
  ) {
    return null;
  }
  return bytesToBase64(der);
}

function validateBackend<TAuth>(
  backend: CantonPrivyCip103Backend<TAuth>,
): CantonPrivyCip103Backend<TAuth> {
  if (!isRecord(backend) || typeof backend.handle !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "backend must be a CantonPrivyCip103Backend.",
    );
  }
  return backend;
}

function resolveManagedAuth<TAuth>(
  auth: CantonPrivyManagedAuth<TAuth>,
  account: CantonPrivyCip103Account,
): TAuth {
  return typeof auth === "function"
    ? (auth as (account: CantonPrivyCip103Account) => TAuth)(
        Object.freeze({ ...account }),
      )
    : auth;
}

/**
 * The app's authorization key, checked, and the managed wallet found by its external ID (or null), parsed but not yet
 * checked against the configuration.
 */
async function findManagedWallet(
  spec: ManagedSpec,
  signal: AbortSignal | undefined,
): Promise<{
  readonly wallet: PrivyManagedWalletRecord | null;
  readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
  readonly externalId: string;
}> {
  throwIfAborted(signal, "wallet");
  const authorizationKey = await validateAuthorizationKey(
    spec.authorizationKey,
  );
  throwIfAborted(signal, "wallet");
  const externalId = deriveCantonPrivyStableId("canton_privy", [
    spec.resourceKey,
  ]);
  try {
    // Raced against the signal too: an adapter that ignores it must not leave onboarding hanging.
    const recovered = await raceAbortSignal(
      () =>
        spec.privy.findWalletByExternalId({
          externalId,
          ...(signal ? { signal } : {}),
        }),
      signal,
      "wallet",
    );
    throwIfAborted(signal, "wallet");
    return {
      wallet: recovered === null ? null : parseManagedWallet(recovered),
      authorizationKey,
      externalId,
    };
  } catch (cause) {
    throwIfAborted(signal, "wallet");
    throw wrapManagedError(
      cause,
      "PRIVY_UNAVAILABLE",
      "wallet",
      "The managed Privy wallet could not be recovered.",
      true,
    );
  }
}

/**
 * Finds the managed wallet by its external ID, or creates it when `allowCreate` is true, and checks it exactly: key,
 * address, external ID, owner key and policy set.
 */
async function resolveManagedWallet(
  spec: ManagedSpec,
  options: { readonly allowCreate: boolean; readonly signal?: AbortSignal },
): Promise<{
  readonly wallet: PrivyManagedWalletRecord;
  /** The validated (trimmed) key reference, read once: the seam raw-signs under it, never re-reading the config. */
  readonly authorizationKeyRef: string;
  /** Whether the validated authorization key is a member of the wallet's key quorum (false without `keyQuorum`). */
  readonly appKeyIsQuorumMember: boolean;
}> {
  const { signal } = options;
  const found = await findManagedWallet(spec, signal);
  const { authorizationKey, externalId } = found;
  let { wallet } = found;

  if (!wallet) {
    if (!options.allowCreate) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The managed Canton party requires wallet recovery before it can sign.",
      );
    }
    const { keyQuorum } = spec;
    const createKeyQuorumWallet = spec.privy.createKeyQuorumWallet;
    if (
      keyQuorum !== undefined &&
      typeof createKeyQuorumWallet !== "function"
    ) {
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The organization wallet does not exist, and wallet.privy cannot create key-quorum wallets.",
      );
    }
    if (keyQuorum === undefined && spec.additionalSignerIds.length > 0) {
      // createWallet takes no signers, so the wallet it made would fail the check below with its external ID taken.
      throw new CantonPrivyError(
        "MANAGED_WALLET_REQUIRES_RECOVERY",
        "wallet",
        "The managed wallet does not exist, and createWallet cannot add wallet.additionalSignerIds: create it with its signers at Privy first.",
      );
    }
    try {
      const idempotencyKey = deriveCantonPrivyStableId("privy_wallet", [
        spec.resourceKey,
        externalId,
      ]);
      // Raced against the signal: a cancelled create may still finish at Privy, and its idempotency key and external
      // ID let the next onboarding recover that wallet.
      const created = await raceAbortSignal(
        () =>
          keyQuorum !== undefined && createKeyQuorumWallet !== undefined
            ? createKeyQuorumWallet.call(spec.privy, {
                externalId,
                displayName: spec.displayName,
                ownerKeyQuorumId: keyQuorum.keyQuorumId,
                additionalSignerIds: [...spec.additionalSignerIds],
                policyIds: spec.policyIds,
                idempotencyKey,
                ...(signal ? { signal } : {}),
              })
            : spec.privy.createWallet({
                externalId,
                displayName: spec.displayName,
                ownerAuthorizationPublicKeyDerBase64:
                  authorizationKey.publicKeyDerBase64,
                policyIds: spec.policyIds,
                idempotencyKey,
                ...(signal ? { signal } : {}),
              }),
        signal,
        "wallet",
      );
      throwIfAborted(signal, "wallet");
      wallet = parseManagedWallet(created);
    } catch (cause) {
      throwIfAborted(signal, "wallet");
      throw wrapManagedError(
        cause,
        "PRIVY_UNAVAILABLE",
        "wallet",
        "The managed Privy wallet could not be created.",
        true,
      );
    }
  }

  assertManagedWallet(wallet, {
    externalId,
    authorizationKey,
    policyIds: spec.policyIds,
    ...(spec.keyQuorum !== undefined ? { keyQuorum: spec.keyQuorum } : {}),
    additionalSignerIds: spec.additionalSignerIds,
  });
  return {
    wallet,
    authorizationKeyRef: authorizationKey.keyRef,
    appKeyIsQuorumMember:
      spec.keyQuorum !== undefined &&
      spec.keyQuorum.authorizationPublicKeysDerBase64.includes(
        canonicalP256Spki(authorizationKey.publicKeyDerBase64) ?? "",
      ),
  };
}

/** The members' approvals a key-quorum wallet's caller gave, checked against the configured quorum. */
interface QuorumUserApprovals {
  readonly userIds: readonly string[];
  readonly userJwts: readonly string[];
  readonly threshold: number;
}

/** The approvals a key-quorum seam signs with: the app's key when it is a member, and the members' tokens. */
interface QuorumApprovals extends QuorumUserApprovals {
  readonly authorizationKeyRefs: readonly string[];
}

/**
 * The quorum approvals a seam signs with, once the wallet is resolved: the members' tokens, and the app's validated
 * (trimmed) key reference when its validated key is a member. Undefined for a single-key wallet.
 */
function withAppKeyApproval(
  approvals: QuorumUserApprovals | undefined,
  resolved: {
    readonly authorizationKeyRef: string;
    readonly appKeyIsQuorumMember: boolean;
  },
): QuorumApprovals | undefined {
  if (approvals === undefined) return undefined;
  return Object.freeze({
    ...approvals,
    authorizationKeyRefs: Object.freeze(
      resolved.appKeyIsQuorumMember ? [resolved.authorizationKeyRef] : [],
    ),
  });
}

/**
 * Checks synchronous quorum approvals against the configured quorum: each user a distinct member. Whether they meet the
 * threshold (with the app's key, when it is a member) is checked before each signature, so a provider or onboarding
 * that only reads or recovers needs none. Undefined for a single-key wallet, which takes no approvals.
 */
function validateQuorumApprovals(
  spec: ManagedSpec,
  approvals: PrivyKeyQuorumApprovals | undefined,
): QuorumUserApprovals | undefined {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const quorum = spec.keyQuorum;
  if (quorum === undefined) {
    if (approvals !== undefined) {
      throw invalid("approvals are for a wallet with keyQuorum only.");
    }
    return undefined;
  }
  if (
    approvals !== undefined &&
    (!isRecord(approvals) || !hasOnlyKeys(approvals, ["users"]))
  ) {
    throw invalid("approvals must be { users? }.");
  }
  const { userIds, userJwts } = validateQuorumApprovalUsers(
    spec,
    approvals?.users ?? [],
  );
  return Object.freeze({
    userIds: Object.freeze(userIds),
    userJwts: Object.freeze(userJwts),
    threshold: quorum.threshold,
  });
}

/** Each user approval a distinct member of the configured quorum, with a JWT (never quoted in an error). */
function validateQuorumApprovalUsers(
  spec: ManagedSpec,
  users: unknown,
): {
  readonly userIds: readonly string[];
  readonly userJwts: readonly string[];
} {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const quorum = spec.keyQuorum;
  if (quorum === undefined) {
    throw invalid("approvals are for a wallet with keyQuorum only.");
  }
  if (!Array.isArray(users) || users.length > MAX_QUORUM_MEMBERS) {
    throw invalid("approvals.users must be a list of members.");
  }
  const userIds: string[] = [];
  const userJwts: string[] = [];
  for (const user of users as unknown[]) {
    if (
      !isRecord(user) ||
      !hasOnlyKeys(user, ["userId", "jwt"]) ||
      typeof user["jwt"] !== "string" ||
      !/^[A-Za-z0-9_\-.=+/]{1,16384}$/u.test(user["jwt"])
    ) {
      // Never quote the value: it is an access token.
      throw invalid("approvals.users must be { userId, jwt } with a JWT.");
    }
    const userId = validateRequiredString(user["userId"], "approvals userId");
    if (!quorum.userIds.includes(userId) || userIds.includes(userId)) {
      throw invalid(
        "approvals.users must name distinct members of the wallet's key quorum.",
      );
    }
    userIds.push(userId);
    userJwts.push(user["jwt"]);
  }
  return { userIds, userJwts };
}

/**
 * The managed seam: the app's policy approves, Privy raw-signs with the application authorization key or, for a
 * key-quorum wallet, with the quorum approvals given.
 */
function createManagedSeam(
  spec: ManagedSpec,
  wallet: PrivyManagedWalletRecord,
  /** The reference resolveManagedWallet validated (trimmed), fixed for the seam's lifetime. */
  authorizationKeyRef: string,
  now: () => number,
  quorumApprovals?: QuorumApprovals,
): Cip103SigningSeam<PrivyManagedPolicyDecision> {
  const publicKeyBase64 = canonicalCantonPublicKey(wallet.publicKeyBase64);
  return {
    kind: "privy-managed",
    publicKeyBase64,
    providerType: "remote",
    async authorize(intent, { signal }) {
      // A signature the quorum cannot give now is refused before the policy or Privy is asked.
      if (quorumApprovals !== undefined) {
        const given =
          quorumApprovals.authorizationKeyRefs.length +
          quorumApprovals.userIds.length;
        if (given < quorumApprovals.threshold) {
          throw new CantonPrivyError(
            "QUORUM_APPROVALS_INSUFFICIENT",
            "authorization-key",
            `The wallet's key quorum needs ${String(quorumApprovals.threshold)} approvals; ${String(given)} were given. Propose the transaction for approval instead.`,
          );
        }
      }
      return authorizeManagedIntent(spec, intent, signal);
    },
    async sign({ bytes, intent, expiresAtMs, signal, recheck }) {
      throwIfAborted(signal, "raw-sign");
      recheck();
      const payloadHex = bytesToHex(bytes);
      const expiresAt = new Date(
        expiresAtMs ?? now() + MANAGED_MESSAGE_TTL_MS,
      ).toISOString();
      // Who approves is part of the request: a retry with other approvers is a new request at Privy.
      const approvers =
        quorumApprovals === undefined
          ? []
          : [
              "quorum",
              ...quorumApprovals.authorizationKeyRefs.map(() => "app-key"),
              ...[...quorumApprovals.userIds].sort(),
            ];
      const idempotencyKey =
        intent.kind === "message"
          ? deriveCantonPrivyStableId("privy_raw_sign_message", [
              wallet.walletId,
              spec.policyId,
              payloadHex,
              expiresAt,
              ...approvers,
            ])
          : deriveCantonPrivyStableId("privy_raw_sign", [
              wallet.walletId,
              intent.prepared.operationId,
              intent.prepared.purpose,
              intent.prepared.partyId,
              intent.prepared.publicKeyFingerprint,
              intent.prepared.synchronizerId,
              spec.policyId,
              payloadHex,
              expiresAt,
              ...approvers,
            ]);
      let response: { readonly signatureHex: string };
      try {
        const pending = spec.privy.rawSign({
          walletId: wallet.walletId,
          authorizationKeyRef,
          payloadHex,
          idempotencyKey,
          expiresAt,
          signal,
          ...(quorumApprovals !== undefined
            ? {
                quorum: {
                  authorizationKeyRefs: [
                    ...quorumApprovals.authorizationKeyRefs,
                  ],
                  userJwts: [...quorumApprovals.userJwts],
                },
              }
            : {}),
        });
        // Started before the race: if the abort wins (even one raised inside rawSign), its later failure is handled.
        Promise.resolve(pending).catch(() => undefined);
        response = parseRawSignResponse(
          await raceAbortSignal(() => pending, signal, "raw-sign"),
        );
      } catch (cause) {
        throwIfAborted(signal, "raw-sign");
        throw wrapManagedError(
          cause,
          "PRIVY_UNAVAILABLE",
          "raw-sign",
          "Privy raw signing failed.",
          true,
        );
      }
      return signatureHexToBytes(response.signatureHex);
    },
  };
}

/** Asks the app's managed policy about `intent`: its decision, or the denial or failure as a `CantonPrivyError`. */
async function authorizeManagedIntent(
  spec: ManagedSpec,
  intent: CantonPrivySigningIntent,
  givenSignal: AbortSignal | undefined,
): Promise<PrivyManagedPolicyDecision> {
  const signal = givenSignal ?? new AbortController().signal;
  throwIfAborted(signal, "policy");
  let decision: unknown;
  try {
    // If the abort wins the race, the policy's later failure is handled and the abort listener is removed.
    decision = await raceAbortSignal(
      () => spec.policy.authorize(intent, { signal }),
      signal,
      "policy",
    );
  } catch (cause) {
    throwIfAborted(signal, "policy");
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy could not authorize this request.",
      { cause },
    );
  }
  throwIfAborted(signal, "policy");
  if (!isPolicyDecision(decision)) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy returned an invalid decision.",
    );
  }
  if (!decision.allow) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_DENIED",
      "policy",
      "The managed Privy policy denied this request.",
    );
  }
  if (!decision.decisionId.trim()) {
    throw new CantonPrivyError(
      "MANAGED_POLICY_INVALID",
      "policy",
      "The managed Privy policy returned an empty decision ID.",
    );
  }
  return decision;
}

/** How long a managed message signature request stays valid at Privy. */
const MANAGED_MESSAGE_TTL_MS = 2 * 60_000;

/**
 * A {@link CantonPrivyCip103Client} that calls the backend in this process with `auth`, so a managed provider runs the
 * same backend checks as a user-signed one over HTTP. A call is raced against its signal: an abort before the
 * signature was handed over is 4900, and after it -32002 (the execute keeps running).
 */
function createInProcessCip103Client<TAuth>(
  backend: CantonPrivyCip103Backend<TAuth>,
  auth: TAuth,
  /**
   * Marks every write as an organization's (a key-quorum wallet's), unless the call already names `organization`:
   * `prepare` gets `organization` as given, `prepareParty` gets `organization: {}` (the backend's own `ttlMs`), and
   * `execute` and `allocateParty` get `organization: true`. So the backend asks `organization.authorizeActor` for
   * `propose` and `execute` and claims a party allocation once, as for a proposal approved over time.
   */
  organization?: { readonly ttlMs?: number },
): CantonPrivyCip103Client {
  const marks: Partial<Record<CantonPrivyCip103Op, CantonPrivyJsonValue>> =
    organization === undefined
      ? {}
      : {
          prepare: { ...organization },
          prepareParty: {},
          execute: true,
          allocateParty: true,
        };
  return {
    async call(op, account, params, callOptions) {
      const mark = marks[op];
      const sent =
        mark !== undefined &&
        isRecord(params) &&
        (params as Readonly<Record<string, unknown>>)["organization"] ===
          undefined
          ? { ...params, organization: mark }
          : params;
      // A JSON round trip, so the backend sees exactly what an HTTP client would send.
      const body: unknown = JSON.parse(
        JSON.stringify({
          protocol: CANTON_PRIVY_CIP103_PROTOCOL,
          version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
          op,
          account: {
            partyId: account.partyId,
            publicKeyBase64: account.publicKeyBase64,
          },
          params: sent,
        }),
      );
      const { signal } = callOptions;
      // Until handle() is entered nothing reached the backend, so an abort here is not submitted.
      throwIfAbortedBeforeDispatch(signal);
      const handled = backend.handle(body, auth, signal ? { signal } : {});
      // Started before the race: if the abort wins (even one raised inside handle), the backend's later failure is
      // handled; the abort listener never outlives the call.
      Promise.resolve(handled).catch(() => undefined);
      const response = await raceAbortSignal(
        () => handled,
        signal,
        "transport",
      );
      return decodeCip103Response({
        ok: response.status >= 200 && response.status < 300,
        status: response.status,
        json: response.body,
      }) as never;
    },
  };
}

function assertManagedWallet(
  wallet: PrivyManagedWalletRecord,
  expected: {
    readonly externalId: string;
    readonly authorizationKey: PrivyManagedAuthorizationKeyRef;
    readonly policyIds: NonEmptyStrings;
    readonly keyQuorum?: PrivyKeyQuorumOwner;
    readonly additionalSignerIds: readonly string[];
  },
): void {
  validateRequiredString(wallet.walletId, "wallet.walletId");
  validateRequiredString(wallet.externalId, "wallet.externalId");
  const address = validateRequiredString(wallet.address, "wallet.address");
  validateRequiredString(wallet.publicKeyBase64, "wallet.publicKeyBase64");
  // Force exact Ed25519 validation before a wallet can become reusable state.
  try {
    cantonPublicKeyFingerprint(wallet.publicKeyBase64);
  } catch (cause) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet does not expose a valid Ed25519 public key.",
      { cause },
    );
  }
  // Privy's canton address is the key's Canton fingerprint: exactly, so the wallet's key is the party's.
  if (address !== cantonPublicKeyFingerprint(wallet.publicKeyBase64)) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "The managed Privy wallet address is not its Ed25519 public key's Canton fingerprint.",
    );
  }
  if (wallet.externalId !== expected.externalId) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected external ID.",
    );
  }
  const ownerMismatch = (message: string) =>
    new CantonPrivyError("WALLET_OWNERSHIP_MISMATCH", "wallet", message);
  if (expected.keyQuorum === undefined) {
    if (
      wallet.ownerKeyQuorum !== undefined ||
      wallet.ownerAuthorizationPublicKeyDerBase64 === undefined ||
      normalizeBase64(wallet.ownerAuthorizationPublicKeyDerBase64) !==
        normalizeBase64(expected.authorizationKey.publicKeyDerBase64)
    ) {
      throw ownerMismatch("The managed Privy wallet has an unexpected owner.");
    }
  } else {
    const owner = wallet.ownerKeyQuorum;
    const quorum = expected.keyQuorum;
    if (
      owner === undefined ||
      wallet.ownerAuthorizationPublicKeyDerBase64 !== undefined
    ) {
      throw ownerMismatch(
        "The organization wallet is not owned by the expected key quorum.",
      );
    }
    if (owner.keyQuorumId !== quorum.keyQuorumId) {
      throw ownerMismatch(
        "The organization wallet is owned by another key quorum.",
      );
    }
    if (owner.threshold !== quorum.threshold) {
      throw ownerMismatch(
        "The organization wallet's key quorum has an unexpected threshold.",
      );
    }
    if (
      !sameStrings(owner.userIds, quorum.userIds) ||
      !sameStrings(
        owner.authorizationPublicKeysDerBase64,
        quorum.authorizationPublicKeysDerBase64,
      )
    ) {
      throw ownerMismatch(
        "The organization wallet's key quorum has unexpected members.",
      );
    }
    if ((owner.nestedKeyQuorumIds ?? []).length > 0) {
      throw ownerMismatch(
        "The organization wallet's key quorum nests other quorums, which are not supported.",
      );
    }
  }
  // A signer can sign without the owner: the set must be exactly the configured one (none by default).
  if (!sameStrings(wallet.additionalSignerIds, expected.additionalSignerIds)) {
    throw ownerMismatch(
      "The managed Privy wallet has unexpected additional signers.",
    );
  }
  if (!sameStrings(wallet.policyIds, expected.policyIds)) {
    throw new CantonPrivyError(
      "WALLET_POLICY_MISMATCH",
      "wallet",
      "The managed Privy wallet has an unexpected policy set.",
    );
  }
}

async function validateAuthorizationKey(
  value: PrivyManagedAuthorizationKeyRef,
): Promise<PrivyManagedAuthorizationKeyRef> {
  if (!isRecord(value)) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "wallet.authorizationKey is required.",
    );
  }
  // Missing or blank configuration is a missing key, not caller input; no message names the values.
  const required = (field: unknown): string => {
    const normalized = typeof field === "string" ? field.trim() : "";
    if (!normalized || normalized.length > 512 || /[\r\n]/u.test(normalized)) {
      throw new CantonPrivyError(
        "AUTHORIZATION_KEY_UNAVAILABLE",
        "authorization-key",
        "wallet.authorizationKey needs a keyRef and a P-256 publicKeyDerBase64.",
      );
    }
    return normalized;
  };
  const keyRef = required(value.keyRef);
  const publicKeyDerBase64 = required(value.publicKeyDerBase64);
  let der: Uint8Array;
  try {
    der = base64ToBytes(publicKeyDerBase64);
  } catch (cause) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a P-256 SPKI public key.",
      { cause },
    );
  }
  const p256SpkiPrefix = base64ToBytes("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE");
  if (
    der.length !== 91 ||
    !p256SpkiPrefix.every((byte, index) => der[index] === byte)
  ) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a P-256 SPKI public key.",
    );
  }
  try {
    await globalThis.crypto.subtle.importKey(
      "spki",
      Uint8Array.from(der).buffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch (cause) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization key must be a valid P-256 SPKI public key.",
      { cause },
    );
  }
  return { keyRef, publicKeyDerBase64: bytesToBase64(der) };
}

function signatureHexToBytes(value: string): Uint8Array {
  const normalized = value.trim().replace(/^0x/iu, "");
  if (!/^[0-9a-f]{128}$/iu.test(normalized)) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing must return a 64-byte hexadecimal signature.",
    );
  }
  return Uint8Array.from({ length: 64 }, (_, index) =>
    Number.parseInt(normalized.slice(index * 2, index * 2 + 2), 16),
  );
}

function readLinkedAccounts(identity: unknown): readonly unknown[] {
  if (!isRecord(identity)) return [];
  return parseAccountCollection(
    identity.linked_accounts ?? identity.linkedAccounts ?? [],
  );
}

function parseAccountCollection(value: unknown): readonly unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function normalizeNonEmptyStrings(
  values: unknown,
  label: string,
  error: {
    readonly code: CantonPrivyErrorCode;
    readonly phase: CantonPrivyErrorPhase;
  },
): NonEmptyStrings {
  if (
    !Array.isArray(values) ||
    values.some((value) => typeof value !== "string")
  ) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain only strings.`,
    );
  }
  const normalized = Array.from(
    new Set(values.map((value) => value.trim()).filter(Boolean)),
  );
  if (normalized.length === 0) {
    throw new CantonPrivyError(
      error.code,
      error.phase,
      `${label} must contain at least one value.`,
    );
  }
  return normalized as [string, ...string[]];
}

function normalizeBase64(value: string): string {
  return value.trim().replace(/\s/gu, "").replace(/=+$/u, "");
}

function sameStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function isPolicyDecision(value: unknown): value is PrivyManagedPolicyDecision {
  if (!isRecord(value) || typeof value.allow !== "boolean") return false;
  if (value.allow) return typeof value.decisionId === "string";
  return typeof value.reason === "string";
}

function parseManagedWallet(value: unknown): PrivyManagedWalletRecord {
  if (!isRecord(value)) throw invalidManagedWalletResponse();
  const walletId = readManagedWalletString(value, "walletId");
  const externalId = readManagedWalletString(value, "externalId");
  const address = readManagedWalletString(value, "address");
  const publicKeyBase64 = readManagedWalletString(value, "publicKeyBase64");
  const ownerAuthorizationPublicKeyDerBase64 =
    value.ownerAuthorizationPublicKeyDerBase64 === undefined
      ? undefined
      : readManagedWalletString(value, "ownerAuthorizationPublicKeyDerBase64");
  const ownerKeyQuorum =
    value.ownerKeyQuorum === undefined
      ? undefined
      : parseKeyQuorumRecord(value.ownerKeyQuorum);
  if (
    (ownerAuthorizationPublicKeyDerBase64 === undefined) ===
    (ownerKeyQuorum === undefined)
  ) {
    throw invalidManagedWalletResponse();
  }
  // Required for every wallet: an absent list could hide signers that sign without the owner.
  const additionalSignerIds = readIdList(value.additionalSignerIds);
  const policyIds = normalizeNonEmptyStrings(
    value.policyIds,
    "wallet.policyIds",
    { code: "PRIVY_INVALID_RESPONSE", phase: "wallet" },
  );
  return {
    walletId,
    externalId,
    address,
    publicKeyBase64,
    ...(ownerAuthorizationPublicKeyDerBase64 !== undefined
      ? { ownerAuthorizationPublicKeyDerBase64 }
      : {}),
    ...(ownerKeyQuorum !== undefined ? { ownerKeyQuorum } : {}),
    additionalSignerIds,
    policyIds,
  };
}

/** Privy's key quorum, as the adapter reports it; keys canonicalized, anything malformed refused. */
function parseKeyQuorumRecord(value: unknown): PrivyKeyQuorumRecord {
  if (!isRecord(value)) throw invalidManagedWalletResponse();
  const keyQuorumId = readManagedWalletString(value, "keyQuorumId");
  const threshold = value["threshold"];
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1
  ) {
    throw invalidManagedWalletResponse();
  }
  const keys = value["authorizationPublicKeysDerBase64"];
  if (!Array.isArray(keys)) throw invalidManagedWalletResponse();
  const authorizationPublicKeysDerBase64 = keys.map((key) => {
    const canonical = canonicalP256Spki(key);
    if (canonical === null) throw invalidManagedWalletResponse();
    return canonical;
  });
  return {
    keyQuorumId,
    threshold,
    userIds: readIdList(value["userIds"]),
    authorizationPublicKeysDerBase64,
    nestedKeyQuorumIds:
      value["nestedKeyQuorumIds"] === undefined
        ? []
        : readIdList(value["nestedKeyQuorumIds"]),
  };
}

function readIdList(value: unknown): readonly string[] {
  if (
    !Array.isArray(value) ||
    value.length > 1_000 ||
    !value.every(
      (id) =>
        typeof id === "string" &&
        id.trim().length > 0 &&
        id.length <= 512 &&
        !/[\r\n]/u.test(id),
    )
  ) {
    throw invalidManagedWalletResponse();
  }
  return (value as string[]).map((id) => id.trim());
}

function readManagedWalletString(
  wallet: Record<string, unknown>,
  key: string,
): string {
  const value = wallet[key];
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > 512 ||
    /[\r\n]/u.test(value)
  ) {
    throw invalidManagedWalletResponse();
  }
  return value.trim();
}

function invalidManagedWalletResponse(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}

function parseRawSignResponse(value: unknown): {
  readonly signatureHex: string;
} {
  if (!isRecord(value) || typeof value.signatureHex !== "string") {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "verify",
      "Privy raw signing returned an invalid response.",
    );
  }
  return { signatureHex: value.signatureHex };
}

function wrapManagedError(
  error: unknown,
  code: CantonPrivyErrorCode,
  phase: "wallet" | "raw-sign",
  message: string,
  retryable: boolean,
): CantonPrivyError {
  if (error instanceof CantonPrivyError) return error;
  return new CantonPrivyError(code, phase, message, {
    retryable,
    cause: error,
  });
}

/**
 * Starts `start()` unless `signal` already aborted, then answers it or `aborted()` once `signal` aborts first. The
 * port's request may still finish in the background; its answer is then ignored.
 */
/**
 * `start()`, raced against `signal` (`SIGNING_ABORTED` in `phase`). Through {@link raceAbort}, so the abort listener is
 * removed once either side settles: a long-lived signal reused for many calls (polling a proposal) keeps none.
 */
function raceAbortSignal<T>(
  start: () => T | Promise<T>,
  signal: AbortSignal | undefined,
  phase: CantonPrivyErrorPhase,
): Promise<T> {
  return raceAbort(
    () => {
      try {
        return Promise.resolve(start());
      } catch (error) {
        return Promise.reject(error);
      }
    },
    signal,
    () =>
      new CantonPrivyError(
        "SIGNING_ABORTED",
        phase,
        "Privy signing was cancelled.",
      ),
  );
}

async function raceAbort<T>(
  start: () => Promise<T>,
  signal: AbortSignal | undefined,
  aborted: () => Error,
): Promise<T> {
  if (!signal) return start();
  if (signal.aborted) throw aborted();
  // The listener is installed before `start()` runs, so an abort raised inside it (synchronously) is still seen.
  let onAbort: () => void = () => undefined;
  const abortedWait = new Promise<never>((_, reject) => {
    onAbort = () => reject(aborted());
    signal.addEventListener("abort", onAbort, { once: true });
  });
  abortedWait.catch(() => undefined);
  try {
    if (signal.aborted) throw aborted();
    const promise = start();
    promise.catch(() => undefined);
    return await Promise.race([promise, abortedWait]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

function readString(
  record: Record<string, unknown>,
  key: string,
): string | null {
  const value = record[key];
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

// ---------------------------------------------------------------------------
// Prepared-operation binding: issue, verify, and reject replays.

/**
 * Records operations that were already submitted. `claim` must atomically return true the first time an operation ID
 * is claimed and false every time after that. The CIP-0103 backend claims transactions (`execute`) only: it lets a
 * repeated `allocateParty` reach the ledger, whose allocation of the same party is idempotent (`already-existed`).
 *
 * A claim must not lapse when the submitted token expires. The signature covers only the payload, and `issue` gives the
 * same payload (for the same audience, purpose and party) the same operation ID whatever its request ID, so a token
 * issued later for that payload would accept the old signature again. Keep claims permanently, or at least as long as the payload could still be accepted by the ledger.
 * Use a shared store (a database row with a unique key, Redis `SET NX` without expiry) when the backend runs on more
 * than one instance.
 */
export interface CantonPrivyReplayStore {
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
  /**
   * Optional, read-only: whether the operation was already claimed, without claiming it. When present, the
   * organization functions ask it before reporting a proposal `pending` and before recording an approval, so an
   * operation another intent's close or an execute already claimed is -32002 at once instead of `pending`. It must
   * never claim. Without it, those answers can stay `pending` until the operation's own close or execute, which stay
   * authoritative either way.
   */
  readonly isClaimed?: (input: {
    readonly operationId: string;
  }) => Promise<boolean>;
}

/**
 * A replay store for one process. It keeps every claim for the life of the process. It does not protect a backend
 * that runs on several instances (serverless functions, several containers) or across restarts; pair it with a
 * ledger-side guard such as a command ID derived from the operation ID.
 */
export function createInMemoryCantonPrivyReplayStore(): CantonPrivyReplayStore {
  const claimed = new Set<string>();
  return {
    async claim({ operationId }) {
      if (claimed.has(operationId)) return false;
      claimed.add(operationId);
      return true;
    },
    async isClaimed({ operationId }) {
      return claimed.has(operationId);
    },
  };
}

// ---------------------------------------------------------------------------
// CIP-0103 backend: what the browser provider's `prepare`, `execute` and `ledgerApi` calls reach.

export type CantonPrivyCip103HashingScheme =
  "HASHING_SCHEME_VERSION_V2" | "HASHING_SCHEME_VERSION_V3";

/**
 * The participant the app hosts its users' external parties on, structurally (typically over
 * `@fairmint/canton-node-sdk`'s Ledger JSON API client; see the README).
 */
export interface CantonPrivyCip103Ledger {
  /**
   * Prepare an interactive submission acting as `partyId` only: send `actAs: [partyId]` and `readAs: []` (the backend
   * owns both; nothing else may widen them), the backend's `disclosedContracts`, `synchronizerId`, `commandId` and
   * `hashingSchemeVersion` as given. Return the participant's `preparedTransaction` unchanged, Canton's own 32-byte hash
   * of it as hex, and the scheme it was hashed under. Before anything is signed, the backend refuses with -32603
   * `submitted: false`: another scheme than requested; a hash it cannot recompute from the transaction (with
   * `@fairmint/canton-protocol/transaction`) or that differs; a transaction whose metadata acts as anyone but the
   * party, names another command ID or synchronizer, was not prepared during this call (its `preparationTime`, within
   * {@link CANTON_PRIVY_CIP103_CLOCK_SKEW_MS} of clock skew), or, under V3, carries no `maxRecordTime` or a later one
   * than requested.
   */
  prepareSubmission(
    input: {
      readonly partyId: string;
      readonly commandId: string;
      readonly command: CantonPrivyCip103Command;
      readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
      readonly synchronizerId: string;
      readonly packageIdSelectionPreference?: readonly string[];
    } & (
      | {
          /** The hashing scheme to prepare under (the backend's `hashingSchemeVersion`); the answer must name the same. */
          readonly hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2";
          /** Absent: V2's hash cannot cover a `maxRecordTime` (`FIELD_NOT_COVERED_BY_SCHEME`), so none is sent. */
          readonly maxRecordTime?: never;
        }
      | {
          /** The hashing scheme to prepare under (the backend's `hashingSchemeVersion`); the answer must name the same. */
          readonly hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3";
          /**
           * The latest record time the participant may accept the transaction at (ISO-8601 UTC): the operation's
           * expiry. Required under V3, whose hash covers it: forward it as the prepare request's `maxRecordTime`, so
           * the synchronizer, not only the binding token, refuses the transaction after the operation expires. The
           * backend requires it in the V3 transaction.
           */
          readonly maxRecordTime: string;
        }
    ),
  ): Promise<{
    readonly preparedTransaction: string;
    readonly preparedTransactionHashHex: string;
    readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  }>;
  /**
   * Execute the signed submission and wait for its completion. Use the same participant user as `prepareSubmission`,
   * and pass `deduplicationPeriodMs` as the submission's deduplication period (`{ DeduplicationDuration: { value: {
   * seconds, nanos } } }`): it covers the prepared operation's whole lifetime plus clock skew, so the participant
   * refuses a replay of the same signed operation on any instance (`DUPLICATE_COMMAND`). That is the replay guard
   * across instances; a port that drops it falls back to the participant's default (30 seconds in
   * `@fairmint/canton-node-sdk`). `createNodeSdkCip103Ledger` (`@fairmint/canton-privy-sdk/node-sdk`) forwards it.
   *
   * Throw `{ code: -32003, message }` when the ledger rejected the transaction, or the ledger client's own error (its
   * `status` and Canton error body), which the backend classifies: a definite refusal is -32003, a duplicate or
   * anything else -32002 (outcome unknown).
   */
  executeSubmissionAndWait(input: {
    readonly partyId: string;
    readonly publicKeyFingerprint: string;
    readonly signatureBase64: string;
    readonly preparedTransaction: string;
    readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
    readonly submissionId: string;
    /** The command deduplication period to submit with: the operation's lifetime (at least `ttlMs`) plus a skew margin. */
    readonly deduplicationPeriodMs: number;
  }): Promise<{ readonly updateId: string; readonly completionOffset: number }>;
  /**
   * Only ever receives one of the three constant reads. On failure throw the HTTP error with its `status` (429 becomes
   * -32005; 404, 405 and 501 become 4200, so the provider's caller falls back to the unpaged read) or `{ code }` with a
   * CIP-0103 code. The unpaged `/v2/state/active-contracts` read always names `activeAtOffset` and is bounded by the
   * participant's `http-list-max-elements-limit`; do not raise that limit for the participant user this relays to.
   */
  read(input: CantonPrivyCip103Read): Promise<unknown>;
  /**
   * The synchronizer IDs the participant is connected to, for a backend given no `synchronizerId`: the backend accepts
   * exactly one unique ID, and refuses none or several. Optional; `createNodeSdkCip103Ledger` (`@fairmint/canton-privy-sdk/node-sdk`) implements it.
   */
  connectedSynchronizers?(): Promise<readonly string[]>;
}

/**
 * What the backend's `authorize` hook judges: the command and its context, before the command policy runs. `action` is
 * the token-wallet action the command is (`parseCantonPrivyTokenWalletCommand`), or null for anything else.
 */
export interface CantonPrivyCip103AuthorizeInput<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly command: CantonPrivyCip103Command;
  readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
  /** The synchronizer the caller asked for, when it named one. */
  readonly synchronizerId?: string;
  /** The vetted package IDs the caller asked the ledger to prefer, when it named any. */
  readonly packageIdSelectionPreference?: readonly string[];
  /** The token-wallet action the command is, or null for anything else. */
  readonly action: CantonPrivyTokenWalletCommand | null;
  /**
   * True for an organization operation (a `prepare` with the `organization` flag, which `resolveAccount`'s
   * `organization: true` marker requires, and its `execute` re-check); false for any other account's command. One
   * backend can so serve personal and organization accounts with different policies.
   */
  readonly organization: boolean;
}

export interface CantonPrivyCip103Response {
  readonly status: number;
  readonly body:
    | { readonly result: unknown }
    | {
        readonly error: {
          readonly code: number;
          readonly message: string;
          readonly data?: unknown;
        };
      };
}

export interface CantonPrivyCip103Backend<TAuth> {
  /**
   * Handle one POSTed JSON body for the authenticated caller `auth`; send back `status` and `body` as JSON. `signal`
   * (optional) is the caller's request: the party listing stops waiting on the ledger once it aborts, and the
   * `allocate` hook receives it.
   */
  readonly handle: (
    body: unknown,
    auth: TAuth,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyCip103Response>;
}

export {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES,
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  cantonPrivyTokenWalletPolicy,
  type CantonPrivyCip103CommandCheckInput,
  type CantonPrivyCip103CommandRule,
  type CantonPrivyCip103LedgerReader,
  type CantonPrivyCip103Read,
  type CantonPrivyCip103RuleInput,
  type CantonPrivyBurnPolicy,
} from "./internal/rules.js";

export {
  CANTON_PRIVY_ORGANIZATION_TOKEN_ACTIONS,
  cantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenActionRule,
  type CantonPrivyOrganizationTokenActions,
  type CantonPrivyOrganizationTokenAction,
  type CantonPrivyTokenWalletCommandOf,
} from "./server/organization-actions.js";

/** The HTTP status for a CIP-0103 error code. */
export function cantonPrivyCip103HttpStatus(code: number): number {
  switch (code) {
    case CODES.parseError:
    case CODES.invalidRequest:
    case CODES.invalidParams:
    case CODES.invalidInput:
      return 400;
    case CODES.methodNotFound:
      return 404;
    case CODES.unauthorized:
      return 401;
    case CODES.limitExceeded:
      return 429;
    default:
      return 500;
  }
}

/** A Canton prepared-transaction hash: SHA-256, 32 bytes, as hex. */
const PREPARED_HASH_HEX = /^[0-9a-fA-F]{64}$/u;
const DEFAULT_MAX_PAGE_SIZE = 1_000;
/** The most party hints one `listParties` looks up exactly, bounding its participant lookups. */
const MAX_LISTED_HINTS = 8;
/** `@fairmint/canton-node-sdk` asks for pages of 200 (`ACS_PAGE_SIZE`). */
const MIN_MAX_PAGE_SIZE = 200;

interface PartyState {
  readonly topologyTransactions: readonly string[];
  readonly partyHint: string;
  readonly [key: string]: CantonPrivyJsonValue;
}

interface Cip103SubmissionState {
  readonly preparedTransaction: string;
  readonly hashingSchemeVersion: CantonPrivyCip103HashingScheme;
  readonly commandId: string;
  /**
   * Set for an organization (key-quorum) wallet's operation: `organization: true` (its execute asks
   * `organization.authorizeActor`), and `command`, `disclosedContracts`, and the caller's `requestedSynchronizerId` and
   * `packageIdSelectionPreference` when it named them, which its execute asks the command policy about again. Absent
   * otherwise.
   */
  readonly [key: string]: CantonPrivyJsonValue;
}

/**
 * What a caller does to an organization wallet's operation, as `organization.authorizeActor` is asked. For a party
 * proposal (`kind: "party"`), `execute` is the party's allocation.
 */
export type CantonPrivyOrganizationAction =
  "propose" | "approve" | "reject" | "close" | "execute";

/**
 * Which organization operation `organization.authorizeActor` is asked about: a `transaction` (a prepared Ledger API
 * command) or a `party` (the organization's own party, created through
 * {@link proposeCantonPrivyOrganizationParty}).
 */
export type CantonPrivyOrganizationOperationKind = "transaction" | "party";

/** What the backend's `organization.authorizeActor` hook judges. */
export interface CantonPrivyOrganizationActorInput<TAuth> {
  /** The caller, as the app authenticated it (for an approval, the approving member or delegate). */
  readonly auth: TAuth;
  /** The organization's party, as `resolveAccount` confirmed it (for a party proposal, the party to create). */
  readonly account: CantonPrivyCip103Account;
  readonly action: CantonPrivyOrganizationAction;
  /** A transaction or the organization's party. */
  readonly kind: CantonPrivyOrganizationOperationKind;
  /** The prepared operation, for `approve`, `reject`, `close` and `execute`. */
  readonly operationId?: string;
}

/**
 * The longest an organization operation may wait for approval: Canton's default `preparationTimeRecordTimeTolerance`,
 * 24 hours, past which the synchronizer refuses a prepared transaction however it was signed.
 */
export const CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS =
  CANTON_PRIVY_MAX_PREPARED_TTL_MS;

/**
 * The longest an organization's party proposal may wait for approval: 7 days, the backend's default and maximum
 * `organization.maxPartyTtlMs`. Canton sets no deadline between generating an external party's topology and allocating
 * it (the topology is a serial-1 `Replace` transaction with no timestamp; `allocateExternalParty` checks only that
 * serial and the synchronizer's protocol version), so the bound is the app's: how long Privy's intent stays open.
 */
export const CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS = 7 * 24 * 60 * 60_000;

/** The CIP-0103 backend operations, as `resolveAccount` sees them. */
export type CantonPrivyCip103Op = keyof CantonPrivyCip103Wire;

/**
 * What `resolveAccount` returns to admit the caller: the claimed account, plus `organization: true` when it is an
 * organization's (a key-quorum wallet's) party. A personal account returns just `{ partyId, publicKeyBase64 }` (or
 * `organization: false`).
 */
export interface CantonPrivyCip103ResolvedAccount extends CantonPrivyCip103Account {
  /**
   * True for an organization's party: the backend then refuses its `prepare`, `prepareParty`, `execute` and
   * `allocateParty` unless they are an organization's (-32602, `submitted: false`), so a caller (for example one
   * reaching an organization backend over HTTP) cannot skip `organization.authorizeActor` by leaving the
   * `organization` flag out. Any value but `true`, `false` or absent refuses the call (4100).
   */
  readonly organization?: boolean;
}

/**
 * The participant's external-party onboarding, structurally (typically over `@fairmint/canton-node-sdk`'s Ledger JSON
 * API client: `generateExternalPartyTopology` and `allocateExternalParty`; see the README).
 */
export interface CantonPrivyPartyLedger {
  /**
   * This participant's unique identifier, `name::1220…` (the Ledger API's `GET /v2/parties/participant-id`, without a
   * `PAR::` prefix). The backend refuses a topology that hosts the party anywhere else.
   */
  participantId(): Promise<string>;
  /**
   * Generate the external party's topology for `publicKeyBase64` (DER) and its multi-hash. The backend never signs the
   * participant's word for either: it reads the transactions, refuses anything but this party on this participant with
   * this key alone, recomputes the multi-hash from their bytes and refuses a mismatch, all before anything is signed.
   */
  generateTopology(input: {
    readonly partyHint: string;
    readonly publicKeyBase64: string;
    readonly publicKeyFingerprint: string;
    readonly synchronizerId: string;
  }): Promise<{
    readonly partyId: string;
    readonly multiHashHex: string;
    readonly topologyTransactions: readonly string[];
  }>;
  /**
   * Allocate the party with the signed multi-hash. Report a party that already existed as `already-existed`. Must be
   * idempotent: the backend does not claim topology submissions in the replay store (except an organization's party
   * proposal, claimed once per proposal), so the same signed topology (and `submissionId`) can arrive again, after a
   * lost response or concurrently. Repeats are not deduplicated, so a caller can send them until the binding token
   * expires: rate-limit `allocateParty` per account.
   */
  allocate(input: {
    readonly partyId: string;
    readonly partyHint: string;
    readonly synchronizerId: string;
    /** The party's key, base64 DER, so an allocation pipeline can check the party against it again. */
    readonly publicKeyBase64: string;
    readonly publicKeyFingerprint: string;
    /** The topology multi-hash the signature covers: the backend's own hash of `topologyTransactions`, hex. */
    readonly multiHashHex: string;
    readonly signatureBase64: string;
    readonly topologyTransactions: readonly string[];
    readonly submissionId: string;
  }): Promise<{ readonly outcome: "created" | "already-existed" }>;
  /**
   * Exact lookup of `partyId` on this participant, for onboarding's recovery and `listParties`' exact lookups of the
   * requested hints. `exists` is whether the party exists; `hostedHere: false` says it exists but this participant does
   * not host it (the backend then refuses it). Required. `createNodeSdkPartyLedger`
   * (`@fairmint/canton-privy-sdk/node-sdk`) implements it.
   */
  findParty(input: {
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly publicKeyFingerprint: string;
  }): Promise<{ readonly exists: boolean; readonly hostedHere?: boolean }>;
  /**
   * Every party on this participant whose namespace is `publicKeyFingerprint` (the key's parties), for `listParties`.
   * Read-only and bounded: stop after a bounded number of pages or time and answer `complete: false`; each call must
   * settle within its bound even when one participant request stalls. `signal` is the caller's request: once it aborts
   * its answer is no longer read. A listing is a read any authenticated caller may make, so keep it cheap (cache the
   * participant's scan briefly). Required. `createNodeSdkPartyLedger` (`@fairmint/canton-privy-sdk/node-sdk`) implements
   * it over `GET /v2/parties`.
   */
  listParties(input: {
    readonly publicKeyBase64: string;
    readonly publicKeyFingerprint: string;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly parties: readonly {
      readonly partyId: string;
      readonly hostedHere: boolean;
    }[];
    readonly complete: boolean;
  }>;
}

/**
 * What the onboarding's `allocate` hook receives: the verified party about to be allocated for `auth`, and `allocate`,
 * the ledger allocation itself. The hook runs the app's critical section around it (lock, recheck, `await allocate()`,
 * persist) and returns once it is done.
 */
export interface CantonPrivyPartyAllocateInput<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /**
   * The caller's request, when the transport gave one (`createCantonPrivyServer` passes the HTTP request's signal). The
   * backend sets no deadline on the hook: it must settle on its own, and may use this to give up waiting on a lock.
   */
  readonly signal?: AbortSignal;
  /**
   * Hands the signed topology to the ledger. Call it at most once (a second call returns the same promise), and only
   * while the hook runs. Its result is checked before it resolves (`created` or `already-existed`; anything else
   * rejects). Once called, any failure is "outcome unknown" (-32002): the party may exist.
   */
  readonly allocate: () => Promise<{
    readonly outcome: "created" | "already-existed";
  }>;
}

/**
 * Thrown by the onboarding's `authorizeParty` hook, or by its `allocate` hook before it calls `allocate()`, to refuse
 * the party: the answer is -32000 "Party not allowed." with `submitted: false` and `data.category: "not-allowed"`.
 * Thrown after `allocate()` was called, it is "outcome unknown" like any other failure.
 *
 * `message` stays on the server (it reaches `onError` as the cause). `reason`, when given, is sent to the browser as
 * `error.data.reason`, where the client's `CantonPrivyCip103Error` surfaces it as `reason`: the app's own code or
 * sentence saying why (for example why the user's stored party cannot be replaced). It must be safe to show the
 * caller: never a secret, another user's data or an internal error. A reason that is empty, multi-line or longer than
 * `CANTON_PRIVY_CIP103_MAX_REASON_LENGTH` (300) characters is left out.
 */
export class CantonPrivyPartyRefusedError extends Error {
  readonly reason: string | undefined;

  constructor(
    message = "Party not allowed.",
    options: { readonly reason?: string } = {},
  ) {
    super(message);
    this.name = "CantonPrivyPartyRefusedError";
    this.reason = readCip103Reason(options.reason);
  }
}

/** The -32000 data of a party refusal: its category, and the app's reason when it gave a valid one. */
function partyRefusalData(
  error: CantonPrivyPartyRefusedError,
): Readonly<Record<string, unknown>> {
  return {
    category: "not-allowed",
    ...(error.reason !== undefined ? { reason: error.reason } : {}),
  };
}

/** What the onboarding's `onAllocated` hook receives: a party allocated or recovered for `auth`. */
export interface CantonPrivyPartyAllocatedEvent<TAuth> {
  readonly auth: TAuth;
  readonly account: CantonPrivyCip103Account;
  readonly partyId: string;
  readonly partyHint: string;
  /** `recovered`: `findParty` found it on the participant; nothing was allocated by this call. */
  readonly outcome: "created" | "already-existed" | "recovered";
  readonly recovered: boolean;
}

/** What the backend's `onError` hook receives for each error it answers. */
export interface CantonPrivyCip103ErrorEvent {
  /** The operation, once the request named a known one. */
  readonly op?: CantonPrivyCip103Op;
  /** The claimed account's party, once the request named one. */
  readonly partyId?: string;
  /** The CIP-0103 code and message the response carries. */
  readonly code: number;
  readonly message: string;
  readonly category?: CantonPrivyCip103ErrorCategory;
  readonly cantonErrorId?: string;
  /** The caller, as the backend's `subjectOf(auth)` names it, when that option is given. */
  readonly subject?: string;
  /** What threw, when something did (the ledger port, a policy, `resolveAccount`). Server logs only. */
  readonly cause?: unknown;
}

/**
 * Added to the backend's `ttlMs` for the ledger's command deduplication period: allowance for clock skew between the
 * instances that issue and verify a binding token and the participant. The participant's maximum deduplication
 * duration (Canton's default is 7 days) must stay above `ttlMs` plus this.
 */
export const CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS = 5 * 60_000;
/**
 * How far a prepared transaction's `preparationTime` may lie outside the backend's prepare call (before the request,
 * after the answer): the allowance for clock skew between the backend and the participant.
 */
export const CANTON_PRIVY_CIP103_CLOCK_SKEW_MS = 5 * 60_000;
/** How long a backend keeps the ledger's connected synchronizer. */
const SYNCHRONIZER_CACHE_MS = 60_000;

/**
 * The server half of every provider, for both wallet kinds: mount `handle` on one POST route, after authenticating
 * the caller (a `user-signed` provider reaches it over HTTP); a `privy-managed` provider calls it in-process with its
 * own `auth`, so both kinds pass the same checks.
 *
 * Every call is pinned to the account the caller claimed and `resolveAccount` confirmed: `prepare` acts as that party
 * only, `execute` accepts only that party's own prepared operations (once, through the replay store), `ledgerApi`
 * forwards only ledger-end and active-contract reads filtered to that party, and `prepareParty` / `allocateParty`
 * (with `onboarding`) create only that party. `allocateParty` is not claimed in the replay store: a repeat of the same
 * signed topology reaches `allocate` again, which must report the existing party as `already-existed`. The exception
 * is an organization's party proposal (`organization: true`), claimed once per proposal, so a rejected or expired
 * proposal is never allocated and an approved one is allocated at most once.
 *
 * Prepared operations are bound with an HMAC-SHA256 token over `secret`, so any instance holding it can verify a
 * submission.
 */
export async function createCantonPrivyCip103Backend<TAuth>(options: {
  /** The binding audience; providers pass the same value. */
  readonly audience: string;
  /** At least 32 bytes of secret key material, shared by every instance that verifies submissions. */
  readonly secret: string | Uint8Array;
  /**
   * Defaults to {@link createInMemoryCantonPrivyReplayStore}, which covers this process only. Across instances the
   * replay guard is the ledger's command deduplication (`deduplicationPeriodMs`), which `createNodeSdkCip103Ledger` (`@fairmint/canton-privy-sdk/node-sdk`)
   * forwards; a custom ledger port that cannot forward it needs a shared store here. Required with `organization`: one
   * durable store shared by every instance, since an organization operation whose Privy intent ended unsigned is
   * reported as not submitted only when its claim here is the first. An organization's party proposal is claimed under
   * a key derived from its operation ID, request ID and issue time (every proposal of one party has the same operation
   * ID), passed to the store as `operationId`.
   */
  readonly replayStore?: CantonPrivyReplayStore;
  /**
   * How long a prepared operation stays signable (approval included). Defaults to 5 minutes
   * (`CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS`); at least 1 second and at most 24 hours (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`,
   * CIP-0107's window for end-user CC transactions), else construction throws `INVALID_SIGNING_REQUEST`. A transaction's
   * expiry is clamped to a transfer's or burn request's `executeBefore` and to the `maxRecordTime` the prepared
   * transaction carries (hashing scheme V3; a later one than requested is refused). Raise the
   * providers' `maxPreparedTtlMs` with it. An organization operation may ask for its own lifetime, up to
   * `organization.maxTtlMs`. Every execute asks the ledger to deduplicate the command for the longer of
   * `ttlMs` and the operation's own lifetime (another instance may have prepared it, up to 24 hours), plus
   * {@link CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS}.
   */
  readonly ttlMs?: number;
  /**
   * The hashing scheme every transaction is prepared and signed under; the backend asks the ledger for it and refuses
   * an answer under another. Defaults to `HASHING_SCHEME_VERSION_V2`. Under `HASHING_SCHEME_VERSION_V3` the backend
   * also sends the operation's expiry as `maxRecordTime` and requires the transaction to carry it, so the signed bytes
   * themselves expire with the operation; V2's hash does not cover `maxRecordTime`. Anything else throws
   * `INVALID_SIGNING_REQUEST` at construction.
   */
  readonly hashingSchemeVersion?: CantonPrivyCip103HashingScheme;
  readonly now?: () => number;
  readonly ledger: CantonPrivyCip103Ledger;
  /**
   * Authenticate the caller and confirm it owns the claimed account. For a user-signed caller, typically
   * `assertPrivyIdentityLinkedCantonKey({ verifiedIdentity, publicKeyBase64: claimed.publicKeyBase64 })` plus, except
   * for `listParties`, `findParty`, `prepareParty` and `allocateParty` (the party may not exist or be recorded yet), the
   * app's own record mapping that key to `claimed.partyId`. For a managed caller, the key the SDK resolved (also for
   * `organizationAction`, which only the organization functions call). Return the account, or null (or throw) to
   * refuse with 4100.
   *
   * For an organization's party (with `organization`), return it with `organization: true`: its writes are then
   * refused unless marked an organization's, so `organization.authorizeActor` is always asked, even when this backend
   * is served over HTTP and the client leaves the flag out. It is the only gate of `findParty` and `listParties`,
   * which no actor hook is asked for. Without the marker, the hook is asked only for calls that carry the flag (the
   * SDK's own in-process calls for a `keyQuorum` wallet always do), for whichever account they name: deny accounts that
   * are not an organization's there.
   */
  readonly resolveAccount: (
    auth: TAuth,
    claimed: CantonPrivyCip103Account,
    context: { readonly op: CantonPrivyCip103Op },
  ) => Promise<CantonPrivyCip103ResolvedAccount | null>;
  /**
   * Deny-by-default write policy. Defaults to {@link cantonPrivyTokenWalletPolicy} with this backend's ledger: exactly
   * `@fairmint/canton-node-sdk`'s token-wallet actions, with their argument checks and the preapproval coverage read.
   * It receives `auth`, so managed parties can get a narrower allowlist; keep managed rules at least as narrow as
   * user-signed ones. For an organization operation it is asked again at `execute` (with the executing caller's
   * `auth`, before the replay claim), so the policy in force then decides: `cantonPrivyOrganizationTokenActions(...)
   * .commandPolicy` is built for this. `organization` tells an organization operation from any other account's
   * command (that policy takes `personal` for the others, and denies them without it).
   */
  readonly authorizeCommand?: (input: {
    readonly auth: TAuth;
    readonly account: CantonPrivyCip103Account;
    readonly command: CantonPrivyCip103Command;
    readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
    /** The synchronizer the caller asked for, when it named one. */
    readonly synchronizerId?: string;
    /**
     * The vetted package IDs the caller asked the ledger to prefer, when it named any. It can pin which vetted version
     * a `#pkg:Module:Entity` reference resolves to; {@link allowCantonPrivyCip103Choices} refuses any.
     */
    readonly packageIdSelectionPreference?: readonly string[];
    /** True for an organization operation, false otherwise (see {@link CantonPrivyCip103AuthorizeInput}). */
    readonly organization: boolean;
  }) => Promise<boolean> | boolean;
  /**
   * Options of the default token-wallet policy: `burn` narrows burn requests, for example
   * `{ maxExecuteBeforeMs: 8 * 24 * 60 * 60_000, requireUtcInstant: true }`. Construction throws
   * `INVALID_SIGNING_REQUEST` when it is combined with `authorizeCommand` (whose own policy would leave it unused), when
   * it is not an object, or when it has a key other than `burn`.
   */
  readonly tokenWallet?: { readonly burn?: CantonPrivyBurnPolicy };
  /**
   * The app's own check, run before the command policy (`authorizeCommand`, or the default token-wallet policy). It can
   * only narrow: both must return exactly true, and a false from either (deny wins) or a throw refuses. A denial here
   * skips the policy and its coverage read. Like `authorizeCommand`, it is asked again at an organization operation's
   * `execute`.
   */
  readonly authorize?: (
    input: CantonPrivyCip103AuthorizeInput<TAuth>,
  ) => boolean | Promise<boolean>;
  /**
   * Used when neither the request nor its disclosed contracts name a synchronizer, and for onboarding. Defaults to the
   * ledger's one connected synchronizer (`ledger.connectedSynchronizers()`), cached for 60 seconds.
   */
  readonly synchronizerId?: string | (() => Promise<string>);
  /** The largest `maxPageSize` of a paged read. Defaults to 1000; at least 200. */
  readonly maxPageSize?: number;
  /**
   * Called for every error the backend answers, with the real cause (`cause`: what the ledger port, a policy or
   * `resolveAccount` threw, when something threw). For the app's server logs only: the cause may name contracts,
   * parties or URLs, so never send it to the browser. The response carries only `code`, `message` and the bounded
   * `data` (`category`, `cantonErrorId`, `status`). A throwing hook is ignored. The hook never receives `auth` (which
   * often holds an access token or a session); give `subjectOf` to name the caller in `event.subject`.
   */
  readonly onError?: (event: CantonPrivyCip103ErrorEvent) => void;
  /**
   * Names the caller for `onError` (`event.subject`), for example `(auth) => auth.userId`. Return a stable ID, never a
   * token. A throw or a non-string leaves `subject` out.
   */
  readonly subjectOf?: (auth: TAuth) => string;
  /**
   * Organization (key-quorum) wallets. Without it, a `prepare` that names `organization` is refused (-32602) and
   * `organizationAction` is -32601.
   */
  readonly organization?: {
    /**
     * Deny by default: may `auth` take `action` for this organization party? Asked at `prepare` and `prepareParty`
     * (`propose`), at `organizationAction` (`approve`, `reject`, `close`) and at `execute` and `allocateParty`
     * (`execute`, before the replay claim), for every call marked an organization's: the organization functions and a
     * key-quorum wallet's synchronous provider and onboarding mark theirs. Only exactly true allows; false or a throw
     * is 4100 (`data.submitted: false`). Check the app's own record of the organization's members and delegates: Privy
     * checks only that each approval is a quorum member's, not who in the app may act.
     *
     * Never asked for `findParty` or `listParties`, including the lookup a party proposal or onboarding runs first and
     * the recovery after -32002: `resolveAccount` gates them. A lookup decides nothing: a party it finds already has the
     * wallet key's namespace and is hosted here, so the quorum signed its topology.
     *
     * At a transaction's `execute`, once this allowed it, `authorize` and `authorizeCommand` are asked again with the
     * command, the disclosed contracts and the caller's synchronizer and package preference the binding token kept from
     * `prepare`. A denial there is 4100 (`category: "not-allowed"`, `submitted: false`), a throw -32603 (`submitted:
     * false`), and the operation stays unclaimed: removing an action from the policy fails proposals still pending, and
     * allowing it again lets them execute.
     */
    readonly authorizeActor: (
      input: CantonPrivyOrganizationActorInput<TAuth>,
    ) => boolean | Promise<boolean>;
    /**
     * The organization's signers as the app declares them now: the same key quorum the SDK's `wallet.keyQuorum`
     * carries for `account` (the organization's party; for a party proposal, the party to create). Required, and
     * the backend's own record of whose approval an operation needs: an organization `prepare` or `prepareParty`
     * keeps a digest of it in the binding token, and `execute` and `allocateParty` ask again before the replay claim.
     * An operation prepared under other signers is then closed (claimed, so it can never execute) and refused with
     * `submitted: false` (-32000, `data.superseded: true`); one already claimed is -32002. So a signers change fails
     * every operation prepared under the old ones, whoever submits a signature and however, an organization backend
     * served over HTTP included (the SDK's own check of whose approvals produced a signature runs only in its resume
     * and approve calls). A throw or an answer that is not a valid key quorum refuses the call (-32603,
     * `submitted: false`) and leaves the operation unclaimed. `organizationAction` `close` of an executed intent
     * (the SDK's, after the current signers did not approve it) asks it too.
     */
    readonly keyQuorum: (input: {
      readonly auth: TAuth;
      readonly account: CantonPrivyCip103Account;
      readonly kind: CantonPrivyOrganizationOperationKind;
    }) => PrivyKeyQuorumOwner | Promise<PrivyKeyQuorumOwner>;
    /**
     * The longest lifetime an organization `prepare` may ask for (`organization.ttlMs`), so that several people can
     * approve one prepared operation. Defaults to and at most {@link CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS} (24 hours);
     * lower it when your synchronizer's `preparationTimeRecordTimeTolerance` is lower. As for every transaction, a
     * token-wallet command's own `executeBefore` and (under hashing scheme V3) the prepared transaction's `maxRecordTime`
     * shorten the lifetime further (the requested `ttlMs` or, without one, the backend's `ttlMs`), measured at
     * issuance. Every execute deduplicates for
     * the operation's whole lifetime, so the participant's maximum deduplication duration (7 days by default) must stay
     * above it plus 5 minutes.
     */
    readonly maxTtlMs?: number;
    /**
     * The longest lifetime an organization's party proposal may ask for (`prepareParty`'s `organization.ttlMs`).
     * Defaults to and at most {@link CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS} (7 days); at least 15 minutes. Canton
     * sets no deadline on a party topology, so this bounds only how long the members have to approve (Privy's intent
     * expires with it). A party proposal needs `onboarding` too.
     */
    readonly maxPartyTtlMs?: number;
  };
  /**
   * Party onboarding. Without it, `listParties`, `findParty`, `prepareParty` and `allocateParty` are -32601. With it,
   * `ledger` must implement `findParty` and `listParties` (construction refuses a port without either).
   */
  readonly onboarding?: {
    readonly ledger: CantonPrivyPartyLedger;
    /**
     * Deny-by-default: may this caller create this party? Asked for `prepareParty` only (a lookup creates nothing).
     * False refuses it (-32000 "Party not allowed."); throw {@link CantonPrivyPartyRefusedError} with a `reason` to tell
     * the browser why. Any other throw is -32603.
     */
    readonly authorizeParty: (input: {
      readonly auth: TAuth;
      readonly account: CantonPrivyCip103Account;
      readonly partyHint: string;
    }) => Promise<boolean> | boolean;
    /**
     * Wraps the ledger allocation of `allocateParty`, once the signed topology is verified: the app's critical section
     * (lock, recheck its own rules, `await input.allocate()`, persist). Throw {@link CantonPrivyPartyRefusedError}
     * before calling `allocate()` to refuse the party (-32000, `submitted: false`); any other throw before it is
     * -32603, `submitted: false`. Once `allocate()` was called, a failure is -32002 (outcome unknown). Returning without
     * calling `allocate()` is -32603, `submitted: false`. `onAllocated` still runs after it. An organization's party
     * proposal is claimed in the replay store inside `allocate()`, just before the ledger is asked, so a refusal before
     * it leaves the proposal allocatable; a proposal already allocated or closed makes `allocate()` reject (-32002).
     */
    readonly allocate?: (
      input: CantonPrivyPartyAllocateInput<TAuth>,
    ) => Promise<void> | void;
    /**
     * Stores the app's own record of the party; awaited. Called for every allocated party (`created` or
     * `already-existed`) and every party `findParty` finds (`recovered`). It may run more than once for the same party,
     * so make it an upsert. If it throws after an allocation, the answer is -32603 with the `partyId`; onboarding
     * again recovers the party and calls it again. For an organization's party it may run for any caller
     * `resolveAccount` admits (a `findParty` asks no actor hook); it is not the organization's approval.
     */
    readonly onAllocated?: (
      event: CantonPrivyPartyAllocatedEvent<TAuth>,
    ) => void | Promise<void>;
  };
}): Promise<CantonPrivyCip103Backend<TAuth>> {
  const invalidOption = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const replayStore =
    options.replayStore ?? createInMemoryCantonPrivyReplayStore();
  if (
    !isRecord(replayStore) ||
    typeof replayStore.claim !== "function" ||
    (replayStore.isClaimed !== undefined &&
      typeof replayStore.isClaimed !== "function")
  ) {
    throw invalidOption("replayStore must be a CantonPrivyReplayStore.");
  }
  if (
    !isRecord(options.ledger) ||
    typeof options.ledger.prepareSubmission !== "function" ||
    typeof options.ledger.executeSubmissionAndWait !== "function" ||
    typeof options.ledger.read !== "function"
  ) {
    throw invalidOption("ledger must implement CantonPrivyCip103Ledger.");
  }
  if (typeof options.resolveAccount !== "function") {
    throw invalidOption("resolveAccount is required.");
  }
  // Only an absent option takes the default: null (or any other non-scheme) is refused, never read as V2.
  const hashingSchemeVersion: CantonPrivyCip103HashingScheme =
    options.hashingSchemeVersion === undefined
      ? "HASHING_SCHEME_VERSION_V2"
      : options.hashingSchemeVersion;
  if (!HASHING_SCHEMES.includes(hashingSchemeVersion)) {
    throw invalidOption(
      "hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2 or HASHING_SCHEME_VERSION_V3.",
    );
  }
  if (
    options.authorizeCommand !== undefined &&
    typeof options.authorizeCommand !== "function"
  ) {
    throw invalidOption("authorizeCommand must be a function.");
  }
  if (options.tokenWallet !== undefined) {
    // `tokenWallet` configures the default policy only: with `authorizeCommand` it would be silently unused, so an
    // app that set both to narrow burns would get the wider rule without knowing.
    if (options.authorizeCommand !== undefined) {
      throw invalidOption(
        "tokenWallet configures the default token-wallet policy and cannot be combined with authorizeCommand.",
      );
    }
    if (
      !isRecord(options.tokenWallet) ||
      !hasOnlyKeys(options.tokenWallet, ["burn"])
    ) {
      throw invalidOption("tokenWallet must be an object with only burn.");
    }
  }
  if (
    options.authorize !== undefined &&
    typeof options.authorize !== "function"
  ) {
    throw invalidOption("authorize must be a function.");
  }
  if (options.onError !== undefined && typeof options.onError !== "function") {
    throw invalidOption("onError must be a function.");
  }
  if (
    options.subjectOf !== undefined &&
    typeof options.subjectOf !== "function"
  ) {
    throw invalidOption("subjectOf must be a function.");
  }
  if (options.synchronizerId === undefined) {
    if (typeof options.ledger.connectedSynchronizers !== "function") {
      throw invalidOption(
        "synchronizerId is required unless the ledger implements connectedSynchronizers.",
      );
    }
  } else if (
    typeof options.synchronizerId !== "function" &&
    !isBoundedIdentifier(options.synchronizerId)
  ) {
    throw invalidOption("synchronizerId is invalid.");
  }
  const onboarding = options.onboarding;
  if (
    onboarding !== undefined &&
    (!isRecord(onboarding) ||
      !isRecord(onboarding.ledger) ||
      typeof onboarding.ledger.participantId !== "function" ||
      typeof onboarding.ledger.generateTopology !== "function" ||
      typeof onboarding.ledger.allocate !== "function" ||
      typeof onboarding.ledger.findParty !== "function" ||
      typeof onboarding.ledger.listParties !== "function" ||
      typeof onboarding.authorizeParty !== "function" ||
      (onboarding.allocate !== undefined &&
        typeof onboarding.allocate !== "function") ||
      (onboarding.onAllocated !== undefined &&
        typeof onboarding.onAllocated !== "function"))
  ) {
    throw invalidOption(
      "onboarding must be { ledger: CantonPrivyPartyLedger, authorizeParty, allocate?, onAllocated? }.",
    );
  }
  const organization = options.organization;
  if (
    organization !== undefined &&
    (!isRecord(organization) ||
      !hasOnlyKeys(organization, [
        "authorizeActor",
        "keyQuorum",
        "maxTtlMs",
        "maxPartyTtlMs",
      ]) ||
      typeof organization.authorizeActor !== "function" ||
      typeof organization.keyQuorum !== "function")
  ) {
    throw invalidOption(
      "organization must be { authorizeActor, keyQuorum, maxTtlMs?, maxPartyTtlMs? }.",
    );
  }
  if (organization !== undefined && options.replayStore === undefined) {
    // An organization's unsigned outcomes rest on the replay claim, so the store must be the one every instance uses.
    throw invalidOption(
      "organization needs replayStore: one durable store shared by every instance (createInMemoryCantonPrivyReplayStore() for a single long-lived instance only).",
    );
  }
  const organizationMaxTtlMs =
    organization?.maxTtlMs ?? CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS;
  if (
    !Number.isSafeInteger(organizationMaxTtlMs) ||
    organizationMaxTtlMs < 15 * 60_000 ||
    organizationMaxTtlMs > CANTON_PRIVY_ORGANIZATION_MAX_TTL_MS
  ) {
    throw invalidOption(
      "organization.maxTtlMs must be between 15 minutes and 24 hours.",
    );
  }
  const organizationPartyMaxTtlMs =
    organization?.maxPartyTtlMs ?? CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS;
  if (
    !Number.isSafeInteger(organizationPartyMaxTtlMs) ||
    organizationPartyMaxTtlMs < 15 * 60_000 ||
    organizationPartyMaxTtlMs > CANTON_PRIVY_ORGANIZATION_PARTY_MAX_TTL_MS
  ) {
    throw invalidOption(
      "organization.maxPartyTtlMs must be between 15 minutes and 7 days.",
    );
  }
  const maxPageSize = options.maxPageSize ?? DEFAULT_MAX_PAGE_SIZE;
  if (
    !Number.isSafeInteger(maxPageSize) ||
    maxPageSize < MIN_MAX_PAGE_SIZE ||
    maxPageSize > 100_000
  ) {
    throw invalidOption("maxPageSize must be an integer from 200 to 100000.");
  }
  const issuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore,
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      // An organization operation may ask for up to organization.maxTtlMs; any other lives exactly `ttlMs`.
      ...(organization !== undefined
        ? {
            maxTtlMs: Math.max(
              options.ttlMs ?? CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
              organizationMaxTtlMs,
            ),
          }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  // Verifies `allocateParty` submissions with every check but the permanent replay claim. A repeated party topology is
  // harmless: the ledger's allocation of the same party is idempotent (`allocate` reports `already-existed`), and the
  // same topology may well get the same multi-hash, so the same operation ID. A claim would refuse that retry
  // (-32002 again) before it reached the ledger, so a client could never learn its lost allocation's outcome.
  // Transactions keep their claim: `execute` verifies with `issuer`.
  const topologyIssuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore: { claim: async () => true },
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  // An organization's party proposal: verified with every check and claimed in the replay store, like a transaction,
  // so a closed (rejected or expired) proposal can never be allocated and a proposal is allocated at most once. Its claim
  // key is the proposal's own (operation, request and issuance), because every proposal of the same party has the same
  // topology, so the same operation ID: closing one proposal must not stop the organization from proposing again.
  const organizationPartyIssuer: CantonPrivyOperationIssuer =
    await createCantonPrivyOperationIssuer({
      audience: options.audience,
      secret: options.secret,
      replayStore,
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
      // A party proposal may ask for up to organization.maxPartyTtlMs (and never less than the backend's `ttlMs`).
      maxTtlMs: Math.max(
        options.ttlMs ?? CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
        organizationPartyMaxTtlMs,
      ),
      claimKey: (operation) =>
        deriveCantonPrivyStableId("organization_party_proposal", [
          operation.operationId,
          operation.requestId,
          operation.issuedAt,
        ]),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  const { ledger } = options;
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS;
  /**
   * The deduplication period of one execute: the longer of this instance's `ttlMs` and the verified operation's own
   * lifetime (`expiresAt - issuedAt`, at most 24 hours: another instance with a longer TTL may have prepared it, and
   * an organization operation may ask for up to `organization.maxTtlMs`), plus the skew margin. A replay anywhere
   * inside the operation's life is therefore always inside the window.
   */
  const deduplicationPeriodFor = (operation: {
    readonly issuedAt: string;
    readonly expiresAt: string;
  }): number => {
    const lifetime =
      Date.parse(operation.expiresAt) - Date.parse(operation.issuedAt);
    return (
      Math.max(ttlMs, Number.isFinite(lifetime) ? lifetime : 0) +
      CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS
    );
  };
  const authorizeCommand =
    options.authorizeCommand ??
    cantonPrivyTokenWalletPolicy({
      ledger,
      ...(options.tokenWallet?.burn !== undefined
        ? { burn: options.tokenWallet.burn }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
  /** What threw behind an error the backend answers, for `onError`. */
  const causes = new WeakMap<CantonPrivyCip103Error, unknown>();
  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ) => {
    const error = new CantonPrivyCip103Error(code, message, data);
    if (cause !== undefined) causes.set(error, cause);
    return error;
  };
  const badParams = (message: string) => fail(CODES.invalidParams, message);
  const unauthorized = (
    message = "The caller does not own this account.",
    cause?: unknown,
  ) => fail(CODES.unauthorized, message, undefined, cause);

  interface Trace {
    op?: CantonPrivyCip103Op;
    partyId?: string;
  }

  async function handle(
    body: unknown,
    auth: TAuth,
    handleOptions?: { readonly signal?: AbortSignal },
  ): Promise<CantonPrivyCip103Response> {
    const trace: Trace = {};
    const signal = handleOptions?.signal;
    try {
      return {
        status: 200,
        body: { result: await dispatch(body, auth, trace, signal) },
      };
    } catch (error) {
      const failure =
        error instanceof CantonPrivyCip103Error
          ? error
          : fail(CODES.internalError, "Internal error.", undefined, error);
      report(failure, trace, auth);
      return {
        status: cantonPrivyCip103HttpStatus(failure.code),
        body: {
          error: {
            code: failure.code,
            message: failure.message,
            ...(failure.data !== undefined ? { data: failure.data } : {}),
          },
        },
      };
    }
  }

  function report(
    failure: CantonPrivyCip103Error,
    trace: Trace,
    auth: TAuth,
  ): void {
    const { onError } = options;
    if (!onError) return;
    const category = failure.data?.["category"];
    const cantonErrorId = failure.data?.["cantonErrorId"];
    const cause = causes.get(failure);
    let subject: unknown;
    try {
      subject = options.subjectOf?.(auth);
    } catch {
      subject = undefined;
    }
    try {
      const returned: unknown = onError(
        Object.freeze({
          ...(trace.op !== undefined ? { op: trace.op } : {}),
          ...(trace.partyId !== undefined ? { partyId: trace.partyId } : {}),
          code: failure.code,
          message: failure.message,
          ...(typeof category === "string"
            ? { category: category as CantonPrivyCip103ErrorCategory }
            : {}),
          ...(typeof cantonErrorId === "string" ? { cantonErrorId } : {}),
          ...(typeof subject === "string" ? { subject } : {}),
          ...(cause !== undefined ? { cause } : {}),
        }),
      );
      // An async hook's rejection must not become an unhandled rejection, and the answer does not wait for it.
      if (isRecord(returned) || typeof returned === "function") {
        const then = (returned as { then?: unknown }).then;
        if (typeof then === "function") {
          try {
            (
              then as (a: unknown, b: (reason: unknown) => void) => unknown
            ).call(returned, undefined, () => undefined);
          } catch {
            // A thenable that throws is the app's problem, not the answer's.
          }
        }
      }
    } catch {
      // The app's logging must not change the answer.
    }
  }

  async function dispatch(
    body: unknown,
    auth: TAuth,
    trace: Trace,
    signal: AbortSignal | undefined,
  ): Promise<unknown> {
    if (
      !isRecord(body) ||
      !hasOnlyKeys(body, ["protocol", "version", "op", "account", "params"]) ||
      body["protocol"] !== CANTON_PRIVY_CIP103_PROTOCOL ||
      body["version"] !== CANTON_PRIVY_CIP103_PROTOCOL_VERSION ||
      typeof body["op"] !== "string"
    ) {
      throw fail(CODES.invalidRequest, "Invalid request.");
    }
    const op = body["op"];
    if (
      op !== "prepare" &&
      op !== "execute" &&
      op !== "ledgerApi" &&
      op !== "prepareParty" &&
      op !== "allocateParty" &&
      op !== "findParty" &&
      op !== "listParties" &&
      op !== "organizationAction"
    ) {
      throw fail(CODES.methodNotFound, "Unknown operation.");
    }
    trace.op = op;
    const claimedAccount = body["account"];
    if (
      isRecord(claimedAccount) &&
      isBoundedIdentifier(claimedAccount["partyId"])
    ) {
      trace.partyId = claimedAccount["partyId"];
    }
    const params = body["params"];
    if (op === "organizationAction") {
      if (!organization) {
        throw fail(
          CODES.methodNotFound,
          "Organization approval is not offered.",
        );
      }
      try {
        return await organizationAction(
          organization,
          await authenticate(body["account"], auth, op),
          params,
          auth,
        );
      } catch (error) {
        // A decision submits nothing (an expired token stays -32002: the operation may have executed earlier).
        throw notSubmitted(error);
      }
    }
    if (op === "listParties") {
      if (!onboarding) {
        throw fail(CODES.methodNotFound, "Party listing is not offered.");
      }
      try {
        return await listParties(
          onboarding,
          await authenticate(body["account"], auth, op),
          params,
          signal,
        );
      } catch (error) {
        // A listing submits nothing.
        throw notSubmitted(error);
      }
    }
    if (op === "findParty") {
      if (!onboarding) {
        throw fail(CODES.methodNotFound, "Party lookup is not offered.");
      }
      try {
        return await findParty(
          onboarding,
          await authenticate(body["account"], auth, op),
          params,
          auth,
        );
      } catch (error) {
        // A lookup submits nothing.
        throw notSubmitted(error);
      }
    }
    if (op === "prepareParty" || op === "allocateParty") {
      if (!onboarding) {
        throw fail(CODES.methodNotFound, "Party onboarding is not offered.");
      }
      if (op === "prepareParty") {
        try {
          const { account, organizationAccount } = await authenticateAccount(
            body["account"],
            auth,
            op,
          );
          requireOrganizationMark(organizationAccount, op, params);
          return await prepareParty(onboarding, account, params, auth);
        } catch (error) {
          // Preparing a party submits nothing.
          throw notSubmitted(error);
        }
      }
      const progress = { handedToLedger: false };
      try {
        const { account, organizationAccount } = await authenticateAccount(
          body["account"],
          auth,
          op,
        );
        requireOrganizationMark(organizationAccount, op, params);
        return await allocateParty(
          onboarding,
          account,
          params,
          progress,
          auth,
          signal,
        );
      } catch (error) {
        throw progress.handedToLedger ? error : notSubmitted(error);
      }
    }
    if (op === "execute") {
      const progress = { handedToLedger: false };
      try {
        const { account, organizationAccount } = await authenticateAccount(
          body["account"],
          auth,
          op,
        );
        return await execute(
          account,
          params,
          progress,
          auth,
          organizationAccount,
        );
      } catch (error) {
        throw progress.handedToLedger ? error : notSubmitted(error);
      }
    }
    if (op === "prepare") {
      try {
        const { account, organizationAccount } = await authenticateAccount(
          body["account"],
          auth,
          op,
        );
        requireOrganizationMark(organizationAccount, op, params);
        return await prepare(account, params, auth);
      } catch (error) {
        // Preparing submits nothing.
        throw notSubmitted(error);
      }
    }
    return ledgerApi(await authenticate(body["account"], auth, op), params);
  }

  /**
   * A failure that submitted nothing: any failure of `prepare`, `prepareParty` or `findParty`, and an `execute` or
   * `allocateParty` failure found before the ledger was handed the operation. Marked `submitted: false`, so every client,
   * not only this SDK's provider, reads it as not submitted. -32002 stays as it is: it means an earlier request may
   * have submitted the operation (a replayed operation, or one whose token expired).
   */
  function notSubmitted(error: unknown): CantonPrivyCip103Error {
    const failure =
      error instanceof CantonPrivyCip103Error
        ? error
        : fail(CODES.internalError, "Internal error.", undefined, error);
    if (failure.code === CODES.resourceUnavailable) return failure;
    return fail(
      failure.code,
      failure.message,
      { ...failure.data, submitted: false },
      causes.get(failure),
    );
  }

  async function authenticate(
    value: unknown,
    auth: TAuth,
    op: CantonPrivyCip103Op,
  ): Promise<CantonPrivyCip103Account> {
    return (await authenticateAccount(value, auth, op)).account;
  }

  /**
   * The account `resolveAccount` admitted, and whether it said the account is an organization's: such an account's
   * writes must be marked an organization's (see {@link requireOrganizationMark}).
   */
  async function authenticateAccount(
    value: unknown,
    auth: TAuth,
    op: CantonPrivyCip103Op,
  ): Promise<{
    readonly account: CantonPrivyCip103Account;
    readonly organizationAccount: boolean;
  }> {
    if (
      !isRecord(value) ||
      !hasOnlyKeys(value, ["partyId", "publicKeyBase64"]) ||
      !isBoundedIdentifier(value["partyId"]) ||
      !isBoundedIdentifier(value["publicKeyBase64"])
    ) {
      throw unauthorized("The account is invalid.");
    }
    const partyId = value["partyId"];
    let publicKeyBase64: string;
    try {
      publicKeyBase64 = canonicalCantonPublicKey(value["publicKeyBase64"]);
    } catch {
      throw unauthorized("The account key is invalid.");
    }
    if (
      readPartyNamespace(partyId) !==
      cantonPublicKeyFingerprint(publicKeyBase64)
    ) {
      throw unauthorized(
        "The account's party namespace is not its key's fingerprint.",
      );
    }
    const claimed = Object.freeze({ partyId, publicKeyBase64 });
    let resolved: CantonPrivyCip103Account | null;
    try {
      resolved = await options.resolveAccount(auth, claimed, { op });
    } catch (error) {
      throw unauthorized(undefined, error);
    }
    if (
      !isRecord(resolved) ||
      resolved.partyId !== partyId ||
      !sameKey(resolved.publicKeyBase64, publicKeyBase64) ||
      (resolved.organization !== undefined &&
        typeof resolved.organization !== "boolean")
    ) {
      throw unauthorized();
    }
    return {
      account: claimed,
      organizationAccount: resolved.organization === true,
    };
  }

  /**
   * An organization's account (`resolveAccount` said so) writes only as an organization: `op` must carry its
   * `organization` flag, so the actor hook is asked. Refused before any hook, ledger call or claim (-32602).
   */
  function requireOrganizationMark(
    organizationAccount: boolean,
    op: "prepare" | "prepareParty" | "allocateParty",
    params: unknown,
  ): void {
    if (!organizationAccount) return;
    if (isRecord(params) && params["organization"] !== undefined) return;
    throw fail(
      CODES.invalidParams,
      `This account is an organization's: ${op} must be marked organization.`,
      { submitted: false },
    );
  }

  async function prepare(
    account: CantonPrivyCip103Account,
    params: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Wire["prepare"]["result"]> {
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, [
        "commandId",
        "command",
        "disclosedContracts",
        "synchronizerId",
        "packageIdSelectionPreference",
        "organization",
      ])
    ) {
      throw badParams(
        "prepare takes { commandId, command, disclosedContracts?, synchronizerId?, packageIdSelectionPreference?, organization? }.",
      );
    }
    const commandId = params["commandId"];
    if (!isCip103CommandId(commandId)) {
      throw badParams("commandId is invalid.");
    }
    const command = parseCip103Command(params["command"]);
    if (!command) {
      throw badParams("command must be exactly one Ledger API command.");
    }
    const disclosedContracts =
      params["disclosedContracts"] === undefined
        ? []
        : parseCip103DisclosedContracts(params["disclosedContracts"]);
    if (!disclosedContracts) throw badParams("disclosedContracts is invalid.");
    const requested = params["synchronizerId"];
    if (requested !== undefined && !isBoundedIdentifier(requested)) {
      throw badParams("synchronizerId is invalid.");
    }
    const preference = params["packageIdSelectionPreference"];
    if (
      preference !== undefined &&
      (!Array.isArray(preference) ||
        preference.length > 100 ||
        !preference.every(isBoundedIdentifier))
    ) {
      throw badParams("packageIdSelectionPreference is invalid.");
    }
    const organizationParam = params["organization"];
    let requestedTtlMs: number | undefined;
    let signers: string | undefined;
    if (organizationParam !== undefined) {
      if (!organization) {
        throw fail(
          CODES.invalidParams,
          "Organization approval is not offered.",
          { submitted: false },
        );
      }
      if (
        !isRecord(organizationParam) ||
        !hasOnlyKeys(organizationParam, ["ttlMs"]) ||
        (organizationParam["ttlMs"] !== undefined &&
          (typeof organizationParam["ttlMs"] !== "number" ||
            !Number.isSafeInteger(organizationParam["ttlMs"]) ||
            organizationParam["ttlMs"] < 1_000 ||
            organizationParam["ttlMs"] > organizationMaxTtlMs))
      ) {
        throw badParams(
          `organization takes { ttlMs? }, from 1 second to ${String(organizationMaxTtlMs)} ms.`,
        );
      }
      requestedTtlMs = organizationParam["ttlMs"] as number | undefined;
      // Deny by default, before the command policy and its reads.
      await assertActor(organization, {
        auth,
        account,
        action: "propose",
        kind: "transaction",
      });
      // The signers it is prepared under: its execute is refused once they change.
      signers = await currentSignersDigest(
        organization,
        auth,
        account,
        "transaction",
      );
    }

    const synchronizerAndPreference = {
      ...(requested !== undefined
        ? { synchronizerId: requested as string }
        : {}),
      ...(preference !== undefined
        ? {
            packageIdSelectionPreference: Object.freeze([
              ...(preference as string[]),
            ]),
          }
        : {}),
    };
    // Read once: the app's `authorize` sees it, and a transfer's or burn request's `executeBefore` bounds the lifetime.
    let action: CantonPrivyTokenWalletCommand | null;
    try {
      action = parseCantonPrivyTokenWalletCommand(command);
    } catch {
      action = null;
    }
    await assertCommandAllowed({
      auth,
      account,
      command,
      disclosedContracts,
      ...synchronizerAndPreference,
      action,
      organization: organizationParam !== undefined,
    });

    const synchronizerId = await resolveSynchronizer(
      requested,
      disclosedContracts,
    );
    // Lifetime: min(ttlMs (or an organization operation's own `ttlMs`), the command's executeBefore, the maxRecordTime
    // the prepared transaction carries), never more than CANTON_PRIVY_MAX_PREPARED_TTL_MS. Under hashing scheme V3 the
    // expiry goes to the participant as maxRecordTime and the transaction must carry it, so the synchronizer refuses the
    // transaction after it too. The issuer cuts it again at issuance, from the `issuedAt` it stamps, so time spent
    // preparing never carries the expiry past any of these bounds.
    const lifetimeMs = requestedTtlMs ?? ttlMs;
    const preparedAtMs = now();
    let notAfterMs = preparedAtMs + lifetimeMs;
    let boundByExecuteBefore = false;
    if (action?.action === "transfer" || action?.action === "requestBurn") {
      const deadline = Date.parse(action.executeBefore);
      if (Number.isFinite(deadline) && deadline <= notAfterMs) {
        notAfterMs = deadline;
        boundByExecuteBefore = true;
      }
    }
    // Splice 0.10.x refuses a transfer whose requestedAt is over 24 hours old when the ledger processes it, and
    // node-sdk stamps requestedAt before the approval window opens: the operation must expire safely before then.
    let boundByRequestedAt = false;
    if (action?.action === "transfer") {
      const requestedAtDeadline =
        Date.parse(action.requestedAt) +
        SPLICE_REQUESTED_AT_MAX_AGE_MS -
        SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS;
      if (
        Number.isFinite(requestedAtDeadline) &&
        requestedAtDeadline <= notAfterMs
      ) {
        notAfterMs = requestedAtDeadline;
        boundByRequestedAt = true;
        boundByExecuteBefore = false;
      }
    }
    // The issuer's own floor: an operation must stay signable for at least a second. The default token-wallet policy
    // already refuses a past executeBefore; this guards a custom `authorizeCommand`.
    if (notAfterMs < preparedAtMs + 1_000) {
      throw fail(
        CODES.invalidParams,
        boundByRequestedAt
          ? "The transfer's requestedAt is too old to sign or approve it."
          : "The command's executeBefore leaves no time to sign or approve it.",
        { submitted: false },
      );
    }
    let prepared: Awaited<
      ReturnType<CantonPrivyCip103Ledger["prepareSubmission"]>
    >;
    try {
      const common = {
        partyId: account.partyId,
        commandId,
        command,
        disclosedContracts,
        synchronizerId,
        ...(preference !== undefined
          ? { packageIdSelectionPreference: preference as string[] }
          : {}),
      };
      // maxRecordTime exactly under V3, whose hash covers it.
      prepared = await ledger.prepareSubmission(
        hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
          ? {
              ...common,
              hashingSchemeVersion,
              maxRecordTime: new Date(notAfterMs).toISOString(),
            }
          : { ...common, hashingSchemeVersion },
      );
    } catch (error) {
      throw ledgerFailure(error, "The ledger could not prepare the command.", {
        submitted: false,
      });
    }
    if (
      !isRecord(prepared) ||
      typeof prepared.preparedTransaction !== "string" ||
      prepared.preparedTransaction.length === 0 ||
      typeof prepared.preparedTransactionHashHex !== "string" ||
      !PREPARED_HASH_HEX.test(prepared.preparedTransactionHashHex) ||
      !HASHING_SCHEMES.includes(prepared.hashingSchemeVersion)
    ) {
      throw fail(
        CODES.internalError,
        "The ledger returned an invalid prepared transaction.",
      );
    }
    // The backend chose the scheme; the participant does not get to pick a weaker one (V2 carries no maxRecordTime).
    if (prepared.hashingSchemeVersion !== hashingSchemeVersion) {
      throw fail(
        CODES.internalError,
        "The prepared transaction is not the requested command's; nothing was signed.",
        { submitted: false },
        new Error(
          "The prepared transaction's hashingSchemeVersion differs from the request's.",
        ),
      );
    }
    // Never the participant's word for what the party signs: the backend recomputes the hash from the transaction
    // bytes, refuses a mismatch before any signature (user-signed or managed), and issues its own hash. The hash only
    // proves the participant hashed the bytes it returned. The bytes must also be this request's: acting as this party
    // only, under this command id, on this synchronizer (checked with the hash), prepared during this call, and (under
    // V3) expiring no later than the operation. The transaction's nodes are not compared with the approved command; the
    // participant is trusted for its ledger effects (see the README). The subject is checked before the times.
    const checked = await checkPreparedTransaction(
      prepared.preparedTransaction,
      hashingSchemeVersion,
      prepared.preparedTransactionHashHex,
      { partyId: account.partyId, commandId, synchronizerId },
    );
    if (!checked.ok) {
      if (checked.reason === "subject") {
        throw fail(
          CODES.internalError,
          "The prepared transaction is not the requested command's; nothing was signed.",
          { submitted: false },
          new Error(
            `The prepared transaction's ${checked.field} differs from the request's.`,
          ),
        );
      }
      throw fail(
        CODES.internalError,
        "The prepared transaction hash could not be verified against the transaction; nothing was signed.",
        { submitted: false },
        checked.cause,
      );
    }
    const { metadata } = checked;
    const times = checkPreparedTransactionTimes(metadata, {
      scheme: hashingSchemeVersion,
      requestedNotAfterMs: notAfterMs,
      preparedAtMs,
      checkedAtMs: now(),
      clockSkewMs: CANTON_PRIVY_CIP103_CLOCK_SKEW_MS,
    });
    if (!times.ok) {
      if (times.reason === "later") {
        throw fail(
          CODES.internalError,
          "The prepared transaction's maxRecordTime is later than requested; nothing was signed.",
          { submitted: false },
        );
      }
      if (times.reason === "no-time") {
        throw fail(
          CODES.internalError,
          "The prepared transaction's maxRecordTime leaves no time to sign; nothing was signed.",
          { submitted: false },
        );
      }
      const detail =
        times.reason === "missing"
          ? ` It carries none under ${hashingSchemeVersion}.`
          : times.reason === "not-after-preparation"
            ? " It is not after the transaction's preparationTime."
            : ` It is ${metadata.preparationTimeMicros.toString()}µs, outside the prepare call.`;
      throw fail(
        CODES.internalError,
        "The prepared transaction is not the requested command's; nothing was signed.",
        { submitted: false },
        new Error(
          `The prepared transaction's ${times.field} differs from the request's.${detail}`,
        ),
      );
    }
    try {
      return await issuer.issue<Cip103SubmissionState>({
        requestId: commandId,
        purpose: "interactive-submission",
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
        synchronizerId,
        payloadHex: checked.hashHex,
        context: {
          commandId,
          hashingSchemeVersion,
        },
        state: {
          preparedTransaction: prepared.preparedTransaction,
          hashingSchemeVersion,
          commandId,
          // An organization operation keeps what its execute checks again: the command policy in force then decides.
          ...(organizationParam !== undefined && signers !== undefined
            ? {
                organization: true,
                signers,
                command: command as unknown as CantonPrivyJsonValue,
                disclosedContracts:
                  disclosedContracts as unknown as CantonPrivyJsonValue,
                ...(requested !== undefined
                  ? { requestedSynchronizerId: requested as string }
                  : {}),
                ...(preference !== undefined
                  ? {
                      packageIdSelectionPreference: [
                        ...(preference as string[]),
                      ],
                    }
                  : {}),
              }
            : {}),
        },
        ...(requestedTtlMs !== undefined ? { ttlMs: requestedTtlMs } : {}),
        // The requested bound, clamped to the transaction's own maxRecordTime.
        notAfterMs: times.notAfterMs,
      });
    } catch (error) {
      if (
        error instanceof CantonPrivyError &&
        error.code === "SIGNING_REQUEST_EXPIRED"
      ) {
        // Preparation used up what remained of the window; nothing was issued.
        throw boundByRequestedAt && times.notAfterMs === notAfterMs
          ? fail(
              CODES.invalidParams,
              "The transfer's requestedAt leaves no time to approve it.",
              { submitted: false },
            )
          : boundByExecuteBefore && times.notAfterMs === notAfterMs
            ? fail(
                CODES.invalidParams,
                "The command's executeBefore leaves no time to approve it.",
                { submitted: false },
              )
            : fail(
                CODES.internalError,
                "Preparing the transaction used up its lifetime; nothing was signed.",
                { submitted: false },
              );
      }
      throw fail(
        CODES.internalError,
        "The prepared transaction could not be issued.",
      );
    }
  }

  /**
   * The app's `authorize` hook (when given), then the command policy: both must return exactly true. A denial is -32000
   * (`category: "not-allowed"`), a throw -32603, each with `submitted: false`. `refusal` replaces the denial's error (an
   * organization's execute answers 4100).
   */
  async function assertCommandAllowed(
    input: CantonPrivyCip103AuthorizeInput<TAuth>,
    refusal?: () => CantonPrivyCip103Error,
  ): Promise<void> {
    const denied = (cause?: unknown) =>
      refusal?.() ??
      fail(
        CODES.invalidInput,
        "Command not allowed.",
        { category: "not-allowed", submitted: false },
        cause,
      );
    let allowed: unknown;
    if (options.authorize) {
      try {
        allowed = await options.authorize(Object.freeze({ ...input }));
      } catch (error) {
        throw fail(
          CODES.internalError,
          "The command policy failed.",
          { submitted: false },
          error,
        );
      }
      // Deny wins: the command policy (and its coverage read) runs only once the app's check said exactly true.
      if (allowed !== true) throw denied();
    }
    const { action: _action, ...policyInput } = input;
    try {
      allowed = await authorizeCommand(policyInput);
    } catch (error) {
      throw fail(
        CODES.internalError,
        "The command policy failed.",
        { submitted: false },
        error,
      );
    }
    if (allowed !== true) {
      // The default policy's reason when it refused for lack of an answer (a failed coverage read).
      throw denied(cantonPrivyPolicyRefusalCause(policyInput));
    }
  }

  /** The `organization.authorizeActor` hook: exactly true, or 4100 with `submitted: false`. */
  async function assertActor(
    org: NonNullable<typeof organization>,
    input: CantonPrivyOrganizationActorInput<TAuth>,
  ): Promise<void> {
    let allowed: unknown;
    try {
      allowed = await org.authorizeActor(Object.freeze({ ...input }));
    } catch (error) {
      throw fail(
        CODES.unauthorized,
        "The caller may not act for this organization.",
        { submitted: false },
        error,
      );
    }
    if (allowed !== true) {
      throw fail(
        CODES.unauthorized,
        "The caller may not act for this organization.",
        { submitted: false },
      );
    }
  }

  /**
   * The digest of the organization's signers as the app declares them now (`organization.keyQuorum`). A throw or an
   * invalid answer is -32603 with `submitted: false`: nothing is issued or claimed.
   */
  async function currentSignersDigest(
    org: NonNullable<typeof organization>,
    auth: TAuth,
    account: CantonPrivyCip103Account,
    kind: CantonPrivyOrganizationOperationKind,
  ): Promise<string> {
    let declared: unknown;
    try {
      declared = await org.keyQuorum(Object.freeze({ auth, account, kind }));
    } catch (error) {
      throw fail(
        CODES.internalError,
        "The organization's signers could not be read.",
        { submitted: false },
        error,
      );
    }
    let quorum: PrivyKeyQuorumOwner;
    try {
      quorum = validateKeyQuorumOwner(declared, "organization.keyQuorum");
    } catch (error) {
      throw fail(
        CODES.internalError,
        "The organization's signers are invalid.",
        { submitted: false },
        error,
      );
    }
    return keyQuorumDigest(quorum);
  }

  /** Were the organization's signers changed since the operation was prepared (its state's `signers` digest)? */
  async function signersChanged(
    org: NonNullable<typeof organization>,
    auth: TAuth,
    account: CantonPrivyCip103Account,
    kind: CantonPrivyOrganizationOperationKind,
    state: unknown,
  ): Promise<boolean> {
    const recorded = isRecord(state) ? state["signers"] : undefined;
    // An operation without the digest was not prepared under any signers this backend knows: changed.
    return recorded !== (await currentSignersDigest(org, auth, account, kind));
  }

  /**
   * Closes an organization operation whose signers changed since it was prepared, and refuses its execute or
   * allocation: closed (the first claim) is -32000 with `submitted: false` and `superseded: true`, the only answer that
   * says nothing was submitted; already claimed (executed through another signature, or closed) is -32002.
   */
  async function supersededOperation(
    target: ReturnType<typeof organizationTarget>,
    account: CantonPrivyCip103Account,
    params: {
      readonly operationId: string;
      readonly requestId: string;
      readonly bindingToken: string;
    },
  ): Promise<never> {
    let result: { readonly closed: boolean };
    try {
      result = await target.issuer.close<CantonPrivyJsonValue | undefined>(
        {
          operationId: params.operationId,
          requestId: params.requestId,
          bindingToken: params.bindingToken,
        },
        {
          purpose: target.purpose,
          partyId: account.partyId,
          publicKeyBase64: account.publicKeyBase64,
        },
        () => undefined,
      );
    } catch (error) {
      throw verificationFailure(error);
    }
    if (!result.closed) {
      throw outcomeUnknown(
        undefined,
        "This operation was already closed or submitted; its outcome is unknown.",
        { operationId: params.operationId },
      );
    }
    throw fail(
      CODES.invalidInput,
      "The organization's signers changed after this operation was prepared; nothing was submitted, and it can no longer be. Propose it again.",
      {
        category: "not-allowed",
        superseded: true,
        operationId: params.operationId,
        submitted: false,
      },
    );
  }

  /**
   * May the caller approve or reject this organization operation? The binding token must be this backend's, this
   * account's, unexpired and an organization operation's; then `authorizeActor` decides. Nothing is claimed or signed.
   */
  async function organizationAction(
    org: NonNullable<typeof organization>,
    account: CantonPrivyCip103Account,
    params: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Wire["organizationAction"]["result"]> {
    const action = isRecord(params) ? params["action"] : undefined;
    const fields = [
      "action",
      "operationId",
      "requestId",
      "bindingToken",
      ...(action === "close" ? ["payloadHex", "intentStatus"] : []),
    ];
    const kindParam = isRecord(params) ? params["kind"] : undefined;
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, [...fields, "kind"]) ||
      (kindParam !== undefined && kindParam !== "party") ||
      (action !== "approve" &&
        action !== "reject" &&
        action !== "inspect" &&
        action !== "close") ||
      !fields.every(
        (field) =>
          typeof params[field] === "string" &&
          (params[field] as string).length > 0 &&
          (params[field] as string).length <=
            CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
      )
    ) {
      throw badParams(
        "organizationAction takes { action: approve | reject | inspect, operationId, requestId, bindingToken, kind? }, or { action: close, operationId, requestId, bindingToken, payloadHex, intentStatus, kind? }.",
      );
    }
    const kind: CantonPrivyOrganizationOperationKind =
      kindParam === "party" ? "party" : "transaction";
    if (kind === "party" && !onboarding) {
      throw fail(CODES.methodNotFound, "Party onboarding is not offered.");
    }
    const target = organizationTarget(kind);
    if (action === "close") {
      return closeOrganizationOperation(org, account, auth, target, {
        operationId: params["operationId"] as string,
        requestId: params["requestId"] as string,
        bindingToken: params["bindingToken"] as string,
        payloadHex: params["payloadHex"] as string,
        intentStatus: params["intentStatus"] as string,
      });
    }
    let inspected: {
      readonly operation: CantonPrivyPreparedOperation;
      readonly state: CantonPrivyJsonValue | undefined;
    };
    try {
      inspected = await target.issuer.inspect<CantonPrivyJsonValue | undefined>(
        {
          bindingToken: params["bindingToken"] as string,
          operationId: params["operationId"] as string,
          requestId: params["requestId"] as string,
        },
        {
          purpose: target.purpose,
          partyId: account.partyId,
          publicKeyBase64: account.publicKeyBase64,
        },
        // `inspect` reads the operation (a resume), expired or not, and decides nothing.
        { allowExpired: action === "inspect" },
      );
    } catch (error) {
      // An expired token is -32002 (outcome unknown), as for execute: the operation may have executed before it
      // expired (a final approval whose answer was lost), so it must never read as safe to propose again.
      throw verificationFailure(error);
    }
    if (
      !isRecord(inspected.state) ||
      inspected.state["organization"] !== true
    ) {
      throw badParams("The prepared operation is not an organization's.");
    }
    if (action !== "inspect") {
      await assertActor(org, {
        auth,
        account,
        action,
        kind,
        operationId: inspected.operation.operationId,
      });
    }
    return {
      operationId: inspected.operation.operationId,
      action,
      operation: inspected.operation,
      ...((await alreadyClaimed(target.issuer.claimKeyOf(inspected.operation)))
        ? { claimed: true as const }
        : {}),
    };
  }

  /**
   * The issuer and purpose of an organization operation: a transaction's (`issuer`, claimed by operation ID) or a party
   * proposal's (`organizationPartyIssuer`, claimed by proposal).
   */
  function organizationTarget(kind: CantonPrivyOrganizationOperationKind): {
    readonly kind: CantonPrivyOrganizationOperationKind;
    readonly issuer: CantonPrivyOperationIssuer;
    readonly purpose: "interactive-submission" | "external-party-topology";
  } {
    return kind === "party"
      ? {
          kind,
          issuer: organizationPartyIssuer,
          purpose: "external-party-topology",
        }
      : { kind, issuer, purpose: "interactive-submission" };
  }

  /**
   * Whether the replay store already holds a claim for the key, through its optional read-only `isClaimed`
   * (never a claim). False when the store has none, or did not answer: then only the operation's own close or execute
   * decides, as it always does.
   */
  async function alreadyClaimed(claimKey: string): Promise<boolean> {
    if (typeof replayStore.isClaimed !== "function") return false;
    try {
      return (await replayStore.isClaimed({ operationId: claimKey })) === true;
    } catch {
      return false;
    }
  }

  /**
   * Closes an organization operation whose Privy intent ended unsigned (`organizationAction` `close`): the binding
   * token must be this backend's, this account's and an organization operation's (expired or not), and `payloadHex`,
   * the hash the intent was over, must be its payload. For an intent still `pending` or `processing` (it may yet be
   * signed), the authenticated operation must have expired by this backend's clock. Then the operation is claimed in the replay store, as an execute
   * would claim it. Only a first claim proves no execute was ever accepted for it (and none can be any more): that is
   * the only answer that says nothing was submitted. Already claimed (an execute through another signature, or an
   * earlier close: the store cannot tell which), or a claim the store failed to answer, is -32002. The backend cannot
   * see that Privy reached the end the caller reports, so a close of an operation that has not expired by this
   * backend's clock (a `rejected`, `expired`, `failed` or `dismissed` intent) asks `authorizeActor` for `close` before
   * the claim: a refused caller leaves the operation open for the members. An expired operation closes without asking:
   * it can no longer be executed by anyone.
   */
  async function closeOrganizationOperation(
    org: NonNullable<typeof organization>,
    account: CantonPrivyCip103Account,
    auth: TAuth,
    target: ReturnType<typeof organizationTarget>,
    params: {
      readonly operationId: string;
      readonly requestId: string;
      readonly bindingToken: string;
      readonly payloadHex: string;
      readonly intentStatus: string;
    },
  ): Promise<CantonPrivyCip103Wire["organizationAction"]["result"]> {
    const payloadHex = params.payloadHex.toLowerCase().replace(/^0x/u, "");
    const { intentStatus } = params;
    if (
      intentStatus !== "pending" &&
      intentStatus !== "processing" &&
      intentStatus !== "rejected" &&
      intentStatus !== "expired" &&
      intentStatus !== "failed" &&
      intentStatus !== "dismissed" &&
      intentStatus !== "executed"
    ) {
      throw badParams("close takes the intent's status.");
    }
    let refusal: unknown;
    let result: {
      readonly operation: CantonPrivyPreparedOperation;
      readonly closed: boolean;
    };
    try {
      result = await target.issuer.close<CantonPrivyJsonValue | undefined>(
        params,
        {
          purpose: target.purpose,
          partyId: account.partyId,
          publicKeyBase64: account.publicKeyBase64,
        },
        async ({ operation, state }) => {
          if (!isRecord(state) || state["organization"] !== true) {
            refusal = badParams(
              "The prepared operation is not an organization's.",
            );
          } else if (operation.payloadHex.toLowerCase() !== payloadHex) {
            refusal = badParams(
              "The intent is not over the prepared operation's payload.",
            );
          } else if (
            (intentStatus === "pending" || intentStatus === "processing") &&
            now() < Date.parse(operation.expiresAt)
          ) {
            // A pending intent may still be signed: only the authenticated operation's own expiry, by this backend's
            // clock, ends it. Never the caller's word, so a live operation is never closed.
            refusal = badParams(
              "The prepared operation has not expired, so a pending intent cannot close it.",
            );
          }
          if (refusal !== undefined) throw refusal;
          // An executed intent the SDK refused to submit (the current signers did not approve it): once the
          // organization's signers changed since prepare, it can never execute (`execute` would close it too), so it
          // closes without asking, as an expired one does. Otherwise it is the caller's word, as below.
          let changed = false;
          if (intentStatus === "executed") {
            try {
              changed = await signersChanged(
                org,
                auth,
                account,
                target.kind,
                state,
              );
            } catch (error) {
              refusal = error;
              throw error;
            }
          }
          if (!changed && now() < Date.parse(operation.expiresAt)) {
            // A live operation ended unsigned on the caller's word alone (the backend cannot ask Privy): the
            // deny-by-default hook decides, before anything is claimed.
            try {
              await assertActor(org, {
                auth,
                account,
                action: "close",
                kind: target.kind,
                operationId: operation.operationId,
              });
            } catch (error) {
              refusal = error;
              throw error;
            }
          }
        },
      );
    } catch (error) {
      if (refusal !== undefined && error === refusal) throw error;
      throw verificationFailure(error);
    }
    if (!result.closed) {
      throw outcomeUnknown(
        undefined,
        "This operation was already closed or submitted; its outcome is unknown.",
        { operationId: result.operation.operationId },
      );
    }
    return {
      operationId: result.operation.operationId,
      action: "close",
      operation: result.operation,
    };
  }

  async function resolveSynchronizer(
    requested: string | undefined,
    disclosed: readonly CantonPrivyCip103DisclosedContract[],
  ): Promise<string> {
    if (requested !== undefined) return requested;
    const named = new Set(
      disclosed
        .map((contract) => contract.synchronizerId)
        .filter((value): value is string => value !== undefined),
    );
    if (named.size > 1) {
      throw badParams(
        "The disclosed contracts name different synchronizers; pass synchronizerId.",
      );
    }
    const [shared] = named;
    if (shared !== undefined) return shared;
    return defaultSynchronizer();
  }

  /** The configured synchronizer, else the ledger's one connected synchronizer (a success is cached for 60 seconds). */
  let connected: { readonly id: string; readonly at: number } | undefined;
  async function defaultSynchronizer(): Promise<string> {
    const notConfigured = (cause: unknown) =>
      fail(
        CODES.internalError,
        "No synchronizer is configured.",
        { submitted: false },
        cause,
      );
    if (options.synchronizerId !== undefined) {
      let configured: unknown;
      try {
        configured =
          typeof options.synchronizerId === "function"
            ? await options.synchronizerId()
            : options.synchronizerId;
      } catch (error) {
        throw notConfigured(error);
      }
      if (!isBoundedIdentifier(configured)) {
        throw notConfigured(new Error("synchronizerId gave no synchronizer."));
      }
      return configured;
    }
    const at = now();
    if (connected !== undefined && at - connected.at < SYNCHRONIZER_CACHE_MS) {
      return connected.id;
    }
    let ids: unknown;
    try {
      ids = await ledger.connectedSynchronizers?.();
    } catch (error) {
      throw notConfigured(error);
    }
    const unique = Array.isArray(ids)
      ? [...new Set(ids as unknown[])]
      : undefined;
    if (
      unique === undefined ||
      unique.length !== 1 ||
      !isBoundedIdentifier(unique[0])
    ) {
      throw notConfigured(
        new Error(
          `The participant is connected to ${String(unique?.length ?? 0)} synchronizers; pass synchronizerId.`,
        ),
      );
    }
    connected = { id: unique[0], at };
    return unique[0];
  }

  /**
   * Execute's check of the transaction's times against the operation (a forged or buggy token), the first field that
   * does not fit or undefined. Prepare issued the operation after the participant answered, and its expiry is at most
   * the prepare request's time plus a lifetime of at most {@link CANTON_PRIVY_MAX_PREPARED_TTL_MS} (another instance may
   * have prepared it), so a genuine `preparationTime` lies in `[expiresAt - CANTON_PRIVY_MAX_PREPARED_TTL_MS - skew,
   * issuedAt + skew]`. Under this backend's V3 the transaction must carry a `maxRecordTime`, and any `maxRecordTime`
   * must be no later than the operation's expiry (prepare clamped the expiry to it, to the millisecond).
   */
  function preparedOperationTimesMismatch(
    metadata: PreparedTransactionMetadata,
    operation: { readonly issuedAt: string; readonly expiresAt: string },
  ): "preparationTime" | "maxRecordTime" | undefined {
    const issuedAtMs = Date.parse(operation.issuedAt);
    const expiresAtMs = Date.parse(operation.expiresAt);
    if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs)) {
      return "preparationTime";
    }
    const preparation = metadata.preparationTimeMicros;
    if (
      preparation <= 0n ||
      preparation <
        microsOf(
          expiresAtMs -
            CANTON_PRIVY_MAX_PREPARED_TTL_MS -
            CANTON_PRIVY_CIP103_CLOCK_SKEW_MS,
        ) ||
      preparation > microsOf(issuedAtMs + CANTON_PRIVY_CIP103_CLOCK_SKEW_MS)
    ) {
      return "preparationTime";
    }
    const maxRecordTime = metadata.maxRecordTimeMicros;
    if (maxRecordTime === undefined) {
      return hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
        ? "maxRecordTime"
        : undefined;
    }
    // Prepare's own bounds (`checkPreparedTransactionTimes`): no later than the expiry, and after the transaction's
    // preparation. The second also refuses a time at or above 2^63 microseconds, which reads as a signed 64-bit value,
    // so before 1970.
    return maxRecordTime > microsOf(expiresAtMs) + 999n ||
      maxRecordTime <= preparation
      ? "maxRecordTime"
      : undefined;
  }

  /**
   * Why a verified operation's binding token cannot be executed, or undefined. Asked before the replay claim, so a
   * refusal (`submitted: false`) never spends it. Defense in depth: `prepare` already checked all of it, so this fails
   * only on a forged binding token (a leaked secret) or a bug, and the participant would refuse the pair anyway.
   */
  async function transactionMismatch(
    operation: CantonPrivyPreparedOperation,
    state: Cip103SubmissionState,
  ): Promise<CantonPrivyCip103Error | undefined> {
    if (
      !isRecord(state) ||
      typeof state.preparedTransaction !== "string" ||
      !HASHING_SCHEMES.includes(state.hashingSchemeVersion) ||
      typeof state.commandId !== "string"
    ) {
      return fail(
        CODES.internalError,
        "The prepared operation carries no transaction.",
      );
    }
    const commandId = state.commandId;
    // Deny by default: only an operation prepared under this backend's scheme. A token from an instance configured for
    // another scheme (a V2 one carries no signed maxRecordTime) fails closed, in-flight operations during a scheme
    // change included.
    if (state.hashingSchemeVersion !== hashingSchemeVersion) {
      return fail(
        CODES.internalError,
        "The prepared operation does not match its transaction.",
        { commandId, submitted: false },
        new Error(
          "The prepared operation's hashingSchemeVersion differs from the backend's.",
        ),
      );
    }
    // The transaction executed is the one whose hash the party signed, and what it says is the operation's: this party
    // only, this command, the operation's synchronizer (checked with the hash), a preparationTime the operation's own
    // times allow, and a ledger bound no later than the operation's expiry (required under V3, as at prepare).
    const checked = await checkPreparedTransaction(
      state.preparedTransaction,
      state.hashingSchemeVersion,
      operation.payloadHex,
      {
        partyId: operation.partyId,
        commandId,
        synchronizerId: operation.synchronizerId,
      },
    );
    if (!checked.ok && checked.reason !== "subject") {
      return fail(
        CODES.internalError,
        "The prepared operation does not match its transaction.",
        { commandId, submitted: false },
        checked.cause,
      );
    }
    const mismatch = checked.ok
      ? preparedOperationTimesMismatch(checked.metadata, operation)
      : checked.field;
    if (mismatch !== undefined) {
      return fail(
        CODES.internalError,
        "The prepared operation does not match its transaction.",
        { commandId, submitted: false },
        new Error(
          `The prepared transaction's ${mismatch} differs from the operation's.`,
        ),
      );
    }
    return undefined;
  }

  /**
   * What an organization operation's execute asks the command policy again: the command, disclosed contracts and the
   * caller's synchronizer and package preference, as its prepare kept them in the binding token's state. A state
   * without a readable command is refused (4100, `submitted: false`): nothing is executed unchecked.
   */
  function organizationCommandInput(
    auth: TAuth,
    account: CantonPrivyCip103Account,
    state: Cip103SubmissionState,
  ): CantonPrivyCip103AuthorizeInput<TAuth> {
    const command = parseCip103Command(state["command"]);
    const disclosedContracts = parseCip103DisclosedContracts(
      state["disclosedContracts"],
    );
    const requested = state["requestedSynchronizerId"];
    const preference = state["packageIdSelectionPreference"];
    if (
      !command ||
      !disclosedContracts ||
      (requested !== undefined && !isBoundedIdentifier(requested)) ||
      (preference !== undefined &&
        (!Array.isArray(preference) || !preference.every(isBoundedIdentifier)))
    ) {
      throw fail(
        CODES.unauthorized,
        "The organization operation carries no command to check again.",
        { submitted: false },
      );
    }
    let action: CantonPrivyTokenWalletCommand | null;
    try {
      action = parseCantonPrivyTokenWalletCommand(command);
    } catch {
      action = null;
    }
    return {
      auth,
      account,
      command,
      disclosedContracts,
      ...(requested !== undefined
        ? { synchronizerId: requested as string }
        : {}),
      ...(preference !== undefined
        ? {
            packageIdSelectionPreference: Object.freeze([
              ...(preference as string[]),
            ]),
          }
        : {}),
      action,
      organization: true,
    };
  }

  async function execute(
    account: CantonPrivyCip103Account,
    params: unknown,
    progress: { handedToLedger: boolean },
    auth: TAuth,
    /** `resolveAccount` said the account is an organization's: only an organization operation's token is executed. */
    organizationAccount: boolean,
  ): Promise<CantonPrivyCip103Wire["execute"]["result"]> {
    // `organization: true` (the organization functions): only an organization operation's token, so the hook is asked.
    let requireOrganization = organizationAccount;
    let submitted = params;
    if (isRecord(params) && "organization" in params) {
      if (params["organization"] !== true) {
        throw badParams(
          "execute takes organization: true, or no organization.",
        );
      }
      const { organization: _organization, ...rest } = params;
      requireOrganization = true;
      submitted = rest;
    }
    const submission = readSubmission(submitted);
    let verified: VerifiedCantonPrivySubmission<Cip103SubmissionState>;
    let actorRefusal: CantonPrivyCip103Error | undefined;
    /** Set when the organization's signers changed since prepare: the operation is closed instead. */
    let superseded: CantonPrivyCip103Error | undefined;
    try {
      // The caller's own operations only, checked before the replay claim: a refused submission leaves it unclaimed.
      verified = await issuer.verifySubmission<Cip103SubmissionState>(
        submission,
        {
          purpose: "interactive-submission",
          partyId: account.partyId,
          publicKeyBase64: account.publicKeyBase64,
        },
        {
          beforeClaim: async ({ operation, state }) => {
            // Checked before the claim: nothing may refuse between the claim and the ledger with `submitted: false`.
            actorRefusal = await transactionMismatch(operation, state);
            if (actorRefusal !== undefined) throw actorRefusal;
            // An organization operation's execute is an act for the organization too: asked before the claim, so a
            // refused caller leaves it unclaimed for an allowed one.
            if (state.organization !== true) {
              if (!requireOrganization) return;
              actorRefusal = badParams(
                "The prepared operation is not an organization's.",
              );
              throw actorRefusal;
            }
            if (!organization) {
              actorRefusal = unauthorized(
                "Organization approval is not offered.",
              );
              throw actorRefusal;
            }
            // Whose approval the signature carries is Privy's record, which the backend cannot read: only the signers
            // it was prepared under may have approved it, so a signers change since then closes it (below), whoever
            // submits it, before any hook decides.
            let changed: boolean;
            try {
              changed = await signersChanged(
                organization,
                auth,
                account,
                "transaction",
                state,
              );
            } catch (error) {
              actorRefusal =
                error instanceof CantonPrivyCip103Error
                  ? error
                  : unauthorized(undefined, error);
              throw actorRefusal;
            }
            if (changed) {
              superseded = badParams("superseded");
              throw superseded;
            }
            try {
              await assertActor(organization, {
                auth,
                account,
                action: "execute",
                kind: "transaction",
                operationId: operation.operationId,
              });
              // The command policy in force now decides too, not only the one at prepare: removing an action (or a
              // rule that now denies) fails proposals still pending, before the claim.
              await assertCommandAllowed(
                organizationCommandInput(auth, account, state),
                () =>
                  fail(
                    CODES.unauthorized,
                    "The command is no longer allowed for this organization.",
                    { category: "not-allowed", submitted: false },
                  ),
              );
            } catch (error) {
              actorRefusal =
                error instanceof CantonPrivyCip103Error
                  ? error
                  : unauthorized(undefined, error);
              throw actorRefusal;
            }
          },
        },
      );
    } catch (error) {
      if (actorRefusal !== undefined && error === actorRefusal) throw error;
      if (superseded !== undefined && error === superseded) {
        return supersededOperation(
          organizationTarget("transaction"),
          account,
          submission,
        );
      }
      throw verificationFailure(error);
    }
    const { operation, state, signatureBase64 } = verified;
    // `transactionMismatch` accepted it before the claim.
    const { preparedTransaction, hashingSchemeVersion: scheme } =
      state as Cip103SubmissionState & {
        readonly preparedTransaction: string;
        readonly hashingSchemeVersion: (typeof HASHING_SCHEMES)[number];
      };
    const commandId = state.commandId as string;
    let result: unknown;
    progress.handedToLedger = true;
    try {
      result = await ledger.executeSubmissionAndWait({
        partyId: operation.partyId,
        publicKeyFingerprint: operation.publicKeyFingerprint,
        signatureBase64,
        preparedTransaction,
        hashingSchemeVersion: scheme,
        submissionId: operation.operationId,
        deduplicationPeriodMs: deduplicationPeriodFor(operation),
      });
    } catch (error) {
      throw executeFailure(error, commandId);
    }
    const updateId = isRecord(result) ? result["updateId"] : undefined;
    const completionOffset = isRecord(result)
      ? result["completionOffset"]
      : undefined;
    if (
      typeof updateId !== "string" ||
      updateId.length === 0 ||
      typeof completionOffset !== "number" ||
      !Number.isSafeInteger(completionOffset) ||
      completionOffset < 0
    ) {
      throw outcomeUnknown(commandId);
    }
    return { commandId, updateId, completionOffset };
  }

  function outcomeUnknown(
    commandId: string | undefined,
    message = "The transaction outcome is unknown; do not automatically resubmit.",
    data?: Readonly<Record<string, unknown>>,
    cause?: unknown,
  ): CantonPrivyCip103Error {
    const fields = {
      ...(commandId === undefined ? {} : { commandId }),
      ...data,
    };
    return fail(
      CODES.resourceUnavailable,
      message,
      Object.keys(fields).length > 0 ? fields : undefined,
      cause,
    );
  }

  /**
   * An execute the ledger port failed. `{ code: -32003 }` is a rejection. Otherwise the error is classified: a definite
   * refusal (the participant answered 4xx: an invalid command, a contract not found, a Daml error) is -32003 too; a
   * duplicate (`DUPLICATE_COMMAND`: a replay, or a retry of an operation that already ran) and anything else is -32002,
   * since the operation may have executed.
   */
  function executeFailure(
    error: unknown,
    commandId: string,
  ): CantonPrivyCip103Error {
    const cause = classifyLedgerFailure(error);
    const data = { commandId, ...causeData(cause) };
    if (isRecord(error) && error["code"] === CODES.transactionRejected) {
      return fail(
        CODES.transactionRejected,
        boundedText(error["message"]) ?? "The ledger rejected the transaction.",
        { ...data, category: "ledger-rejected" },
        error,
      );
    }
    if (
      cause.category === "ledger-rejected" ||
      cause.category === "invalid-command"
    ) {
      return fail(
        CODES.transactionRejected,
        cause.cantonErrorId !== undefined
          ? `The ledger rejected the transaction (${cause.cantonErrorId}).`
          : "The ledger rejected the transaction.",
        data,
        error,
      );
    }
    if (cause.category === "duplicate") {
      return outcomeUnknown(
        undefined,
        "The ledger already has this operation; it was submitted before. Do not resubmit.",
        data,
        error,
      );
    }
    return outcomeUnknown(undefined, undefined, data, error);
  }

  function causeData(cause: ReturnType<typeof classifyLedgerFailure>) {
    return {
      category: cause.category,
      ...(cause.cantonErrorId !== undefined
        ? { cantonErrorId: cause.cantonErrorId }
        : {}),
      ...(cause.status !== undefined ? { status: cause.status } : {}),
    };
  }

  /** The port's participant, the only one a party may be hosted on. A failure creates nothing. */
  async function participantUid(
    party: NonNullable<typeof onboarding>,
  ): Promise<string> {
    let value: unknown;
    try {
      value = await party.ledger.participantId();
    } catch (error) {
      throw ledgerFailure(
        error,
        "The ledger could not name its participant.",
        { submitted: false },
        true,
      );
    }
    if (typeof value !== "string") {
      throw fail(
        CODES.internalError,
        "The ledger returned an invalid participant id.",
        { submitted: false },
      );
    }
    return value;
  }

  async function prepareParty(
    party: NonNullable<typeof onboarding>,
    account: CantonPrivyCip103Account,
    params: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Wire["prepareParty"]["result"]> {
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, ["requestId", "partyHint", "organization"]) ||
      !isBoundedIdentifier(params["requestId"]) ||
      !isBoundedIdentifier(params["partyHint"])
    ) {
      throw badParams(
        "prepareParty takes { requestId, partyHint, organization? }.",
      );
    }
    const requestId = params["requestId"];
    const partyHint = params["partyHint"];
    if (
      partyHint.includes("::") ||
      account.partyId !==
        `${partyHint}::${cantonPublicKeyFingerprint(account.publicKeyBase64)}`
    ) {
      throw badParams("partyHint must be the account's party hint.");
    }
    // An organization's party proposal: the organization's actor hook first (deny by default), then the party policy.
    const organizationParam = params["organization"];
    let requestedTtlMs: number | undefined;
    let signers: string | undefined;
    if (organizationParam !== undefined) {
      if (!organization) {
        throw fail(
          CODES.invalidParams,
          "Organization approval is not offered.",
          { submitted: false },
        );
      }
      if (
        !isRecord(organizationParam) ||
        !hasOnlyKeys(organizationParam, ["ttlMs"]) ||
        (organizationParam["ttlMs"] !== undefined &&
          (typeof organizationParam["ttlMs"] !== "number" ||
            !Number.isSafeInteger(organizationParam["ttlMs"]) ||
            organizationParam["ttlMs"] < 1_000 ||
            organizationParam["ttlMs"] > organizationPartyMaxTtlMs))
      ) {
        throw badParams(
          `organization takes { ttlMs? }, from 1 second to ${String(organizationPartyMaxTtlMs)} ms.`,
        );
      }
      requestedTtlMs = organizationParam["ttlMs"] as number | undefined;
      await assertActor(organization, {
        auth,
        account,
        action: "propose",
        kind: "party",
      });
      // The signers it is proposed under: its allocation is refused once they change.
      signers = await currentSignersDigest(
        organization,
        auth,
        account,
        "party",
      );
    }
    let allowed: unknown;
    try {
      allowed = await party.authorizeParty({ auth, account, partyHint });
    } catch (error) {
      if (error instanceof CantonPrivyPartyRefusedError) {
        throw fail(
          CODES.invalidInput,
          "Party not allowed.",
          { ...partyRefusalData(error), submitted: false },
          error,
        );
      }
      throw fail(
        CODES.internalError,
        "The party policy failed.",
        undefined,
        error,
      );
    }
    if (allowed !== true) {
      throw fail(CODES.invalidInput, "Party not allowed.");
    }
    const synchronizerId = await resolveSynchronizer(undefined, []);
    let topology: Awaited<
      ReturnType<CantonPrivyPartyLedger["generateTopology"]>
    >;
    try {
      topology = await party.ledger.generateTopology({
        partyHint,
        publicKeyBase64: account.publicKeyBase64,
        publicKeyFingerprint: cantonPublicKeyFingerprint(
          account.publicKeyBase64,
        ),
        synchronizerId,
      });
    } catch (error) {
      throw ledgerFailure(error, "The ledger could not prepare the party.", {
        submitted: false,
      });
    }
    if (
      !isRecord(topology) ||
      topology.partyId !== account.partyId ||
      typeof topology.multiHashHex !== "string" ||
      !Array.isArray(topology.topologyTransactions) ||
      topology.topologyTransactions.length === 0 ||
      !topology.topologyTransactions.every(
        (transaction) =>
          typeof transaction === "string" && transaction.length > 0,
      )
    ) {
      throw fail(
        CODES.internalError,
        "The ledger returned an invalid party topology.",
      );
    }
    // Never the participant's word for what the key signs: the topology must be exactly this party, hosted here, with
    // this key alone, and its multi-hash is recomputed from the bytes; refused before any signature or app hook.
    const checked = checkPartyTopology(
      topology.topologyTransactions,
      topology.multiHashHex,
      {
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
        participantUid: await participantUid(party),
      },
    );
    if (!checked.ok) {
      throw fail(
        CODES.internalError,
        "The party topology could not be verified against the request; nothing was signed.",
        { submitted: false },
        checked.cause,
      );
    }
    try {
      return await (
        organizationParam !== undefined ? organizationPartyIssuer : issuer
      ).issue<PartyState>({
        requestId,
        purpose: "external-party-topology",
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
        synchronizerId,
        payloadHex: checked.multiHashHex,
        context: { partyHint },
        state: {
          topologyTransactions: [...topology.topologyTransactions],
          partyHint,
          // Allocated only through `allocateParty` with `organization: true`, which asks the actor hook and claims it,
          // and only while the organization's signers are still these.
          ...(organizationParam !== undefined && signers !== undefined
            ? { organization: true, signers }
            : {}),
        },
        ...(requestedTtlMs !== undefined ? { ttlMs: requestedTtlMs } : {}),
      });
    } catch {
      throw fail(
        CODES.internalError,
        "The party topology could not be issued.",
      );
    }
  }

  /**
   * The exact party `partyHint::fingerprint` of the caller's key. Its existence proves the key: the namespace is the
   * key's fingerprint, already checked against the claimed key, which `resolveAccount` tied to the caller.
   */
  async function findParty(
    party: NonNullable<typeof onboarding>,
    account: CantonPrivyCip103Account,
    params: unknown,
    auth: TAuth,
  ): Promise<CantonPrivyCip103Wire["findParty"]["result"]> {
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, ["partyHint"]) ||
      !isBoundedIdentifier(params["partyHint"])
    ) {
      throw badParams("findParty takes { partyHint }.");
    }
    const partyHint = params["partyHint"];
    const publicKeyFingerprint = cantonPublicKeyFingerprint(
      account.publicKeyBase64,
    );
    if (
      partyHint.includes("::") ||
      account.partyId !== `${partyHint}::${publicKeyFingerprint}`
    ) {
      throw badParams("partyHint must be the account's party hint.");
    }
    let found: unknown;
    try {
      found = await party.ledger.findParty({
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
        publicKeyFingerprint,
      });
    } catch (error) {
      throw ledgerFailure(
        error,
        "The ledger could not look up the party.",
        undefined,
        true,
      );
    }
    if (
      !isRecord(found) ||
      typeof found["exists"] !== "boolean" ||
      (found["hostedHere"] !== undefined &&
        typeof found["hostedHere"] !== "boolean")
    ) {
      throw fail(
        CODES.internalError,
        "The ledger returned an invalid party lookup.",
      );
    }
    if (!found["exists"]) return { partyId: account.partyId, exists: false };
    if (found["hostedHere"] === false) {
      throw fail(
        CODES.invalidInput,
        "The party exists but is not hosted on this participant.",
        { category: "not-allowed" },
      );
    }
    try {
      await party.onAllocated?.(
        Object.freeze({
          auth,
          account,
          partyId: account.partyId,
          partyHint,
          outcome: "recovered",
          recovered: true,
        }),
      );
    } catch (error) {
      throw fail(
        CODES.internalError,
        "The party exists but the app could not record it; onboard again to recover it.",
        { partyId: account.partyId },
        error,
      );
    }
    return { partyId: account.partyId, exists: true };
  }

  /**
   * Every party of the caller's key: the port's list, filtered again to the key's namespace, plus exact lookups of the
   * requested hints the list did not show, each stopped by the request's `signal`. Never records anything.
   */
  async function listParties(
    party: NonNullable<typeof onboarding>,
    account: CantonPrivyCip103Account,
    params: unknown,
    signal: AbortSignal | undefined,
  ): Promise<CantonPrivyCip103Wire["listParties"]["result"]> {
    const hintsParam = isRecord(params) ? params["hints"] : undefined;
    if (
      (params !== undefined &&
        (!isRecord(params) || !hasOnlyKeys(params, ["hints"]))) ||
      (hintsParam !== undefined &&
        (!Array.isArray(hintsParam) ||
          hintsParam.length > MAX_LISTED_HINTS ||
          !hintsParam.every(
            // Canton's rule for a hint: at most 185 Daml-LF Party characters, no `::` and no trailing `:`.
            (hint) => isBoundedIdentifier(hint) && isPartyHint(hint),
          )))
    ) {
      throw badParams(
        `listParties takes { hints? } with at most ${MAX_LISTED_HINTS} party hints.`,
      );
    }
    const publicKeyBase64 = account.publicKeyBase64;
    const publicKeyFingerprint = cantonPublicKeyFingerprint(publicKeyBase64);
    // A hint of at most 185 characters always gives a party ID of at most 255 (a fingerprint has 68): no hint passed
    // above names a party that cannot exist.
    const requestedHints = (hintsParam as string[] | undefined) ?? [];
    const ledger = party.ledger;
    // canton-protocol's discovery: the port's list, filtered to the key's namespace, plus exact lookups of the requested hints
    // the list did not show, even when it says complete (a cached scan can predate a party another server instance
    // allocated since). Each port call gets the request's signal and is raced against it.
    let discovered: ExternalPartyDiscovery;
    try {
      discovered = await discoverExternalParties({
        publicKeyFingerprint,
        hints: requestedHints,
        ...(signal ? { signal } : {}),
        listParties: async (request) =>
          (await ledger.listParties({
            publicKeyBase64,
            publicKeyFingerprint,
            ...(request.signal ? { signal: request.signal } : {}),
          })) as ExternalPartyListAnswer,
        // A port's lookup takes no signal; discovery still checks it before each lookup and races it.
        findParty: async (request) =>
          (await ledger.findParty({
            partyId: request.partyId,
            publicKeyBase64,
            publicKeyFingerprint,
          })) as ExternalPartyLookupAnswer,
      });
    } catch (error) {
      if (!isCantonProtocolError(error)) throw error;
      switch (error.code) {
        case "INVALID_INPUT":
          // A requested hint discovery refuses: the caller's params.
          throw badParams(
            `listParties takes { hints? } with at most ${MAX_LISTED_HINTS} party hints.`,
          );
        case "INVALID_RESPONSE":
          throw fail(
            CODES.internalError,
            error.partyId === undefined
              ? "The ledger returned an invalid party list."
              : "The ledger returned an invalid party lookup.",
          );
        case "ABORTED":
          throw ledgerFailure(
            new CantonPrivyError(
              "TRANSPORT_FAILED",
              "transport",
              error.message,
            ),
            error.partyId === undefined
              ? "The ledger could not list the parties."
              : "The ledger could not look up the party.",
            undefined,
            true,
          );
        case "LIST_FAILED":
          throw ledgerFailure(
            error.cause,
            "The ledger could not list the parties.",
            undefined,
            true,
          );
        case "LOOKUP_FAILED":
          throw ledgerFailure(
            error.cause,
            "The ledger could not look up the party.",
            undefined,
            true,
          );
        default:
          throw error;
      }
    }
    return Object.freeze({
      parties: discovered.parties,
      complete: discovered.complete,
    });
  }

  async function allocateParty(
    party: NonNullable<typeof onboarding>,
    account: CantonPrivyCip103Account,
    params: unknown,
    progress: { handedToLedger: boolean },
    auth: TAuth,
    signal: AbortSignal | undefined,
  ): Promise<CantonPrivyCip103Wire["allocateParty"]["result"]> {
    // `organization: true` (the organization party functions): an organization's party proposal, verified and claimed
    // once, after the actor hook allowed `execute`.
    let isOrganization = false;
    let submitted = params;
    if (isRecord(params) && "organization" in params) {
      if (params["organization"] !== true) {
        throw badParams(
          "allocateParty takes organization: true, or no organization.",
        );
      }
      if (!organization) {
        throw unauthorized("Organization approval is not offered.");
      }
      const { organization: _organization, ...rest } = params;
      isOrganization = true;
      submitted = rest;
    }
    const submission = readSubmission(submitted);
    let verified: VerifiedCantonPrivySubmission<PartyState>;
    /** An organization's proposal is claimed only just before the ledger is asked (see `ledgerAllocate`). */
    let claimBeforeDispatch: (() => Promise<void>) | undefined;
    let refusal: CantonPrivyCip103Error | undefined;
    /** Set when the organization's signers changed since the proposal: it is closed instead. */
    let superseded: CantonPrivyCip103Error | undefined;
    const expected = {
      purpose: "external-party-topology",
      partyId: account.partyId,
      publicKeyBase64: account.publicKeyBase64,
    } as const;
    try {
      if (isOrganization) {
        // Every check now, after the actor hook (a refused caller leaves it unclaimed). The replay claim (by proposal)
        // waits until just before the ledger is asked, so the app's `allocate` hook can still refuse the party, or
        // return without allocating, and leave the approved proposal allocatable. A proposal already allocated or
        // closed (rejected, expired) fails that claim and never reaches the ledger (again).
        const { claim, ...checked } =
          await organizationPartyIssuer.verifyDeferringClaim<PartyState>(
            submission,
            expected,
            {
              beforeClaim: async ({ operation, state }) => {
                if (!isRecord(state) || state["organization"] !== true) {
                  refusal = badParams(
                    "The prepared party is not an organization's.",
                  );
                  throw refusal;
                }
                // As for a transaction: only the signers it was proposed under may have approved it.
                let changed: boolean;
                try {
                  changed = await signersChanged(
                    organization!,
                    auth,
                    account,
                    "party",
                    state,
                  );
                } catch (error) {
                  refusal =
                    error instanceof CantonPrivyCip103Error
                      ? error
                      : unauthorized(undefined, error);
                  throw refusal;
                }
                if (changed) {
                  superseded = badParams("superseded");
                  throw superseded;
                }
                try {
                  await assertActor(organization!, {
                    auth,
                    account,
                    action: "execute",
                    kind: "party",
                    operationId: operation.operationId,
                  });
                } catch (error) {
                  refusal =
                    error instanceof CantonPrivyCip103Error
                      ? error
                      : unauthorized(undefined, error);
                  throw refusal;
                }
              },
            },
          );
        verified = checked;
        claimBeforeDispatch = async () => {
          try {
            await claim();
          } catch (error) {
            // Already claimed (allocated, or closed), or the store did not answer: -32002, never "not submitted".
            throw verificationFailure(error);
          }
        };
      } else {
        // The token, signature, expiry, purpose and account are checked as for `execute`; only the replay claim is
        // skipped (see topologyIssuer), so a repeat reaches the ledger and reports `already-existed`. An
        // organization's proposal is refused here: only its own path asks the actor hook and claims it.
        verified = await topologyIssuer.verifySubmission<PartyState>(
          submission,
          expected,
          {
            beforeClaim: async ({ state }) => {
              if (isRecord(state) && state["organization"] === true) {
                refusal = badParams(
                  "The prepared party is an organization's proposal: allocate it with organization: true.",
                );
                throw refusal;
              }
            },
          },
        );
      }
    } catch (error) {
      if (refusal !== undefined && error === refusal) throw error;
      if (superseded !== undefined && error === superseded) {
        return supersededOperation(
          organizationTarget("party"),
          account,
          submission,
        );
      }
      throw verificationFailure(error);
    }
    const { operation, state, signatureBase64 } = verified;
    if (
      !isRecord(state) ||
      typeof state.partyHint !== "string" ||
      !Array.isArray(state.topologyTransactions) ||
      !state.topologyTransactions.every(
        (transaction) => typeof transaction === "string",
      )
    ) {
      throw fail(
        CODES.internalError,
        "The prepared operation carries no party topology.",
      );
    }
    // Defense in depth: the topology allocated is the one whose hash the party signed, for this party and key, on this
    // participant. `prepareParty` already checked it, so this fails only on a forged binding token (a leaked secret) or
    // a bug; nothing reaches the ledger or the app's allocate hook.
    const checked = checkPartyTopology(
      state.topologyTransactions,
      operation.payloadHex,
      {
        partyId: operation.partyId,
        publicKeyBase64: operation.publicKeyBase64,
        participantUid: await participantUid(party),
      },
    );
    if (!checked.ok) {
      throw fail(
        CODES.internalError,
        "The prepared party operation does not match its topology.",
        { submitted: false },
        checked.cause,
      );
    }
    // The hint the hook, `onAllocated` and the ledger port receive is the hint of the party allocated, not whatever
    // a forged token carries next to a genuine topology.
    if (
      state.partyHint.includes("::") ||
      operation.partyId !==
        `${state.partyHint}::${cantonPublicKeyFingerprint(operation.publicKeyBase64)}`
    ) {
      throw fail(
        CODES.internalError,
        "The prepared party operation does not match its topology.",
        { submitted: false },
        new Error("The party hint is not the hint of the party."),
      );
    }
    const ledgerAllocate = async () => {
      // Once `progress.handedToLedger` is set: a failed claim is -32002 like any failure from here on.
      await claimBeforeDispatch?.();
      return party.ledger.allocate({
        partyId: operation.partyId,
        partyHint: state.partyHint,
        synchronizerId: operation.synchronizerId,
        publicKeyBase64: operation.publicKeyBase64,
        publicKeyFingerprint: operation.publicKeyFingerprint,
        multiHashHex: operation.payloadHex,
        signatureBase64,
        topologyTransactions: [...state.topologyTransactions],
        submissionId: operation.operationId,
      });
    };
    let result: unknown;
    try {
      result =
        party.allocate === undefined
          ? await (() => {
              progress.handedToLedger = true;
              return ledgerAllocate();
            })()
          : await allocateThroughHook(party.allocate, {
              auth,
              account,
              partyId: operation.partyId,
              partyHint: state.partyHint,
              ledgerAllocate,
              progress,
              signal,
            });
    } catch (error) {
      if (!progress.handedToLedger) throw error;
      // The claim's own -32002 (already allocated or closed) keeps its message.
      if (
        error instanceof CantonPrivyCip103Error &&
        error.code === CODES.resourceUnavailable
      ) {
        throw error;
      }
      throw outcomeUnknown(
        undefined,
        "The party allocation outcome is unknown.",
        causeData(classifyLedgerFailure(error)),
        error,
      );
    }
    const outcome = isRecord(result) ? result["outcome"] : undefined;
    if (outcome !== "created" && outcome !== "already-existed") {
      throw outcomeUnknown(
        undefined,
        "The party allocation outcome is unknown.",
      );
    }
    try {
      await party.onAllocated?.(
        Object.freeze({
          auth,
          account,
          partyId: operation.partyId,
          partyHint: state.partyHint,
          outcome,
          recovered: false,
        }),
      );
    } catch (error) {
      throw fail(
        CODES.internalError,
        "The party was allocated but the app could not record it; onboard again to recover it.",
        { partyId: operation.partyId, submitted: true },
        error,
      );
    }
    return {
      operationId: operation.operationId,
      requestId: operation.requestId,
      partyId: operation.partyId,
      outcome,
      completedAt: new Date(now()).toISOString(),
    };
  }

  /**
   * Runs the app's `allocate` hook around the ledger allocation. Before the hook calls `allocate()`, nothing reached the
   * ledger: a {@link CantonPrivyPartyRefusedError} is "Party not allowed." and anything else -32603, both left with
   * `progress.handedToLedger` false (not submitted). Afterwards the allocation's own result or failure stands.
   */
  async function allocateThroughHook(
    hook: NonNullable<NonNullable<typeof onboarding>["allocate"]>,
    input: {
      readonly auth: TAuth;
      readonly account: CantonPrivyCip103Account;
      readonly partyId: string;
      readonly partyHint: string;
      readonly ledgerAllocate: () => Promise<unknown>;
      readonly progress: { handedToLedger: boolean };
      readonly signal: AbortSignal | undefined;
    },
  ): Promise<unknown> {
    let allocation: Promise<unknown> | undefined;
    let open = true;
    const allocate = () => {
      if (!open) {
        return Promise.reject(
          new Error("allocate() was called after the allocate hook returned."),
        );
      }
      if (allocation === undefined) {
        input.progress.handedToLedger = true;
        // The hook sees only a checked outcome; anything else rejects, and the backend answers "outcome unknown".
        allocation = Promise.resolve()
          .then(input.ledgerAllocate)
          .then((result) => {
            const outcome = isRecord(result) ? result["outcome"] : undefined;
            if (outcome !== "created" && outcome !== "already-existed") {
              throw new Error("The ledger returned an invalid allocation.");
            }
            return Object.freeze({ outcome });
          });
        // The hook may not await it; its rejection is read below.
        allocation.catch(() => undefined);
      }
      return allocation as Promise<{
        readonly outcome: "created" | "already-existed";
      }>;
    };
    try {
      await hook(
        Object.freeze({
          auth: input.auth,
          account: input.account,
          partyId: input.partyId,
          partyHint: input.partyHint,
          ...(input.signal ? { signal: input.signal } : {}),
          allocate,
        }),
      );
    } catch (error) {
      if (allocation === undefined) {
        if (error instanceof CantonPrivyPartyRefusedError) {
          throw fail(
            CODES.invalidInput,
            "Party not allowed.",
            partyRefusalData(error),
            error,
          );
        }
        throw fail(
          CODES.internalError,
          "The party allocation hook failed.",
          undefined,
          error,
        );
      }
      throw error;
    } finally {
      open = false;
    }
    if (allocation === undefined) {
      throw fail(
        CODES.internalError,
        "The party allocation hook returned without allocating the party.",
      );
    }
    return allocation;
  }

  function readSubmission(params: unknown): CantonPrivySignedSubmission {
    const fields = [
      "operationId",
      "requestId",
      "bindingToken",
      "publicKeyBase64",
      "signatureBase64",
    ] as const;
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, fields) ||
      !fields.every(
        (field) =>
          typeof params[field] === "string" &&
          (params[field] as string).length > 0 &&
          (params[field] as string).length <=
            CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
      )
    ) {
      throw badParams("This operation takes a signed submission.");
    }
    return params as unknown as CantonPrivySignedSubmission;
  }

  function verificationFailure(error: unknown): CantonPrivyCip103Error {
    if (!(error instanceof CantonPrivyError)) {
      return fail(CODES.internalError, "The submission could not be verified.");
    }
    switch (error.code) {
      // Already claimed, or the replay store could not answer the claim: it may have executed earlier.
      case "STATE_CONFLICT":
        return outcomeUnknown(
          undefined,
          "This operation may already have been submitted; its outcome is unknown.",
        );
      // Expiry is checked before the replay store, so an expired token cannot show that the operation was never
      // executed: a retry of an executed operation looks the same. Outcome unknown, never "not submitted".
      case "SIGNING_REQUEST_EXPIRED":
        return outcomeUnknown(
          undefined,
          "The prepared operation expired and may already have been submitted; its outcome is unknown.",
        );
      case "PRIVY_SIGNATURE_INVALID":
        return badParams(
          "The signature does not cover the prepared operation.",
        );
      case "INVALID_SIGNING_REQUEST":
      case "TRANSPORT_INVALID_RESPONSE":
        return unauthorized("The binding token is not valid for this account.");
      case "SIGNER_PARTY_MISMATCH":
        return unauthorized(
          "The prepared operation belongs to another account.",
        );
      default:
        return fail(
          CODES.internalError,
          "The submission could not be verified.",
        );
    }
  }

  async function ledgerApi(
    account: CantonPrivyCip103Account,
    params: unknown,
  ): Promise<unknown> {
    if (!isRecord(params)) {
      throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
    }
    if ("query" in params || "path" in params) {
      throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
    }
    if (!hasOnlyKeys(params, ["requestMethod", "resource", "body"])) {
      throw badParams("ledgerApi takes { requestMethod, resource, body? }.");
    }
    const method =
      typeof params["requestMethod"] === "string"
        ? params["requestMethod"].toLowerCase()
        : undefined;
    const resource = params["resource"];
    const body = params["body"];
    let read: CantonPrivyCip103Read;
    if (method === "get" && resource === "/v2/state/ledger-end") {
      if (body !== undefined) throw badParams("ledger-end takes no body.");
      read = { requestMethod: "get", resource: "/v2/state/ledger-end" };
    } else if (
      method === "post" &&
      resource === "/v2/state/active-contracts-page"
    ) {
      read = {
        requestMethod: "post",
        resource: "/v2/state/active-contracts-page",
        body: activeContractsBody(account, body, true),
      };
    } else if (method === "post" && resource === "/v2/state/active-contracts") {
      read = {
        requestMethod: "post",
        resource: "/v2/state/active-contracts",
        body: activeContractsBody(account, body, false),
      };
    } else {
      throw fail(CODES.unsupportedMethod, "This ledger read is not offered.");
    }
    try {
      return await ledger.read(read);
    } catch (error) {
      // A participant that does not serve this endpoint (Canton 3.5 serves the paged read as GET only): 4200, so
      // `@fairmint/canton-node-sdk` falls back to the unpaged read.
      if (
        isRecord(error) &&
        typeof error["status"] === "number" &&
        UNSERVED_HTTP_STATUSES.has(error["status"])
      ) {
        throw fail(
          CODES.unsupportedMethod,
          "The participant does not serve this ledger read.",
          undefined,
          error,
        );
      }
      throw ledgerFailure(error, "The ledger read failed.", undefined, true);
    }
  }

  function activeContractsBody(
    account: CantonPrivyCip103Account,
    body: unknown,
    paged: boolean,
  ): Readonly<Record<string, unknown>> {
    if (!isRecord(body)) throw badParams("The read needs a body.");
    if ("filter" in body || "filtersForAnyParty" in body) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    const allowed = paged
      ? ["activeAtOffset", "eventFormat", "maxPageSize", "pageToken", "verbose"]
      : ["activeAtOffset", "eventFormat", "verbose"];
    if (!hasOnlyKeys(body, allowed)) {
      throw badParams("The read body has unsupported fields.");
    }
    const eventFormat = body["eventFormat"];
    if (!isRecord(eventFormat)) throw badParams("eventFormat is required.");
    if ("filtersForAnyParty" in eventFormat) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    if (!hasOnlyKeys(eventFormat, ["filtersByParty", "verbose"])) {
      throw badParams("eventFormat has unsupported fields.");
    }
    const filtersByParty = eventFormat["filtersByParty"];
    if (!isRecord(filtersByParty) || Object.keys(filtersByParty).length === 0) {
      throw badParams("eventFormat.filtersByParty is required.");
    }
    const parties = Object.keys(filtersByParty);
    if (parties.length !== 1 || parties[0] !== account.partyId) {
      throw unauthorized("Reads are filtered to this account's party only.");
    }
    const partyFilter = filtersByParty[account.partyId];
    if (!isRecord(partyFilter)) throw badParams("The party filter is invalid.");
    let filterCopy: Record<string, unknown>;
    try {
      filterCopy = JSON.parse(JSON.stringify(partyFilter)) as Record<
        string,
        unknown
      >;
    } catch {
      throw badParams("The party filter is invalid.");
    }
    for (const value of [body["verbose"], eventFormat["verbose"]]) {
      if (value !== undefined && typeof value !== "boolean") {
        throw badParams("verbose must be a boolean.");
      }
    }
    const offset = body["activeAtOffset"];
    // Required, so every read is a snapshot. The unpaged read is bounded by the participant's
    // `http-list-max-elements-limit`, which refuses a snapshot with more matches.
    if (
      typeof offset !== "number" ||
      !Number.isSafeInteger(offset) ||
      offset < 0
    ) {
      throw badParams("activeAtOffset must be a non-negative integer.");
    }
    const pageSize = body["maxPageSize"];
    if (
      pageSize !== undefined &&
      (typeof pageSize !== "number" ||
        !Number.isSafeInteger(pageSize) ||
        pageSize < 1 ||
        pageSize > maxPageSize)
    ) {
      throw badParams(`maxPageSize must be from 1 to ${String(maxPageSize)}.`);
    }
    const pageToken = body["pageToken"];
    if (
      pageToken !== undefined &&
      (typeof pageToken !== "string" || pageToken.length > 4_096)
    ) {
      throw badParams("pageToken is invalid.");
    }
    return {
      activeAtOffset: offset,
      ...(body["verbose"] !== undefined ? { verbose: body["verbose"] } : {}),
      eventFormat: {
        filtersByParty: { [account.partyId]: filterCopy },
        ...(eventFormat["verbose"] !== undefined
          ? { verbose: eventFormat["verbose"] }
          : {}),
      },
      // A paged read always carries a page size, so an omitted one cannot bypass the configured cap.
      ...(paged ? { maxPageSize: pageSize ?? maxPageSize } : {}),
      ...(pageToken !== undefined ? { pageToken } : {}),
    };
  }

  /**
   * A prepare or read the ledger port failed: `{ code }` with a CIP-0103 code is kept; otherwise the error is
   * classified, and the response says why in `data` (never the port's message, which may name contracts or parties).
   * For a prepare, an invalid command is -32602 and a ledger refusal -32003 (nothing was submitted); a rate limit is
   * -32005; anything else -32603.
   */
  function ledgerFailure(
    error: unknown,
    message: string,
    extra?: Readonly<Record<string, unknown>>,
    read = false,
  ): CantonPrivyCip103Error {
    const cause = classifyLedgerFailure(error);
    const data = { ...causeData(cause), ...extra };
    if (isRecord(error) && isCantonPrivyCip103ErrorCode(error["code"])) {
      return fail(
        error["code"],
        boundedText(error["message"]) ?? message,
        data,
        error,
      );
    }
    switch (cause.category) {
      case "rate-limited":
        return fail(
          CODES.limitExceeded,
          "The ledger rate-limited the request.",
          data,
          error,
        );
      case "invalid-command":
        return read
          ? fail(CODES.internalError, message, data, error)
          : fail(
              CODES.invalidParams,
              `${message} The ledger found the command invalid.`,
              data,
              error,
            );
      case "ledger-rejected":
        return read
          ? fail(CODES.internalError, message, data, error)
          : fail(
              CODES.transactionRejected,
              cause.cantonErrorId !== undefined
                ? `${message} The ledger refused it (${cause.cantonErrorId}).`
                : `${message} The ledger refused it.`,
              data,
              error,
            );
      case "timeout":
        return fail(
          CODES.internalError,
          `${message} The ledger did not answer in time.`,
          data,
          error,
        );
      case "unavailable":
        return fail(
          CODES.internalError,
          `${message} The ledger is unavailable.`,
          data,
          error,
        );
      case "schema":
        return fail(
          CODES.internalError,
          `${message} The ledger client refused the request or its answer.`,
          data,
          error,
        );
      default:
        return fail(CODES.internalError, message, data, error);
    }
  }

  return { handle };
}

export {
  createCantonPrivyServer,
  type CantonPrivyServer,
  type CantonPrivyServerAllocateInput,
  type CantonPrivyServerCaller,
  type CantonPrivyServerOptions,
  type CantonPrivyServerErrorEvent,
} from "./server/handler.js";
export {
  createInMemoryCantonPrivyRateLimiter,
  type CantonPrivyRateLimiter,
} from "./server/rate-limit.js";
