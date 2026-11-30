/**
 * `@fairmint/canton-privy-sdk/privy-node`: a ready-made {@link PrivyManagedWalletAdapter} over `@privy-io/node`'s
 * `PrivyClient`, for the `privy-managed` wallet kind, single-key and organization (key-quorum) wallets alike, and
 * {@link createPrivyNodeOrganizationQuorum}, which creates an organization's key quorum and the policy it owns. Server
 * only.
 *
 * The app passes its own `PrivyClient`, so this entry imports `@privy-io/node` for its types only: it loads without the
 * package. `@privy-io/node` (>= 0.42.0, the first release with the `canton` chain type) is an optional peer dependency;
 * the root, `/browser` and `/server` entries never import it.
 *
 * The adapter is thin: it maps Privy's wallets and intents onto {@link PrivyManagedWalletRecord} and
 * {@link PrivyIntentRecord}, refuses answers it cannot read, and leaves every other check (key, chain, address,
 * external ID, owner key or quorum and its members, additional signers, policy set, intent resource, hash and update) to
 * the core.
 * Its errors never carry Privy's error (whose message echoes the response body), the request headers, the app secret,
 * a member's access token or the authorization key: only `safeContext.privyStatus`.
 */
import type {
  AuthorizationContext,
  IntentResponse,
  KeyQuorum,
  Policy,
  PrivyIntentsService,
  PrivyPoliciesService,
  PrivyWalletsService,
  Wallet,
} from "@privy-io/node";
import type {
  IntentListParams,
  IntentStatus,
  KeyQuorumCreateParams,
  KeyQuorumUpdateIntentResponse,
} from "@privy-io/node/resources";

import { base64ToBytes, bytesToBase64 } from "./core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorPhase,
  type CantonPrivySafeContext,
} from "./core/errors.js";
import {
  deriveCantonPrivyStableId,
  privyCantonPublicKeyToBase64,
} from "./core/privy-keys.js";
import type {
  NonEmptyStrings,
  PrivyIntentApproval,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyKeyQuorumUpdateIntentRecord,
  PrivyManagedAuthorizationKeyRef,
  PrivyManagedWalletAdapter,
  PrivyManagedWalletRecord,
} from "./server/managed/types.js";

/** The part of `@privy-io/node`'s `PrivyClient` this entry calls. A `PrivyClient` is one. */
export interface PrivyNodeClient {
  wallets(): {
    list(
      query: { readonly external_id: string; readonly include_archived: true },
      options?: { signal?: AbortSignal },
    ): PromiseLike<{ readonly data: readonly Wallet[] }>;
    create(input: PrivyWalletsService.CreateInput): PromiseLike<Wallet>;
    rawSign(
      walletId: string,
      input: PrivyWalletsService.RawSignInput,
    ): PromiseLike<{ readonly encoding: string; readonly signature: string }>;
  };
  keyQuorums(): {
    get(
      keyQuorumId: string,
      options?: { signal?: AbortSignal },
    ): PromiseLike<KeyQuorum>;
    create(input: KeyQuorumCreateParams): PromiseLike<KeyQuorum>;
  };
  policies(): {
    create(input: PrivyPoliciesService.CreateInput): PromiseLike<Policy>;
  };
  intents(): {
    rawSign(
      walletId: string,
      input: PrivyIntentsService.RawSignInput,
    ): PromiseLike<IntentResponse>;
    get(
      intentId: string,
      options?: { signal?: AbortSignal },
    ): PromiseLike<IntentResponse>;
    authorize(
      intentId: string,
      input: PrivyIntentsService.AuthorizeInput,
    ): PromiseLike<IntentResponse>;
    reject(
      intentId: string,
      options?: { signal?: AbortSignal },
    ): PromiseLike<IntentResponse>;
    updateKeyQuorum(
      keyQuorumId: string,
      input: PrivyIntentsService.UpdateKeyQuorumInput,
    ): PromiseLike<KeyQuorumUpdateIntentResponse>;
    /** Every page, as `PrivyClient`'s listing iterates them. */
    list(
      query: IntentListParams,
      options?: { signal?: AbortSignal },
    ): AsyncIterable<IntentResponse>;
  };
}

export interface PrivyNodeManagedWalletAdapterOptions {
  /** The app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`). Keep its `logLevel` below `debug`. */
  readonly client: PrivyNodeClient;
  /**
   * The Privy authorization context that signs for an authorization key reference (the wallet's
   * `authorizationKey.keyRef`, or a quorum member key the core names): `{ authorization_private_keys: [pkcs8Base64] }`,
   * or `{ sign_fns: [...] }` for a key held in a KMS. Called for each signature or approval; `undefined` (an unknown
   * `keyRef`) refuses with `AUTHORIZATION_KEY_UNAVAILABLE` before Privy is called. The SDK never stores what it
   * returns.
   */
  readonly authorizationContext: (
    keyRef: string,
  ) =>
    | AuthorizationContext
    | undefined
    | Promise<AuthorizationContext | undefined>;
}

/**
 * A {@link PrivyManagedWalletAdapter} over `@privy-io/node`:
 *
 * - `findWalletByExternalId` lists Privy's wallets by `external_id`, archived ones included, for any chain type. Two
 *   wallets for one ID are `PRIVY_INVALID_RESPONSE`; an archived wallet is `WALLET_OWNERSHIP_MISMATCH` (restored in
 *   Privy, never replaced).
 * - A wallet of any chain type but `canton` is `PRIVY_INVALID_RESPONSE`, before any signing (the core's exact address
 *   check refuses one too). A wallet whose key was ever exported or imported, one derived from another wallet (Privy's
 *   `parent_wallet_id`: an HD wallet sharing its root's seed, whose owner may differ), or one with no owner, is
 *   `WALLET_OWNERSHIP_MISMATCH`: the wallet's key must not be shared with another wallet. So is an additional signer
 *   with a non-empty `override_policy_ids` (a policy Privy enforces for that signer instead of the wallet's, which the
 *   core's exact policy check would not cover); a malformed one is `PRIVY_INVALID_RESPONSE`.
 * - The owner is read from the wallet's key quorum (`owner_id`): exactly one authorization key, threshold 1 (or none),
 *   no users and no nested quorums is a single-key owner (`ownerAuthorizationPublicKeyDerBase64`); anything else is
 *   reported as `ownerKeyQuorum` (ID, threshold, user IDs, keys, nested quorum IDs), and Privy's `additional_signers`
 *   as `additionalSignerIds`. The core checks either exactly against the configured wallet, so an organization quorum
 *   of exactly one authorization key and nobody else reads as a single-key owner and is refused for a `keyQuorum`
 *   wallet (fail-safe). A quorum without `authorization_threshold` reads as threshold 1, the weakest reading, so it
 *   never matches a stricter configured quorum. An answer this cannot read is `PRIVY_INVALID_RESPONSE`.
 * - `createWallet` creates a `canton` wallet owned by `owner.public_key`; `createKeyQuorumWallet` one owned by the key
 *   quorum (`owner_id`) with the additional signers; both with the policy IDs and the idempotency key.
 * - `rawSign` sends `{ hash: "0x" + payloadHex }` (no rehash, no prefix) with the idempotency key, the request expiry and
 *   an authorization context: the wallet key reference's for a single-key wallet; for a key quorum exactly the
 *   approvals the core gives (`user_jwts`, plus the context of each quorum key reference, never the wallet's own key
 *   otherwise), refused before any request when there are none.
 * - The intent methods: `createRawSignIntent` (`intents.rawSign` with the expiry as `request_expiry`; Privy offers no
 *   idempotency key for intents), `createKeyQuorumUpdateIntent` (`intents.updateKeyQuorum` with the quorum's whole end
 *   state, `key_quorum_ids: []`, never `display_name`, and the expiry as `request_expiry`), `getIntent`,
 *   `authorizeIntent` (one member: a user's access token or a key reference's context, exactly one), `rejectIntent` and
 *   `listIntents` (`intents.list` by `resource_id`, `status` and `intent_type`, every page, at most 1,000 intents). Every
 *   answer needs an ID, a resource, a known status and a numeric `expires_at` (milliseconds). A `RAW_SIGN` intent maps
 *   to a raw-sign record (an executed one carries its signature at `action_result.response_body.data.signature`); a
 *   `KEY_QUORUM` `PATCH` whose body this reads to a key-quorum update record (an executed one needs a 2xx
 *   `action_result.status_code`); any other intent (a wallet or policy intent, a key-quorum delete, an update body with
 *   other fields) to an `OTHER` record, which never matches a ticket. Approvals name who signed: user IDs and key
 *   members' public keys. Anything else is `PRIVY_INVALID_RESPONSE`, never a closed intent.
 * - A Privy failure is `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` (the HTTP status) only, and no `cause`.
 *
 * What ran live: apiv2's own organization adapter (not this one) verified on Privy's DevNet the request shapes and
 * these response facts: the signature at `action_result.response_body.data.signature`, `expires_at` in milliseconds
 * equal to the requested expiry, intent type `RAW_SIGN`, the approvals read through the owner `key_quorum` entry, the
 * quorum-owned policy shape and key-quorum create deduplication. This adapter itself, including the synchronous quorum
 * `rawSign` and the key-reference `authorizeIntent`, is tested against a fake Privy only until it runs on DevNet.
 */
export function createPrivyNodeManagedWalletAdapter(
  options: PrivyNodeManagedWalletAdapterOptions,
): PrivyManagedWalletAdapter {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function" ||
    typeof options.client.keyQuorums !== "function" ||
    typeof options.client.intents !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "client must be a PrivyClient from @privy-io/node.",
    );
  }
  if (typeof options.authorizationContext !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "authorizationContext must be a function of the authorization key reference.",
    );
  }
  const { client, authorizationContext } = options;

  /** The context for one key reference, or `AUTHORIZATION_KEY_UNAVAILABLE` (never the app's failure or the ref). */
  async function keyContext(keyRef: unknown): Promise<AuthorizationContext> {
    if (typeof keyRef !== "string") throw authorizationKeyUnavailable();
    let context: AuthorizationContext | undefined;
    try {
      context = await authorizationContext(keyRef);
    } catch {
      throw authorizationKeyUnavailable();
    }
    if (!hasAuthorization(context)) throw authorizationKeyUnavailable();
    return context;
  }

  async function toRecord(
    wallet: Wallet,
    signal: AbortSignal | undefined,
  ): Promise<PrivyManagedWalletRecord> {
    if (!isRecord(wallet)) throw invalidWallet();
    // Only Privy's canton wallet: its address is the key's Canton fingerprint (which the core checks exactly).
    if (wallet.chain_type !== "canton") {
      throw new CantonPrivyError(
        "PRIVY_INVALID_RESPONSE",
        "wallet",
        "The managed Privy wallet is not a canton wallet.",
      );
    }
    // Privy always answers the wallet's signers (an array, empty when there are none). Anything else is an unexpected
    // response, never an affirmative "no signers".
    const additionalSigners: unknown = wallet.additional_signers;
    if (!Array.isArray(additionalSigners)) throw invalidWallet();
    let signerOverridesPolicy = false;
    const additionalSignerIds = additionalSigners.map((signer: unknown) => {
      const signerId = isRecord(signer) ? signer.signer_id : undefined;
      if (typeof signerId !== "string" || !signerId) throw invalidWallet();
      // A signer's `override_policy_ids` is the policy Privy enforces for that signer instead of the wallet's
      // `policy_ids`, so the core's exact policy check would not cover it. The core's config has no overrides.
      const overrides: unknown = (signer as Record<string, unknown>)
        .override_policy_ids;
      if (overrides != null) {
        if (
          !Array.isArray(overrides) ||
          !overrides.every(
            (policyId: unknown) => typeof policyId === "string" && policyId,
          )
        ) {
          throw invalidWallet();
        }
        if (overrides.length > 0) signerOverridesPolicy = true;
      }
      return signerId;
    });
    if (signerOverridesPolicy) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The managed Privy wallet has an additional signer with its own policy override.",
      );
    }
    if (
      typeof wallet.owner_id !== "string" ||
      !wallet.owner_id ||
      // The key left (or came from outside) Privy's custody, where its policies do not bind it.
      wallet.exported_at != null ||
      wallet.imported_at != null ||
      // An HD-derived wallet shares its seed with the root wallet, whose owner and policies may differ.
      wallet.parent_wallet_id != null
    ) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The managed Privy wallet has no owner quorum, or its key was exported, imported or derived from another wallet.",
      );
    }
    // An archived wallet is still the resource's wallet: refuse it rather than let the core create a replacement (a
    // new key, so a new party).
    if (wallet.archived_at != null) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The managed Privy wallet is archived; restore it in Privy (it is never replaced).",
      );
    }
    let quorum: KeyQuorum;
    try {
      quorum = await client
        .keyQuorums()
        .get(wallet.owner_id, signal ? { signal } : undefined);
    } catch (error) {
      throw privyFailure(error, "wallet", "wallet owner lookup");
    }
    const owner = readKeyQuorum(quorum, wallet.owner_id);
    let publicKeyBase64: string;
    try {
      publicKeyBase64 = privyCantonPublicKeyToBase64(wallet.public_key ?? "");
    } catch {
      throw invalidWallet();
    }
    const [onlyKey] = owner.authorizationPublicKeysDerBase64;
    const singleKey =
      onlyKey !== undefined &&
      owner.authorizationPublicKeysDerBase64.length === 1 &&
      owner.threshold === 1 &&
      owner.userIds.length === 0 &&
      (owner.nestedKeyQuorumIds ?? []).length === 0;
    return {
      walletId: wallet.id,
      externalId: wallet.external_id ?? "",
      address: wallet.address,
      publicKeyBase64,
      ...(singleKey
        ? { ownerAuthorizationPublicKeyDerBase64: onlyKey }
        : { ownerKeyQuorum: owner }),
      additionalSignerIds,
      policyIds: (Array.isArray(wallet.policy_ids)
        ? wallet.policy_ids
        : []) as unknown as NonEmptyStrings,
    };
  }

  /**
   * Calls one intent method and maps its answer. A failing `sign_fns` signer (a KMS key) is the app's signing key, not
   * Privy, and may be transient.
   */
  async function intentCall(
    call: () => PromiseLike<IntentResponse>,
    action: string,
    signFnFailed: () => boolean = () => false,
  ): Promise<PrivyIntentRecord> {
    let raw: unknown;
    try {
      raw = await call();
    } catch (error) {
      if (signFnFailed()) throw signFnFailure();
      throw privyFailure(error, "raw-sign", action);
    }
    return toIntentRecord(raw);
  }

  return {
    async findWalletByExternalId({ externalId, signal }) {
      let wallets: readonly Wallet[];
      try {
        // Archived wallets included: Privy hides them by default, and a hidden wallet would be replaced.
        const page = await client
          .wallets()
          .list(
            { external_id: externalId, include_archived: true },
            signal ? { signal } : undefined,
          );
        wallets = page.data;
      } catch (error) {
        throw privyFailure(error, "wallet", "wallet lookup");
      }
      if (!Array.isArray(wallets)) throw invalidWallet();
      if (wallets.length > 1) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "wallet",
          "Privy returned more than one wallet for one external ID.",
        );
      }
      const [wallet] = wallets;
      return wallet === undefined ? null : toRecord(wallet, signal);
    },

    async createWallet(input) {
      let created: Wallet;
      try {
        // Privy's create takes no abort signal; the core races the abort itself.
        created = await client.wallets().create({
          chain_type: "canton",
          external_id: input.externalId,
          display_name: input.displayName,
          owner: { public_key: input.ownerAuthorizationPublicKeyDerBase64 },
          policy_ids: [...input.policyIds],
          idempotency_key: input.idempotencyKey,
        });
      } catch (error) {
        throw privyFailure(error, "wallet", "wallet creation");
      }
      return toRecord(created, input.signal);
    },

    async createKeyQuorumWallet(input) {
      let created: Wallet;
      try {
        created = await client.wallets().create({
          chain_type: "canton",
          external_id: input.externalId,
          display_name: input.displayName,
          owner_id: input.ownerKeyQuorumId,
          additional_signers: input.additionalSignerIds.map((signer_id) => ({
            signer_id,
          })),
          policy_ids: [...input.policyIds],
          idempotency_key: input.idempotencyKey,
        });
      } catch (error) {
        throw privyFailure(error, "wallet", "wallet creation");
      }
      return toRecord(created, input.signal);
    },

    async rawSign(input) {
      let context: AuthorizationContext;
      if (input.quorum === undefined) {
        context = await keyContext(input.authorizationKeyRef);
      } else {
        // Exactly the approvals the core gives: the members' tokens and the quorum key references (the app's key only
        // when the core names it), never the wallet's `authorizationKeyRef` on its own.
        const { userJwts, authorizationKeyRefs } = readQuorumApprovals(
          input.quorum,
        );
        const contexts: AuthorizationContext[] = [];
        for (const keyRef of authorizationKeyRefs) {
          contexts.push(await keyContext(keyRef));
        }
        context = mergeContexts([
          ...(userJwts.length > 0 ? [{ user_jwts: [...userJwts] }] : []),
          ...contexts,
        ]);
      }
      const tracked = trackSignFns(context);
      let response: { readonly encoding: string; readonly signature: string };
      try {
        // Privy's rawSign takes no abort signal; the core races the abort itself.
        response = await client.wallets().rawSign(input.walletId, {
          params: { hash: `0x${input.payloadHex}` },
          idempotency_key: input.idempotencyKey,
          request_expiry: Date.parse(input.expiresAt),
          authorization_context: tracked.context,
        });
      } catch (error) {
        // @privy-io/node calls the context's `sign_fns` (a KMS key) before any HTTP request. No cause: a KMS error may
        // name its key handle.
        if (tracked.failed()) throw signFnFailure();
        throw privyFailure(error, "raw-sign", "raw signing");
      }
      if (
        !isRecord(response) ||
        response.encoding !== "hex" ||
        typeof response.signature !== "string"
      ) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "raw-sign",
          "Privy raw signing returned an invalid response.",
        );
      }
      return { signatureHex: response.signature };
    },

    async createRawSignIntent({ walletId, payloadHex, expiresAt }) {
      const requestExpiry = Date.parse(expiresAt);
      if (!Number.isFinite(requestExpiry)) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "expiresAt must be an ISO timestamp.",
        );
      }
      // Privy's intent create takes no abort signal or idempotency key; the core races the abort itself.
      return intentCall(
        () =>
          client.intents().rawSign(walletId, {
            params: { hash: `0x${payloadHex}` },
            request_expiry: requestExpiry,
          }),
        "intent creation",
      );
    },

    async getIntent({ intentId, signal }) {
      return intentCall(
        () => client.intents().get(intentId, signal ? { signal } : undefined),
        "intent lookup",
      );
    },

    async authorizeIntent({ intentId, authorizationKeyRef, userJwt }) {
      if ((authorizationKeyRef === undefined) === (userJwt === undefined)) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "An intent approval is one member's: an authorizationKeyRef or a userJwt, exactly one.",
        );
      }
      let context: AuthorizationContext;
      if (userJwt !== undefined) {
        if (typeof userJwt !== "string" || !userJwt) {
          // Never quote the value: it is an access token.
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "userJwt must be a member's access token.",
          );
        }
        context = { user_jwts: [userJwt] };
      } else {
        context = await keyContext(authorizationKeyRef);
      }
      const tracked = trackSignFns(context);
      // Privy's authorize takes no abort signal; the core races the abort itself.
      return intentCall(
        () =>
          client
            .intents()
            .authorize(intentId, { authorization_context: tracked.context }),
        "intent approval",
        tracked.failed,
      );
    },

    async rejectIntent({ intentId, signal }) {
      return intentCall(
        () =>
          client.intents().reject(intentId, signal ? { signal } : undefined),
        "intent rejection",
      );
    },

    async createKeyQuorumUpdateIntent({
      keyQuorumId,
      threshold,
      userIds,
      authorizationPublicKeysDerBase64,
      expiresAt,
    }) {
      const requestExpiry = Date.parse(expiresAt);
      if (!Number.isFinite(requestExpiry)) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "expiresAt must be an ISO timestamp.",
        );
      }
      // The whole end state, so the update means the same whatever Privy's PATCH keeps; never `display_name`, which the
      // app may use to tell its organizations apart. Privy's intent create takes no abort signal; the core races it.
      return intentCall(
        () =>
          client.intents().updateKeyQuorum(keyQuorumId, {
            authorization_threshold: threshold,
            user_ids: [...userIds],
            public_keys: [...authorizationPublicKeysDerBase64],
            key_quorum_ids: [],
            request_expiry: requestExpiry,
          }),
        "key quorum intent creation",
      );
    },

    async listIntents({ resourceId, status, intentType, signal }) {
      const records: PrivyIntentRecord[] = [];
      try {
        for await (const intent of client.intents().list(
          {
            resource_id: resourceId,
            ...(status !== undefined ? { status } : {}),
            ...(intentType !== undefined ? { intent_type: intentType } : {}),
          },
          signal ? { signal } : undefined,
        )) {
          if (records.length >= MAX_LISTED_INTENTS) {
            throw new CantonPrivyError(
              "PRIVY_INVALID_RESPONSE",
              "raw-sign",
              `Privy listed more than ${String(MAX_LISTED_INTENTS)} intents for one resource.`,
            );
          }
          records.push(toIntentRecord(intent));
        }
      } catch (error) {
        throw privyFailure(error, "raw-sign", "intent listing");
      }
      return records;
    },
  };
}

/** {@link createPrivyNodeOrganizationQuorum}'s answer, ready for a {@link CantonPrivyManagedWallet}. */
export interface PrivyNodeOrganizationQuorum {
  /** The wallet's `keyQuorum`. */
  readonly keyQuorum: PrivyKeyQuorumOwner;
  /** The Privy policy the quorum owns: the wallet policy's `privyPolicyIds: [policyId]`. */
  readonly policyId: string;
  /** The quorum's display name at Privy: the caller's `displayName`, shortened to fit, then the organization's suffix. */
  readonly displayName: string;
}

/** The longest key quorum display name Privy accepted (apiv2's organizations, DevNet). */
const MAX_QUORUM_DISPLAY_NAME = 50;
/** Privy's limit for a policy name. */
const MAX_POLICY_NAME = 100;
/** The longest `organizationId` accepted. */
const MAX_ORGANIZATION_ID = 256;
/** How many characters of the organization ID's hash the quorum's display name carries (60 bits). */
const ORGANIZATION_SUFFIX_LENGTH = 10;

/**
 * Creates an organization's Privy key quorum of users (`keyQuorums.create({ user_ids, authorization_threshold,
 * display_name })`) and a `canton` policy that quorum owns, which allows every signature: Privy cannot judge a canton
 * signature, so the content check is the wallet's `policy` and the backend's command policy, and owning the policy
 * means the app secret alone cannot change it. Returns the `keyQuorum` and the policy ID for the organization's
 * `CantonPrivyManagedWallet` (`keyQuorum`, `policy.privyPolicyIds: [policyId]`), whose wallet
 * `createCantonPrivyOrganizationWallet` then creates.
 *
 * Users only: the app's authorization key is never a member here. `threshold` is from 1 to the number of users.
 * One user at threshold 1 is accepted and discouraged, as is a threshold every user must meet: the party's key can
 * never be rotated, so losing signers below the threshold loses the wallet, its party and everything it holds. Prefer
 * a backup signer (a threshold below the number of users). The policy is the app's; the SDK enforces none.
 *
 * Privy deduplicates key quorum creates: a create identical to an earlier one (same users, threshold and display name)
 * answers the earlier quorum (seen live by apiv2). So `organizationId`, the app's own stable and unique ID for the
 * organization, is required: Privy's display name is `displayName` (shortened to fit Privy's 50 characters) then
 * ` · ` and a short hash of `organizationId`, so two organizations with the same name, users and threshold get two
 * quorums, never one shared quorum, and a retry for one organization answers its own quorum. When the policy cannot be
 * created after the quorum was, the error's `safeContext.keyQuorumId` names the quorum, and passing it back as
 * `keyQuorumId` resumes with that quorum (checked against `userIds`, `threshold`, no keys or nested quorums, and the
 * display name this call builds, so another organization's quorum is refused) instead of creating another. The policy
 * create carries an idempotency key of the quorum, `organizationId` and `policyName`, so a retry within Privy's 24
 * hours answers the same policy.
 */
export async function createPrivyNodeOrganizationQuorum(input: {
  readonly client: Pick<PrivyNodeClient, "keyQuorums" | "policies">;
  /** The members' Privy user IDs (DIDs), distinct. */
  readonly userIds: readonly string[];
  readonly threshold: number;
  /**
   * The app's own stable, unique ID for the organization (at most 256 characters, no surrounding whitespace). Its hash
   * ends the quorum's display name, and it is part of the policy's idempotency key.
   */
  readonly organizationId: string;
  /**
   * The organization's name for Privy's dashboard, at most 50 characters; shortened so the organization's suffix fits
   * (see the result's `displayName`).
   */
  readonly displayName: string;
  /** The policy's name in Privy's dashboard, at most 100 characters. */
  readonly policyName: string;
  /** A quorum this call created before for this organization, whose policy could not be created: resume with it. */
  readonly keyQuorumId?: string;
}): Promise<PrivyNodeOrganizationQuorum> {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (
    !isRecord(input) ||
    !isRecord(input.client) ||
    typeof input.client.keyQuorums !== "function" ||
    typeof input.client.policies !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const { client, threshold } = input;
  const userIds: unknown = input.userIds;
  if (
    !Array.isArray(userIds) ||
    userIds.length === 0 ||
    !userIds.every(
      (id: unknown) => typeof id === "string" && id.trim() === id && id !== "",
    ) ||
    new Set(userIds).size !== userIds.length
  ) {
    throw invalid("userIds must be distinct, non-empty Privy user IDs.");
  }
  const members = [...(userIds as string[])];
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > members.length
  ) {
    throw invalid(
      "threshold must be an integer from 1 to the number of users.",
    );
  }
  const organizationId: unknown = input.organizationId;
  if (
    typeof organizationId !== "string" ||
    !organizationId ||
    organizationId.trim() !== organizationId ||
    organizationId.length > MAX_ORGANIZATION_ID ||
    /[\r\n]/u.test(organizationId)
  ) {
    throw invalid(
      `organizationId must be the organization's own ID: 1 to ${String(MAX_ORGANIZATION_ID)} characters on one line, without surrounding whitespace.`,
    );
  }
  const displayName = organizationQuorumName(
    boundedName(input.displayName, MAX_QUORUM_DISPLAY_NAME, "displayName"),
    organizationId,
  );
  const policyName = boundedName(
    input.policyName,
    MAX_POLICY_NAME,
    "policyName",
  );
  if (
    input.keyQuorumId !== undefined &&
    (typeof input.keyQuorumId !== "string" || !input.keyQuorumId.trim())
  ) {
    throw invalid("keyQuorumId must be a Privy key quorum ID.");
  }

  let keyQuorum: PrivyKeyQuorumOwner;
  if (input.keyQuorumId !== undefined) {
    const keyQuorumId = input.keyQuorumId.trim();
    let quorum: KeyQuorum;
    try {
      quorum = await client.keyQuorums().get(keyQuorumId);
    } catch (error) {
      throw privyFailure(error, "wallet", "key quorum lookup", {
        keyQuorumId,
      });
    }
    const found = readKeyQuorum(quorum, keyQuorumId);
    if (
      found.threshold !== threshold ||
      found.authorizationPublicKeysDerBase64.length > 0 ||
      (found.nestedKeyQuorumIds ?? []).length > 0 ||
      found.userIds.length !== members.length ||
      !members.every((id) => found.userIds.includes(id))
    ) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The key quorum does not have exactly these users and threshold, and no other members.",
        { safeContext: { keyQuorumId } },
      );
    }
    // Privy's display name carries the organization's suffix: a quorum built for another organization is not this one's.
    if (!isRecord(quorum) || quorum.display_name !== displayName) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "The key quorum was not created for this organization.",
        { safeContext: { keyQuorumId } },
      );
    }
    keyQuorum = ownerOf(found);
  } else {
    let quorum: KeyQuorum;
    try {
      quorum = await client.keyQuorums().create({
        user_ids: members,
        authorization_threshold: threshold,
        display_name: displayName,
      });
    } catch (error) {
      throw privyFailure(error, "wallet", "key quorum creation");
    }
    const id: unknown = isRecord(quorum) ? quorum.id : undefined;
    if (typeof id !== "string" || !id) throw invalidQuorum();
    keyQuorum = ownerOf(readKeyQuorum(quorum, id));
  }

  const { keyQuorumId } = keyQuorum;
  let policy: Policy;
  try {
    policy = await client.policies().create({
      version: "1.0",
      name: policyName,
      chain_type: "canton",
      owner_id: keyQuorumId,
      rules: [
        {
          name: policyName,
          method: "*",
          action: "ALLOW",
          // Privy requires a condition; this one always holds.
          conditions: [
            {
              field_source: "system",
              field: "current_unix_timestamp",
              operator: "gt",
              value: "0",
            },
          ],
        },
      ],
      idempotency_key: deriveCantonPrivyStableId("privy_org_policy", [
        keyQuorumId,
        organizationId,
        policyName,
      ]),
    });
  } catch (error) {
    throw privyFailure(error, "wallet", "policy creation", { keyQuorumId });
  }
  const policyId: unknown = isRecord(policy) ? policy.id : undefined;
  if (typeof policyId !== "string" || !policyId) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "wallet",
      "Privy returned an invalid policy.",
      { safeContext: { keyQuorumId } },
    );
  }
  return Object.freeze({ keyQuorum, policyId, displayName });
}

/**
 * The {@link PrivyManagedAuthorizationKeyRef} of a Privy authorization private key (base64 PKCS#8 P-256, as Privy's
 * dashboard and `generateP256KeyPair` give it; whitespace and a `wallet-auth:` prefix are ignored): its public key, as
 * the base64 DER SPKI Privy names the wallet's owner with. The private key is neither returned nor kept.
 */
export async function privyNodeAuthorizationKey(input: {
  readonly keyRef: string;
  readonly privateKey: string;
}): Promise<PrivyManagedAuthorizationKeyRef> {
  const unavailable = () =>
    new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The Privy authorization private key must be a base64 PKCS#8 P-256 key.",
    );
  if (!isRecord(input) || typeof input.keyRef !== "string") {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "An authorization keyRef is required.",
    );
  }
  const keyRef = input.keyRef.trim();
  if (!keyRef) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "An authorization keyRef is required.",
    );
  }
  if (typeof input.privateKey !== "string") throw unavailable();
  try {
    const der = base64ToBytes(
      input.privateKey.replace(/\s/gu, "").replace(/^wallet-auth:/u, ""),
    );
    const algorithm = { name: "ECDSA", namedCurve: "P-256" } as const;
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(der).buffer,
      algorithm,
      true,
      ["sign"],
    );
    const { d: _private, ...jwk } = await globalThis.crypto.subtle.exportKey(
      "jwk",
      privateKey,
    );
    const publicKey = await globalThis.crypto.subtle.importKey(
      "jwk",
      { ...jwk, key_ops: ["verify"] },
      algorithm,
      true,
      ["verify"],
    );
    const spki = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("spki", publicKey),
    );
    return { keyRef, publicKeyDerBase64: bytesToBase64(spki) };
  } catch {
    throw unavailable();
  }
}

/**
 * Privy's key quorum (`key-quorums.get` or `create`) as the core reads it, strictly: an ID equal to the one asked for,
 * a positive integer threshold (none reads as 1), and arrays of non-empty strings for users, keys and nested quorums.
 * `PRIVY_INVALID_RESPONSE` otherwise.
 */
function readKeyQuorum(
  quorum: unknown,
  expectedId: string,
): PrivyKeyQuorumRecord {
  if (!isRecord(quorum) || quorum.id !== expectedId) throw invalidQuorum();
  const strings = (value: unknown, nullable: boolean): string[] => {
    if (value == null && nullable) return [];
    if (!Array.isArray(value)) throw invalidQuorum();
    return value.map((entry: unknown) => {
      if (typeof entry !== "string" || !entry) throw invalidQuorum();
      return entry;
    });
  };
  const keys: unknown = quorum.authorization_keys;
  const authorizationPublicKeysDerBase64 = strings(
    Array.isArray(keys)
      ? keys.map((key: unknown) => (isRecord(key) ? key.public_key : undefined))
      : keys,
    true,
  );
  const threshold: unknown = quorum.authorization_threshold ?? 1;
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1
  ) {
    throw invalidQuorum();
  }
  return {
    keyQuorumId: expectedId,
    threshold,
    userIds: strings(quorum.user_ids, true),
    authorizationPublicKeysDerBase64,
    nestedKeyQuorumIds: strings(quorum.key_quorum_ids, true),
  };
}

/** A key quorum record without its (empty) nested quorums: the wallet's `keyQuorum`. */
function ownerOf(record: PrivyKeyQuorumRecord): PrivyKeyQuorumOwner {
  return Object.freeze({
    keyQuorumId: record.keyQuorumId,
    threshold: record.threshold,
    userIds: Object.freeze([...record.userIds]),
    authorizationPublicKeysDerBase64: Object.freeze([
      ...record.authorizationPublicKeysDerBase64,
    ]),
  });
}

/** The core's quorum approvals for a synchronous signature: at least one, each a non-empty string. */
function readQuorumApprovals(quorum: unknown): {
  readonly userJwts: readonly string[];
  readonly authorizationKeyRefs: readonly string[];
} {
  const userJwts: unknown = isRecord(quorum) ? quorum.userJwts : undefined;
  const authorizationKeyRefs: unknown = isRecord(quorum)
    ? quorum.authorizationKeyRefs
    : undefined;
  const nonEmptyStrings = (value: unknown): value is string[] =>
    Array.isArray(value) &&
    value.every((entry: unknown) => typeof entry === "string" && entry !== "");
  if (!nonEmptyStrings(userJwts) || !nonEmptyStrings(authorizationKeyRefs)) {
    // Never quote the values: they are access tokens.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "quorum must list the members' access tokens and key references.",
    );
  }
  if (userJwts.length === 0 && authorizationKeyRefs.length === 0) {
    throw new CantonPrivyError(
      "QUORUM_APPROVALS_INSUFFICIENT",
      "authorization-key",
      "A key-quorum signature needs its members' approvals; none were given.",
    );
  }
  return { userJwts, authorizationKeyRefs };
}

/** One authorization context of several: every signer of each. */
function mergeContexts(
  contexts: readonly AuthorizationContext[],
): AuthorizationContext {
  const merged: AuthorizationContext = {};
  for (const context of contexts) {
    if (context.authorization_private_keys?.length) {
      merged.authorization_private_keys = [
        ...(merged.authorization_private_keys ?? []),
        ...context.authorization_private_keys,
      ];
    }
    if (context.user_jwts?.length) {
      merged.user_jwts = [...(merged.user_jwts ?? []), ...context.user_jwts];
    }
    if (context.user_auth?.length) {
      merged.user_auth = [...(merged.user_auth ?? []), ...context.user_auth];
    }
    if (context.signatures?.length) {
      merged.signatures = [...(merged.signatures ?? []), ...context.signatures];
    }
    if (context.sign_fns?.length) {
      merged.sign_fns = [...(merged.sign_fns ?? []), ...context.sign_fns];
    }
  }
  return merged;
}

/** The context with its `sign_fns` wrapped, so a failure of the app's own signer is told apart from Privy's. */
function trackSignFns(context: AuthorizationContext): {
  readonly context: AuthorizationContext;
  readonly failed: () => boolean;
} {
  let failed = false;
  if (!Array.isArray(context.sign_fns) || context.sign_fns.length === 0) {
    return { context, failed: () => failed };
  }
  return {
    context: {
      ...context,
      sign_fns: context.sign_fns.map(
        (signFn) => async (payload: Uint8Array) => {
          try {
            return await signFn(payload);
          } catch (error) {
            failed = true;
            throw error;
          }
        },
      ),
    },
    failed: () => failed,
  };
}

/** The most intents `listIntents` reads for one resource. */
const MAX_LISTED_INTENTS = 1_000;

const INTENT_STATUSES: ReadonlySet<string> = new Set<IntentStatus>([
  "pending",
  "processing",
  "executed",
  "failed",
  "expired",
  "rejected",
  "dismissed",
] satisfies readonly PrivyIntentStatus[]);

/**
 * Privy's intent as a {@link PrivyIntentRecord}. Every intent needs its ID, resource, a known status and `expires_at` in
 * milliseconds since the epoch (Privy answers the requested `request_expiry` exactly). A `RAW_SIGN` intent's hash is at
 * `request_details.body.params.hash`, and an executed one's signature at `action_result.response_body.data.signature`,
 * the only place it was ever found. A `KEY_QUORUM` `PATCH` whose body holds only the fields an update sets, each well
 * formed, is a key-quorum update (an executed one needs a 2xx `action_result.status_code`); any other intent is `OTHER`.
 * The core checks the resource, the hash or update, and every status's meaning.
 */
function toIntentRecord(raw: unknown): PrivyIntentRecord {
  if (!isRecord(raw)) throw invalidIntent();
  const { intent_id: intentId, resource_id: resourceId, status } = raw;
  const intentType: unknown = raw.intent_type;
  const expiresAtMs: unknown = raw.expires_at;
  const createdAtMs: unknown = raw.created_at;
  if (
    typeof intentId !== "string" ||
    !intentId ||
    typeof resourceId !== "string" ||
    !resourceId ||
    typeof intentType !== "string" ||
    !intentType ||
    typeof status !== "string" ||
    // A status this does not know is an invalid answer, never a closed intent.
    !INTENT_STATUSES.has(status) ||
    typeof expiresAtMs !== "number" ||
    !Number.isFinite(expiresAtMs) ||
    typeof createdAtMs !== "number" ||
    !Number.isFinite(createdAtMs)
  ) {
    throw invalidIntent();
  }
  const common = {
    intentId,
    status: status as PrivyIntentStatus,
    expiresAtMs,
    createdAtMs,
  };
  // Who approved: required on the intents the core reads (a raw sign, a key-quorum update), never "nobody".
  const approvals = () => ({
    approvals: intentApprovals(raw.authorization_details),
  });
  if (intentType === "RAW_SIGN") {
    const hashHex = field(raw, "request_details", "body", "params", "hash");
    if (typeof hashHex !== "string") throw invalidIntent();
    let signatureHex: string | undefined;
    if (status === "executed") {
      const signature = field(
        raw,
        "action_result",
        "response_body",
        "data",
        "signature",
      );
      if (typeof signature !== "string" || !signature) throw invalidIntent();
      signatureHex = signature;
    }
    return {
      ...common,
      intentType: "RAW_SIGN",
      walletId: resourceId,
      hashHex,
      ...(signatureHex !== undefined ? { signatureHex } : {}),
      ...approvals(),
    };
  }
  const update =
    intentType === "KEY_QUORUM" ? keyQuorumUpdate(raw.request_details) : null;
  if (update === null) {
    return {
      ...common,
      intentType: "OTHER",
      privyIntentType: intentType,
      resourceId,
    };
  }
  const statusCode: unknown = field(raw, "action_result", "status_code");
  if (
    statusCode !== undefined &&
    (typeof statusCode !== "number" || !Number.isSafeInteger(statusCode))
  ) {
    throw invalidIntent();
  }
  if (
    status === "executed" &&
    (statusCode === undefined || statusCode < 200 || statusCode > 299)
  ) {
    throw invalidIntent();
  }
  const executedAtMs: unknown = field(raw, "action_result", "executed_at");
  if (
    executedAtMs !== undefined &&
    (typeof executedAtMs !== "number" || !Number.isFinite(executedAtMs))
  ) {
    throw invalidIntent();
  }
  return {
    ...common,
    intentType: "KEY_QUORUM",
    keyQuorumId: resourceId,
    update,
    ...(statusCode !== undefined ? { actionStatusCode: statusCode } : {}),
    ...(executedAtMs !== undefined ? { executedAtMs } : {}),
    ...approvals(),
  };
}

const KEY_QUORUM_UPDATE_FIELDS: ReadonlySet<string> = new Set([
  "authorization_threshold",
  "user_ids",
  "public_keys",
  "key_quorum_ids",
  "display_name",
]);

/**
 * A key-quorum intent's `PATCH` body as the fields it sets, or null for a delete, another method, an unknown field or a
 * malformed one (the intent is then `OTHER`, which never matches a ticket).
 */
function keyQuorumUpdate(
  details: unknown,
): PrivyKeyQuorumUpdateIntentRecord["update"] | null {
  if (!isRecord(details) || details.method !== "PATCH") return null;
  const body: unknown = details.body;
  if (
    !isRecord(body) ||
    !Object.keys(body).every((key) => KEY_QUORUM_UPDATE_FIELDS.has(key))
  ) {
    return null;
  }
  const strings = (value: unknown): readonly string[] | null | undefined => {
    if (value === undefined) return undefined;
    if (
      !Array.isArray(value) ||
      !value.every((entry: unknown) => typeof entry === "string" && entry)
    ) {
      return null;
    }
    return value as string[];
  };
  const threshold: unknown = body.authorization_threshold;
  const displayName: unknown = body.display_name;
  const userIds = strings(body.user_ids);
  const keys = strings(body.public_keys);
  const nested = strings(body.key_quorum_ids);
  if (
    (threshold !== undefined &&
      (typeof threshold !== "number" || !Number.isSafeInteger(threshold))) ||
    (displayName !== undefined && typeof displayName !== "string") ||
    userIds === null ||
    keys === null ||
    nested === null
  ) {
    return null;
  }
  return {
    ...(typeof threshold === "number" ? { threshold } : {}),
    ...(userIds !== undefined ? { userIds } : {}),
    ...(keys !== undefined ? { authorizationPublicKeysDerBase64: keys } : {}),
    ...(nested !== undefined ? { nestedKeyQuorumIds: nested } : {}),
    ...(typeof displayName === "string" ? { displayName } : {}),
  };
}

/**
 * Privy's `authorization_details`, per quorum: its threshold, how many members approved, and who (user IDs and key
 * members' public keys with a `signed_at`). Privy may report the wallet's owner quorum as one entry whose single member
 * is that `key_quorum`; such an entry is read through to the quorum's own ID, threshold and members (the "1 of 2" a page
 * shows); a nested quorum among that owner quorum's members is `PRIVY_INVALID_RESPONSE`, since the core refuses a
 * wallet whose quorum nests quorums. In any other entry a nested quorum member counts once its threshold is met, and
 * names nobody.
 */
function intentApprovals(details: unknown): PrivyIntentApproval[] {
  if (!Array.isArray(details)) throw invalidIntent();
  const threshold = (value: unknown): number => {
    if (!Number.isSafeInteger(value) || (value as number) < 0) {
      throw invalidIntent();
    }
    return value as number;
  };
  const membersOf = (value: unknown): Record<string, unknown>[] => {
    if (!Array.isArray(value) || !value.every(isRecord)) throw invalidIntent();
    return value as Record<string, unknown>[];
  };
  const signed = (member: Record<string, unknown>): boolean => {
    if (member.type === "user" || member.type === "key") {
      if (member.signed_at !== null && typeof member.signed_at !== "number") {
        throw invalidIntent();
      }
      const id = member.type === "user" ? member.user_id : member.public_key;
      if (typeof id !== "string" || !id) throw invalidIntent();
      return typeof member.signed_at === "number";
    }
    if (member.type === "key_quorum") {
      if (typeof member.threshold_met !== "boolean") throw invalidIntent();
      return member.threshold_met;
    }
    throw invalidIntent();
  };
  const tally = (
    entryThreshold: number,
    members: readonly Record<string, unknown>[],
    keyQuorumId?: string,
  ): PrivyIntentApproval => {
    const approvedMembers = members.filter(signed);
    return Object.freeze({
      threshold: entryThreshold,
      approved: approvedMembers.length,
      ...(keyQuorumId !== undefined ? { keyQuorumId } : {}),
      signedUserIds: Object.freeze(
        approvedMembers
          .filter((member) => member.type === "user")
          .map((member) => member.user_id as string),
      ),
      signedAuthorizationPublicKeysDerBase64: Object.freeze(
        approvedMembers
          .filter((member) => member.type === "key")
          .map((member) => member.public_key as string),
      ),
    });
  };
  return details.map((entry: unknown) => {
    if (!isRecord(entry)) throw invalidIntent();
    const members = membersOf(entry.members);
    const [only] = members;
    if (members.length === 1 && only?.type === "key_quorum") {
      const inner = membersOf(only.members);
      if (inner.some((member) => member.type === "key_quorum")) {
        throw invalidIntent();
      }
      const keyQuorumId: unknown = only.key_quorum_id;
      if (typeof keyQuorumId !== "string" || !keyQuorumId) {
        throw invalidIntent();
      }
      return tally(threshold(only.threshold), inner, keyQuorumId);
    }
    return tally(threshold(entry.threshold), members);
  });
}

/** The value at `path` under `value`, or undefined where a step is not an object. */
function field(value: unknown, ...path: readonly string[]): unknown {
  let current: unknown = value;
  for (const key of path) {
    current = isRecord(current) ? current[key] : undefined;
  }
  return current;
}

/**
 * The key quorum's Privy display name: `name` shortened (never inside a character) so that ` · ` and a short hash of
 * `organizationId` fit Privy's 50 characters. The hash, not the ID itself, so an ID of any shape gives a distinct suffix.
 */
function organizationQuorumName(name: string, organizationId: string): string {
  const prefix = "org_";
  const hash = deriveCantonPrivyStableId("org", [organizationId]).slice(
    prefix.length,
    prefix.length + ORGANIZATION_SUFFIX_LENGTH,
  );
  const suffix = ` · ${hash}`;
  let head = "";
  for (const character of name) {
    if (
      head.length + character.length >
      MAX_QUORUM_DISPLAY_NAME - suffix.length
    ) {
      break;
    }
    head += character;
  }
  return `${head.trim()}${suffix}`;
}

function boundedName(value: unknown, max: number, name: string): string {
  const trimmed = typeof value === "string" ? value.trim() : "";
  if (!trimmed || trimmed.length > max || /[\r\n]/u.test(trimmed)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${name} must be 1 to ${String(max)} characters on one line.`,
    );
  }
  return trimmed;
}

/**
 * A Privy failure as `PRIVY_UNAVAILABLE`, without Privy's error: its message echoes the response body, and it carries
 * the response headers. Retryable for a connection failure, 408, 429 and 5xx.
 */
function privyFailure(
  error: unknown,
  phase: CantonPrivyErrorPhase,
  action: string,
  context: CantonPrivySafeContext = {},
): CantonPrivyError {
  if (error instanceof CantonPrivyError) return error;
  const isApiError = isRecord(error) && "status" in error && "headers" in error;
  const status =
    isApiError && typeof error.status === "number" ? error.status : undefined;
  const retryable =
    status === undefined
      ? isApiError // a connection failure or timeout; a local error is not retried
      : status === 408 || status === 429 || status >= 500;
  return new CantonPrivyError(
    "PRIVY_UNAVAILABLE",
    phase,
    `Privy ${action} failed.`,
    {
      retryable,
      safeContext: {
        ...context,
        ...(status === undefined ? {} : { privyStatus: status }),
      },
    },
  );
}

function hasAuthorization(context: unknown): context is AuthorizationContext {
  if (!isRecord(context)) return false;
  return [
    context.authorization_private_keys,
    context.sign_fns,
    context.signatures,
    context.user_jwts,
    context.user_auth,
  ].some((value) => Array.isArray(value) && value.length > 0);
}

function authorizationKeyUnavailable(): CantonPrivyError {
  return new CantonPrivyError(
    "AUTHORIZATION_KEY_UNAVAILABLE",
    "authorization-key",
    "No Privy authorization key is available for this wallet.",
  );
}

function signFnFailure(): CantonPrivyError {
  return new CantonPrivyError(
    "AUTHORIZATION_KEY_UNAVAILABLE",
    "authorization-key",
    "The Privy authorization key could not sign the request.",
    { retryable: true },
  );
}

function invalidWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}

function invalidQuorum(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid key quorum.",
  );
}

function invalidIntent(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "raw-sign",
    "Privy returned an invalid intent.",
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
