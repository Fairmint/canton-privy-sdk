/** The managed-wallet adapter over `@privy-io/node`'s `PrivyClient`. */

import type {
  AuthorizationContext,
  IntentResponse,
  KeyQuorum,
  PrivyIntentsService,
  Wallet,
} from "@privy-io/node";
import { bytesToBase64 } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import type {
  PrivyAuthorizationJson,
  PrivyAuthorizationRequest,
} from "../core/wire-organization.js";
import {
  canonicalPrivyUserId,
  privyCantonPublicKeyToDer,
} from "../core/privy-keys.js";
import type {
  PrivyPolicyIds,
  PrivyAuthorizationKeyRef,
  PrivyIntentRecord,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletRecord,
  PrivyUserWalletRecord,
} from "../server/managed/types.js";
import {
  PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS,
  PRIVY_INTENT_EXPIRY_SKEW_MS,
  PRIVY_INTENT_MAX_TTL_MS,
} from "../core/privy-limits.js";
import {
  appAuthorizationKeys,
  type CantonPrivyAuthorizationKey,
} from "./authorization-key.js";

import { privyChangeRequest } from "../server/managed/change.js";
import type { PrivyNodeClient, PrivyNodeRequestFormatter } from "./client.js";
import {
  isRecord,
  MAX_LISTED_INTENTS,
  privyErrorStatus,
  privyFailure,
  readKeyQuorum,
  toIntentRecord,
} from "./records.js";

/** {@link privyServerWallets}'s options. */
export interface PrivyServerWalletsOptions {
  /**
   * The app's Privy authorization key, passed once: it signs every request the adapter makes for a wallet it owns (a
   * single-key server wallet) and every approval the core gives it as a quorum member. Never stored beyond the adapter,
   * never logged, never in an error.
   */
  readonly authorizationKey: CantonPrivyAuthorizationKey;
  /**
   * The app's earlier authorization keys, while its server wallets move to `authorizationKey`: at most 3, none given
   * twice. A single-key server wallet one of them owns is still found, and signed for with that key. Nothing else uses
   * them: new wallets, organizations, delegated wallets and approvals use `authorizationKey` only. A listed key is
   * trusted, so remove it once no wallet needs it. Defaults to none.
   */
  readonly previousAuthorizationKeys?: readonly CantonPrivyAuthorizationKey[];
  /**
   * The Privy app ID `client` was built with. Needed only for approvals by signature
   * (`server.organization(spec).approvalRequest()`): the request a member signs names it, and `PrivyClient` does not
   * expose it. Without it, `approvalRequest` is `INVALID_SIGNING_REQUEST`.
   */
  readonly appId?: string;
}

/**
 * The server's `privy` option over `@privy-io/node`: `createCantonPrivyServer({ ..., privy: privyServerWallets(client,
 * { authorizationKey }) })`. `client` is the app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`; keep its
 * `logLevel` below `debug`). The key is the app's one authorization key (see {@link CantonPrivyAuthorizationKey}), with
 * the ones it replaces in `previousAuthorizationKeys` during a rotation. A malformed one is `AUTHORIZATION_KEY_UNAVAILABLE`,
 * here or, when only its use shows it, on the first call.
 *
 * The adapter is thin: it maps Privy's wallets and intents onto the core's records and leaves every check to the core
 * (see the module notes below for what it refuses on its own and how Privy's failures map to error codes).
 */
export function privyServerWallets(
  client: PrivyNodeClient,
  options: PrivyServerWalletsOptions,
): CantonPrivyServerWalletAdapter {
  if (!isRecord(options)) {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "privyServerWallets needs { authorizationKey }.",
    );
  }
  const keys = appAuthorizationKeys(
    options.authorizationKey,
    options.previousAuthorizationKeys,
  );
  return createPrivyAdapter({
    client,
    authorizationContext: keys.context,
    appAuthorizationKey: keys.current,
    previousAuthorizationKeys: keys.previous,
    ...(options.appId !== undefined ? { appId: options.appId } : {}),
  });
}

/** The internal adapter's options: a context per key reference (tests use several). */
export interface PrivyAdapterOptions {
  /** The app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`). Keep its `logLevel` below `debug`. */
  readonly client: PrivyNodeClient;
  /**
   * The Privy authorization context that signs for an authorization key reference (the wallet's
   * `authorizationKey.keyRef`, or a quorum member key the core names): `{ authorization_private_keys: [pkcs8Base64] }`,
   * or `{ sign_fns: [...] }` for a key held in a KMS. Called for each signature or approval, with which of the two it
   * is; `undefined` (an unknown `keyRef`) refuses with `AUTHORIZATION_KEY_UNAVAILABLE` before Privy is called. The SDK never stores what it
   * returns.
   */
  readonly authorizationContext: (
    keyRef: string,
    use: "raw-sign" | "approval",
  ) =>
    | AuthorizationContext
    | undefined
    | Promise<AuthorizationContext | undefined>;
  /** The Privy app ID, for `intentAuthorizationRequest` (see {@link PrivyServerWalletsOptions.appId}). */
  readonly appId?: string;
  /** The app's own key and its reference, for `appAuthorizationKey` (absent: the adapter has none). */
  readonly appAuthorizationKey?: () => Promise<PrivyAuthorizationKeyRef>;
  /** The app's earlier keys and their references, for `previousAuthorizationKeys` (absent: the adapter has none). */
  readonly previousAuthorizationKeys?: () => Promise<
    readonly PrivyAuthorizationKeyRef[]
  >;
}

/**
 * A {@link CantonPrivyServerWalletAdapter} over `@privy-io/node`:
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
 *   no users and no nested quorums is a single-key owner (`ownerAuthorizationPublicKeyDer`); anything else is
 *   reported as `ownerKeyQuorum` (ID, threshold, user IDs, keys, nested quorum IDs), and Privy's `additional_signers`
 *   as `additionalSignerIds`. The core checks either exactly against the configured wallet, so an organization quorum
 *   of exactly one authorization key and nobody else reads as a single-key owner and is refused for a `keyQuorum`
 *   wallet (fail-safe). A quorum without `authorization_threshold` reads as threshold 1, the weakest reading, so it
 *   never matches a stricter configured quorum. An answer this cannot read is `PRIVY_INVALID_RESPONSE`.
 * - `createWallet` creates a `canton` wallet owned by `owner.public_key`; `createKeyQuorumWallet` one owned by the key
 *   quorum (`owner_id`) with the additional signers; both with the policy IDs and the idempotency key.
 * - `rawSign` sends `{ hash: "0x" + payloadHex }` (no rehash, no prefix) with the idempotency key, the request expiry and
 *   the authorization context of the key reference (a server wallet's owner, or a delegated wallet's signer). A key
 *   quorum's wallet signs through intents only.
 * - The intent methods: `createRawSignIntent` (`intents.rawSign` with the expiry as `request_expiry`; Privy offers no
 *   idempotency key for intents), `createKeyQuorumUpdateIntent` (`intents.updateKeyQuorum` with the quorum's whole end
 *   state, `key_quorum_ids: []`, never `display_name`, and the expiry as `request_expiry`), `createChangeIntent`
 *   (`intents.updateWallet`, `updatePolicy`, `createPolicyRule`, `updatePolicyRule` or `deletePolicyRule` with the
 *   change's own request, the body the core compares the intent against, and the expiry), `getIntent`,
 *   `authorizeIntent` (one member: a user's access token, with its MFA token as `user_auth`, a key reference's context,
 *   or a member's precomputed `{ signature, timestamp }` through `intents._authorize`; exactly one), `verifyUserJwt`
 *   (`utils().auth().verifyAccessToken`, locally: the user an access token names, so the core binds a token to the
 *   member it is relayed for before Privy counts it; any failure is one refusal that quotes neither the token nor
 *   Privy's error),
 *   `intentAuthorizationRequest` (the intent's request as a member signs it, built with
 *   `formatRequestForAuthorizationSignature`; needs `appId`), `rejectIntent`, `listIntents` (`intents.list` by
 *   `resource_id`, `status` and `intent_type`, every page, at most 1,000 intents) and `listIntentPage` (one page of it,
 *   newest first, with Privy's cursor), `getKeyQuorum` (`keyQuorums.get`, null on 404) and `getPolicy`
 *   (`policies.get`: its ID and `owner_id`, null on 404). Every
 *   answer needs an ID, a resource, a known status and a numeric `expires_at` (milliseconds). A `RAW_SIGN` intent maps
 *   to a raw-sign record (an executed one carries its signature at `action_result.response_body.data.signature`); a
 *   `KEY_QUORUM` `PATCH` whose body this reads to a key-quorum update record (an executed one needs a 2xx
 *   `action_result.status_code`); a `WALLET`, `POLICY` or `RULE` intent whose request reads as one resource change to a
 *   change record (the same status-code rule); any other intent (a key-quorum delete, a body with other fields) to an
 *   `OTHER` record, which never matches a ticket. A `RULE` intent's resource is its policy, which its `policy` object
 *   and request URL must both name (its `resource_id`, the rule, must be the URL's; a rule create's is empty), so a
 *   policy's listing includes its rule intents. Approvals name who signed: user IDs and key
 *   members' public keys. Anything else is `PRIVY_INVALID_RESPONSE`, never a closed intent.
 * - Intent expiries: `createRawSignIntent`, `createKeyQuorumUpdateIntent` and `createChangeIntent` refuse an `expiresAtMs` more than 72 hours
 *   away, beyond 30 seconds of clock skew (`INVALID_SIGNING_REQUEST`, before any request): Privy honoured 72 hours
 *   and refused 7 days, seen live on Privy. A 400 on an intent's creation is `INVALID_SIGNING_REQUEST` too (nothing was
 *   created), never transient.
 * - `rejectIntent` sends an empty JSON body: without one Privy answers 415, which `@privy-io/node` 0.42's
 *   `intents.reject` provokes by default.
 * - A synchronous `rawSign` Privy refuses with 400 is `PRIVY_POLICY_DENIED` (Privy enforces the wallet's `policy_ids` on
 *   canton raw signing). A 415 anywhere is `INVALID_SIGNING_REQUEST` with category `schema` (a request-shape bug, not
 *   retryable). Any other Privy failure is `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` (the HTTP status) only,
 *   and no `cause`.
 *
 * What ran live on Privy (30 November 2026, on this adapter): party allocation, 1-of-n and 2-of-2 transactions and a
 * signers change (add, remove, raise the threshold); the approvals' shape (one entry `{ threshold, members, display_name }`,
 * members `{ type: "user", user_id, signed_at }` with `user_id` without `did:privy:`), the policy refusal as 400, the
 * expiry cap and the reject's 415. The reject's JSON body is tested against a fake Privy only until it runs live.
 */
export function createPrivyAdapter(
  options: PrivyAdapterOptions,
): CantonPrivyServerWalletAdapter {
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
  const appId = options.appId;
  if (
    appId !== undefined &&
    (typeof appId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/u.test(appId))
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "appId must be the Privy app ID.",
    );
  }

  /** The context for one key reference, or `AUTHORIZATION_KEY_UNAVAILABLE` (never the app's failure or the ref). */
  async function keyContext(
    keyRef: unknown,
    use: "raw-sign" | "approval",
  ): Promise<AuthorizationContext> {
    if (typeof keyRef !== "string") throw authorizationKeyUnavailable();
    let context: AuthorizationContext | undefined;
    try {
      context = await authorizationContext(keyRef, use);
    } catch {
      throw authorizationKeyUnavailable();
    }
    if (!hasAuthorization(context)) throw authorizationKeyUnavailable();
    return context;
  }

  async function toRecord(
    wallet: Wallet,
    signal: AbortSignal | undefined,
  ): Promise<PrivyServerWalletRecord> {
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
    let publicKeyDer: string;
    try {
      publicKeyDer = privyCantonPublicKeyToDer(wallet.public_key ?? "");
    } catch {
      throw invalidWallet();
    }
    const [onlyKey] = owner.authorizationPublicKeysDer;
    const singleKey =
      onlyKey !== undefined &&
      owner.authorizationPublicKeysDer.length === 1 &&
      owner.threshold === 1 &&
      owner.userIds.length === 0 &&
      (owner.nestedKeyQuorumIds ?? []).length === 0;
    return {
      walletId: wallet.id,
      externalId: wallet.external_id ?? "",
      address: wallet.address,
      publicKeyDer,
      ...(singleKey
        ? { ownerAuthorizationPublicKeyDer: onlyKey }
        : { ownerKeyQuorum: owner }),
      additionalSignerIds,
      policyIds: (Array.isArray(wallet.policy_ids)
        ? wallet.policy_ids
        : []) as unknown as PrivyPolicyIds,
      ...(typeof wallet.display_name === "string"
        ? { displayName: wallet.display_name }
        : {}),
    };
  }

  /** A user's `canton` wallet for a delegated wallet: refusals as for a server wallet's key, owner read when named. */
  async function toUserRecord(
    wallet: Wallet,
    signal: AbortSignal | undefined,
  ): Promise<PrivyUserWalletRecord> {
    if (
      wallet.chain_type !== "canton" ||
      typeof wallet.id !== "string" ||
      !wallet.id ||
      typeof wallet.address !== "string"
    ) {
      throw invalidWallet();
    }
    refuseUnboundWallet(wallet);
    const signers: unknown = wallet.additional_signers;
    if (!Array.isArray(signers)) throw invalidWallet();
    const additionalSigners = (signers as unknown[]).map((signer) => {
      const signerId = isRecord(signer) ? signer.signer_id : undefined;
      if (typeof signerId !== "string" || !signerId) throw invalidWallet();
      const overrides: unknown = (signer as Record<string, unknown>)
        .override_policy_ids;
      if (
        overrides != null &&
        (!Array.isArray(overrides) ||
          !overrides.every(
            (policyId: unknown) => typeof policyId === "string" && policyId,
          ))
      ) {
        throw invalidWallet();
      }
      return Object.freeze({
        signerId,
        overridePolicyIds: Object.freeze([...((overrides ?? []) as string[])]),
      });
    });
    let publicKeyDer: string;
    try {
      publicKeyDer = privyCantonPublicKeyToDer(wallet.public_key ?? "");
    } catch {
      throw invalidWallet();
    }
    const ownerId: unknown = wallet.owner_id;
    let ownerKeyQuorum: PrivyUserWalletRecord["ownerKeyQuorum"];
    if (ownerId != null) {
      if (typeof ownerId !== "string" || !ownerId) throw invalidWallet();
      let quorum: KeyQuorum;
      try {
        quorum = await client
          .keyQuorums()
          .get(ownerId, signal ? { signal } : undefined);
      } catch (error) {
        throw privyFailure(error, "wallet", "wallet owner lookup");
      }
      ownerKeyQuorum = readKeyQuorum(quorum, ownerId);
    }
    return {
      walletId: wallet.id,
      address: wallet.address,
      publicKeyDer,
      ...(ownerKeyQuorum !== undefined ? { ownerKeyQuorum } : {}),
      additionalSigners,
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
    creation = false,
  ): Promise<PrivyIntentRecord> {
    let raw: unknown;
    try {
      raw = await call();
    } catch (error) {
      if (signFnFailed()) throw signFnFailure();
      // Privy refused to open the intent (an expiry beyond its cap answers 400): nothing was created, never transient.
      throw privyFailure(
        error,
        "raw-sign",
        action,
        {},
        creation
          ? () =>
              new CantonPrivyError(
                "INVALID_SIGNING_REQUEST",
                "input",
                `Privy refused the ${action} request (HTTP 400); no intent was created.`,
                { safeContext: { privyStatus: 400 } },
              )
          : undefined,
      );
    }
    return toIntentRecord(raw);
  }

  /**
   * The intent's `request_expiry`: whole Unix milliseconds, at most {@link PRIVY_INTENT_MAX_TTL_MS} from now, with
   * {@link PRIVY_INTENT_EXPIRY_SKEW_MS} allowed for an expiry set on a clock ahead of this one.
   */
  function intentExpiry(expiresAtMs: unknown): number {
    if (typeof expiresAtMs !== "number" || !Number.isSafeInteger(expiresAtMs)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "expiresAtMs must be a whole number of Unix milliseconds.",
      );
    }
    if (
      expiresAtMs >
      Date.now() + PRIVY_INTENT_MAX_TTL_MS + PRIVY_INTENT_EXPIRY_SKEW_MS
    ) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "expiresAtMs is more than 72 hours away: Privy refuses longer intent expiries (it refused 7 days on DevNet).",
      );
    }
    return expiresAtMs;
  }

  const appKey = options.appAuthorizationKey;
  const previousKeys = options.previousAuthorizationKeys;
  return {
    ...(appKey !== undefined ? { appAuthorizationKey: () => appKey() } : {}),
    ...(previousKeys !== undefined
      ? { previousAuthorizationKeys: () => previousKeys() }
      : {}),

    async findUserWallet({ userId, address, signal }) {
      const found: Wallet[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        pages += 1;
        if (pages > MAX_USER_WALLET_PAGES) throw invalidWallet();
        let page: {
          readonly data: readonly Wallet[];
          readonly next_cursor?: string | null;
        };
        try {
          // Archived wallets included, so an archived one is refused rather than looked past.
          page = await client.wallets().list(
            {
              user_id: `did:privy:${canonicalPrivyUserId(userId)}`,
              chain_type: "canton",
              include_archived: true,
              ...(cursor !== undefined ? { cursor } : {}),
            },
            signal ? { signal } : undefined,
          );
        } catch (error) {
          throw privyFailure(error, "wallet", "wallet listing");
        }
        if (!isRecord(page) || !Array.isArray(page.data)) throw invalidWallet();
        for (const wallet of page.data as readonly unknown[]) {
          if (!isRecord(wallet)) throw invalidWallet();
          if (wallet.address === address)
            found.push(wallet as unknown as Wallet);
        }
        const next: unknown = page.next_cursor;
        cursor = typeof next === "string" && next ? next : undefined;
      } while (cursor !== undefined);
      if (found.length > 1) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "wallet",
          "Privy listed more than one wallet of the user at one address.",
        );
      }
      const [wallet] = found;
      return wallet === undefined ? null : toUserRecord(wallet, signal);
    },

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

    async getWallet({ walletId, signal }) {
      let wallet: Wallet;
      try {
        wallet = await client
          .wallets()
          .get(walletId, null, signal ? { signal } : undefined);
      } catch (error) {
        if (privyErrorStatus(error) === 404) return null;
        throw privyFailure(error, "wallet", "wallet lookup");
      }
      return toRecord(wallet, signal);
    },

    async getKeyQuorum({ keyQuorumId, signal }) {
      let quorum: KeyQuorum;
      try {
        quorum = await client
          .keyQuorums()
          .get(keyQuorumId, signal ? { signal } : undefined);
      } catch (error) {
        if (privyErrorStatus(error) === 404) return null;
        throw privyFailure(error, "wallet", "key quorum lookup");
      }
      return readKeyQuorum(quorum, keyQuorumId);
    },

    async getPolicy({ policyId, signal }) {
      if (typeof client.policies !== "function") {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "client must be a PrivyClient from @privy-io/node (policies()).",
        );
      }
      let policy: unknown;
      try {
        policy = await client
          .policies()
          .get(policyId, signal ? { signal } : undefined);
      } catch (error) {
        if (privyErrorStatus(error) === 404) return null;
        throw privyFailure(error, "policy", "policy lookup");
      }
      const ownerId: unknown = isRecord(policy) ? policy.owner_id : undefined;
      if (
        !isRecord(policy) ||
        policy.id !== policyId ||
        (ownerId != null && (typeof ownerId !== "string" || !ownerId))
      ) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "policy",
          "Privy returned an invalid policy.",
        );
      }
      return {
        policyId,
        ...(typeof ownerId === "string" ? { ownerId } : {}),
      };
    },

    async createWallet(input) {
      let created: Wallet;
      try {
        // Privy's create takes no abort signal; the core races the abort itself.
        created = await client.wallets().create({
          chain_type: "canton",
          external_id: input.externalId,
          display_name: input.displayName,
          owner: { public_key: input.ownerAuthorizationPublicKeyDer },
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
      const context = await keyContext(input.authorizationKeyRef, "raw-sign");
      const tracked = trackSignFns(context);
      let response: { readonly encoding: string; readonly signature: string };
      try {
        // Privy's rawSign takes no abort signal; the core races the abort itself.
        response = await client.wallets().rawSign(input.walletId, {
          params: { hash: `0x${input.payloadHex}` },
          idempotency_key: input.idempotencyKey,
          request_expiry: input.expiresAtMs,
          authorization_context: tracked.context,
        });
      } catch (error) {
        // @privy-io/node calls the context's `sign_fns` (a KMS key) before any HTTP request. No cause: a KMS error may
        // name its key handle.
        if (tracked.failed()) throw signFnFailure();
        // Privy enforces the wallet's `policy_ids` on canton raw signing and answers a refusal with 400 (seen live on
        // DevNet): nothing was signed, and retrying cannot change the answer.
        throw privyFailure(
          error,
          "raw-sign",
          "raw signing",
          {},
          () =>
            new CantonPrivyError(
              "PRIVY_POLICY_DENIED",
              "raw-sign",
              "Privy refused to sign (HTTP 400): the wallet's Privy policy denied the signature, or Privy found the request invalid. Not a transient failure.",
              { safeContext: { privyStatus: 400 } },
            ),
        );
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

    async createRawSignIntent({ walletId, payloadHex, expiresAtMs }) {
      const requestExpiry = intentExpiry(expiresAtMs);
      // Privy's intent create takes no abort signal or idempotency key; the core races the abort itself.
      return intentCall(
        () =>
          client.intents().rawSign(walletId, {
            params: { hash: `0x${payloadHex}` },
            request_expiry: requestExpiry,
          }),
        "intent creation",
        undefined,
        true,
      );
    },

    async getIntent({ intentId, signal }) {
      return intentCall(
        () => client.intents().get(intentId, signal ? { signal } : undefined),
        "intent lookup",
      );
    },

    async authorizeIntent({
      intentId,
      authorizationKeyRef,
      userJwt,
      mfaToken,
      signature,
    }) {
      const ways = [authorizationKeyRef, userJwt, signature].filter(
        (way) => way !== undefined,
      ).length;
      if (ways !== 1 || (mfaToken !== undefined && userJwt === undefined)) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "An intent approval is one member's: an authorizationKeyRef, a userJwt (with an optional mfaToken) or a signature, exactly one.",
        );
      }
      if (signature !== undefined) {
        if (
          !isRecord(signature) ||
          typeof signature.signature !== "string" ||
          !signature.signature ||
          typeof signature.timestamp !== "number" ||
          !Number.isSafeInteger(signature.timestamp)
        ) {
          // Never quote the value.
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "signature must be { signature, timestamp }.",
          );
        }
        const { signature: value, timestamp } = signature;
        // Privy's authorize takes no abort signal; the core races the abort itself.
        return intentCall(
          () =>
            client
              .intents()
              ._authorize(intentId, { signature: value, timestamp }),
          "intent approval",
        );
      }
      let context: AuthorizationContext;
      if (userJwt !== undefined) {
        if (
          typeof userJwt !== "string" ||
          !userJwt ||
          (mfaToken !== undefined &&
            (typeof mfaToken !== "string" || !mfaToken))
        ) {
          // Never quote the value: it is an access token.
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "userJwt must be a member's access token, and mfaToken their MFA token.",
          );
        }
        // With the member's MFA token, Privy's `user_auth` sends it on the JWT exchange (`privy-mfa-token`).
        context =
          mfaToken !== undefined
            ? { user_auth: [{ user_jwt: userJwt, mfa_token: mfaToken }] }
            : { user_jwts: [userJwt] };
      } else {
        context = await keyContext(authorizationKeyRef, "approval");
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

    async verifyUserJwt({ jwt }) {
      const refused = () =>
        new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The member's access token is not a valid Privy access token for this app (malformed, expired or signed by another key).",
          { outcome: "not-submitted" },
        );
      if (typeof jwt !== "string" || !jwt) throw refused();
      let claims: unknown;
      try {
        claims = await client.utils().auth().verifyAccessToken(jwt);
      } catch {
        // Never the token or Privy's error (it may quote a claim).
        throw refused();
      }
      if (
        !isRecord(claims) ||
        typeof claims.user_id !== "string" ||
        !claims.user_id
      ) {
        throw refused();
      }
      return { userId: claims.user_id };
    },

    async intentAuthorizationRequest({ intentId, timestamp, signal }) {
      if (appId === undefined) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "Approvals by signature need privyServerWallets(client, { authorizationKey, appId }).",
        );
      }
      if (typeof timestamp !== "number" || !Number.isSafeInteger(timestamp)) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "timestamp must be whole Unix milliseconds.",
        );
      }
      let raw: unknown;
      try {
        raw = await client
          .intents()
          .get(intentId, signal ? { signal } : undefined);
      } catch (error) {
        throw privyFailure(error, "raw-sign", "intent lookup");
      }
      const intent = toIntentRecord(raw);
      const formatter =
        typeof client.utils === "function"
          ? client.utils().requestFormatter?.()
          : undefined;
      if (formatter === undefined) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "client must be a PrivyClient from @privy-io/node (utils().requestFormatter()).",
        );
      }
      const request = authorizationRequestOf(raw, appId, timestamp, formatter);
      return { intent, request };
    },

    async listIntentPage({ resourceId, status, intentType, cursor, signal }) {
      let page: unknown;
      try {
        page = await client.intents().list(
          {
            resource_id: resourceId,
            ...(status !== undefined ? { status } : {}),
            ...(intentType !== undefined ? { intent_type: intentType } : {}),
            ...(cursor !== undefined ? { cursor } : {}),
            sort_by: "created_at_desc",
          },
          signal ? { signal } : undefined,
        );
      } catch (error) {
        throw privyFailure(error, "raw-sign", "intent listing");
      }
      const data = isRecord(page) ? page.data : undefined;
      if (!Array.isArray(data) || data.length > MAX_LISTED_INTENTS) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "raw-sign",
          "Privy returned an invalid intent listing.",
        );
      }
      const next: unknown = isRecord(page) ? page.next_cursor : undefined;
      return {
        intents: data.map(toIntentRecord),
        ...(typeof next === "string" && next ? { next } : {}),
      };
    },

    async rejectIntent({ intentId, signal }) {
      // An empty JSON body: without one, @privy-io/node 0.42 sends no body and Privy answers 415 (seen live on DevNet).
      return intentCall(
        () =>
          client
            .intents()
            .reject(intentId, { body: {}, ...(signal ? { signal } : {}) }),
        "intent rejection",
      );
    },

    async createKeyQuorumUpdateIntent({
      keyQuorumId,
      threshold,
      userIds,
      authorizationPublicKeysDer,
      expiresAtMs,
    }) {
      const requestExpiry = intentExpiry(expiresAtMs);
      // The whole end state, so the update means the same whatever Privy's PATCH keeps; never `display_name`, which the
      // app may use to tell its organizations apart. Privy's intent create takes no abort signal; the core races it.
      return intentCall(
        () =>
          client.intents().updateKeyQuorum(keyQuorumId, {
            authorization_threshold: threshold,
            user_ids: [...userIds],
            public_keys: [...authorizationPublicKeysDer],
            key_quorum_ids: [],
            request_expiry: requestExpiry,
          }),
        "key quorum intent creation",
        undefined,
        true,
      );
    },

    async createChangeIntent({ change, expiresAtMs }) {
      const requestExpiry = intentExpiry(expiresAtMs);
      // The body is exactly the one the core compares Privy's intent against (`privyChangeRequest`). Privy's typings
      // narrow a rule's conditions further than the SDK's plain JSON; Privy itself checks them.
      const { body } = privyChangeRequest(change);
      const intents = client.intents();
      const send = (): PromiseLike<IntentResponse> => {
        switch (change.type) {
          case "wallet.owner":
          case "wallet.additionalSigners":
            return intents.updateWallet(change.walletId, {
              ...(body as PrivyIntentsService.UpdateWalletInput),
              request_expiry: requestExpiry,
            });
          case "policy.update":
            return intents.updatePolicy(change.policyId, {
              ...(body as unknown as PrivyIntentsService.UpdatePolicyInput),
              request_expiry: requestExpiry,
            });
          case "policy.owner":
            return intents.updatePolicy(change.policyId, {
              owner_id: change.keyQuorumId,
              request_expiry: requestExpiry,
            });
          case "rule.create":
            return intents.createPolicyRule(change.policyId, {
              ...(body as unknown as PrivyIntentsService.CreatePolicyRuleInput),
              request_expiry: requestExpiry,
            });
          case "rule.update":
            return intents.updatePolicyRule(change.ruleId, {
              ...(body as unknown as Omit<
                PrivyIntentsService.UpdatePolicyRuleInput,
                "policy_id"
              >),
              policy_id: change.policyId,
              request_expiry: requestExpiry,
            });
          case "rule.delete":
            return intents.deletePolicyRule(change.ruleId, {
              policy_id: change.policyId,
              request_expiry: requestExpiry,
            });
        }
      };
      return intentCall(send, "change intent creation", undefined, true);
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

/**
 * The request a member signs to approve `raw` (Privy's intent), as `@privy-io/node`'s `intents.authorize` builds it: its
 * `request_details` (method, URL, body), the timestamp, the intent ID, the app ID and, for an intent with a custom
 * expiry, its `expires_at` as `privy-request-expiry`. `PRIVY_INVALID_RESPONSE` when the intent has no readable request.
 */
function authorizationRequestOf(
  raw: unknown,
  appId: string,
  timestamp: number,
  formatter: PrivyNodeRequestFormatter,
): PrivyAuthorizationRequest {
  const invalid = () =>
    new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy returned an intent without a request to sign.",
    );
  if (!isRecord(raw) || !isRecord(raw.request_details)) throw invalid();
  const { method, url, body } = raw.request_details;
  const intentId: unknown = raw.intent_id;
  const expiresAt: unknown = raw.expires_at;
  if (
    (method !== "POST" &&
      method !== "PUT" &&
      method !== "PATCH" &&
      method !== "DELETE") ||
    typeof url !== "string" ||
    !url.startsWith("https://") ||
    typeof intentId !== "string" ||
    !isRecord(body) ||
    (raw.custom_expiry === true &&
      (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt)))
  ) {
    throw invalid();
  }
  // A plain JSON copy: the body is signed exactly as Privy holds it.
  const plainBody = JSON.parse(JSON.stringify(body)) as PrivyAuthorizationJson;
  const input: PrivyAuthorizationRequest["input"] = {
    version: 1,
    method,
    url,
    body: plainBody,
    timestamp,
    intent_id: intentId,
    headers: {
      "privy-app-id": appId,
      ...(raw.custom_expiry === true
        ? { "privy-request-expiry": String(expiresAt) }
        : {}),
    },
  };
  // Formatted from a copy: the formatter may rewrite an empty body in place.
  const payload = formatter.formatRequestForAuthorizationSignature(
    JSON.parse(JSON.stringify(input)) as Parameters<
      PrivyNodeRequestFormatter["formatRequestForAuthorizationSignature"]
    >[0],
  );
  return deepFreeze({
    intentId,
    input,
    payloadBase64: bytesToBase64(payload),
    signBeforeMs: timestamp + PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS,
  });
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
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

/** The most pages of a user's wallet listing read. */
const MAX_USER_WALLET_PAGES = 10;

/**
 * Refuses a user's wallet whose key is not bound to Privy's custody and policies (`WALLET_OWNERSHIP_MISMATCH`), as a
 * server wallet's is: exported or imported, derived from another wallet, or archived.
 */
function refuseUnboundWallet(wallet: Wallet): void {
  if (
    wallet.exported_at != null ||
    wallet.imported_at != null ||
    wallet.parent_wallet_id != null
  ) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The user's Privy wallet's key was exported, imported or derived from another wallet.",
    );
  }
  if (wallet.archived_at != null) {
    throw new CantonPrivyError(
      "WALLET_OWNERSHIP_MISMATCH",
      "wallet",
      "The user's Privy wallet is archived.",
    );
  }
}

function invalidWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}
