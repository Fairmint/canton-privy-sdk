/** The managed-wallet adapter over `@privy-io/node`'s `PrivyClient`. */

import type {
  AuthorizationContext,
  IntentResponse,
  KeyQuorum,
  Wallet,
} from "@privy-io/node";
import { CantonPrivyError } from "../core/errors.js";
import { privyCantonPublicKeyToDer } from "../core/privy-keys.js";
import type {
  NonEmptyStrings,
  PrivyIntentRecord,
  CantonPrivyServerWalletAdapter,
  PrivyServerWalletRecord,
} from "../server/managed/types.js";
import {
  PRIVY_INTENT_EXPIRY_SKEW_MS,
  PRIVY_INTENT_MAX_TTL_MS,
} from "../core/privy-limits.js";
import {
  authorizationContextOf,
  type CantonPrivyAuthorizationKey,
} from "./authorization-key.js";
import type { PrivyNodeClient } from "./client.js";
import {
  isRecord,
  MAX_LISTED_INTENTS,
  privyFailure,
  readKeyQuorum,
  readQuorumApprovals,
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
}

/**
 * The server's `privy` option over `@privy-io/node`: `createCantonPrivyServer({ ..., privy: privyServerWallets(client,
 * { authorizationKey }) })`. `client` is the app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`; keep its
 * `logLevel` below `debug`). The key is the app's one authorization key (see {@link CantonPrivyAuthorizationKey}); a
 * malformed one is refused here with `AUTHORIZATION_KEY_UNAVAILABLE`.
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
  const context = authorizationContextOf(options.authorizationKey);
  // One key: every key reference the core names is the app's key.
  return createPrivyNodeServerWalletAdapter({
    client,
    authorizationContext: () => context,
  });
}

/** The internal adapter's options: a context per key reference (tests use several). */
export interface PrivyNodeServerWalletAdapterOptions {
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
 * - Intent expiries: `createRawSignIntent` and `createKeyQuorumUpdateIntent` refuse an `expiresAtMs` more than 72 hours
 *   away, beyond 30 seconds of clock skew (`INVALID_SIGNING_REQUEST`, before any request): Privy honoured 72 hours
 *   and refused 7 days on DevNet. A 400 on an intent's creation is `INVALID_SIGNING_REQUEST` too (nothing was
 *   created), never transient.
 * - `rejectIntent` sends an empty JSON body: without one Privy answers 415, which `@privy-io/node` 0.42's
 *   `intents.reject` provokes by default.
 * - A synchronous `rawSign` Privy refuses with 400 is `PRIVY_POLICY_DENIED` (Privy enforces the wallet's `policy_ids` on
 *   canton raw signing). A 415 anywhere is `INVALID_SIGNING_REQUEST` with category `schema` (a request-shape bug, not
 *   retryable). Any other Privy failure is `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` (the HTTP status) only,
 *   and no `cause`.
 *
 * What ran live (Privy's dev app and Canton DevNet, 30 November 2026, through apiv2's organizations on this adapter):
 * party allocation, 1-of-n and 2-of-2 transactions, a signers change (add, remove, raise the threshold) and an
 * organization accepting a CNTN mint offer; the approvals' shape (one entry `{ threshold, members, display_name }`,
 * members `{ type: "user", user_id, signed_at }` with `user_id` without `did:privy:`), the policy refusal as 400, the
 * expiry cap and the reject's 415. The reject's JSON body and the synchronous quorum `rawSign` are tested against a fake
 * Privy only until they run live.
 */
export function createPrivyNodeServerWalletAdapter(
  options: PrivyNodeServerWalletAdapterOptions,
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
