/**
 * `@fairmint/canton-privy-sdk/privy-node`: a ready-made {@link PrivyManagedWalletAdapter} over `@privy-io/node`'s
 * `PrivyClient`, for the `privy-managed` wallet kind. Server only.
 *
 * The app passes its own `PrivyClient`, so this entry imports `@privy-io/node` for its types only: it loads without the
 * package. `@privy-io/node` (>= 0.42.0, the first release with the `canton` chain type) is an optional peer dependency;
 * the root, `/browser` and `/server` entries never import it.
 *
 * The adapter is thin: it maps Privy's wallets onto {@link PrivyManagedWalletRecord}, refuses an owner that is not
 * exactly one P-256 authorization key, and leaves every other check (key, chain, address, external ID, owner key and
 * policy set) to the core. Its errors never carry Privy's error (whose message echoes the response body), the request
 * headers, the app secret or the authorization key: only `safeContext.privyStatus`.
 */
import type {
  AuthorizationContext,
  KeyQuorum,
  PrivyWalletsService,
  Wallet,
} from "@privy-io/node";

import {
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  privyCantonPublicKeyToBase64,
  type CantonPrivyErrorPhase,
} from "./index.js";
import type {
  NonEmptyStrings,
  PrivyManagedAuthorizationKeyRef,
  PrivyManagedWalletAdapter,
  PrivyManagedWalletRecord,
} from "./server.js";

/** The part of `@privy-io/node`'s `PrivyClient` the adapter calls. A `PrivyClient` is one. */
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
  };
}

export interface PrivyNodeManagedWalletAdapterOptions {
  /** The app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`). Keep its `logLevel` below `debug`. */
  readonly client: PrivyNodeClient;
  /**
   * The Privy authorization context that signs a raw-sign request for the wallet's `authorizationKey.keyRef`:
   * `{ authorization_private_keys: [pkcs8Base64] }`, or `{ sign_fns: [...] }` for a key held in a KMS. Called for each
   * signature; `undefined` (an unknown `keyRef`) refuses with `AUTHORIZATION_KEY_UNAVAILABLE` before Privy is called.
   * The SDK never stores what it returns.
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
 *   check refuses one too).
 * - The owner is read from the wallet's key quorum (`owner_id`): exactly one authorization key, threshold 1, no users,
 *   no nested quorums, and the wallet has no additional signers and was never exported or imported. Anything else is
 *   `WALLET_OWNERSHIP_MISMATCH`.
 * - `createWallet` creates a `canton` wallet owned by `owner.public_key`, with the policy IDs and the idempotency key.
 * - `rawSign` sends `{ hash: "0x" + payloadHex }` (no rehash, no prefix) with the idempotency key, the request expiry and
 *   the authorization context for the key reference.
 * - Organization (key-quorum) wallets are not implemented: such a wallet is `WALLET_OWNERSHIP_MISMATCH` (above), a
 *   `rawSign` carrying `quorum` is refused before any request, and the optional `createKeyQuorumWallet` and intent
 *   methods are absent, so the organization functions refuse this adapter before Privy is asked.
 * - A Privy failure is `PRIVY_UNAVAILABLE` with `safeContext.privyStatus` (the HTTP status) only, and no `cause`.
 */
export function createPrivyNodeManagedWalletAdapter(
  options: PrivyNodeManagedWalletAdapterOptions,
): PrivyManagedWalletAdapter {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function" ||
    typeof options.client.keyQuorums !== "function"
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
    if (
      typeof wallet.owner_id !== "string" ||
      !wallet.owner_id ||
      additionalSigners.length > 0 ||
      // The key left (or came from outside) Privy's custody, where its policies do not bind it.
      wallet.exported_at != null ||
      wallet.imported_at != null
    ) {
      throw ownershipMismatch();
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
    const keys: unknown = isRecord(quorum)
      ? quorum.authorization_keys
      : undefined;
    const ownerKey: unknown =
      Array.isArray(keys) && keys.length === 1 && isRecord(keys[0])
        ? keys[0].public_key
        : undefined;
    if (
      !isRecord(quorum) ||
      typeof ownerKey !== "string" ||
      (quorum.authorization_threshold ?? 1) !== 1 ||
      (quorum.user_ids ?? []).length > 0 ||
      (quorum.key_quorum_ids ?? []).length > 0
    ) {
      throw ownershipMismatch();
    }
    let publicKeyBase64: string;
    try {
      publicKeyBase64 = privyCantonPublicKeyToBase64(wallet.public_key ?? "");
    } catch {
      throw invalidWallet();
    }
    return {
      walletId: wallet.id,
      externalId: wallet.external_id ?? "",
      address: wallet.address,
      publicKeyBase64,
      ownerAuthorizationPublicKeyDerBase64: ownerKey,
      // An array Privy answered, refused above unless empty; reported so the core checks it against the configured
      // signers too.
      additionalSignerIds: [],
      policyIds: (Array.isArray(wallet.policy_ids)
        ? wallet.policy_ids
        : []) as unknown as NonEmptyStrings,
    };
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

    async rawSign(input) {
      // Organization (key-quorum) wallets are not implemented here: this adapter never reports one, and never signs
      // with a quorum's approvals (only the one authorization key's context), so a quorum request is refused unsent.
      if (input.quorum !== undefined) {
        throw new CantonPrivyError(
          "WALLET_OWNERSHIP_MISMATCH",
          "raw-sign",
          "This adapter does not sign for key-quorum (organization) wallets.",
        );
      }
      let context: AuthorizationContext | undefined;
      try {
        context = await authorizationContext(input.authorizationKeyRef);
      } catch {
        throw authorizationKeyUnavailable();
      }
      if (!hasAuthorization(context)) throw authorizationKeyUnavailable();
      let signFnFailed = false;
      if (Array.isArray(context.sign_fns) && context.sign_fns.length > 0) {
        context = {
          ...context,
          sign_fns: context.sign_fns.map(
            (signFn) => async (payload: Uint8Array) => {
              try {
                return await signFn(payload);
              } catch (error) {
                signFnFailed = true;
                throw error;
              }
            },
          ),
        };
      }
      let response: { readonly encoding: string; readonly signature: string };
      try {
        // Privy's rawSign takes no abort signal; the core races the abort itself.
        response = await client.wallets().rawSign(input.walletId, {
          params: { hash: `0x${input.payloadHex}` },
          idempotency_key: input.idempotencyKey,
          request_expiry: Date.parse(input.expiresAt),
          authorization_context: context,
        });
      } catch (error) {
        // @privy-io/node calls the context's `sign_fns` (a KMS key) before any HTTP request; their failure is the
        // app's signing key, not Privy, and may be transient. No cause: a KMS error may name its key handle.
        if (signFnFailed) {
          throw new CantonPrivyError(
            "AUTHORIZATION_KEY_UNAVAILABLE",
            "authorization-key",
            "The Privy authorization key could not sign the request.",
            { retryable: true },
          );
        }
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
  };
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
 * A Privy failure as `PRIVY_UNAVAILABLE`, without Privy's error: its message echoes the response body, and it carries
 * the response headers. Retryable for a connection failure, 408, 429 and 5xx.
 */
function privyFailure(
  error: unknown,
  phase: CantonPrivyErrorPhase,
  action: string,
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
      ...(status === undefined ? {} : { safeContext: { privyStatus: status } }),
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

function ownershipMismatch(): CantonPrivyError {
  return new CantonPrivyError(
    "WALLET_OWNERSHIP_MISMATCH",
    "wallet",
    "The managed Privy wallet is not owned by exactly one authorization key.",
  );
}

function invalidWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned invalid managed-wallet metadata.",
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
