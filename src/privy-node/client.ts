/**
 * The part of `@privy-io/node`'s `PrivyClient` the `/privy-node` entry calls, service by service. Structural: a
 * `PrivyClient` (0.42) is one, and each function names only the services it calls, so a test can fake just those.
 */

import type {
  AuthorizationContext,
  IntentResponse,
  KeyQuorum,
  Policy,
  PrivyIntentsService,
  PrivyPoliciesService,
  PrivyWalletsService,
  User,
  VerifyAccessTokenResponse,
  Wallet,
  WalletApiRequestSignatureInput,
} from "@privy-io/node";
import type {
  IntentAuthorizeParams,
  IntentListParams,
  KeyQuorumCreateParams,
  KeyQuorumUpdateIntentResponse,
  PolicyListItem,
  PolicyListParams,
  UserCreateParams,
  UserGetByEmailAddressParams,
  UserPregenerateWalletsParams,
  WalletExportParams,
  WalletExportResponseBody,
  WalletGetParams,
  WalletListParams,
  WebhookPayload,
} from "@privy-io/node/resources";

/** Per-request options the SDK passes: an abort signal only. */
export interface PrivyNodeRequestOptions {
  readonly signal?: AbortSignal;
}

/** One page of a cursor listing, as `PrivyClient` resolves it (`next_cursor` absent, null or empty on the last). */
export interface PrivyNodePage<T> {
  readonly data: readonly T[];
  readonly next_cursor?: string | null;
}

/** `client.wallets()`. */
export interface PrivyNodeWallets {
  /** `GET /v1/wallets`: one page (`external_id`, `user_id` or `authorization_key`, `chain_type`, `cursor`, ...). */
  list(
    query: WalletListParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<PrivyNodePage<Wallet>>;
  /** `GET /v1/wallets/:id`. */
  get(
    walletId: string,
    query?: WalletGetParams | null,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<Wallet>;
  /**
   * `POST /v1/wallets/:id/archive` (404 for a wallet already archived). Privy answers 415 to a request without a JSON
   * body (seen live on DevNet), which `@privy-io/node` 0.42 sends unless `options.body` is given; the SDK passes `{}`.
   */
  archive(
    walletId: string,
    options?: {
      body?: Readonly<Record<string, never>>;
      signal?: AbortSignal;
    },
  ): PromiseLike<Wallet>;
  create(input: PrivyWalletsService.CreateInput): PromiseLike<Wallet>;
  rawSign(
    walletId: string,
    input: PrivyWalletsService.RawSignInput,
  ): PromiseLike<{ readonly encoding: string; readonly signature: string }>;
  /**
   * `POST /v1/wallets/:id/export` as sent (the authorization signature in the body's header params): the key encrypted
   * to the given HPKE recipient. `exportPrivateKey` is not used: it decrypts the key in this process.
   */
  _export(
    walletId: string,
    params: WalletExportParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<WalletExportResponseBody>;
}

/** `client.keyQuorums()`. */
export interface PrivyNodeKeyQuorums {
  get(
    keyQuorumId: string,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<KeyQuorum>;
  create(input: KeyQuorumCreateParams): PromiseLike<KeyQuorum>;
}

/** `client.policies()`. */
export interface PrivyNodePolicies {
  create(input: PrivyPoliciesService.CreateInput): PromiseLike<Policy>;
  /** `GET /v1/policies/:id`: the policy with its rules. */
  get(policyId: string, options?: PrivyNodeRequestOptions): PromiseLike<Policy>;
  /** The app's policies without their rules, every page, as `PrivyClient`'s listing iterates them. */
  list(
    query?: PolicyListParams | null,
    options?: PrivyNodeRequestOptions,
  ): AsyncIterable<PolicyListItem>;
}

/** `client.intents()`. */
export interface PrivyNodeIntents {
  rawSign(
    walletId: string,
    input: PrivyIntentsService.RawSignInput,
  ): PromiseLike<IntentResponse>;
  get(
    intentId: string,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<IntentResponse>;
  /** One member's approval, signed by `@privy-io/node` from an authorization context (`user_jwts`, `user_auth`, keys). */
  authorize(
    intentId: string,
    input: PrivyIntentsService.AuthorizeInput,
  ): PromiseLike<IntentResponse>;
  /** One member's approval as a signature computed elsewhere (a member's browser): `{ signature, timestamp }`. */
  _authorize(
    intentId: string,
    body: IntentAuthorizeParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<IntentResponse>;
  /**
   * `POST /v1/intents/:id/reject`. Privy answers 415 to a request without a JSON body (seen live on DevNet), which
   * `@privy-io/node` 0.42 sends unless `options.body` is given; the adapter passes `{}`.
   */
  reject(
    intentId: string,
    options?: {
      body?: Readonly<Record<string, never>>;
      signal?: AbortSignal;
    },
  ): PromiseLike<IntentResponse>;
  updateKeyQuorum(
    keyQuorumId: string,
    input: PrivyIntentsService.UpdateKeyQuorumInput,
  ): PromiseLike<KeyQuorumUpdateIntentResponse>;
  updateWallet(
    walletId: string,
    input: PrivyIntentsService.UpdateWalletInput,
  ): PromiseLike<IntentResponse>;
  updatePolicy(
    policyId: string,
    input: PrivyIntentsService.UpdatePolicyInput,
  ): PromiseLike<IntentResponse>;
  createPolicyRule(
    policyId: string,
    input: PrivyIntentsService.CreatePolicyRuleInput,
  ): PromiseLike<IntentResponse>;
  updatePolicyRule(
    ruleId: string,
    input: PrivyIntentsService.UpdatePolicyRuleInput,
  ): PromiseLike<IntentResponse>;
  deletePolicyRule(
    ruleId: string,
    input: PrivyIntentsService.DeletePolicyRuleInput,
  ): PromiseLike<IntentResponse>;
  /** Iterated: every page, as `PrivyClient`'s listing iterates them. Awaited: the one page `query.cursor` names. */
  list(
    query: IntentListParams,
    options?: PrivyNodeRequestOptions,
  ): AsyncIterable<IntentResponse> & PromiseLike<PrivyNodePage<IntentResponse>>;
}

/** `client.users()`. */
export interface PrivyNodeUsers {
  /** The user an identity token names, verified (its `linked_accounts` may be incomplete). */
  get(input: { id_token: string }): PromiseLike<User>;
  /** `GET /v1/users/:id`. */
  _get(userId: string, options?: PrivyNodeRequestOptions): PromiseLike<User>;
  create(
    body: UserCreateParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<User>;
  pregenerateWallets(
    userId: string,
    body: UserPregenerateWalletsParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<User>;
  getByEmailAddress(
    body: UserGetByEmailAddressParams,
    options?: PrivyNodeRequestOptions,
  ): PromiseLike<User>;
}

/** `client.utils().auth()`: Privy's token verification against the app's JWKS (or `jwtVerificationKey`). */
export interface PrivyNodeAuth {
  verifyAccessToken(
    accessToken: string,
  ): PromiseLike<VerifyAccessTokenResponse>;
  verifyIdentityToken(identityToken: string): PromiseLike<User>;
}

/** `client.utils().requestFormatter()`: Privy's canonical serialization of a request an authorization key signs. */
export interface PrivyNodeRequestFormatter {
  formatRequestForAuthorizationSignature(
    input: WalletApiRequestSignatureInput,
  ): Uint8Array;
}

/** `client.utils().requestSigner()`: Privy's authorization signatures of a request, from an authorization context. */
export interface PrivyNodeRequestSigner {
  generateAuthorizationSignatures(input: {
    authorizationContext: AuthorizationContext;
    input: WalletApiRequestSignatureInput;
  }): Promise<string[]>;
}

/** `client.utils()`. */
export interface PrivyNodeUtils {
  auth(): PrivyNodeAuth;
  /** Used only to build approvals by signature (`intentAuthorizationRequest`). */
  requestFormatter?(): PrivyNodeRequestFormatter;
  /** Used only to sign a key export (`exportPrivyCantonKey`), whose request the SDK sends itself. */
  requestSigner?(): PrivyNodeRequestSigner;
}

/** `client.webhooks()`: synchronous svix verification (Privy's `InvalidWebhookError` on a bad signature or stale time). */
export interface PrivyNodeWebhooks {
  verify(input: {
    payload: string;
    headers: {
      "svix-id": string;
      "svix-timestamp": string;
      "svix-signature": string;
    };
    signing_secret?: string;
  }): WebhookPayload;
}

/** The part of `@privy-io/node`'s `PrivyClient` this entry calls. A `PrivyClient` is one. */
export interface PrivyNodeClient {
  wallets(): PrivyNodeWallets;
  keyQuorums(): PrivyNodeKeyQuorums;
  policies(): PrivyNodePolicies;
  intents(): PrivyNodeIntents;
  users(): PrivyNodeUsers;
  utils(): PrivyNodeUtils;
  webhooks(): PrivyNodeWebhooks;
}
