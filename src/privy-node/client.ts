/** The part of `@privy-io/node`'s `PrivyClient` the `/privy-node` entry calls. */

import type {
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
  KeyQuorumCreateParams,
  KeyQuorumUpdateIntentResponse,
} from "@privy-io/node/resources";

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
    /** Every page, as `PrivyClient`'s listing iterates them. */
    list(
      query: IntentListParams,
      options?: { signal?: AbortSignal },
    ): AsyncIterable<IntentResponse>;
  };
}
