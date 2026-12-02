/** A managed wallet's CIP-0103 provider, reaching the backend in process. */

import { readPartyNamespace } from "@fairmint/canton-protocol/party";
import type { Cip103Account } from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import {
  RPC_PROTOCOL,
  PROTOCOL_VERSION,
  type CantonPrivyTransport,
} from "../../core/wire.js";
import { decodeCip103Response } from "../../internal/cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../../internal/keys.js";
import {
  type Cip103Provider,
  type Cip103SigningSeam,
  createCip103ProviderCore,
} from "../../provider/core.js";
import {
  requireWalletKind,
  throwIfAbortedBeforeDispatch,
} from "../../provider/seam.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { createManagedSeam } from "./seam.js";
import type {
  CantonPrivyServerWalletAuth,
  ManagedWalletConfig,
} from "./types.js";
import {
  raceAbortSignal,
  refuseKeyQuorum,
  resolveManagedAuth,
  resolveManagedWallet,
  validateBackend,
  validateManagedSpec,
} from "./wallet.js";

/** The options of {@link createCantonPrivyProvider}. */
export interface CantonPrivyServerProviderOptions<TAuth> {
  readonly wallet: ManagedWalletConfig;
  /** The backend's binding audience. */
  readonly audience: string;
  readonly partyId: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  /** Required to sign any message: a managed wallet signs none by default. */
  readonly allowMessage?: (message: string) => boolean;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  /** Aborting it disconnects the provider. */
  readonly signal?: AbortSignal;
}

/**
 * A CIP-0103 provider whose party's key is a Privy-managed wallet (`wallet.kind: "server"`). Server only. It
 * runs the same path as the user provider, calling `backend` in-process with `auth`: backend `prepare`, the
 * policy's approval of the prepared operation, Privy raw signing (verified here), backend `execute`.
 *
 * It never creates a wallet (a missing one is `MANAGED_WALLET_REQUIRES_RECOVERY`: onboard first), refuses a wallet
 * owned by a key quorum (an organization's, signed through `server.organization(spec)`), and `partyId`'s
 * namespace must be the wallet key's fingerprint (`WALLET_PUBLIC_KEY_MISMATCH` otherwise). A policy denial is
 * -32000 with `data.category: "not-allowed"` and `data.backendCode: "MANAGED_POLICY_DENIED"`; a policy failure is
 * -32000 too.
 */
export async function createCantonPrivyProvider<TAuth>(
  options: CantonPrivyServerProviderOptions<TAuth>,
): Promise<Cip103Provider> {
  requireWalletKind(options.wallet, "server");
  const spec = refuseKeyQuorum(validateManagedSpec(options.wallet));
  const backend = validateBackend(options.backend);
  const now = options.now ?? Date.now;
  const { wallet, authorizationKeyRef } = await resolveManagedWallet(spec, {
    allowCreate: false,
    ...(options.signal ? { signal: options.signal } : {}),
  });
  return managedProvider({
    seam: createManagedSeam(spec, wallet, authorizationKeyRef, now),
    audience: options.audience,
    partyId: options.partyId,
    networkId: options.networkId,
    backend,
    auth: options.auth,
    ...(options.allowMessage !== undefined
      ? { allowMessage: options.allowMessage }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/**
 * The provider once the wallet is resolved and its seam built: `partyId`'s namespace must be the seam key's fingerprint
 * (`WALLET_PUBLIC_KEY_MISMATCH`), and the backend is reached in process with `auth`.
 */
export function managedProvider<TAuth, TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly partyId: unknown;
  readonly networkId: string;
  readonly backend: CantonPrivyBackend<TAuth>;
  readonly auth: CantonPrivyServerWalletAuth<TAuth>;
  readonly allowMessage?: (message: string) => boolean;
  readonly maxPreparedTtlMs?: number;
  readonly now: () => number;
  readonly signal?: AbortSignal;
}): Cip103Provider {
  const publicKeyDer = canonicalCantonPublicKey(options.seam.publicKeyDer);
  const { partyId } = options;
  if (
    typeof partyId !== "string" ||
    readPartyNamespace(partyId) !== cantonPublicKeyFingerprint(publicKeyDer)
  ) {
    throw new CantonPrivyError(
      "WALLET_PUBLIC_KEY_MISMATCH",
      "wallet",
      "partyId's namespace is not the wallet key's fingerprint.",
    );
  }
  const auth = resolveManagedAuth(options.auth, { partyId, publicKeyDer });
  const provider = createCip103ProviderCore({
    seam: options.seam,
    audience: options.audience,
    partyId,
    networkId: options.networkId,
    client: createInProcessTransport(options.backend, () => auth),
    ...(options.allowMessage !== undefined
      ? { allowMessage: options.allowMessage }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now: options.now,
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
 * A {@link CantonPrivyTransport} that calls the backend in this process with `auth`, so a managed provider runs the
 * same backend checks as a user one over HTTP. A call is raced against its signal: an abort before the
 * signature was handed over is 4900, and after it -32002 (the execute keeps running).
 */
export function createInProcessTransport<TAuth>(
  backend: CantonPrivyBackend<TAuth>,
  /** The backend `auth` for a call, from the account it acts as. */
  authFor: (account: Cip103Account) => TAuth,
): CantonPrivyTransport {
  return {
    async call(op, account, params, callOptions) {
      // A JSON round trip, so the backend sees exactly what an HTTP client would send.
      const body: unknown = JSON.parse(
        JSON.stringify({
          protocol: RPC_PROTOCOL,
          version: PROTOCOL_VERSION,
          op,
          account: {
            partyId: account.partyId,
            publicKeyDer: account.publicKeyDer,
          },
          params,
        }),
      );
      const { signal } = callOptions;
      // Until handle() is entered nothing reached the backend, so an abort here is not submitted.
      throwIfAbortedBeforeDispatch(signal);
      const handled = backend.handle(
        body,
        authFor(Object.freeze({ ...account })),
        signal ? { signal } : {},
      );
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
