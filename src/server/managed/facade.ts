/**
 * `server.serverWallet(spec)`: a server wallet (Privy holds the key and signs for the app's server, under the app's
 * policy) bound to the server that created it. Every method throws only `CantonPrivyError`.
 */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyPartyResult } from "../../core/party.js";
import { withCantonPrivyErrors } from "../../core/rpc-errors.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { Cip103Provider } from "../../provider/core.js";
import type { BackendContext } from "../backend/context.js";
import { createHandle } from "../backend/dispatch.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import {
  onboardCantonPrivyParty,
  type OnboardCantonPrivyServerPartyOptions,
} from "./onboarding.js";
import {
  createCantonPrivyProvider,
  type CantonPrivyServerProviderOptions,
} from "./provider.js";
import type {
  CantonPrivyServerWalletAdapter,
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
  ServerWalletConfig,
} from "./types.js";

/** The fields a server wallet's spec takes (the server's `privy` option supplies the adapter). */
const SPEC_KEYS = [
  "kind",
  "resourceKey",
  "displayName",
  "authorizationKey",
  "policy",
  "keyQuorum",
  "additionalSignerIds",
] as const;

/** {@link CantonPrivyServerWallet.onboard}'s options. */
export type CantonPrivyServerWalletOnboardOptions<TCaller> = Omit<
  OnboardCantonPrivyServerPartyOptions<TCaller>,
  "wallet" | "audience" | "backend" | "auth"
> & {
  /**
   * The caller the server's policy sees for this wallet's party, or a function of the account that returns it (called
   * only once the wallet passed every check). Never derive it from request input.
   */
  readonly caller: CantonPrivyServerWalletAuth<TCaller>;
};

/** {@link CantonPrivyServerWallet.provider}'s options. */
export type CantonPrivyServerWalletProviderOptions<TCaller> = Omit<
  CantonPrivyServerProviderOptions<TCaller>,
  "wallet" | "audience" | "networkId" | "backend" | "auth"
> & {
  /** As for {@link CantonPrivyServerWalletOnboardOptions.caller}. */
  readonly caller: CantonPrivyServerWalletAuth<TCaller>;
};

/** A server wallet bound to its server: its party's onboarding and its CIP-0103 provider, both in process. */
export interface CantonPrivyServerWallet<TCaller> {
  /**
   * Creates or recovers the wallet's party: finds the Privy wallet (or, with `allowCreate`, creates it), then the
   * server's `findParty`, else `prepareParty`, the wallet policy's approval of the topology, Privy's signature (verified)
   * and `allocateParty`. Not asked: the server's `writes` (the app's own code acts here).
   */
  onboard(
    options: CantonPrivyServerWalletOnboardOptions<TCaller>,
  ): Promise<CantonPrivyPartyResult>;
  /**
   * A CIP-0103 provider for the wallet's party (`partyId`), reaching the server in process. Its `request` rejects with
   * `CantonProviderError`, like any provider's.
   */
  provider(
    options: CantonPrivyServerWalletProviderOptions<TCaller>,
  ): Promise<Cip103Provider>;
}

/** The server's Privy adapter, or `INVALID_SIGNING_REQUEST`. */
export function requirePrivy<TCaller>(
  context: BackendContext<TCaller>,
  label: string,
): CantonPrivyServerWalletAdapter {
  const { privy } = context.options;
  if (privy === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} needs the server's privy option.`,
    );
  }
  return privy;
}

/** The spec with the server's adapter, refusing unknown fields (a `privy` field included). */
export function bindServerWallet<TCaller>(
  context: BackendContext<TCaller>,
  spec: CantonPrivyServerWalletSpec,
  label: string,
): ServerWalletConfig {
  const privy = requirePrivy(context, label);
  if (!isRecord(spec) || !hasOnlyKeys(spec, SPEC_KEYS)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} takes only ${SPEC_KEYS.join(", ")}.`,
    );
  }
  return Object.freeze({ ...spec, privy });
}

/** The server's RPC without the `writes` gate, for in-process calls. */
export function inProcessBackend<TCaller>(
  context: BackendContext<TCaller>,
): CantonPrivyBackend<TCaller> {
  return { handle: createHandle(context) };
}

/** `server.serverWallet(spec)`: today's managed-wallet functions, bound to the server. */
export function createServerWalletFacade<TCaller>(
  context: BackendContext<TCaller>,
  spec: CantonPrivyServerWalletSpec,
): CantonPrivyServerWallet<TCaller> {
  const wallet = bindServerWallet(context, spec, "serverWallet");
  const backend = inProcessBackend(context);
  const { audience, networkId } = context.options;
  const facade: CantonPrivyServerWallet<TCaller> = {
    onboard: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        onboardCantonPrivyParty({
          ...options,
          wallet,
          audience,
          backend,
          auth: caller,
        }),
      ),
    provider: ({ caller, ...options }) =>
      withCantonPrivyErrors(() =>
        createCantonPrivyProvider({
          ...options,
          wallet,
          audience,
          networkId,
          backend,
          auth: caller,
        }),
      ),
  };
  return Object.freeze(facade);
}
