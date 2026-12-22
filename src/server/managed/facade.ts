/**
 * `server.serverWallet(spec)`: a server wallet (Privy holds the key and signs for the app's server, under the app's
 * policy) or a delegated wallet (the user's own wallet, signed for by the app's key quorum the user added), bound to the
 * server that created it. Every method throws only `CantonPrivyError`.
 */

import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyPartyResult } from "../../core/party.js";
import { withCantonPrivyErrors } from "../../core/rpc-errors.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type { Cip103Provider } from "../../provider/core.js";
import { authenticateAccount } from "../backend/authenticate.js";
import type { BackendContext } from "../backend/context.js";
import { createHandle } from "../backend/dispatch.js";
import type { CantonPrivyBackend } from "../backend/options.js";
import { resolveDelegatedWallet, validateDelegatedSpec } from "./delegated.js";
import {
  onboardCantonPrivyParty,
  readManagedPartyHint,
  runManagedOnboarding,
} from "./onboarding.js";
import { createCantonPrivyProvider, managedProvider } from "./provider.js";
import { createManagedSeam } from "./seam.js";
import {
  cantonPublicKeyOf,
  type CantonPrivySigner,
} from "../../internal/external-signer.js";
import { assertCommandAllowed } from "../backend/prepare.js";
import {
  createPrivyWalletSigner,
  type CantonPrivySignerPolicy,
} from "./signer.js";
import {
  resolveManagedAuth,
  resolveManagedWallet,
  validateManagedSpec,
} from "./wallet.js";
import type {
  CantonPrivyOrganizationWalletSpec,
  CantonPrivyManagedWalletSpec,
  CantonPrivyServerWalletAdapter,
  CantonPrivyServerWalletAuth,
  CantonPrivyServerWalletSpec,
  ManagedWalletConfig,
} from "./types.js";

/** The fields a server wallet's spec takes (the server's `privy` option supplies the adapter and the app's key). */
const SERVER_SPEC_KEYS = [
  "kind",
  "resourceKey",
  "policy",
  "networkId",
  "displayName",
  "additionalSignerIds",
] as const;

/** An organization's wallet takes a server wallet's fields and its key quorum. */
const ORGANIZATION_SPEC_KEYS = [...SERVER_SPEC_KEYS, "keyQuorum"] as const;

/** Privy's display name for a wallet the SDK creates when the spec names none. */
const DEFAULT_DISPLAY_NAME = "Canton server wallet";

/** {@link CantonPrivyServerWallet.onboard}'s options. */
export interface CantonPrivyServerWalletOnboardOptions {
  /**
   * The party ID's hint, the part before `::`: public and permanent on the Canton ledger, so an app label
   * (`"treasury"`), never personal data. Without it, the key's party this participant hosts is recovered (the first by
   * hint), else a new party gets a short suggested hint.
   */
  readonly partyHint?: string;
  /**
   * True only for a new lifecycle: a server wallet that is not found is created. False (the default) for an existing
   * or uncertain resource: a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`, never replaced. Never true for a
   * delegated wallet, which is the user's.
   */
  readonly create?: boolean;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /**
   * The longest prepared-operation lifetime accepted. Defaults to the server's own `ttlMs`; at most 24 hours. A shorter
   * one refuses an operation the server prepared to live longer.
   */
  readonly maxPreparedTtlMs?: number;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
  /**
   * Aborts the call. Once the signed topology was sent the outcome is unknown: a new call recovers the party if it
   * exists.
   */
  readonly signal?: AbortSignal;
}

/** {@link CantonPrivyServerWallet.provider}'s options. */
export interface CantonPrivyServerWalletProviderOptions {
  /** The wallet's party: its namespace must be the wallet key's fingerprint (`WALLET_PUBLIC_KEY_MISMATCH`). */
  readonly partyId: string;
  /** Required to sign any message: a server or delegated wallet signs none by default. */
  readonly allowMessage?: (message: string) => boolean;
  /** As for {@link CantonPrivyServerWalletOnboardOptions.maxPreparedTtlMs}. */
  readonly maxPreparedTtlMs?: number;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
  /** Aborting it disconnects the provider. */
  readonly signal?: AbortSignal;
}

/**
 * A server or delegated wallet bound to its server: its party's onboarding and its CIP-0103 provider, both in process,
 * as the spec's `auth` (the caller the server's policy sees). Every signature is approved by the spec's policy first,
 * then made by Privy with the app's authorization key and verified against the wallet's key before it is used.
 * `TCaller` is the server's caller type.
 */
export interface CantonPrivyServerWallet<TCaller> {
  /**
   * Creates or recovers the wallet's party: finds the Privy wallet (a server wallet: or, with `create`, creates it) and
   * checks it exactly, then the server's `findParty`, else `prepareParty`, the policy's approval of the topology,
   * Privy's signature (verified) and `allocateParty`. Not asked: the server's `writes` (the app's own code acts here).
   */
  onboard(
    options: CantonPrivyServerWalletOnboardOptions,
  ): Promise<CantonPrivyPartyResult>;
  /**
   * A CIP-0103 provider for the wallet's party (`partyId`), reaching the server in process. It never creates a wallet.
   * Its `request` rejects with `CantonProviderError`, like any provider's.
   */
  provider(
    options: CantonPrivyServerWalletProviderOptions,
  ): Promise<Cip103Provider>;
  /**
   * The wallet as a standalone signer (`CantonPrivySigner`), for DA's wallet SDK, node-sdk or any other Canton client:
   * the same Privy wallet and key as {@link onboard} and {@link provider}, so the same parties, under the external
   * signer rule (see `createPrivyCantonSigner`). Every signature passes the server's policy first, as the spec's `auth`
   * (`policy.account` admits the party, and for a transaction `policy.commands`, else the default, allows each command
   * read from the prepared transaction), then the spec's policy. A message is asked of the spec's policy only, as
   * {@link provider} signs one. A topology is checked against the server's party port's participant when it has one.
   * It never creates a wallet.
   */
  signer(): Promise<CantonPrivySigner>;
}

/** The server's participant, for a signer's topology fallback: its party port's (given or built from `ledgerApi`), else none (such a topology is refused). */
function serverParticipant<TCaller>(
  context: BackendContext<TCaller>,
): () => Promise<string | undefined> {
  const parties = context.onboarding?.ledger;
  return async () =>
    parties === undefined ? undefined : await parties.participantId();
}

/**
 * The wallet's signer policy behind the server's own, so `signer()` signs nothing the server's other entry points would
 * refuse: `policy.account` (as `auth`, `prepare` for a transaction, `prepareParty` for a party) must admit the wallet's
 * personal account, and for a transaction `policy.commands` (else the default) must allow each command, before
 * `policy` is asked. Any refusal or throw is a denial. A message has no server operation, so only `policy` judges it.
 * The signer cannot change a prepared transaction, so a command policy's `replaceDisclosedContracts` is not applied.
 */
function behindServerPolicy<TCaller>(
  context: BackendContext<TCaller>,
  auth: CantonPrivyServerWalletAuth<TCaller>,
  publicKeyDer: string,
  policy: CantonPrivySignerPolicy,
): CantonPrivySignerPolicy {
  const refusal = async (
    intent: Parameters<CantonPrivySignerPolicy["authorize"]>[0],
  ): Promise<string | undefined> => {
    if (intent.kind !== "transaction" && intent.kind !== "party") {
      return undefined;
    }
    const account = Object.freeze({ partyId: intent.partyId, publicKeyDer });
    const caller = resolveManagedAuth(auth, account);
    const op = intent.kind === "transaction" ? "prepare" : "prepareParty";
    const { organizationAccount } = await authenticateAccount(
      context,
      account,
      caller,
      op,
    );
    if (organizationAccount) {
      return "The server's policy marks this account an organization's.";
    }
    if (intent.kind !== "transaction") return undefined;
    await assertCommandAllowed(context, {
      operation: "prepare",
      caller,
      account,
      organization: false,
      commands: intent.commands,
      disclosedContracts: intent.disclosedContracts,
      ...(intent.synchronizerId !== undefined
        ? { synchronizerId: intent.synchronizerId }
        : {}),
      ...(intent.packageIdSelectionPreference !== undefined
        ? {
            packageIdSelectionPreference: intent.packageIdSelectionPreference,
          }
        : {}),
    });
    return undefined;
  };
  const gated: CantonPrivySignerPolicy = {
    ...policy,
    authorize: async (intent, options) => {
      let refused: string | undefined;
      try {
        refused = await refusal(intent);
      } catch {
        refused = "The server's policy refused this signature.";
      }
      return refused !== undefined
        ? { allow: false as const, reason: refused }
        : policy.authorize(intent, options);
    },
  };
  return Object.freeze(gated);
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

/** A spec's `networkId`, when given, must be the server's: a wallet configured for another network is refused. */
function checkNetwork<TCaller>(
  context: BackendContext<TCaller>,
  spec: Readonly<Record<string, unknown>>,
  label: string,
): void {
  const given = spec["networkId"];
  if (given !== undefined && given !== context.options.networkId) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label}: networkId is not this server's network.`,
    );
  }
}

/**
 * A server wallet's or organization's spec as the core's functions take it: unknown fields refused (a `privy` or
 * `authorizationKey` field included: the server's `privy` option supplies both), the display name defaulted, and the
 * server's adapter added.
 */
export function bindServerWallet<TCaller>(
  context: BackendContext<TCaller>,
  spec:
    | Omit<CantonPrivyManagedWalletSpec, "auth">
    | CantonPrivyOrganizationWalletSpec,
  label: string,
  keys: readonly string[] = ORGANIZATION_SPEC_KEYS,
): ManagedWalletConfig {
  const privy = requirePrivy(context, label);
  if (
    !isRecord(spec) ||
    !hasOnlyKeys(spec, keys) ||
    (spec["kind"] !== undefined && spec["kind"] !== "server")
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} takes only ${keys.join(", ")}.`,
    );
  }
  checkNetwork(context, spec, label);
  const { networkId: _network, kind: _kind, ...fields } = spec;
  return Object.freeze({
    ...(fields as Omit<CantonPrivyOrganizationWalletSpec, "networkId">),
    kind: "server",
    displayName:
      typeof spec["displayName"] === "string"
        ? spec["displayName"]
        : DEFAULT_DISPLAY_NAME,
    privy,
  });
}

/** The server's RPC without the `writes` gate, for in-process calls. */
export function inProcessBackend<TCaller>(
  context: BackendContext<TCaller>,
): CantonPrivyBackend<TCaller> {
  return { handle: createHandle(context) };
}

/** The keys onboard's options take. */
const ONBOARD_KEYS = [
  "partyHint",
  "create",
  "requestId",
  "maxPreparedTtlMs",
  "now",
  "signal",
] as const;

/** The keys provider's options take. */
const PROVIDER_KEYS = [
  "partyId",
  "allowMessage",
  "maxPreparedTtlMs",
  "now",
  "signal",
] as const;

function readOptions<T>(
  options: T,
  keys: readonly string[],
  label: string,
): T & Readonly<Record<string, unknown>> {
  if (!isRecord(options) || !hasOnlyKeys(options, keys)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} takes only ${keys.join(", ")}.`,
    );
  }
  return options as T & Readonly<Record<string, unknown>>;
}

/**
 * The spec's `auth` (the caller the server's policy sees for every call of this wallet), required, and the spec
 * without it.
 */
function splitAuth<TCaller>(spec: unknown): {
  readonly auth: CantonPrivyServerWalletAuth<TCaller>;
  readonly wallet: Readonly<Record<string, unknown>>;
} {
  if (!isRecord(spec) || spec["auth"] === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "serverWallet needs the spec's auth: the caller the server's policy sees for this wallet.",
    );
  }
  const { auth, ...wallet } = spec;
  return { auth: auth as CantonPrivyServerWalletAuth<TCaller>, wallet };
}

/**
 * `server.serverWallet(spec)`: a server wallet (`{ resourceKey, policy, auth }`, owned by the app's key) or a delegated
 * wallet (`{ kind: "delegated", userId, address, signer, policy, auth }`, the user's, signed for by the app's key
 * quorum), bound to the server. The spec is checked here, before Privy is asked anything.
 */
export function createServerWalletFacade<TCaller>(
  context: BackendContext<TCaller>,
  spec: CantonPrivyServerWalletSpec<TCaller>,
): CantonPrivyServerWallet<TCaller> {
  const { auth, wallet: walletSpec } = splitAuth<TCaller>(spec);
  if (walletSpec["kind"] === "delegated") {
    return createDelegatedWalletFacade(context, walletSpec, auth);
  }
  if (walletSpec["keyQuorum"] !== undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A wallet owned by a key quorum is an organization's: use server.organization({ wallet }).",
    );
  }
  const wallet = bindServerWallet(
    context,
    walletSpec as Omit<CantonPrivyManagedWalletSpec, "auth">,
    "serverWallet",
    SERVER_SPEC_KEYS,
  );
  const backend = inProcessBackend(context);
  const { audience, networkId } = context.options;
  const facade: CantonPrivyServerWallet<TCaller> = {
    onboard: (options) =>
      withCantonPrivyErrors(() => {
        const { create, partyHint, maxPreparedTtlMs, ...rest } = readOptions(
          options,
          ONBOARD_KEYS,
          "onboard",
        );
        if (create !== undefined && typeof create !== "boolean") {
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "create must be true or false.",
          );
        }
        return onboardCantonPrivyParty({
          ...rest,
          wallet,
          audience,
          backend,
          auth,
          allowCreate: create ?? false,
          maxPreparedTtlMs: maxPreparedTtlMs ?? context.ttlMs,
          ...(partyHint !== undefined
            ? { partyHint }
            : { discoverPartyHint: true }),
        });
      }),
    provider: (options) =>
      withCantonPrivyErrors(() => {
        const { maxPreparedTtlMs, ...rest } = readOptions(
          options,
          PROVIDER_KEYS,
          "provider",
        );
        return createCantonPrivyProvider({
          ...rest,
          wallet,
          audience,
          networkId,
          backend,
          auth,
          maxPreparedTtlMs: maxPreparedTtlMs ?? context.ttlMs,
        });
      }),
    signer: () =>
      withCantonPrivyErrors(async () => {
        const spec = validateManagedSpec(wallet);
        const resolved = await resolveManagedWallet(spec, {
          allowCreate: false,
        });
        return createPrivyWalletSigner({
          privy: spec.privy,
          walletId: resolved.wallet.walletId,
          publicKey: cantonPublicKeyOf(resolved.wallet.publicKeyDer),
          authorizationKeyRef: resolved.authorizationKeyRef,
          policy: behindServerPolicy(
            context,
            auth,
            resolved.wallet.publicKeyDer,
            spec.policy,
          ),
          participantId: serverParticipant(context),
          now: Date.now,
        });
      }),
  };
  return Object.freeze(facade);
}

/** A delegated wallet's facade: the user's wallet checked against Privy on every call, then the managed path. */
function createDelegatedWalletFacade<TCaller>(
  context: BackendContext<TCaller>,
  spec: Readonly<Record<string, unknown>>,
  auth: CantonPrivyServerWalletAuth<TCaller>,
): CantonPrivyServerWallet<TCaller> {
  const delegated = validateDelegatedSpec(
    spec,
    requirePrivy(context, "serverWallet"),
  );
  checkNetwork(context, spec, "serverWallet");
  const backend = inProcessBackend(context);
  const { audience, networkId } = context.options;
  const facade: CantonPrivyServerWallet<TCaller> = {
    onboard: (options) =>
      withCantonPrivyErrors(async () => {
        const { create, partyHint, requestId, maxPreparedTtlMs, now, signal } =
          readOptions(options, ONBOARD_KEYS, "onboard");
        if (create !== undefined && create !== false) {
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "A delegated wallet is the user's and is never created here: pregenerate it (pregenerateCantonPrivyUserWallet) or let the user sign in.",
          );
        }
        // Checked before Privy is asked anything.
        const hint =
          partyHint === undefined ? undefined : readManagedPartyHint(partyHint);
        const { wallet, authorizationKeyRef } = await resolveDelegatedWallet(
          delegated,
          signal,
        );
        const clock = now ?? Date.now;
        return runManagedOnboarding({
          seam: createManagedSeam(
            delegated,
            wallet,
            authorizationKeyRef,
            clock,
            "delegated",
          ),
          audience,
          backend,
          auth,
          ...(hint !== undefined ? { partyHint: hint } : {}),
          ...(requestId !== undefined ? { requestId } : {}),
          maxPreparedTtlMs: maxPreparedTtlMs ?? context.ttlMs,
          now: clock,
          ...(signal ? { signal } : {}),
        });
      }),
    provider: (options) =>
      withCantonPrivyErrors(async () => {
        const { partyId, allowMessage, maxPreparedTtlMs, now, signal } =
          readOptions(options, PROVIDER_KEYS, "provider");
        const { wallet, authorizationKeyRef } = await resolveDelegatedWallet(
          delegated,
          signal,
        );
        const clock = now ?? Date.now;
        return managedProvider({
          seam: createManagedSeam(
            delegated,
            wallet,
            authorizationKeyRef,
            clock,
            "delegated",
          ),
          audience,
          partyId,
          networkId,
          backend,
          auth,
          ...(allowMessage !== undefined ? { allowMessage } : {}),
          maxPreparedTtlMs: maxPreparedTtlMs ?? context.ttlMs,
          now: clock,
          ...(signal ? { signal } : {}),
        });
      }),
    signer: () =>
      withCantonPrivyErrors(async () => {
        const { wallet, authorizationKeyRef } = await resolveDelegatedWallet(
          delegated,
          undefined,
        );
        return createPrivyWalletSigner({
          privy: delegated.privy,
          walletId: wallet.walletId,
          publicKey: cantonPublicKeyOf(wallet.publicKeyDer),
          authorizationKeyRef,
          policy: behindServerPolicy(
            context,
            auth,
            wallet.publicKeyDer,
            delegated.policy,
          ),
          participantId: serverParticipant(context),
          now: Date.now,
        });
      }),
  };
  return Object.freeze(facade);
}
