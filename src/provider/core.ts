/**
 * The CIP-0103 provider and party onboarding, shared by both wallet kinds. Not a package entry point. Browser-safe:
 * nothing here may import server code. Each wallet kind supplies a {@link Cip103SigningSeam} (who approves, and how
 * the wallet signs); everything else (prepare, the checks on what the backend returned, signature verification,
 * execute, events and error codes) is this one path.
 */

import { parsePartyId } from "@fairmint/canton-protocol/party";
import type { CantonPrivyCip103Account } from "../core/cip103-types.js";
import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorPhase,
} from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import type { CantonPrivyWalletKind } from "../core/party.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import { CANTON_PRIVY_SDK_VERSION } from "../core/version.js";
import type { CantonPrivyCip103Client } from "../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../internal/cip103.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../internal/keys.js";
import { CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS } from "../internal/lifetime.js";
import { registerCantonPrivyProvider } from "../internal/registry.js";
import { ledgerApi, prepareExecuteAndWait, signMessage } from "./requests.js";
import {
  validateClient,
  validateIdentifier,
  validateRequestTtl,
} from "./seam.js";

/** A CIP-0103 provider (EIP-1193 style). Assignable to `@fairmint/canton-node-sdk`'s `Cip103Provider`. */
export interface CantonPrivyCip103Provider {
  request(args: {
    readonly method: string;
    readonly params?: unknown;
  }): Promise<unknown>;
  on(
    event: string,
    listener: (...args: unknown[]) => void,
  ): CantonPrivyCip103Provider;
  removeListener(
    event: string,
    listener: (...args: unknown[]) => void,
  ): CantonPrivyCip103Provider;
  emit(event: string, ...args: unknown[]): boolean;
}

/**
 * How one wallet kind approves and signs. The core calls `authorize` once the backend prepared the operation (or, for
 * a message, once the message passed its checks), then `sign` with whatever `authorize` returned. `sign` returns the
 * 64 raw signature bytes; the core verifies them, so a seam never verifies its own output.
 */
export interface Cip103SigningSeam<TContext> {
  readonly kind: CantonPrivyWalletKind;
  /** The wallet's Ed25519 key, canonical DER base64. */
  readonly publicKeyBase64: string;
  readonly providerType: "browser" | "remote";
  readonly authorize: (
    intent: CantonPrivySigningIntent,
    options: { readonly signal: AbortSignal },
  ) => Promise<TContext>;
  readonly sign: (input: {
    readonly bytes: Uint8Array;
    readonly intent: CantonPrivySigningIntent;
    readonly context: TContext;
    /** The prepared operation's expiry; absent for a message. */
    readonly expiresAtMs?: number;
    readonly signal: AbortSignal;
    /** Throws if the prepared operation is no longer signable. Call it before any irreversible step. */
    readonly recheck: () => void;
  }) => Promise<Uint8Array>;
}

const NETWORK_ID_PATTERN = /^canton:[A-Za-z0-9_-]{1,32}$/u;

/** The provider state its requests change: connected, and whether a request is waiting for approval. */
export interface ProviderState {
  connected: boolean;
  busy: boolean;
}

/** What one provider's requests share, built once by {@link createCip103ProviderCore}. */
export interface ProviderContext<TContext> {
  readonly publicKeyBase64: string;
  readonly fingerprint: string;
  readonly partyId: string;
  readonly audience: string;
  readonly client: CantonPrivyCip103Client;
  readonly maxPreparedTtlMs: number;
  readonly now: () => number;
  readonly abortPhase: CantonPrivyErrorPhase;
  readonly wireAccount: CantonPrivyCip103Account;
  readonly state: ProviderState;
  readonly fail: (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) => CantonPrivyCip103Error;
  readonly requireConnected: (data?: Readonly<Record<string, unknown>>) => void;
  readonly track: () => {
    readonly signal: AbortSignal;
    readonly release: () => boolean;
  };
  readonly acquire: () => void;
  readonly provider: CantonPrivyCip103Provider;
  readonly seam: Cip103SigningSeam<TContext>;
  readonly allowMessage: ((message: string) => boolean) | undefined;
}

/**
 * The CIP-0103 provider for one party. The seam decides who approves and how the wallet signs; this core runs every
 * method the same way for both wallet kinds:
 *
 * - `prepareExecuteAndWait`: backend `prepare`, check the prepared operation, `authorize`, recheck, `sign`, recheck and
 *   verify the signature, backend `execute`. Before the backend executes, a failure is 4001 (declined, or the managed
 *   policy denied it), 4900 (disconnected) or a not-submitted code (-32602, -32000, ...), each with
 *   `data.submitted: false`. After it, a ledger rejection is -32003 and anything else -32002 (do not resubmit).
 * - `signMessage`: Ed25519 over the message's UTF-8 bytes, base64. Only text of 64-8192 bytes without control
 *   characters. For `privy-managed`, a message is signed only if `allowMessage` allows it and the policy authorizes it.
 * - `ledgerApi`: relayed to the backend, which pins it to this party.
 */
export function createCip103ProviderCore<TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly partyId: string;
  readonly networkId: string;
  readonly client: CantonPrivyCip103Client;
  readonly allowMessage?: (message: string) => boolean;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
}): CantonPrivyCip103Provider {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { seam } = options;
  const publicKeyBase64 = canonicalCantonPublicKey(seam.publicKeyBase64);
  const fingerprint = cantonPublicKeyFingerprint(publicKeyBase64);
  const partyId = options.partyId;
  const parsed = parsePartyId(partyId);
  if (
    !isBoundedIdentifier(partyId) ||
    parsed === null ||
    parsed.namespace !== fingerprint
  ) {
    throw invalid(
      "partyId must be hint::namespace, where namespace is the wallet key's Canton fingerprint.",
    );
  }
  const hint = parsed.partyHint;
  const networkId = options.networkId;
  if (typeof networkId !== "string" || !NETWORK_ID_PATTERN.test(networkId)) {
    throw invalid(
      "networkId must be canton:<name>, for example canton:devnet.",
    );
  }
  const audience = validateIdentifier(options.audience, "audience");
  const client = validateClient(options.client);
  if (
    options.allowMessage !== undefined &&
    typeof options.allowMessage !== "function"
  ) {
    throw invalid("allowMessage must be a function.");
  }
  const allowMessage = options.allowMessage;
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  );
  const now = options.now ?? Date.now;
  const abortPhase: CantonPrivyErrorPhase =
    seam.kind === "privy-managed" ? "raw-sign" : "browser-sign";

  const account = Object.freeze({
    primary: true,
    partyId,
    status: "allocated",
    hint,
    // The raw 32-byte key, as CIP-0103 wallets report it.
    publicKey: bytesToBase64(base64ToBytes(publicKeyBase64).slice(-32)),
    namespace: fingerprint,
    networkId,
    signingProviderId: "privy",
  });
  const wireAccount: CantonPrivyCip103Account = Object.freeze({
    partyId,
    publicKeyBase64,
  });

  const state: ProviderState = { connected: true, busy: false };
  const inFlight = new Set<AbortController>();
  const listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) => new CantonPrivyCip103Error(code, message, data);
  const connection = () => ({
    isConnected: state.connected,
    isNetworkConnected: state.connected,
  });
  const status = () => ({
    provider: {
      id: "privy",
      version: CANTON_PRIVY_SDK_VERSION,
      providerType: seam.providerType,
      walletKind: seam.kind,
    },
    connection: connection(),
    network: { networkId },
  });
  const requireConnected = (data?: Readonly<Record<string, unknown>>) => {
    if (!state.connected) {
      throw fail(
        CODES.disconnected,
        "The Privy Canton provider is disconnected.",
        data,
      );
    }
  };
  const track = () => {
    const controller = new AbortController();
    inFlight.add(controller);
    return {
      signal: controller.signal,
      release: () => inFlight.delete(controller),
    };
  };
  const acquire = () => {
    if (state.busy) {
      throw fail(
        CODES.invalidInput,
        "Another Canton request is waiting for approval; nothing was submitted.",
        { submitted: false },
      );
    }
    state.busy = true;
  };

  const provider: CantonPrivyCip103Provider = {
    async request(args) {
      try {
        return await dispatch(args);
      } catch (error) {
        if (error instanceof CantonPrivyCip103Error) throw error;
        throw fail(CODES.internalError, "The Privy Canton provider failed.");
      }
    },
    on(event, listener) {
      let set = listeners.get(event);
      if (!set) {
        set = new Set();
        listeners.set(event, set);
      }
      set.add(listener);
      return provider;
    },
    removeListener(event, listener) {
      listeners.get(event)?.delete(listener);
      return provider;
    },
    emit(event, ...args) {
      const set = listeners.get(event);
      if (!set || set.size === 0) return false;
      for (const listener of [...set]) {
        try {
          listener(...args);
        } catch {
          // A listener's failure must not change the request's outcome.
        }
      }
      return true;
    },
  };

  const ctx: ProviderContext<TContext> = {
    publicKeyBase64,
    fingerprint,
    partyId,
    audience,
    client,
    maxPreparedTtlMs,
    now,
    abortPhase,
    wireAccount,
    state,
    fail,
    requireConnected,
    track,
    acquire,
    provider,
    seam,
    allowMessage,
  };

  async function dispatch(args: unknown): Promise<unknown> {
    if (
      !isRecord(args) ||
      !hasOnlyKeys(args, ["method", "params"]) ||
      typeof args["method"] !== "string"
    ) {
      throw fail(CODES.invalidRequest, "Invalid request.");
    }
    const params = args["params"];
    switch (args["method"]) {
      case "status":
        return status();
      case "connect":
        if (!state.connected) {
          state.connected = true;
          provider.emit("statusChanged", status());
          provider.emit("accountsChanged", [account]);
        }
        return connection();
      case "isConnected":
        return connection();
      case "disconnect":
        disconnect();
        return null;
      case "getActiveNetwork":
        return { networkId };
      case "getPrimaryAccount":
        requireConnected();
        return account;
      case "listAccounts":
        requireConnected();
        return [account];
      case "prepareExecuteAndWait":
        return prepareExecuteAndWait(ctx, params);
      case "signMessage":
        return signMessage(ctx, params);
      case "ledgerApi":
        return ledgerApi(ctx, params);
      default:
        throw fail(
          CODES.unsupportedMethod,
          `The Privy Canton provider does not support ${args["method"]}.`,
        );
    }
  }

  function disconnect(): void {
    if (!state.connected) return;
    state.connected = false;
    for (const controller of inFlight) controller.abort();
    provider.emit("statusChanged", status());
    provider.emit("accountsChanged", []);
  }

  registerCantonPrivyProvider(provider);
  return provider;
}
