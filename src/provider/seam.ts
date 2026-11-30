/** Helpers the wallet seams share: the verified signature, input checks and abort handling. */

import { bytesToBase64 } from "../core/encoding.js";
import {
  CantonPrivyError,
  type CantonPrivyErrorPhase,
} from "../core/errors.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import type { CantonPrivyWalletKind } from "../core/party.js";
import { normalizePrivySignatureBytes } from "../core/privy-keys.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import type {
  CantonPrivyCip103Client,
  CantonPrivyPreparedOperation,
} from "../core/wire.js";
import { isRecord } from "../internal/cip103.js";
import { normalizeIdentifier } from "../internal/identifier.js";
import { CANTON_PRIVY_MAX_PREPARED_TTL_MS } from "../internal/lifetime.js";
import {
  verifyHashSignature,
  verifyMessageSignature,
} from "../internal/signature.js";
import type { Cip103SigningSeam } from "./core.js";

/** Asks the seam to sign, then checks it returned a 64-byte Ed25519 signature by the wallet's key over `bytes`. */
export async function signVerified<TContext>(
  seam: Cip103SigningSeam<TContext>,
  input: {
    readonly bytes: Uint8Array;
    readonly intent: CantonPrivySigningIntent;
    readonly context: TContext;
    readonly expiresAtMs?: number;
    readonly signal: AbortSignal;
    readonly recheck: () => void;
    readonly abortPhase: CantonPrivyErrorPhase;
  },
): Promise<string> {
  throwIfAborted(input.signal, input.abortPhase);
  const raw = await seam.sign({
    bytes: Uint8Array.from(input.bytes),
    intent: input.intent,
    context: input.context,
    ...(input.expiresAtMs !== undefined
      ? { expiresAtMs: input.expiresAtMs }
      : {}),
    signal: input.signal,
    recheck: input.recheck,
  });
  throwIfAborted(input.signal, input.abortPhase);
  input.recheck();
  const signature = normalizePrivySignatureBytes(raw);
  if (signature.length !== 64) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy must return a 64-byte Ed25519 signature.",
    );
  }
  const signatureBase64 = bytesToBase64(signature);
  // A message is its UTF-8 text, not a Canton hash; a transaction or party payload is the hash the backend prepared.
  const verified =
    input.intent.kind === "message"
      ? await verifyMessageSignature({
          publicKeyBase64: seam.publicKeyBase64,
          message: input.bytes,
          signatureBase64,
        })
      : await verifyHashSignature({
          publicKeyBase64: seam.publicKeyBase64,
          payloadHex: bytesToHex(input.bytes),
          signatureBase64,
        });
  if (!verified) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy returned a signature that does not match the wallet.",
    );
  }
  throwIfAborted(input.signal, input.abortPhase);
  input.recheck();
  return signatureBase64;
}

export function withoutBindingToken(
  prepared: CantonPrivyPreparedOperation,
): Omit<CantonPrivyPreparedOperation, "bindingToken"> {
  const { bindingToken: _bindingToken, ...rest } = prepared;
  return Object.freeze(rest);
}

export function validateClient(value: unknown): CantonPrivyCip103Client {
  if (!isRecord(value) || typeof value["call"] !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "backend must be a CantonPrivyCip103Client.",
    );
  }
  return value as unknown as CantonPrivyCip103Client;
}

export function validateRequestTtl(value: number): number {
  if (
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > CANTON_PRIVY_MAX_PREPARED_TTL_MS
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "maxPreparedTtlMs must be a whole number of milliseconds from 1 ms to 24 hours.",
    );
  }
  return value;
}

export function validateIdentifier(value: unknown, label: string): string {
  const normalized = normalizeIdentifier(value);
  if (normalized === undefined) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
}

/** Abort errors a client threw before it handed the request to the backend: nothing was sent. */
export const abortedBeforeDispatch = new WeakSet<object>();

/** Whether `error` is the abort a {@link CantonPrivyCip103Client} found before dispatching: nothing was sent. */
export function wasAbortedBeforeDispatch(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    abortedBeforeDispatch.has(error)
  );
}

/**
 * For a {@link CantonPrivyCip103Client}: call right before the request is handed to the backend. Its abort error says
 * nothing was sent, so an aborted `execute` is reported as not submitted (4900) rather than -32002. Any other failure
 * of `execute` is treated as possibly submitted.
 */
export function throwIfAbortedBeforeDispatch(
  signal: AbortSignal | undefined,
): void {
  try {
    throwIfAborted(signal, "transport");
  } catch (error) {
    abortedBeforeDispatch.add(error as object);
    throw error;
  }
}

export function throwIfAborted(
  signal: AbortSignal | undefined,
  phase: CantonPrivyErrorPhase = "browser-sign",
): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      phase,
      "Privy signing was cancelled.",
    );
  }
}

/** Rejects once `signal` aborts; never settles otherwise. Only for `Promise.race`, which handles the rejection. */
export function abortPromise(
  signal: AbortSignal,
  phase: CantonPrivyErrorPhase = "browser-sign",
): Promise<never> {
  return new Promise<never>((_, reject) => {
    const abort = () =>
      reject(
        new CantonPrivyError(
          "SIGNING_ABORTED",
          phase,
          "Privy signing was cancelled.",
        ),
      );
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
}

export function linkAbortSignal(
  signal: AbortSignal | undefined,
  controller: AbortController,
): () => void {
  if (!signal) return () => undefined;
  if (signal.aborted) {
    controller.abort();
    return () => undefined;
  }
  const abort = () => controller.abort();
  signal.addEventListener("abort", abort, { once: true });
  return () => signal.removeEventListener("abort", abort);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function randomId(): string {
  const { crypto } = globalThis as { crypto?: Partial<Crypto> };
  if (typeof crypto?.randomUUID === "function") return crypto.randomUUID();
  if (typeof crypto?.getRandomValues !== "function") {
    throw new CantonPrivyCip103Error(
      CODES.internalError,
      "No secure random source is available for a command ID.",
    );
  }
  return bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
}

/** Throws `WALLET_KIND_UNSUPPORTED` unless `wallet.kind` is exactly `accepted`. */
export function requireWalletKind(
  wallet: unknown,
  accepted: CantonPrivyWalletKind,
): void {
  if (isRecord(wallet) && wallet["kind"] === accepted) return;
  const given = isRecord(wallet) ? wallet["kind"] : undefined;
  const hint =
    given === "privy-managed"
      ? " A privy-managed wallet is server-only: use @fairmint/canton-privy-sdk/server."
      : given === "user-signed"
        ? " A user-signed wallet signs in the browser: use @fairmint/canton-privy-sdk/browser."
        : "";
  throw new CantonPrivyError(
    "WALLET_KIND_UNSUPPORTED",
    "input",
    `wallet.kind must be "${accepted}" here.${hint}`,
  );
}
