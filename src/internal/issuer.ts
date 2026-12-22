/**
 * The binding issuer: wraps a prepared Canton payload, and the backend's state, in an HMAC-signed binding token, and
 * verifies the signed submission once. Server only (the CIP-0103 backend uses it); not a package entry point.
 */
import { base64ToBytes, bytesToBase64, hexToBytes } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import { PROTOCOL_VERSION, RPC_PROTOCOL } from "../core/wire.js";
import type {
  CantonPrivyExternalCall,
  CantonPrivyPreparedOperation,
  CantonPrivySignedSubmission,
  CantonPrivyTopologyHosting,
  CantonSigningPurpose,
} from "../core/wire.js";
import { MAX_BINDING_TOKEN_LENGTH } from "./schemas.js";

/** The issuer's message when the operation and its state do not fit one binding token. */
export const BINDING_TOKEN_TOO_LARGE =
  "The prepared operation state is too large for a binding token.";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "./keys.js";
import { verifyHashSignature } from "./signature.js";
import { parseCantonPrivyPreparedOperation } from "./operation.js";
import { isRecord } from "./cip103.js";
import { BINDING_TOKEN_PREFIX } from "./schemas.js";
import { DEFAULT_PREPARED_TTL_MS, MAX_PREPARED_TTL_MS } from "./lifetime.js";
import {
  validateCantonSigningRequest,
  type CantonSigningContextValue,
} from "./signing.js";

/**
 * Records operations that were already submitted. `claim` must atomically return true the first time an operation ID
 * is claimed and false every time after that (see the public `CantonPrivyReplayStore`).
 */
export interface ReplayStore {
  readonly claim: (input: { readonly operationId: string }) => Promise<boolean>;
}

/** JSON the issuer can carry, signed, inside a binding token. */
export type CantonPrivyJsonValue =
  | string
  | number
  | boolean
  | null
  | readonly CantonPrivyJsonValue[]
  | { readonly [key: string]: CantonPrivyJsonValue };

export interface IssueCantonPrivyOperationInput<
  TState extends CantonPrivyJsonValue | undefined = undefined,
> {
  /** The client's idempotency key for this request. */
  readonly requestId: string;
  readonly purpose: CantonSigningPurpose;
  readonly partyId: string;
  readonly publicKeyDer: string;
  readonly synchronizerId: string;
  /** The exact bytes the key must sign: the topology multi-hash or the prepared transaction hash. */
  readonly payloadHex: string;
  /** Shown to the signer (for example to build the approval prompt). Signed with the operation. */
  readonly context?: Readonly<Record<string, CantonSigningContextValue>>;
  /**
   * The external calls the prepared transaction makes (hashing scheme V4), read from the bytes whose hash is
   * `payloadHex`: shown to the signer and signed with the operation. Leave it out (or empty) when there are none.
   */
  readonly externalCalls?: readonly CantonPrivyExternalCall[];
  /** Where a party's topology hosts it, read from the bytes whose hash is `payloadHex`: shown, and signed, likewise. */
  readonly hosting?: CantonPrivyTopologyHosting;
  /**
   * What the backend needs to finish the operation once it is signed (for example the prepared transaction or the
   * topology transactions). It is signed but not encrypted: the browser can read it, so never put secrets in it.
   */
  readonly state?: TState;
  /** This operation's lifetime, instead of the issuer's `ttlMs`: at least 1 second and at most the issuer's `maxTtlMs`. */
  readonly ttlMs?: number;
  /**
   * A time (ms since the epoch) the operation must not outlive, such as the ledger's `maxRecordTime` or the command's
   * `executeBefore`: its lifetime is cut to end there, measured from the `issuedAt` it is stamped with, so the expiry
   * is `min(issuedAt + lifetime, notAfterMs)`. Less than 1 second left is `SIGNING_REQUEST_EXPIRED`, and nothing is
   * issued.
   */
  readonly notAfterMs?: number;
}

export interface VerifiedCantonPrivySubmission<
  TState extends CantonPrivyJsonValue | undefined = undefined,
> {
  /** The operation as the issuer prepared it. */
  readonly operation: CantonPrivyPreparedOperation;
  readonly state: TState;
  /** Verified against `operation.payloadHex` and the party's key. */
  readonly signatureBase64: string;
}

export interface CantonPrivyOperationIssuer {
  readonly audience: string;
  /** The replay store key this issuer claims for `operation` (its `operationId` unless `claimKey` says otherwise). */
  readonly claimKeyOf: (operation: CantonPrivyPreparedOperation) => string;
  /** Wraps a prepared Canton payload, and the backend's state, in a signed binding token. */
  readonly issue: <TState extends CantonPrivyJsonValue | undefined = undefined>(
    input: IssueCantonPrivyOperationInput<TState>,
  ) => Promise<CantonPrivyPreparedOperation>;
  /**
   * Checks that the binding token is this issuer's, unexpired and unaltered, that the submission names the same
   * operation and key, that the signature covers the exact payload issued, and that the operation is the `expected`
   * one. Only then claims the operation in the replay store, so each operation is accepted once and a submission
   * refused for any of these reasons leaves it unclaimed. An operation already claimed, or a claim the replay store
   * failed to answer, is `STATE_CONFLICT`: it may already have been accepted, so never treat it as unsubmitted.
   */
  readonly verifySubmission: <
    TState extends CantonPrivyJsonValue | undefined = undefined,
  >(
    submission: CantonPrivySignedSubmission,
    expected?: CantonPrivyExpectedOperation,
    hooks?: {
      /**
       * Runs once every check passed and before the replay claim, so a refusal it throws leaves the operation
       * unclaimed.
       */
      readonly beforeClaim?: (verified: {
        readonly operation: CantonPrivyPreparedOperation;
        readonly state: TState;
      }) => Promise<void>;
    },
  ) => Promise<VerifiedCantonPrivySubmission<TState>>;
  /**
   * Every check `verifySubmission` makes, but the replay claim is left to the caller: `claim()` claims the operation
   * (the same `STATE_CONFLICT` when it was already claimed or the store failed, and the expiry checked again after it).
   * For a submission that the app's own code may still refuse before it reaches the ledger: claim just before the
   * dispatch, so a refusal before it leaves the operation unclaimed and a retry can still submit it once.
   */
  readonly verifyDeferringClaim: <
    TState extends CantonPrivyJsonValue | undefined = undefined,
  >(
    submission: CantonPrivySignedSubmission,
    expected?: CantonPrivyExpectedOperation,
    hooks?: {
      readonly beforeClaim?: (verified: {
        readonly operation: CantonPrivyPreparedOperation;
        readonly state: TState;
      }) => Promise<void>;
    },
  ) => Promise<
    VerifiedCantonPrivySubmission<TState> & {
      readonly claim: () => Promise<void>;
    }
  >;
  /**
   * Checks a binding token as `verifySubmission` does (this issuer's, unexpired, unaltered, the `expected` operation,
   * and the same operation and request IDs), with no signature and no replay claim. For a decision about an operation
   * that is not being submitted (an approval or a rejection).
   */
  readonly inspect: <
    TState extends CantonPrivyJsonValue | undefined = undefined,
  >(
    input: {
      readonly bindingToken: string;
      readonly operationId: string;
      readonly requestId: string;
    },
    expected: CantonPrivyExpectedOperation,
    /** `allowExpired`: every check but expiry (a read of an operation that may have expired; nothing is decided). */
    options?: { readonly allowExpired?: boolean },
  ) => Promise<{
    readonly operation: CantonPrivyPreparedOperation;
    readonly state: TState;
  }>;
  /**
   * Closes an operation that was never signed: checks the binding token as `inspect` does, except its expiry (an
   * expired operation can be closed too), runs (and awaits) `check`, then claims the operation in the replay store, exactly as an
   * accepted submission would. `closed` is true when this claim was the first, so no submission was ever accepted for
   * it through this store and none can be any more; false when it was already claimed (it may have been submitted). A
   * claim the store failed to answer is `STATE_CONFLICT`.
   */
  readonly close: <TState extends CantonPrivyJsonValue | undefined = undefined>(
    input: {
      readonly bindingToken: string;
      readonly operationId: string;
      readonly requestId: string;
    },
    expected: CantonPrivyExpectedOperation,
    check: (verified: {
      readonly operation: CantonPrivyPreparedOperation;
      readonly state: TState;
    }) => void | Promise<void>,
  ) => Promise<{
    readonly operation: CantonPrivyPreparedOperation;
    readonly state: TState;
    readonly closed: boolean;
  }>;
}

/**
 * What the verifier expects of an operation before claiming it, usually the authenticated caller's party and key. A
 * mismatch is `SIGNER_PARTY_MISMATCH` (or `INVALID_SIGNING_REQUEST` for the purpose), and the operation stays unclaimed.
 */
export interface CantonPrivyExpectedOperation {
  readonly purpose?: CantonSigningPurpose;
  readonly partyId?: string;
  readonly publicKeyDer?: string;
}

const MIN_SECRET_BYTES = 32;
/** The most `previousSecrets` a verifier tries, so a forged token costs a bounded number of HMACs. */
const MAX_PREVIOUS_SECRETS = 3;
/**
 * The longest a party topology operation (`external-party-topology`) may live, for an organization's party proposal.
 * A topology carries no time: Canton's `generateExternalPartyTopology` builds a serial-1 `Replace` transaction for the
 * synchronizer's protocol version, and `allocateExternalParty` checks only that serial and protocol version. So the
 * bound is the app's own (Privy's intent expiry), not the ledger's. Transactions stay at
 * {@link MAX_PREPARED_TTL_MS}.
 */
export const MAX_TOPOLOGY_OPERATION_TTL_MS = 7 * 24 * 60 * 60_000;

/**
 * The longest lifetime a verified token of `purpose` may carry, whatever this instance's own `maxTtlMs`: another
 * instance holding the secret may have issued it, and the HMAC binds its lifetime. 24 hours for a transaction; 7 days for
 * a party topology (only an organization's party proposal lives past 24 hours, and only its own path allocates it).
 */
function verifiableLifetime(purpose: CantonSigningPurpose): number {
  return purpose === "external-party-topology"
    ? MAX_TOPOLOGY_OPERATION_TTL_MS
    : MAX_PREPARED_TTL_MS;
}

/**
 * Creates the server half of the canton-privy protocol for one audience. The binding token is stateless: an HMAC-SHA256
 * over the operation and the backend's state, so any instance holding `secret` can verify a submission. `secret` signs
 * every token; `previousSecrets` only verify.
 */
export async function createCantonPrivyOperationIssuer(options: {
  readonly audience: string;
  /** At least 32 bytes of secret key material, shared by every instance that verifies submissions. */
  readonly secret: string | Uint8Array;
  /**
   * Secrets `secret` replaced, still accepted when verifying a token and never used to issue one. Defaults to none; at
   * most {@link MAX_PREVIOUS_SECRETS}, each at least 32 bytes and different from `secret` and from each other.
   */
  readonly previousSecrets?: readonly (string | Uint8Array)[];
  readonly replayStore: ReplayStore;
  /**
   * How long a prepared operation stays signable. Defaults to {@link DEFAULT_PREPARED_TTL_MS} (5 minutes); at
   * least 1 second and at most {@link MAX_PREPARED_TTL_MS} (24 hours).
   */
  readonly ttlMs?: number;
  /**
   * The longest lifetime one `issue` may ask for (its own `ttlMs`). Defaults to `ttlMs`; at least `ttlMs` and at most
   * {@link MAX_TOPOLOGY_OPERATION_TTL_MS} (7 days). Whatever it is, a transaction (any purpose but
   * `external-party-topology`) is never issued for longer than {@link MAX_PREPARED_TTL_MS} (24 hours,
   * Canton's default preparation-time tolerance). A verified token may carry up to 24 hours (a transaction) or 7 days (a
   * party topology) whatever this is, since another instance holding the secret may have issued it.
   */
  readonly maxTtlMs?: number;
  /**
   * The replay store key of an operation (defaults to its `operationId`). A party topology's operation ID is the same
   * for every proposal of the same party (its multi-hash is deterministic), so an organization's party proposals claim
   * a key of their own: closing one proposal must not stop the next.
   */
  readonly claimKey?: (operation: CantonPrivyPreparedOperation) => string;
  readonly now?: () => number;
}): Promise<CantonPrivyOperationIssuer> {
  const audience = validateRequiredString(options.audience, "audience");
  const secret = readSecret(
    options.secret,
    `secret is required: at least ${String(MIN_SECRET_BYTES)} random bytes (a string or Uint8Array), the same on every instance.`,
    `The binding secret must hold at least ${String(MIN_SECRET_BYTES)} bytes.`,
  );
  const previousSecrets = readPreviousSecrets(options.previousSecrets, secret);
  const ttlMs = options.ttlMs ?? DEFAULT_PREPARED_TTL_MS;
  if (
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < 1_000 ||
    ttlMs > MAX_PREPARED_TTL_MS
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "ttlMs must be a whole number of milliseconds from 1 second to 24 hours.",
    );
  }
  const maxTtlMs = options.maxTtlMs ?? ttlMs;
  if (
    !Number.isSafeInteger(maxTtlMs) ||
    maxTtlMs < ttlMs ||
    maxTtlMs > MAX_TOPOLOGY_OPERATION_TTL_MS
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "maxTtlMs must be a whole number of milliseconds from ttlMs to 7 days.",
    );
  }
  if (
    options.claimKey !== undefined &&
    typeof options.claimKey !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "claimKey must be a function.",
    );
  }
  const claimKeyOf = (operation: CantonPrivyPreparedOperation): string =>
    options.claimKey ? options.claimKey(operation) : operation.operationId;
  /** The longest `issue` may ask for: a transaction never past 24 hours, whatever `maxTtlMs` allows a party topology. */
  const lifetimeCap = (purpose: CantonSigningPurpose): number =>
    purpose === "external-party-topology"
      ? maxTtlMs
      : Math.min(maxTtlMs, MAX_PREPARED_TTL_MS);
  const now = options.now ?? Date.now;
  const importKey = (bytes: Uint8Array, usages: readonly KeyUsage[]) =>
    globalThis.crypto.subtle.importKey(
      "raw",
      bytes.buffer as ArrayBuffer,
      { name: "HMAC", hash: "SHA-256" },
      false,
      [...usages],
    );
  const key = await importKey(secret, ["sign", "verify"]);
  // The key issues first, then the replaced ones, which cannot sign.
  const verifyKeys: readonly CryptoKey[] = [
    key,
    ...(await Promise.all(
      previousSecrets.map((bytes) => importKey(bytes, ["verify"])),
    )),
  ];

  return {
    audience,
    claimKeyOf,
    async issue(input) {
      const requestId = validateRequiredString(input.requestId, "requestId");
      const publicKeyDer = canonicalCantonPublicKey(input.publicKeyDer);
      // Normalized as the request validation below does, so every spelling of one operation hashes to one ID.
      const partyId = validateRequiredString(input.partyId, "partyId");
      const payloadHex = input.payloadHex.trim().toLowerCase();
      const lifetimeMs = input.ttlMs ?? ttlMs;
      if (
        !Number.isSafeInteger(lifetimeMs) ||
        lifetimeMs < 1_000 ||
        lifetimeMs > lifetimeCap(input.purpose)
      ) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The prepared operation lifetime is out of range.",
        );
      }
      const issuedAtMs = now();
      let expiresAtMs = issuedAtMs + lifetimeMs;
      if (input.notAfterMs !== undefined) {
        if (!Number.isFinite(input.notAfterMs)) {
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            "notAfterMs must be a finite time.",
          );
        }
        // Never outlive a bound the ledger or the command enforces (exactly that bound when it is the earlier one).
        expiresAtMs = Math.min(expiresAtMs, input.notAfterMs);
        if (!(expiresAtMs - issuedAtMs >= 1_000)) {
          throw new CantonPrivyError(
            "SIGNING_REQUEST_EXPIRED",
            "input",
            "The operation's deadline leaves no time to sign it.",
          );
        }
      }
      // Independent of the request ID: the signature covers only the payload, so one payload must be one operation
      // (one replay claim) however many requests name it. The request ID stays bound in the token.
      const operationId = deriveCantonPrivyStableId("op", [
        audience,
        input.purpose,
        partyId,
        payloadHex,
      ]);
      const request = validateCantonSigningRequest(
        {
          operationId,
          purpose: input.purpose,
          partyId,
          publicKeyDer,
          publicKeyFingerprint: cantonPublicKeyFingerprint(publicKeyDer),
          synchronizerId: input.synchronizerId,
          payloadHex,
          payloadBase64: bytesToBase64(hexToBytes(payloadHex)),
          issuedAt: new Date(issuedAtMs).toISOString(),
          expiresAt: new Date(expiresAtMs).toISOString(),
          ...(input.context ? { context: input.context } : {}),
        },
        { publicKeyDer, maxTtlMs: lifetimeMs, now: () => issuedAtMs },
      );
      const unsigned = {
        protocol: RPC_PROTOCOL,
        version: PROTOCOL_VERSION,
        audience,
        requestId,
        ...request,
        ...(input.externalCalls !== undefined && input.externalCalls.length > 0
          ? { externalCalls: input.externalCalls }
          : {}),
        ...(input.hosting !== undefined ? { hosting: input.hosting } : {}),
      };
      const body = bytesToBase64Url(
        new TextEncoder().encode(
          JSON.stringify({
            operation: unsigned,
            ...(input.state === undefined ? {} : { state: input.state }),
          }),
        ),
      );
      const signed = `${BINDING_TOKEN_PREFIX}.${body}`;
      const mac = new Uint8Array(
        await globalThis.crypto.subtle.sign(
          "HMAC",
          key,
          new TextEncoder().encode(signed),
        ),
      );
      const bindingToken = `${signed}.${bytesToBase64Url(mac)}`;
      if (bindingToken.length > MAX_BINDING_TOKEN_LENGTH) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          BINDING_TOKEN_TOO_LARGE,
        );
      }
      return parseCantonPrivyPreparedOperation({ ...unsigned, bindingToken });
    },

    async inspect<TState extends CantonPrivyJsonValue | undefined>(
      input: {
        readonly bindingToken: string;
        readonly operationId: string;
        readonly requestId: string;
      },
      expected: CantonPrivyExpectedOperation,
      inspectOptions?: { readonly allowExpired?: boolean },
    ) {
      const { operation, decoded } = await decodeToken(input);
      validateCantonSigningRequest(signingRequestOf(operation), {
        publicKeyDer: operation.publicKeyDer,
        // Any instance holding the secret may have issued it; the HMAC binds the lifetime.
        maxTtlMs: verifiableLifetime(operation.purpose),
        // Judged at its own issuance when expiry does not matter, so every other check still applies.
        now: inspectOptions?.allowExpired
          ? () => Date.parse(operation.issuedAt)
          : now,
      });
      assertExpected(operation, expected);
      return { operation, state: decoded.state as TState };
    },

    async close<TState extends CantonPrivyJsonValue | undefined>(
      input: {
        readonly bindingToken: string;
        readonly operationId: string;
        readonly requestId: string;
      },
      expected: CantonPrivyExpectedOperation,
      check: (verified: {
        readonly operation: CantonPrivyPreparedOperation;
        readonly state: TState;
      }) => void | Promise<void>,
    ) {
      const { operation, decoded } = await decodeToken(input);
      // Every check but expiry: judged at its own issuance, so an expired operation can still be closed.
      validateCantonSigningRequest(signingRequestOf(operation), {
        publicKeyDer: operation.publicKeyDer,
        // Any instance holding the secret may have issued it; the HMAC binds the lifetime.
        maxTtlMs: verifiableLifetime(operation.purpose),
        now: () => Date.parse(operation.issuedAt),
      });
      assertExpected(operation, expected);
      const state = decoded.state as TState;
      await check({ operation, state });
      let closed: boolean;
      try {
        closed = await options.replayStore.claim({
          operationId: claimKeyOf(operation),
        });
      } catch (error) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The replay store could not claim the prepared operation; it may already have been submitted.",
          { cause: error, safeContext: { operationId: operation.operationId } },
        );
      }
      return { operation, state, closed };
    },

    async verifySubmission<TState extends CantonPrivyJsonValue | undefined>(
      submission: CantonPrivySignedSubmission,
      expected?: CantonPrivyExpectedOperation,
      hooks?: {
        readonly beforeClaim?: (verified: {
          readonly operation: CantonPrivyPreparedOperation;
          readonly state: TState;
        }) => Promise<void>;
      },
    ): Promise<VerifiedCantonPrivySubmission<TState>> {
      const { claim, ...verified } = await verifyUnclaimed<TState>(
        submission,
        expected,
        hooks,
      );
      await claim();
      return verified;
    },

    verifyDeferringClaim: verifyUnclaimed,
  };

  /**
   * Every check of a signed submission, and the claim that accepts it once, returned for the caller to make (see
   * `verifyDeferringClaim`).
   */
  async function verifyUnclaimed<
    TState extends CantonPrivyJsonValue | undefined,
  >(
    submission: CantonPrivySignedSubmission,
    expected?: CantonPrivyExpectedOperation,
    hooks?: {
      readonly beforeClaim?: (verified: {
        readonly operation: CantonPrivyPreparedOperation;
        readonly state: TState;
      }) => Promise<void>;
    },
  ): Promise<
    VerifiedCantonPrivySubmission<TState> & {
      readonly claim: () => Promise<void>;
    }
  > {
    const invalid = (message: string) =>
      new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
    const { operation, decoded } = await decodeToken(submission);
    let submittedKey: string;
    try {
      submittedKey = canonicalCantonPublicKey(submission.publicKeyDer);
    } catch {
      throw invalid("The submitted public key is invalid.");
    }
    // Rechecks expiry and that the party, key and fingerprint agree.
    const signingRequest = signingRequestOf(operation);
    // Rechecked after each await below: verification and the replay store are asynchronous, and nothing
    // expired may be returned as verified.
    const assertCurrent = () =>
      validateCantonSigningRequest(signingRequest, {
        publicKeyDer: submittedKey,
        // Another instance with a longer ttlMs may have issued it; the HMAC still binds the lifetime.
        maxTtlMs: verifiableLifetime(operation.purpose),
        now,
      });
    assertCurrent();
    const signatureBase64 =
      typeof submission.signatureBase64 === "string"
        ? submission.signatureBase64.trim()
        : "";
    if (
      !(await verifyHashSignature({
        publicKeyDer: operation.publicKeyDer,
        payloadHex: operation.payloadHex,
        signatureBase64,
      }))
    ) {
      throw new CantonPrivyError(
        "PRIVY_SIGNATURE_INVALID",
        "verify",
        "The signature does not cover the prepared operation.",
        { safeContext: { operationId: operation.operationId } },
      );
    }
    assertCurrent();
    // Checked before the claim, so a submission for someone else's operation cannot use it up.
    assertExpected(operation, expected);
    if (hooks?.beforeClaim) {
      await hooks.beforeClaim({
        operation,
        state: decoded.state as TState,
      });
      assertCurrent();
    }
    const claim = async (): Promise<void> => {
      assertCurrent();
      let first: boolean;
      try {
        first = await options.replayStore.claim({
          operationId: claimKeyOf(operation),
        });
      } catch (error) {
        // The claim may have been recorded before the store failed, so this may be a retry of an operation that was
        // already accepted: reported as a conflict, never as a submission that can be retried.
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "The replay store could not claim the prepared operation; it may already have been submitted.",
          { cause: error, safeContext: { operationId: operation.operationId } },
        );
      }
      if (!first) {
        throw new CantonPrivyError(
          "STATE_CONFLICT",
          "state",
          "This prepared operation was already submitted.",
          { safeContext: { operationId: operation.operationId } },
        );
      }
      // Claimed but expired meanwhile: the operation stays consumed and the client prepares a new one.
      assertCurrent();
    };
    return {
      operation,
      state: decoded.state as TState,
      signatureBase64: bytesToBase64(base64ToBytes(signatureBase64)),
      claim,
    };
  }

  /**
   * The binding token's operation and state: this issuer's MAC, this audience, and the same operation and request IDs
   * as `submission` names. Expiry and the expected operation are the caller's checks.
   */
  async function decodeToken(submission: {
    readonly bindingToken: unknown;
    readonly operationId: unknown;
    readonly requestId: unknown;
  }): Promise<{
    readonly operation: CantonPrivyPreparedOperation;
    readonly decoded: { readonly state?: unknown };
  }> {
    const invalid = (message: string) =>
      new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
    const token =
      typeof submission.bindingToken === "string"
        ? submission.bindingToken.trim()
        : "";
    const parts = token.split(".");
    if (
      token.length > MAX_BINDING_TOKEN_LENGTH ||
      parts.length !== 3 ||
      parts[0] !== BINDING_TOKEN_PREFIX
    ) {
      throw invalid("The binding token is malformed.");
    }
    const [, body = "", macPart = ""] = parts;
    let mac: Uint8Array;
    try {
      mac = base64ToBytes(macPart);
    } catch {
      throw invalid("The binding token is malformed.");
    }
    const signature = Uint8Array.from(mac).buffer;
    const signed = new TextEncoder().encode(`${BINDING_TOKEN_PREFIX}.${body}`);
    let authentic = false;
    for (const verifyKey of verifyKeys) {
      authentic = await globalThis.crypto.subtle.verify(
        "HMAC",
        verifyKey,
        signature,
        signed,
      );
      if (authentic) break;
    }
    if (!authentic) {
      throw invalid("The binding token was not issued by this backend.");
    }
    let decoded: { operation?: unknown; state?: unknown };
    try {
      decoded = JSON.parse(
        new TextDecoder().decode(base64ToBytes(body)),
      ) as typeof decoded;
    } catch {
      throw invalid("The binding token is malformed.");
    }
    const operation = parseCantonPrivyPreparedOperation({
      ...(isRecord(decoded.operation) ? decoded.operation : {}),
      bindingToken: token,
    });
    if (operation.audience !== audience) {
      throw invalid("The binding token belongs to another audience.");
    }
    if (
      submission.operationId !== operation.operationId ||
      submission.requestId !== operation.requestId
    ) {
      throw invalid("The submission does not match the prepared operation.");
    }
    return { operation, decoded };
  }

  function assertExpected(
    operation: CantonPrivyPreparedOperation,
    expected: CantonPrivyExpectedOperation | undefined,
  ): void {
    if (
      expected?.purpose !== undefined &&
      operation.purpose !== expected.purpose
    ) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The prepared operation has another purpose.",
      );
    }
    if (
      (expected?.partyId !== undefined &&
        operation.partyId !== expected.partyId) ||
      (expected?.publicKeyDer !== undefined &&
        !sameKey(expected.publicKeyDer, operation.publicKeyDer))
    ) {
      throw new CantonPrivyError(
        "SIGNER_PARTY_MISMATCH",
        "input",
        "The prepared operation belongs to another party or key.",
        { safeContext: { operationId: operation.operationId } },
      );
    }
  }
}

/** The prepared operation without its envelope: what the signing-request checks take. */
function signingRequestOf(operation: CantonPrivyPreparedOperation) {
  const {
    protocol: _protocol,
    version: _version,
    audience: _audience,
    requestId: _requestId,
    bindingToken: _bindingToken,
    externalCalls: _externalCalls,
    hosting: _hosting,
    ...signingRequest
  } = operation;
  return signingRequest;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

/** A binding secret's bytes, copied. A missing one (an unset environment variable) is refused by name. */
function readSecret(
  value: unknown,
  missing: string,
  tooShort: string,
): Uint8Array {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (typeof value !== "string" && !isByteArray(value)) throw invalid(missing);
  const bytes =
    typeof value === "string"
      ? new TextEncoder().encode(value)
      : Uint8Array.from(value);
  if (bytes.length < MIN_SECRET_BYTES) throw invalid(tooShort);
  return bytes;
}

/** `previousSecrets`, checked: at most {@link MAX_PREVIOUS_SECRETS}, each a full secret and none listed twice. */
function readPreviousSecrets(
  value: unknown,
  secret: Uint8Array,
): readonly Uint8Array[] {
  if (value === undefined) return [];
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!Array.isArray(value) || value.length > MAX_PREVIOUS_SECRETS) {
    throw invalid(
      `previousSecrets must be a list of at most ${String(MAX_PREVIOUS_SECRETS)} secrets.`,
    );
  }
  const refused = `Each previous secret must hold at least ${String(MIN_SECRET_BYTES)} bytes (a string or Uint8Array).`;
  const seen = [secret];
  // Array.from: a hole reads as undefined, so it is refused too.
  for (const entry of Array.from(value as readonly unknown[])) {
    const bytes = readSecret(entry, refused, refused);
    if (seen.some((other) => sameBytes(other, bytes))) {
      throw invalid(
        "previousSecrets must not repeat secret or list a secret twice.",
      );
    }
    seen.push(bytes);
  }
  return seen.slice(1);
}

/** A `Uint8Array` (a `Buffer` included), of this realm or another. */
function isByteArray(value: unknown): value is Uint8Array {
  return Object.prototype.toString.call(value) === "[object Uint8Array]";
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] as number) ^ (right[index] as number);
  }
  return difference === 0;
}

function validateRequiredString(value: unknown, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 512 || /[\r\n]/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
}

export function sameKey(left: unknown, right: string): boolean {
  if (typeof left !== "string") return false;
  try {
    return canonicalCantonPublicKey(left) === right;
  } catch {
    return false;
  }
}
