/**
 * The CIP-0103 provider and party onboarding, shared by both wallet kinds. Not a package entry point. Browser-safe:
 * nothing here may import server code. Each wallet kind supplies a {@link Cip103SigningSeam} (who approves, and how
 * the wallet signs); everything else (prepare, the checks on what the backend returned, signature verification,
 * execute, events and error codes) is this one path.
 */
import {
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  CANTON_PRIVY_SDK_VERSION,
  CantonPrivyCip103Error,
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  deriveCantonPrivyPartyId,
  deriveCantonPrivyPartyHint,
  deriveCantonPrivyStableId,
  suggestCantonPrivyPartyHint,
  hexToBytes,
  isCantonPrivyCip103ErrorCode,
  normalizeEd25519PublicKeyForCanton,
  normalizePrivySignatureBytes,
  verifyCantonEd25519Signature,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Client,
  type CantonPrivyCip103ErrorCategory,
  type CantonPrivyErrorPhase,
  type CantonPrivyKnownParty,
  type CantonPrivyPartyDiscovery,
  type CantonPrivyPartyList,
  type CantonPrivyPartyResult,
  type CantonPrivyPreparedOperation,
  type CantonPrivySigningIntent,
  type CantonPrivyWalletKind,
} from "../index.js";
import { normalizeIdentifier } from "./identifier.js";
import { parseCantonPrivyOperationReceipt } from "./operation.js";
import { registerCantonPrivyProvider } from "./registry.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
  readPartyNamespace,
  validatePreparedOperation,
} from "./cip103.js";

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

/**
 * Codes that tell the dApp the wallet did not take the request on, so nothing was submitted (`@fairmint/canton-node-sdk`
 * reports them as outcome `failed`). Any failure before the signature reaches the backend is reported as one of these,
 * or as 4001 (declined) or 4900 (disconnected).
 */
const NOT_SUBMITTED_CODES: ReadonlySet<number> = new Set([
  CODES.parseError,
  CODES.invalidRequest,
  CODES.methodNotFound,
  CODES.invalidParams,
  CODES.invalidInput,
  CODES.unsupportedMethod,
  CODES.methodNotSupported,
]);

const NETWORK_ID_PATTERN = /^canton:[A-Za-z0-9_-]{1,32}$/u;
/** C0 controls other than tab and newline, DEL and C1 controls. A topology multi-hash starts with 0x12. */
const MESSAGE_CONTROL_PATTERN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;
/** A UTF-16 surrogate not part of a pair (a `u` regex matches a pair as one code point, which is not `Cs`). */
const LONE_SURROGATE_PATTERN = /\p{Cs}/u;
const MIN_MESSAGE_BYTES = 64;
const MAX_MESSAGE_BYTES = 8_192;
const DEFAULT_PREPARED_TTL_MS = 5 * 60_000;
const PREPARE_EXECUTE_KEYS = [
  "commands",
  "commandId",
  "actAs",
  "readAs",
  "disclosedContracts",
  "synchronizerId",
  "packageIdSelectionPreference",
] as const;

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
  const publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
    seam.publicKeyBase64,
  );
  const fingerprint = deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  const partyId = options.partyId;
  if (
    !isBoundedIdentifier(partyId) ||
    readPartyNamespace(partyId) !== fingerprint
  ) {
    throw invalid(
      "partyId must be hint::namespace, where namespace is the wallet key's Canton fingerprint.",
    );
  }
  const hint = partyId.slice(0, partyId.indexOf("::"));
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
    options.maxPreparedTtlMs ?? DEFAULT_PREPARED_TTL_MS,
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

  let connected = true;
  let busy = false;
  const inFlight = new Set<AbortController>();
  const listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  const fail = (
    code: number,
    message: string,
    data?: Readonly<Record<string, unknown>>,
  ) => new CantonPrivyCip103Error(code, message, data);
  const connection = () => ({
    isConnected: connected,
    isNetworkConnected: connected,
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
    if (!connected) {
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
    if (busy) {
      throw fail(
        CODES.invalidInput,
        "Another Canton request is waiting for approval; nothing was submitted.",
        { submitted: false },
      );
    }
    busy = true;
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
        if (!connected) {
          connected = true;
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
        return prepareExecuteAndWait(params);
      case "signMessage":
        return signMessage(params);
      case "ledgerApi":
        return ledgerApi(params);
      default:
        throw fail(
          CODES.unsupportedMethod,
          `The Privy Canton provider does not support ${args["method"]}.`,
        );
    }
  }

  function disconnect(): void {
    if (!connected) return;
    connected = false;
    for (const controller of inFlight) controller.abort();
    provider.emit("statusChanged", status());
    provider.emit("accountsChanged", []);
  }

  async function prepareExecuteAndWait(params: unknown): Promise<unknown> {
    // Every failure here, before anything was prepared, carries `submitted: false` as the later ones do.
    requireConnected({ submitted: false });
    const badParams = (message: string) =>
      fail(CODES.invalidParams, message, { submitted: false });
    function readParams() {
      if (!isRecord(params) || !hasOnlyKeys(params, PREPARE_EXECUTE_KEYS)) {
        throw badParams(
          "prepareExecuteAndWait takes { commands, commandId?, actAs?, readAs?, disclosedContracts?, synchronizerId?, packageIdSelectionPreference? }.",
        );
      }
      const commands = params["commands"];
      const command =
        Array.isArray(commands) && commands.length === 1
          ? parseCip103Command(commands[0])
          : null;
      if (!command) {
        throw badParams("commands must hold exactly one Ledger API command.");
      }
      const rawCommandId = params["commandId"];
      if (rawCommandId !== undefined && !isCip103CommandId(rawCommandId)) {
        throw badParams(
          "commandId must be 1-255 characters of [A-Za-z0-9._:-#/ ], with no leading or trailing space.",
        );
      }
      for (const key of ["actAs", "readAs"] as const) {
        const parties = params[key];
        if (parties === undefined) continue;
        if (
          !Array.isArray(parties) ||
          !parties.every((party) => typeof party === "string")
        ) {
          throw badParams(`${key} must be a list of party IDs.`);
        }
        if (parties.some((party) => party !== partyId)) {
          throw badParams(`This wallet acts only as ${partyId}.`);
        }
      }
      const disclosedContracts =
        params["disclosedContracts"] === undefined
          ? []
          : parseCip103DisclosedContracts(params["disclosedContracts"]);
      if (!disclosedContracts) {
        throw badParams("disclosedContracts is invalid.");
      }
      const synchronizerId = params["synchronizerId"];
      if (
        synchronizerId !== undefined &&
        !isBoundedIdentifier(synchronizerId)
      ) {
        throw badParams("synchronizerId is invalid.");
      }
      // Copied before it is checked, like the command and disclosed contracts, so the caller cannot change it while
      // approval is open, and the copy checked is the copy sent.
      const rawPreference = params["packageIdSelectionPreference"];
      const preference =
        rawPreference === undefined
          ? undefined
          : Array.isArray(rawPreference) && rawPreference.length <= 100
            ? Object.freeze(Array.from(rawPreference as unknown[]))
            : null;
      if (
        preference === null ||
        (preference !== undefined && !preference.every(isBoundedIdentifier))
      ) {
        throw badParams(
          "packageIdSelectionPreference must be a list of package IDs.",
        );
      }
      const commandId = rawCommandId ?? randomId();
      return {
        command,
        commandId,
        disclosedContracts,
        synchronizerId: synchronizerId as string | undefined,
        preference: preference as readonly string[] | undefined,
      };
    }
    // A throwing getter or proxy in params is a parameter error too, never -32603 without `submitted: false`.
    let parsed: ReturnType<typeof readParams>;
    try {
      parsed = readParams();
    } catch (error) {
      if (error instanceof CantonPrivyCip103Error) throw error;
      throw badParams("prepareExecuteAndWait params could not be read.");
    }
    const {
      command,
      commandId,
      disclosedContracts,
      synchronizerId,
      preference,
    } = parsed;

    acquire();
    const { signal, release } = track();
    let submitted = false;
    provider.emit("txChanged", { status: "pending", commandId });
    try {
      const preparedRaw = await client.call(
        "prepare",
        wireAccount,
        {
          commandId,
          command,
          ...(disclosedContracts.length > 0 ? { disclosedContracts } : {}),
          ...(synchronizerId !== undefined ? { synchronizerId } : {}),
          ...(preference !== undefined
            ? { packageIdSelectionPreference: preference }
            : {}),
        },
        { signal },
      );
      throwIfAborted(signal, abortPhase);
      const expected = {
        audience,
        publicKeyBase64,
        maxTtlMs: maxPreparedTtlMs,
        now,
        purpose: "interactive-submission",
        requestId: commandId,
        partyId,
      } as const;
      let prepared: CantonPrivyPreparedOperation;
      try {
        prepared = validatePreparedOperation(preparedRaw, expected);
      } catch {
        throw fail(
          CODES.invalidInput,
          "The backend returned a different operation; nothing was submitted.",
          { commandId, submitted: false },
        );
      }
      const recheck = () => {
        validatePreparedOperation(prepared, expected);
      };
      const signatureBase64 = await authorizeAndSign(
        Object.freeze({
          kind: "transaction",
          partyId,
          commandId,
          command,
          disclosedContracts,
          ...(synchronizerId !== undefined ? { synchronizerId } : {}),
          ...(preference !== undefined
            ? { packageIdSelectionPreference: preference }
            : {}),
          prepared: withoutBindingToken(prepared),
        } as const),
        prepared,
        signal,
        recheck,
      );
      provider.emit("txChanged", {
        status: "signed",
        commandId,
        payload: {
          signature: signatureBase64,
          signedBy: fingerprint,
          party: partyId,
        },
      });
      // A `txChanged` listener may have disconnected: nothing was sent yet.
      throwIfAborted(signal, abortPhase);
      submitted = true;
      const executed: unknown = await client.call(
        "execute",
        wireAccount,
        {
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          bindingToken: prepared.bindingToken,
          publicKeyBase64,
          signatureBase64,
        },
        { signal },
      );
      const updateId = isRecord(executed) ? executed["updateId"] : undefined;
      const completionOffset = isRecord(executed)
        ? executed["completionOffset"]
        : undefined;
      if (
        !isRecord(executed) ||
        executed["commandId"] !== commandId ||
        typeof updateId !== "string" ||
        updateId.length === 0 ||
        typeof completionOffset !== "number" ||
        !Number.isSafeInteger(completionOffset) ||
        completionOffset < 0
      ) {
        throw fail(
          CODES.internalError,
          "The backend returned an invalid execution result.",
        );
      }
      const payload = { updateId, completionOffset };
      provider.emit("txChanged", { status: "executed", commandId, payload });
      return { tx: { status: "executed", commandId, payload } };
    } catch (error) {
      // An abort the client found before dispatching `execute` sent nothing.
      const mapped =
        submitted && !abortedBeforeDispatch.has(error as object)
          ? afterSubmitError(error, commandId)
          : beforeSubmitError(error, commandId, signal);
      if (mapped.code !== CODES.resourceUnavailable) {
        provider.emit("txChanged", { status: "failed", commandId });
      }
      throw mapped;
    } finally {
      release();
      busy = false;
    }
  }

  /** Authorizes a prepared operation, then signs its payload, rechecking it around each step. */
  async function authorizeAndSign(
    intent: CantonPrivySigningIntent,
    prepared: CantonPrivyPreparedOperation,
    signal: AbortSignal,
    recheck: () => void,
  ): Promise<string> {
    const context = await seam.authorize(intent, { signal });
    throwIfAborted(signal, abortPhase);
    recheck();
    return signVerified(seam, {
      bytes: hexToBytes(prepared.payloadHex),
      intent,
      context,
      expiresAtMs: Date.parse(prepared.expiresAt),
      signal,
      recheck,
      abortPhase,
    });
  }

  async function signMessage(params: unknown): Promise<unknown> {
    requireConnected();
    if (
      !isRecord(params) ||
      !hasOnlyKeys(params, ["message"]) ||
      typeof params["message"] !== "string"
    ) {
      throw fail(CODES.invalidParams, "signMessage takes { message: string }.");
    }
    const message = params["message"];
    // A lone surrogate is encoded as U+FFFD, so the text shown would not be the bytes signed: such a message is refused.
    if (LONE_SURROGATE_PATTERN.test(message)) {
      throw fail(
        CODES.invalidParams,
        "Only well-formed text messages are signed (no lone UTF-16 surrogates).",
      );
    }
    const bytes = new TextEncoder().encode(message);
    if (
      bytes.length < MIN_MESSAGE_BYTES ||
      bytes.length > MAX_MESSAGE_BYTES ||
      MESSAGE_CONTROL_PATTERN.test(message)
    ) {
      throw fail(
        CODES.invalidParams,
        `Only text messages of ${String(MIN_MESSAGE_BYTES)}-${String(MAX_MESSAGE_BYTES)} bytes without control characters are signed.`,
      );
    }
    // A managed wallet has no user to read the message, so it signs none unless the app allows it explicitly.
    let allowed = seam.kind === "user-signed";
    try {
      if (allowMessage) allowed = allowMessage(message);
    } catch {
      allowed = false;
    }
    if (allowed !== true) {
      throw fail(CODES.invalidParams, "This message is not allowed.");
    }
    acquire();
    const { signal, release } = track();
    const messageId = randomId();
    provider.emit("messageSignature", { status: "pending", messageId });
    try {
      const intent = Object.freeze({
        kind: "message",
        partyId,
        message,
      } as const);
      const context = await seam.authorize(intent, { signal });
      throwIfAborted(signal, abortPhase);
      const signature = await signVerified(seam, {
        bytes,
        intent,
        context,
        signal,
        recheck: () => undefined,
        abortPhase,
      });
      provider.emit("messageSignature", {
        status: "signed",
        messageId,
        signature,
      });
      return { signature };
    } catch (error) {
      provider.emit("messageSignature", { status: "failed", messageId });
      throw signingError(error, signal);
    } finally {
      release();
      busy = false;
    }
  }

  async function ledgerApi(params: unknown): Promise<unknown> {
    requireConnected();
    if (!isRecord(params)) {
      throw fail(
        CODES.invalidParams,
        "ledgerApi takes { requestMethod, resource, body? }.",
      );
    }
    if ("query" in params || "path" in params) {
      throw fail(
        CODES.unsupportedMethod,
        "ledgerApi query and path parameters are not supported.",
      );
    }
    const requestMethod = params["requestMethod"];
    const resource = params["resource"];
    if (
      !hasOnlyKeys(params, ["requestMethod", "resource", "body"]) ||
      typeof requestMethod !== "string" ||
      typeof resource !== "string" ||
      resource.length === 0 ||
      resource.length > 2_048
    ) {
      throw fail(
        CODES.invalidParams,
        "ledgerApi takes { requestMethod, resource, body? }.",
      );
    }
    const method = requestMethod.toLowerCase();
    if (method !== "get" && method !== "post") {
      throw fail(
        CODES.unsupportedMethod,
        `ledgerApi does not support ${requestMethod}.`,
      );
    }
    const { signal, release } = track();
    try {
      return await client.call(
        "ledgerApi",
        wireAccount,
        {
          requestMethod: method,
          resource,
          ...(params["body"] !== undefined ? { body: params["body"] } : {}),
        },
        { signal },
      );
    } catch (error) {
      if (signal.aborted) {
        throw fail(
          CODES.disconnected,
          "The Privy Canton provider disconnected.",
        );
      }
      if (
        error instanceof CantonPrivyCip103Error &&
        isCantonPrivyCip103ErrorCode(error.code)
      ) {
        throw error;
      }
      throw fail(CODES.internalError, "The ledger read failed.");
    } finally {
      release();
    }
  }

  /**
   * A failure before the signature reached the backend: nothing was submitted. 4001 (declined, or the managed policy
   * denied it), 4900 (disconnected) and the request/params codes pass through; anything else (a backend, policy, Privy
   * or network failure, a rate limit) becomes -32000 with its message, so the dApp knows it may prepare again.
   */
  function beforeSubmitError(
    error: unknown,
    commandId: string,
    signal: AbortSignal,
  ): CantonPrivyCip103Error {
    const unsubmitted = { commandId, submitted: false };
    if (signal.aborted) {
      return fail(
        CODES.disconnected,
        "The Privy Canton provider disconnected; nothing was submitted.",
        unsubmitted,
      );
    }
    if (error instanceof CantonPrivyCip103Error) {
      if (
        error.code === CODES.userRejected ||
        NOT_SUBMITTED_CODES.has(error.code)
      ) {
        return fail(error.code, error.message, {
          ...error.data,
          ...unsubmitted,
        });
      }
      return fail(CODES.invalidInput, error.message, {
        ...error.data,
        ...unsubmitted,
        backendCode: error.code,
      });
    }
    if (error instanceof CantonPrivyError) {
      switch (error.code) {
        case "USER_REJECTED":
          return fail(CODES.userRejected, error.message, unsubmitted);
        case "MANAGED_POLICY_DENIED":
          return fail(CODES.userRejected, error.message, {
            ...unsubmitted,
            backendCode: error.code,
          });
        case "SIGNING_ABORTED":
          return fail(CODES.disconnected, error.message, unsubmitted);
        case "INVALID_SIGNING_REQUEST":
          return fail(CODES.invalidParams, error.message, unsubmitted);
        case "QUORUM_APPROVALS_INSUFFICIENT":
          return fail(CODES.invalidInput, error.message, {
            ...unsubmitted,
            backendCode: error.code,
          });
        default:
          return fail(CODES.invalidInput, error.message, unsubmitted);
      }
    }
    return fail(
      CODES.invalidInput,
      "The Canton transaction was not submitted.",
      unsubmitted,
    );
  }

  /**
   * A failure after the signature was handed to the backend. A ledger rejection is -32003. A failure the backend found
   * before asking the ledger to execute (`submitted: false`: a bad signature or token, another account's operation) is
   * -32000. Anything else is -32002, including an abort or disconnect while the backend executes, and an expired or
   * already claimed operation: the outcome is unknown and the dApp must not resubmit.
   */
  function afterSubmitError(
    error: unknown,
    commandId: string,
  ): CantonPrivyCip103Error {
    if (error instanceof CantonPrivyCip103Error) {
      const facts = ledgerFacts(error.data);
      if (error.code === CODES.transactionRejected) {
        return fail(CODES.transactionRejected, error.message, {
          commandId,
          ...facts,
        });
      }
      if (
        error.data?.["submitted"] === false &&
        error.code !== CODES.resourceUnavailable
      ) {
        return fail(CODES.invalidInput, error.message, {
          commandId,
          submitted: false,
          backendCode: error.code,
          ...facts,
        });
      }
      return fail(
        CODES.resourceUnavailable,
        // The backend's own explanation of a duplicate ("submitted before; do not resubmit") is the useful one.
        facts.category === "duplicate"
          ? error.message
          : "Transaction outcome is unknown; do not automatically resubmit.",
        { commandId, ...facts },
      );
    }
    return fail(
      CODES.resourceUnavailable,
      "Transaction outcome is unknown; do not automatically resubmit.",
      { commandId },
    );
  }

  function signingError(
    error: unknown,
    signal: AbortSignal,
  ): CantonPrivyCip103Error {
    if (signal.aborted) {
      return fail(
        CODES.disconnected,
        "The Privy Canton provider disconnected.",
      );
    }
    if (error instanceof CantonPrivyError) {
      switch (error.code) {
        case "USER_REJECTED":
          return fail(CODES.userRejected, error.message);
        case "MANAGED_POLICY_DENIED":
          return fail(CODES.userRejected, error.message, {
            backendCode: error.code,
          });
        case "MANAGED_POLICY_INVALID":
          return fail(CODES.invalidInput, error.message);
        case "SIGNING_ABORTED":
          return fail(CODES.disconnected, error.message);
        case "INVALID_SIGNING_REQUEST":
          return fail(CODES.invalidParams, error.message);
        case "QUORUM_APPROVALS_INSUFFICIENT":
          return fail(CODES.invalidInput, error.message, {
            backendCode: error.code,
          });
        default:
          return fail(CODES.internalError, error.message);
      }
    }
    return fail(CODES.internalError, "The message was not signed.");
  }

  registerCantonPrivyProvider(provider);
  return provider;
}

const LEDGER_ERROR_CATEGORIES: ReadonlySet<string> = new Set([
  "not-allowed",
  "invalid-command",
  "ledger-rejected",
  "duplicate",
  "rate-limited",
  "timeout",
  "unavailable",
  "schema",
  "unknown",
]);

/**
 * The backend's explanation of a ledger failure (`category`, `cantonErrorId`, `status`), copied only when each field has
 * the expected type and value, so the provider never forwards anything else the backend put in `data`.
 */
function ledgerFacts(
  data: Readonly<Record<string, unknown>> | undefined,
): Readonly<{
  category?: CantonPrivyCip103ErrorCategory;
  cantonErrorId?: string;
  status?: number;
}> {
  if (data === undefined) return {};
  const { category, cantonErrorId, status } = data;
  return {
    ...(typeof category === "string" && LEDGER_ERROR_CATEGORIES.has(category)
      ? { category: category as CantonPrivyCip103ErrorCategory }
      : {}),
    ...(typeof cantonErrorId === "string" &&
    /^[A-Z][A-Z0-9_]{2,79}$/u.test(cantonErrorId)
      ? { cantonErrorId }
      : {}),
    ...(typeof status === "number" &&
    Number.isInteger(status) &&
    status >= 100 &&
    status <= 599
      ? { status }
      : {}),
  };
}

/** How many suggested hints (`base`, `base-2`, ...) one `listParties` call asks the backend to look up exactly. */
const SUGGESTED_HINT_LOOKUPS = 4;
/** How many such batches discovery asks for, at most, before it gives up confirming a free hint (16 hints). */
const MAX_SUGGESTION_BATCHES = 4;
/**
 * The `listParties` refusals that mean "this backend will not list" rather than a failure: -32601 (an rc.6 or older
 * server), 4200, and 4100 (an rc.6-era `resolveAccount` that allows only the ops it knew). Discovery then falls back to
 * rc.6's behaviour instead of failing every default onboarding.
 */
const LIST_UNAVAILABLE_CODES: ReadonlySet<number> = new Set([
  CODES.methodNotFound,
  CODES.unsupportedMethod,
  CODES.unauthorized,
]);

/**
 * `partyHint` as onboarding accepts it: trimmed, bounded, without `::`, and a party ID node-sdk's `buildExternalPartyId`
 * accepts (Daml-LF Party characters, no trailing `:`, at most 255 characters).
 */
function validatePartyHint(value: unknown, publicKeyBase64: string): string {
  const partyHint = validateIdentifier(value, "partyHint");
  if (partyHint.includes("::")) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "partyHint must not contain the Canton party separator (::).",
    );
  }
  // The same checks, messages and 255-character limit as deriveCantonPrivyPartyId (node-sdk's buildExternalPartyId).
  deriveCantonPrivyPartyId(publicKeyBase64, partyHint);
  return partyHint;
}

/** A party list and whether the backend looked up the requested hints (false: they are unchecked, none is known free). */
interface CheckedPartyList extends CantonPrivyPartyList {
  readonly hintsChecked: boolean;
}

/**
 * The key's parties, from the backend's `listParties`, checked: each is in the key's namespace and its hint is the part
 * before `::`. Null when the backend does not offer or refuses `listParties` ({@link LIST_UNAVAILABLE_CODES}). Any
 * other failure is thrown, marked not submitted (a listing submits nothing).
 */
async function readPartyList(
  client: CantonPrivyCip103Client,
  publicKeyBase64: string,
  hints: readonly string[],
  signal: AbortSignal | undefined,
): Promise<CheckedPartyList | null> {
  const fingerprint = deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  // Any party ID in the key's namespace names the account; only its key counts.
  const account: CantonPrivyCip103Account = Object.freeze({
    partyId: `${deriveCantonPrivyPartyHint(publicKeyBase64)}::${fingerprint}`,
    publicKeyBase64,
  });
  let listed: unknown;
  try {
    listed = await client.call(
      "listParties",
      account,
      { hints: [...hints] },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (error instanceof CantonPrivyCip103Error) {
      if (LIST_UNAVAILABLE_CODES.has(error.code)) return null;
      if (error.data?.["submitted"] === false) throw error;
      throw new CantonPrivyCip103Error(error.code, error.message, {
        ...error.data,
        submitted: false,
      });
    }
    throw error;
  }
  const invalid = () =>
    new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend's party list is invalid.",
    );
  if (
    !isRecord(listed) ||
    !Array.isArray(listed["parties"]) ||
    typeof listed["complete"] !== "boolean" ||
    (listed["hintsChecked"] !== undefined && listed["hintsChecked"] !== false)
  ) {
    throw invalid();
  }
  const parties: CantonPrivyKnownParty[] = [];
  const seen = new Set<string>();
  for (const entry of listed["parties"] as unknown[]) {
    if (
      !isRecord(entry) ||
      !isBoundedIdentifier(entry["partyId"]) ||
      typeof entry["partyHint"] !== "string" ||
      typeof entry["hostedHere"] !== "boolean" ||
      readPartyNamespace(entry["partyId"]) !== fingerprint ||
      entry["partyId"] !== `${entry["partyHint"]}::${fingerprint}`
    ) {
      throw invalid();
    }
    if (seen.has(entry["partyId"])) continue;
    seen.add(entry["partyId"]);
    parties.push(
      Object.freeze({
        partyId: entry["partyId"],
        partyHint: entry["partyHint"],
        hostedHere: entry["hostedHere"],
      }),
    );
  }
  return Object.freeze({
    parties: Object.freeze(parties),
    complete: listed["complete"],
    hintsChecked: listed["hintsChecked"] !== false,
  });
}

/**
 * What discovery found: the checked list (null when the backend cannot list) and a hint confirmed free, or undefined
 * when none could be confirmed (every suggestion asked was taken).
 */
interface PartyDiscovery {
  readonly list: CantonPrivyPartyList | null;
  readonly suggestedHint: string | undefined;
}

/**
 * Reads the key's parties and a short hint confirmed free among them. Each `listParties` call asks the backend to look up
 * the next {@link SUGGESTED_HINT_LOOKUPS} suggestions (`base`, `base-2`, ...) exactly, so when the participant's list is
 * incomplete the suggestion is still one the backend checked: while every hint asked so far is taken, the next batch is
 * asked, up to {@link MAX_SUGGESTION_BATCHES}. With none confirmed free after that, `suggestedHint` is undefined and the
 * parties found so far are still returned (onboarding may recover one; listing throws `STATE_CONFLICT`). When the
 * backend says it could not check the hints (`hintsChecked: false`), the parties it found are returned with rc.6's
 * default hint, as for a backend that cannot list. A backend that cannot list answers `list: null` and rc.6's default hint (onboarding then recovers that
 * party when it exists, or creates it). Read-only: the backend's `findParty` op, which may record a party, is never
 * called here.
 */
async function discoverParties(
  client: CantonPrivyCip103Client,
  publicKeyBase64: string,
  hintBase: string | undefined,
  signal: AbortSignal | undefined,
): Promise<PartyDiscovery> {
  const baseOptions = hintBase !== undefined ? { base: hintBase } : {};
  const base = suggestCantonPrivyPartyHint(baseOptions);
  const found = new Map<string, CantonPrivyKnownParty>();
  const asked = new Set<string>();
  const sorted = () =>
    [...found.values()].sort((a, b) =>
      a.partyHint < b.partyHint ? -1 : a.partyHint > b.partyHint ? 1 : 0,
    );
  for (let batch = 0; batch < MAX_SUGGESTION_BATCHES; batch += 1) {
    const hints = Array.from({ length: SUGGESTED_HINT_LOOKUPS }, (_, index) => {
      const ordinal = batch * SUGGESTED_HINT_LOOKUPS + index + 1;
      return ordinal === 1 ? base : `${base}-${ordinal}`;
    });
    const list = await readPartyList(client, publicKeyBase64, hints, signal);
    if (list === null) {
      if (batch > 0) break;
      return Object.freeze({
        list: null,
        suggestedHint: deriveCantonPrivyPartyHint(publicKeyBase64),
      });
    }
    for (const party of list.parties) found.set(party.partyId, party);
    if (!list.hintsChecked) {
      // The backend could not look the hints up (an incomplete list, no exact lookup): keep the parties it found, so a
      // hosted one is still recovered, and offer only rc.6's default hint, as a backend that cannot list does, unless
      // that hint is one of the found parties (then no hint can be confirmed free).
      const parties = sorted();
      const legacyHint = deriveCantonPrivyPartyHint(publicKeyBase64);
      return Object.freeze({
        list: Object.freeze({
          parties: Object.freeze(parties),
          complete: false,
        }),
        suggestedHint: parties.some((party) => party.partyHint === legacyHint)
          ? undefined
          : legacyHint,
      });
    }
    for (const hint of hints) asked.add(hint);
    const parties = sorted();
    const suggestedHint = suggestCantonPrivyPartyHint({
      ...baseOptions,
      taken: parties.map((party) => party.partyHint),
    });
    if (list.complete || asked.has(suggestedHint)) {
      return Object.freeze({
        list: Object.freeze({
          parties: Object.freeze(parties),
          complete: list.complete,
        }),
        suggestedHint,
      });
    }
  }
  // Every suggestion asked was taken (or the backend stopped listing): keep what was found, confirm no hint.
  return Object.freeze({
    list: Object.freeze({
      parties: Object.freeze(sorted()),
      complete: false,
    }),
    suggestedHint: undefined,
  });
}

/**
 * Every party the key controls on this participant, and a short hint for another one that the backend confirmed free:
 * the shared core of `listCantonPrivyParties`. Read-only: nothing is approved, signed, submitted or recorded (the
 * backend's `findParty` op is never called). A backend that does not offer or refuses `listParties` (an rc.6 server,
 * or an rc.6-era `resolveAccount`) answers `{ parties: [], complete: false }` with rc.6's default hint as
 * `suggestedHint`: onboarding with it recovers that party when it exists, or creates it.
 */
export async function listPartiesCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly hintBase?: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyDiscovery> {
  throwIfAborted(options.signal, "transport");
  const client = validateClient(options.client);
  const publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
    options.publicKeyBase64,
  );
  if (options.hintBase !== undefined && typeof options.hintBase !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "hintBase must be a string.",
    );
  }
  const { list, suggestedHint } = await discoverParties(
    client,
    publicKeyBase64,
    options.hintBase,
    options.signal,
  );
  throwIfAborted(options.signal, "transport");
  if (suggestedHint === undefined) {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "No free party hint could be confirmed for this key: pass partyHint.",
    );
  }
  return Object.freeze({
    parties: list?.parties ?? Object.freeze([]),
    complete: list?.complete ?? false,
    suggestedHint,
  });
}

/**
 * What a lookup-only `findParty` answered: `found` (this participant has the party), `not-found` (the backend answered
 * that it does not), or `unavailable` (the backend has no lookup, -32601, so nothing is known either way).
 */
export type CantonPrivyPartyLookup =
  | { readonly status: "found"; readonly partyId: string }
  | { readonly status: "not-found" }
  | { readonly status: "unavailable" };

/**
 * Looks up the exact party `partyHint::fingerprint` with the backend's `findParty`, and only that: the lookup-only half
 * of onboarding, for a recovery or a choice that must never approve, sign, prepare or allocate. Only a positive answer
 * is `not-found`; a backend without `findParty` (-32601) is `unavailable`. Any other lookup failure is thrown.
 */
export async function lookUpPartyCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly partyHint: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyLookup> {
  throwIfAborted(options.signal, "transport");
  const client = validateClient(options.client);
  const publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
    options.publicKeyBase64,
  );
  const partyHint = validatePartyHint(options.partyHint, publicKeyBase64);
  const partyId = `${partyHint}::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`;
  const account: CantonPrivyCip103Account = Object.freeze({
    partyId,
    publicKeyBase64,
  });
  let answer: PartyLookupAnswer;
  try {
    answer = await findExistingParty(
      client,
      account,
      partyHint,
      options.signal,
    );
  } catch (error) {
    throwIfAborted(options.signal, "transport");
    throw error;
  }
  throwIfAborted(options.signal, "transport");
  if (answer === "found") return Object.freeze({ status: "found", partyId });
  return Object.freeze({ status: answer });
}

/**
 * {@link lookUpPartyCore} as a party ID or null: null both when the backend answered not found and when it has no
 * lookup (-32601). Callers that must tell those apart use {@link lookUpPartyCore}.
 */
export async function findPartyCore(options: {
  readonly client: CantonPrivyCip103Client;
  readonly publicKeyBase64: string;
  readonly partyHint: string;
  readonly signal?: AbortSignal;
}): Promise<string | null> {
  const found = await lookUpPartyCore(options);
  return found.status === "found" ? found.partyId : null;
}

/**
 * Creates or recovers the party whose key is the seam's wallet.
 *
 * Which party: `partyHint` when given. Otherwise the backend's `listParties` is read first: a party this participant
 * hosts is recovered (the rc.6 default `privy-<16 hex>` first, else the first by hint), and with none a new party is
 * created under a short suggested hint (`hintBase`, else `wallet`, made unique) when the list is complete. A backend
 * without `listParties`, or an incomplete list with no hosted party, keeps the rc.6 default hint.
 *
 * Then backend `findParty` looks up the exact party `partyHint::fingerprint`: when it exists, it is returned as
 * `recovered` and nothing is approved, signed or submitted. Otherwise: backend `prepareParty`, check the prepared
 * topology, `authorize`, recheck, `sign`, recheck and verify, backend `allocateParty`. A backend without `findParty`
 * (-32601, an rc.5 server) goes straight to creation; any other lookup failure is thrown, never followed by a creation.
 * Topology signing is outside CIP-0103; this is the one call that is not a provider method.
 */
export async function runOnboardingCore<TContext>(options: {
  readonly seam: Cip103SigningSeam<TContext>;
  readonly audience: string;
  readonly client: CantonPrivyCip103Client;
  /** Defaults to a stable ID of the audience and party, so a retry shares it. */
  readonly requestId?: string;
  /** Defaults to an existing hosted party of the key, else a short suggested hint (see above). */
  readonly partyHint?: string;
  /** The base of the suggested hint when `partyHint` is left out, for example the account's name. */
  readonly hintBase?: string;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  const { seam } = options;
  const abortPhase: CantonPrivyErrorPhase =
    seam.kind === "privy-managed" ? "raw-sign" : "browser-sign";
  throwIfAborted(options.signal, abortPhase);
  const audience = validateIdentifier(options.audience, "audience");
  const client = validateClient(options.client);
  const publicKeyBase64 = normalizeEd25519PublicKeyForCanton(
    seam.publicKeyBase64,
  );
  const givenHint =
    options.partyHint === undefined
      ? undefined
      : validatePartyHint(options.partyHint, publicKeyBase64);
  if (options.hintBase !== undefined && typeof options.hintBase !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "hintBase must be a string.",
    );
  }
  if (options.requestId !== undefined) {
    validateIdentifier(options.requestId, "requestId");
  }
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? DEFAULT_PREPARED_TTL_MS,
  );
  const now = options.now ?? Date.now;
  const controller = new AbortController();
  const cleanup = linkAbortSignal(options.signal, controller);
  const signal = controller.signal;
  try {
    let partyHint: string;
    if (givenHint !== undefined) {
      partyHint = givenHint;
    } else {
      let discovery: PartyDiscovery;
      try {
        discovery = await discoverParties(
          client,
          publicKeyBase64,
          options.hintBase,
          signal,
        );
      } catch (error) {
        throwIfAborted(signal, abortPhase);
        throw error;
      }
      throwIfAborted(signal, abortPhase);
      partyHint = chooseDefaultHint(discovery, publicKeyBase64);
    }
    const partyId = `${partyHint}::${deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64)}`;
    const requestId = validateIdentifier(
      options.requestId ??
        deriveCantonPrivyStableId("party", [audience, partyId]),
      "requestId",
    );
    const account: CantonPrivyCip103Account = Object.freeze({
      partyId,
      publicKeyBase64,
    });
    let exists: boolean;
    try {
      // No lookup (-32601) creates the party as rc.5 did.
      exists =
        (await findExistingParty(client, account, partyHint, signal)) ===
        "found";
    } catch (error) {
      // A cancelled lookup that rejects is a cancellation, not a backend failure.
      throwIfAborted(signal, abortPhase);
      throw error;
    }
    // A cancellation during the lookup wins over its answer, as it does on the missing-party path.
    throwIfAborted(signal, abortPhase);
    if (exists) {
      // Recovery signs nothing: no approval, no signature, no submission.
      return Object.freeze({
        walletKind: seam.kind,
        partyId,
        publicKeyBase64,
        outcome: "recovered",
        recovered: true,
      });
    }
    const expected = {
      audience,
      publicKeyBase64,
      maxTtlMs: maxPreparedTtlMs,
      now,
      purpose: "external-party-topology",
      requestId,
      partyId,
      partyHint,
    } as const;
    const prepared = validatePreparedOperation(
      await client.call(
        "prepareParty",
        account,
        { requestId, partyHint },
        {
          signal,
        },
      ),
      expected,
    );
    throwIfAborted(signal, abortPhase);
    const recheck = () => {
      validatePreparedOperation(prepared, expected);
    };
    const intent: CantonPrivySigningIntent = Object.freeze({
      kind: "party",
      partyId,
      partyHint,
      publicKeyBase64,
      prepared: withoutBindingToken(prepared),
    });
    const context = await seam.authorize(intent, { signal });
    throwIfAborted(signal, abortPhase);
    recheck();
    const signatureBase64 = await signVerified(seam, {
      bytes: hexToBytes(prepared.payloadHex),
      intent,
      context,
      expiresAtMs: Date.parse(prepared.expiresAt),
      signal,
      recheck,
      abortPhase,
    });
    let allocated: unknown;
    try {
      allocated = await client.call(
        "allocateParty",
        account,
        {
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          bindingToken: prepared.bindingToken,
          publicKeyBase64,
          signatureBase64,
        },
        { signal },
      );
    } catch (error) {
      throw allocationFailure(error, partyId);
    }
    const receipt = parseCantonPrivyOperationReceipt(allocated);
    if (
      receipt.operationId !== prepared.operationId ||
      receipt.requestId !== prepared.requestId ||
      receipt.partyId !== prepared.partyId
    ) {
      throw new CantonPrivyError(
        "TRANSPORT_INVALID_RESPONSE",
        "transport",
        "The party receipt does not match the signed request.",
      );
    }
    return Object.freeze({
      walletKind: seam.kind,
      partyId,
      publicKeyBase64,
      outcome: receipt.outcome,
      recovered: false,
      receipt,
    });
  } finally {
    cleanup();
  }
}

/**
 * The hint onboarding uses when the app gave none: with no list (a backend that cannot list), rc.6's default; else a
 * hosted party of the key (rc.6's default first, then the first by hint, so the pick is deterministic); else, when the
 * list is complete, the short new hint discovery confirmed free. When the list is incomplete and showed no hosted party,
 * another one may exist beyond it, so onboarding never opens a new short hint then: it keeps rc.6's default, which is
 * the same party for the key every time (recovered when it exists, else created, as in rc.6). Apps that let the user choose among several parties call `listCantonPrivyParties`
 * first and pass `partyHint`.
 */
function chooseDefaultHint(
  discovery: PartyDiscovery,
  publicKeyBase64: string,
): string {
  const { list, suggestedHint } = discovery;
  const legacy = deriveCantonPrivyPartyHint(publicKeyBase64);
  if (list === null) return legacy;
  const hosted = list.parties.filter((party) => party.hostedHere);
  const existing =
    hosted.find((party) => party.partyHint === legacy) ?? hosted[0];
  if (existing !== undefined) return existing.partyHint;
  if (!list.complete || suggestedHint === undefined) return legacy;
  return suggestedHint;
}

type PartyLookupAnswer = "found" | "not-found" | "unavailable";

/**
 * Whether the backend found the exact party. A backend without the lookup (-32601) answers `unavailable` (onboarding
 * then creates the party as rc.5 did). Any other failure is thrown, marked not submitted (a lookup submits nothing), so
 * a failed lookup never leads to a creation.
 */
async function findExistingParty(
  client: CantonPrivyCip103Client,
  account: CantonPrivyCip103Account,
  partyHint: string,
  signal: AbortSignal | undefined,
): Promise<PartyLookupAnswer> {
  let found: unknown;
  try {
    found = await client.call(
      "findParty",
      account,
      { partyHint },
      signal ? { signal } : {},
    );
  } catch (error) {
    if (error instanceof CantonPrivyCip103Error) {
      if (error.code === CODES.methodNotFound) return "unavailable";
      if (error.data?.["submitted"] === false) throw error;
      throw new CantonPrivyCip103Error(error.code, error.message, {
        ...error.data,
        submitted: false,
      });
    }
    throw error;
  }
  if (
    !isRecord(found) ||
    found["partyId"] !== account.partyId ||
    typeof found["exists"] !== "boolean"
  ) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend's party lookup does not match the party.",
    );
  }
  return found["exists"] ? "found" : "not-found";
}

/**
 * A failed `allocateParty`, as the caller should read it. It stays as it is when nothing was sent (the SDK's client
 * found the abort before dispatch) or the backend refused it before the ledger (`submitted: false`, not -32002).
 * Anything else (a cancellation or transport failure after dispatch, a timeout, -32002) may have allocated the party,
 * so it is -32002 outcome unknown: onboarding the same wallet again reports `already-existed` if it was allocated.
 */
function allocationFailure(error: unknown, partyId: string): unknown {
  if (abortedBeforeDispatch.has(error as object)) return error;
  if (
    error instanceof CantonPrivyCip103Error &&
    error.code !== CODES.resourceUnavailable &&
    error.data?.["submitted"] === false
  ) {
    return error;
  }
  return new CantonPrivyCip103Error(
    CODES.resourceUnavailable,
    "The party allocation's outcome is unknown: it may have been allocated. Onboard the same wallet again; it reports already-existed if so.",
    {
      partyId,
      ...(error instanceof CantonPrivyCip103Error
        ? { backendCode: error.code }
        : error instanceof CantonPrivyError
          ? { backendCode: error.code }
          : {}),
    },
  );
}

/** Asks the seam to sign, then checks it returned a 64-byte Ed25519 signature by the wallet's key over `bytes`. */
async function signVerified<TContext>(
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
  if (
    !(await verifyCantonEd25519Signature({
      publicKeyBase64: seam.publicKeyBase64,
      payloadHex: bytesToHex(input.bytes),
      signatureBase64,
    }))
  ) {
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

function withoutBindingToken(
  prepared: CantonPrivyPreparedOperation,
): Omit<CantonPrivyPreparedOperation, "bindingToken"> {
  const { bindingToken: _bindingToken, ...rest } = prepared;
  return Object.freeze(rest);
}

function validateClient(value: unknown): CantonPrivyCip103Client {
  if (!isRecord(value) || typeof value["call"] !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "backend must be a CantonPrivyCip103Client.",
    );
  }
  return value as unknown as CantonPrivyCip103Client;
}

// ---------------------------------------------------------------------------
// Helpers the wallet seams share.

export function validateRequestTtl(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > 15 * 60_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request lifetime must be between 1 ms and 15 minutes.",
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
const abortedBeforeDispatch = new WeakSet<object>();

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

function randomId(): string {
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
