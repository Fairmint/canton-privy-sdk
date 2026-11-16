import {
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CANTON_PRIVY_SDK_VERSION,
  CantonPrivyCip103Error,
  CantonPrivyError,
  base64ToBytes,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  hexToBytes,
  isCantonPrivyCip103ErrorCode,
  normalizePrivySignatureBytes,
  parseCantonPrivyOperationReceipt,
  parseCantonPrivyPreparedOperation,
  solanaAddressToEd25519PublicKeyBase64,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  type CantonEd25519Signer,
  type CantonEd25519SigningRequest,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
  type CantonPrivyCip103DisclosedContract,
  type CantonPrivyCip103Wire,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
  type CantonPrivySignedSubmission,
} from "./index.js";
import {
  boundedText,
  describeCantonPrivyCip103Request,
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
  readPartyNamespace,
  validatePreparedOperation,
  type CantonPrivyCip103ApprovalRequest,
} from "./internal/cip103.js";

export {
  CantonPrivyCip103Error,
  describeCantonPrivyCip103Request,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103ApprovalRequest,
  type CantonPrivyCip103Command,
  type CantonPrivyCip103DisclosedContract,
  type CantonPrivyCip103Wire,
};

// ---------------------------------------------------------------------------
// Approval: who asks the user before Privy signs.

/**
 * How the user approves a signature.
 *
 * - `privy-prompt`: Privy's own approval modal shows the prompt (`showWalletUIs: true`, cancellable).
 * - `app-confirm`: the app asks the user in its own UI first, then Privy signs without showing its UI
 *   (`showWalletUIs: false`, apiv2's "auto" signing mode). Only the Privy embedded wallet signs silently, so this mode
 *   is refused for any other wallet.
 */
export type CantonPrivyApproval<TRequest> =
  | {
      readonly mode: "privy-prompt";
      readonly prompt: (request: TRequest) => CantonPrivyApprovalPrompt;
    }
  | {
      readonly mode: "app-confirm";
      /**
       * Required. Resolve true only after the user consented in the app's own UI. `async () => true` is an explicit
       * opt-in to unattended signing by any script running in the page.
       */
      readonly confirm: (
        request: TRequest,
        options: { readonly signal: AbortSignal },
      ) => Promise<boolean>;
    };

// ---------------------------------------------------------------------------
// Privy's Solana `signMessage`, structurally.

export interface PrivySolanaBrowserWallet {
  readonly address: string;
  readonly standardWallet?: {
    readonly name?: string | null;
    readonly isPrivyWallet?: boolean;
  };
}

/** Privy's `uiOptions`: its modal with an operation-specific prompt, or no Privy UI at all (embedded wallet only). */
export type PrivySolanaSignUiOptions =
  | (CantonPrivyApprovalPrompt & {
      readonly isCancellable: true;
      readonly showWalletUIs: true;
    })
  | { readonly showWalletUIs: false };

export interface PrivySolanaSignMessageInput<
  TWallet extends PrivySolanaBrowserWallet,
> {
  readonly wallet: TWallet;
  readonly message: Uint8Array;
  readonly options: { readonly uiOptions: PrivySolanaSignUiOptions };
}

/** `useSignMessage().signMessage` from `@privy-io/react-auth/solana`. */
export type PrivySolanaSignMessage<TWallet extends PrivySolanaBrowserWallet> = (
  input: PrivySolanaSignMessageInput<TWallet>,
) => Promise<unknown>;

// ---------------------------------------------------------------------------
// The onboarding signer (topology signing, which CIP-0103 does not cover). It refuses every other purpose:
// transactions go through the CIP-0103 provider.

export interface PrivyBrowserCantonSigner extends CantonEd25519Signer {
  readonly controlMode: "browser";
  readonly chainType: "solana";
  readonly walletAddress: string;
  readonly walletLabel: string;
}

export function createPrivyBrowserCantonSigner<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  readonly wallet: TWallet;
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  readonly approval: CantonPrivyApproval<CantonEd25519SigningRequest>;
  /** How long Privy may take to sign. Defaults to 120 seconds; at most 5 minutes. */
  readonly timeoutMs?: number;
  readonly maxRequestTtlMs?: number;
  readonly now?: () => number;
}): PrivyBrowserCantonSigner {
  const publicKeyBase64 = solanaAddressToEd25519PublicKeyBase64(
    options.wallet.address,
  );
  validateApproval(options.approval, options.wallet);
  const timeoutMs = validateTimeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const maxRequestTtlMs = validateRequestTtl(
    options.maxRequestTtlMs ?? 15 * 60_000,
  );
  const now = options.now ?? Date.now;
  const core: PrivySigningCore<TWallet> = {
    wallet: options.wallet,
    signMessage: options.signMessage,
    publicKeyBase64,
    timeoutMs,
    now,
  };

  return {
    controlMode: "browser",
    chainType: "solana",
    walletAddress: options.wallet.address,
    walletLabel:
      options.wallet.standardWallet?.name?.trim() || "Privy Solana wallet",
    publicKeyBase64,
    async signCantonPayload(request, signOptions) {
      throwIfAborted(signOptions?.signal);
      const validate = (value: CantonEd25519SigningRequest) =>
        validateCantonSigningRequest(value, {
          publicKeyBase64,
          maxTtlMs: maxRequestTtlMs,
          now,
        });
      const parsed = validate(request);
      if (parsed.purpose !== "external-party-topology") {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The browser signer signs party topology only; sign transactions through the CIP-0103 provider.",
        );
      }
      const uiOptions = await approve(
        options.approval,
        parsed,
        signOptions?.signal,
      );
      if (options.approval.mode === "app-confirm") validate(parsed);
      const signatureBase64 = await signWithPrivy(core, {
        message: hexToBytes(parsed.payloadHex),
        uiOptions,
        expiresAtMs: Date.parse(parsed.expiresAt),
        ...(signOptions?.signal ? { signal: signOptions.signal } : {}),
        recheck: () => {
          validate(parsed);
        },
      });
      return { signatureBase64 };
    },
  };
}

const DEFAULT_TIMEOUT_MS = 120_000;

interface PrivySigningCore<TWallet extends PrivySolanaBrowserWallet> {
  readonly wallet: TWallet;
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  readonly publicKeyBase64: string;
  readonly timeoutMs: number;
  readonly now: () => number;
}

/**
 * Asks Privy to sign `message` and returns the verified signature as base64. Bounded by the timeout and the request's
 * expiry, cancellable through `signal`; `recheck` runs after Privy answers and again after verification.
 */
async function signWithPrivy<TWallet extends PrivySolanaBrowserWallet>(
  core: PrivySigningCore<TWallet>,
  input: {
    readonly message: Uint8Array;
    readonly uiOptions: PrivySolanaSignUiOptions;
    readonly expiresAtMs?: number;
    readonly signal?: AbortSignal;
    readonly recheck?: () => void;
  },
): Promise<string> {
  throwIfAborted(input.signal);
  const remainingTtlMs =
    input.expiresAtMs === undefined
      ? Number.POSITIVE_INFINITY
      : input.expiresAtMs - core.now();
  const expiresBeforeTimeout = remainingTtlMs <= core.timeoutMs;
  const effectiveTimeoutMs = Math.max(
    0,
    Math.min(core.timeoutMs, remainingTtlMs),
  );
  const controller = new AbortController();
  const cleanup = linkAbortSignal(input.signal, controller);
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeout = setTimeout(() => {
      reject(
        new CantonPrivyError(
          expiresBeforeTimeout ? "SIGNING_REQUEST_EXPIRED" : "SIGNING_TIMEOUT",
          expiresBeforeTimeout ? "input" : "browser-sign",
          expiresBeforeTimeout
            ? "The Canton signing request expired before it was approved."
            : "Privy signing timed out before the user approved it.",
          { retryable: !expiresBeforeTimeout },
        ),
      );
    }, effectiveTimeoutMs);
  });
  try {
    const rawResult = await Promise.race([
      core.signMessage({
        wallet: core.wallet,
        message: input.message,
        options: { uiOptions: input.uiOptions },
      }),
      timeoutPromise,
      abortPromise(controller.signal),
    ]).catch((error: unknown) => {
      if (error instanceof CantonPrivyError) throw error;
      if (isUserRejection(error)) {
        throw new CantonPrivyError(
          "USER_REJECTED",
          "browser-sign",
          "The user rejected the Privy signing request.",
          { cause: error },
        );
      }
      throw new CantonPrivyError(
        "PRIVY_SIGNING_FAILED",
        "browser-sign",
        "Privy could not sign the Canton request.",
        { retryable: true, cause: error },
      );
    });
    input.recheck?.();
    const signatureBase64 = bytesToBase64(normalizeSignature(rawResult));
    if (
      !(await verifyCantonEd25519Signature({
        publicKeyBase64: core.publicKeyBase64,
        payloadHex: bytesToHex(input.message),
        signatureBase64,
      }))
    ) {
      throw new CantonPrivyError(
        "PRIVY_SIGNATURE_INVALID",
        "verify",
        "Privy returned a signature that does not match the selected wallet.",
      );
    }
    throwIfAborted(input.signal);
    input.recheck?.();
    return signatureBase64;
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
    cleanup();
  }
}

/** Runs the approval and returns the Privy UI options it implies. */
async function approve<TRequest>(
  approval: CantonPrivyApproval<TRequest>,
  request: TRequest,
  signal: AbortSignal | undefined,
): Promise<PrivySolanaSignUiOptions> {
  if (approval.mode === "privy-prompt") {
    return {
      ...validatePrompt(approval.prompt(request)),
      isCancellable: true,
      showWalletUIs: true,
    };
  }
  throwIfAborted(signal);
  const controller = new AbortController();
  const cleanup = linkAbortSignal(signal, controller);
  let confirmed: unknown;
  try {
    const confirmation = Promise.resolve(
      approval.confirm(request, { signal: controller.signal }),
    );
    // If the abort wins the race, a later rejection of the confirmation must not go unhandled. It cannot change the
    // outcome: the race already settled.
    confirmation.catch(() => undefined);
    confirmed = await Promise.race([
      confirmation,
      abortPromise(controller.signal),
    ]);
  } catch (error) {
    if (error instanceof CantonPrivyError && error.code === "SIGNING_ABORTED") {
      throw error;
    }
    // An app bug, not the user declining: reported as a failure, never as 4001.
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "The app's confirmation failed; nothing was signed.",
      { cause: error },
    );
  } finally {
    cleanup();
  }
  if (confirmed !== true) throw userRejected();
  throwIfAborted(signal);
  return { showWalletUIs: false };
}

function userRejected(): CantonPrivyError {
  return new CantonPrivyError(
    "USER_REJECTED",
    "browser-sign",
    "The user did not approve the Canton request.",
  );
}

function validateApproval(
  approval: CantonPrivyApproval<never>,
  wallet: PrivySolanaBrowserWallet,
): void {
  if (
    !isRecord(approval) ||
    (approval.mode === "privy-prompt"
      ? typeof approval.prompt !== "function"
      : approval.mode !== "app-confirm" ||
        typeof approval.confirm !== "function")
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "approval must be { mode: 'privy-prompt', prompt } or { mode: 'app-confirm', confirm }.",
    );
  }
  if (approval.mode === "app-confirm" && !isPrivyEmbeddedWallet(wallet)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "app-confirm signs without Privy's UI, which only the Privy embedded wallet supports; use privy-prompt.",
    );
  }
}

function isPrivyEmbeddedWallet(wallet: PrivySolanaBrowserWallet): boolean {
  const standard = wallet.standardWallet;
  if (typeof standard?.isPrivyWallet === "boolean") {
    return standard.isPrivyWallet;
  }
  return standard?.name === "Privy";
}

// ---------------------------------------------------------------------------
// Party onboarding client (external-party topology, outside CIP-0103).

export interface CantonPrivyBrowserTransport {
  readonly prepareParty: (input: {
    readonly audience: string;
    readonly requestId: string;
    readonly partyHint: string;
    readonly publicKeyBase64: string;
    readonly signal?: AbortSignal;
  }) => Promise<CantonPrivyPreparedOperation>;
  readonly submitOperation: (
    input: CantonPrivySignedSubmission & { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyOperationReceipt>;
}

export interface CantonPrivyBrowserClient {
  readonly prepareParty: (
    input: { readonly requestId: string; readonly partyHint: string },
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyPreparedOperation>;
  readonly approveAndSubmit: (
    prepared: CantonPrivyPreparedOperation,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyOperationReceipt>;
  readonly createParty: (
    input: { readonly requestId: string; readonly partyHint: string },
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyOperationReceipt>;
}

/** Creates an external party whose key is the Privy wallet. Transactions go through the CIP-0103 provider. */
export function createCantonPrivyBrowserClient(options: {
  readonly audience: string;
  readonly signer: PrivyBrowserCantonSigner;
  readonly transport: CantonPrivyBrowserTransport;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
}): CantonPrivyBrowserClient {
  const audience = validateIdentifier(options.audience, "audience");
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? 5 * 60_000,
  );
  const now = options.now ?? Date.now;

  const validatePrepared = (
    input: CantonPrivyPreparedOperation,
    expected: { readonly requestId?: string; readonly partyHint?: string } = {},
  ): CantonPrivyPreparedOperation =>
    validatePreparedOperation(input, {
      audience,
      publicKeyBase64: options.signer.publicKeyBase64,
      maxTtlMs: maxPreparedTtlMs,
      now,
      purpose: "external-party-topology",
      ...expected,
    });

  const client: CantonPrivyBrowserClient = {
    async prepareParty(input, callOptions) {
      const requestId = validateIdentifier(input.requestId, "requestId");
      const partyHint = validateIdentifier(input.partyHint, "partyHint");
      if (partyHint.includes("::")) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "partyHint must not contain the Canton party separator (::).",
        );
      }
      return validatePrepared(
        await options.transport.prepareParty({
          audience,
          requestId,
          partyHint,
          publicKeyBase64: options.signer.publicKeyBase64,
          ...(callOptions?.signal ? { signal: callOptions.signal } : {}),
        }),
        { requestId, partyHint },
      );
    },
    async approveAndSubmit(input, callOptions) {
      const prepared = validatePrepared(input);
      const signed = await options.signer.signCantonPayload(
        toSigningRequest(prepared),
        callOptions,
      );
      const receipt = parseCantonPrivyOperationReceipt(
        await options.transport.submitOperation({
          operationId: prepared.operationId,
          requestId: prepared.requestId,
          bindingToken: prepared.bindingToken,
          publicKeyBase64: options.signer.publicKeyBase64,
          signatureBase64: signed.signatureBase64,
          ...(callOptions?.signal ? { signal: callOptions.signal } : {}),
        }),
      );
      if (
        receipt.operationId !== prepared.operationId ||
        receipt.requestId !== prepared.requestId ||
        receipt.partyId !== prepared.partyId ||
        receipt.outcome === "submitted"
      ) {
        throw new CantonPrivyError(
          "TRANSPORT_INVALID_RESPONSE",
          "transport",
          "The Canton operation receipt does not match the signed request.",
        );
      }
      return receipt;
    },
    async createParty(input, callOptions) {
      const prepared = await client.prepareParty(input, callOptions);
      return client.approveAndSubmit(prepared, callOptions);
    },
  };
  return client;
}

type HeaderSource = () =>
  Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>;

export function createCantonPrivyFetchTransport(options: {
  readonly preparePartyUrl: string;
  readonly submitOperationUrl: string;
  readonly getHeaders?: HeaderSource;
  readonly fetch?: typeof fetch;
}): CantonPrivyBrowserTransport {
  const fetchImplementation = resolveFetch(options.fetch);

  const request = async (url: string, body: unknown, signal?: AbortSignal) => {
    let reply: JsonReply;
    try {
      reply = await postJson(
        fetchImplementation,
        url,
        options.getHeaders,
        body,
        signal,
      );
    } catch (cause) {
      throw new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        "The Canton application API could not be reached.",
        { retryable: true, cause },
      );
    }
    if (!reply.ok) {
      const detail = readErrorDetail(reply.json);
      throw new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        `The Canton application API rejected the request (${String(reply.status)})${detail ? `: ${detail}` : "."}`,
        {
          retryable: reply.status >= 500,
          safeContext: { status: reply.status },
        },
      );
    }
    if (!reply.jsonValid) {
      throw new CantonPrivyError(
        "TRANSPORT_INVALID_RESPONSE",
        "transport",
        "The Canton application API returned invalid JSON.",
      );
    }
    return reply.json;
  };

  return {
    async prepareParty(input) {
      return parseCantonPrivyPreparedOperation(
        await request(
          options.preparePartyUrl,
          {
            audience: input.audience,
            requestId: input.requestId,
            partyHint: input.partyHint,
            publicKeyBase64: input.publicKeyBase64,
          },
          input.signal,
        ),
      );
    },
    async submitOperation(input) {
      return parseCantonPrivyOperationReceipt(
        await request(
          options.submitOperationUrl,
          {
            operationId: input.operationId,
            requestId: input.requestId,
            bindingToken: input.bindingToken,
            publicKeyBase64: input.publicKeyBase64,
            signatureBase64: input.signatureBase64,
          },
          input.signal,
        ),
      );
    },
  };
}

// ---------------------------------------------------------------------------
// CIP-0103 provider.

/** How the provider reaches the app's backend (see {@link CantonPrivyCip103Wire}). */
export interface CantonPrivyCip103Client {
  readonly call: <K extends keyof CantonPrivyCip103Wire>(
    op: K,
    account: CantonPrivyCip103Account,
    params: CantonPrivyCip103Wire[K]["params"],
    options: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyCip103Wire[K]["result"]>;
}

/**
 * A {@link CantonPrivyCip103Client} that POSTs every call to one URL. Errors are `CantonPrivyCip103Error`s: the code in
 * the response body when there is one, else -32005 for HTTP 429 and -32603 otherwise.
 */
export function createCantonPrivyCip103FetchClient(options: {
  readonly url: string;
  readonly getHeaders?: HeaderSource;
  readonly fetch?: typeof fetch;
}): CantonPrivyCip103Client {
  const fetchImplementation = resolveFetch(options.fetch);
  const url = validateIdentifier(options.url, "url");
  return {
    async call(op, account, params, callOptions) {
      let reply: JsonReply;
      try {
        reply = await postJson(
          fetchImplementation,
          url,
          options.getHeaders,
          {
            protocol: CANTON_PRIVY_CIP103_PROTOCOL,
            version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
            op,
            account: {
              partyId: account.partyId,
              publicKeyBase64: account.publicKeyBase64,
            },
            params,
          },
          callOptions.signal,
        );
      } catch {
        throw new CantonPrivyCip103Error(
          CODES.internalError,
          "The Canton backend could not be reached.",
          { transport: "network" },
        );
      }
      const error =
        isRecord(reply.json) && isRecord(reply.json["error"])
          ? reply.json["error"]
          : undefined;
      const code = error?.["code"];
      if (error && typeof code === "number" && Number.isInteger(code)) {
        const message = boundedText(error["message"]);
        const data = error["data"];
        throw new CantonPrivyCip103Error(
          code,
          message ?? "The Canton backend refused the request.",
          isRecord(data) ? data : undefined,
        );
      }
      if (!reply.ok) {
        throw reply.status === 429
          ? new CantonPrivyCip103Error(
              CODES.limitExceeded,
              "The Canton backend rate-limited the request.",
              { status: 429 },
            )
          : new CantonPrivyCip103Error(
              CODES.internalError,
              `The Canton backend answered HTTP ${String(reply.status)}.`,
              { status: reply.status },
            );
      }
      if (!isRecord(reply.json) || !("result" in reply.json)) {
        throw new CantonPrivyCip103Error(
          CODES.internalError,
          "The Canton backend returned an invalid response.",
        );
      }
      return reply.json["result"] as never;
    },
  };
}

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
 * Codes that tell the dApp the wallet did not take the request on, so nothing was submitted (`@fairmint/canton-node-sdk`
 * reports them as outcome `failed`). Any failure before the signature reaches the backend is reported as one of these,
 * or as 4001 (the user declined) or 4900 (disconnected).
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
const MIN_MESSAGE_BYTES = 64;
const MAX_MESSAGE_BYTES = 8_192;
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
 * A CIP-0103 provider whose party's key is the user's Privy Solana wallet. Drop it into `@fairmint/canton-node-sdk`'s
 * `createTokenWallet({ provider, registry })` or `createTokenStandardWallet(...)`.
 *
 * - Accounts: one, derived locally from the wallet's key and `partyId`; no backend call.
 * - `prepareExecuteAndWait`: approval, backend `prepare`, Privy Ed25519 signature over the prepared hash, backend
 *   `execute`. Before the backend executes, a failure is 4001 (declined), 4900 (disconnected) or a not-submitted code
 *   (-32602, -32000, ...), each with `data.submitted: false`. After it, a ledger rejection is -32003 and anything else
 *   -32002 (outcome unknown: do not resubmit).
 * - `signMessage`: Ed25519 over the message's UTF-8 bytes, base64. Only text messages of at least 64 bytes are signed.
 * - `ledgerApi`: relayed to the backend, which pins it to this party.
 */
export function createCantonPrivyCip103Provider<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  /** The backend issuer's audience. */
  readonly audience: string;
  readonly wallet: TWallet;
  /** `useSignMessage().signMessage` from `@privy-io/react-auth/solana`. */
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  /** The party whose namespace is the wallet key's fingerprint. Pass it only after onboarding completed. */
  readonly partyId: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  readonly backend: CantonPrivyCip103Client;
  readonly approval: CantonPrivyApproval<CantonPrivyCip103ApprovalRequest>;
  /** An extra `signMessage` policy; every message the built-in checks accept is allowed by default. */
  readonly allowMessage?: (message: string) => boolean;
  /** Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
  /** The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 15 minutes. */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
}): CantonPrivyCip103Provider {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const publicKeyBase64 = solanaAddressToEd25519PublicKeyBase64(
    options.wallet.address,
  );
  const fingerprint = deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  const partyId = options.partyId;
  if (
    !isBoundedIdentifier(partyId) ||
    readPartyNamespace(partyId) !== fingerprint
  ) {
    throw invalid(
      "partyId must be hint::namespace, where namespace is the Privy wallet key's Canton fingerprint.",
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
  if (
    !isRecord(options.backend) ||
    typeof options.backend.call !== "function"
  ) {
    throw invalid("backend must be a CantonPrivyCip103Client.");
  }
  if (
    options.allowMessage !== undefined &&
    typeof options.allowMessage !== "function"
  ) {
    throw invalid("allowMessage must be a function.");
  }
  validateApproval(options.approval, options.wallet);
  const approval = options.approval;
  const backend = options.backend;
  const maxPreparedTtlMs = validateRequestTtl(
    options.maxPreparedTtlMs ?? 5 * 60_000,
  );
  const now = options.now ?? Date.now;
  const core: PrivySigningCore<TWallet> = {
    wallet: options.wallet,
    signMessage: options.signMessage,
    publicKeyBase64,
    timeoutMs: validateTimeout(options.signingTimeoutMs ?? DEFAULT_TIMEOUT_MS),
    now,
  };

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
      providerType: "browser",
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
      const uiOptions = await approve(
        approval,
        Object.freeze({
          kind: "transaction",
          partyId,
          commandId,
          command,
          disclosedContracts,
        } as const),
        signal,
      );
      const preparedRaw = await backend.call(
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
      throwIfAborted(signal);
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
      const signatureBase64 = await signWithPrivy(core, {
        message: hexToBytes(prepared.payloadHex),
        uiOptions,
        expiresAtMs: Date.parse(prepared.expiresAt),
        signal,
        recheck: () => {
          validatePreparedOperation(prepared, expected);
        },
      });
      provider.emit("txChanged", {
        status: "signed",
        commandId,
        payload: {
          signature: signatureBase64,
          signedBy: fingerprint,
          party: partyId,
        },
      });
      submitted = true;
      const executed: unknown = await backend.call(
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
      const mapped = submitted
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
    let allowed = true;
    try {
      allowed = options.allowMessage?.(message) ?? true;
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
      const uiOptions = await approve(
        approval,
        { kind: "message", partyId, message },
        signal,
      );
      const signature = await signWithPrivy(core, {
        message: bytes,
        uiOptions,
        signal,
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
      return await backend.call(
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
   * A failure before the signature reached the backend: nothing was submitted. 4001 (declined), 4900 (disconnected) and
   * the request/params codes pass through; anything else (a backend, policy, Privy or network failure, a rate limit)
   * becomes -32000 with its message, so the dApp knows it may prepare again.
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
        case "SIGNING_ABORTED":
          return fail(CODES.disconnected, error.message, unsubmitted);
        case "INVALID_SIGNING_REQUEST":
          return fail(CODES.invalidParams, error.message, unsubmitted);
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
   * -32000. Anything else is -32002, including an expired or already claimed operation: the outcome is unknown and the
   * dApp must not resubmit.
   */
  function afterSubmitError(
    error: unknown,
    commandId: string,
  ): CantonPrivyCip103Error {
    if (error instanceof CantonPrivyCip103Error) {
      if (error.code === CODES.transactionRejected) {
        return fail(CODES.transactionRejected, error.message, { commandId });
      }
      if (
        error.data?.["submitted"] === false &&
        error.code !== CODES.resourceUnavailable
      ) {
        return fail(CODES.invalidInput, error.message, {
          commandId,
          submitted: false,
          backendCode: error.code,
        });
      }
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
      if (error.code === "USER_REJECTED") {
        return fail(CODES.userRejected, error.message);
      }
      if (error.code === "SIGNING_ABORTED") {
        return fail(CODES.disconnected, error.message);
      }
      if (error.code === "INVALID_SIGNING_REQUEST") {
        return fail(CODES.invalidParams, error.message);
      }
      return fail(CODES.internalError, error.message);
    }
    return fail(CODES.internalError, "The message was not signed.");
  }

  return provider;
}

// ---------------------------------------------------------------------------
// Helpers.

interface JsonReply {
  readonly ok: boolean;
  readonly status: number;
  readonly json: unknown;
  readonly jsonValid: boolean;
}

/** POSTs JSON and reads the JSON reply. Throws only when the request itself fails. */
async function postJson(
  fetchImplementation: typeof fetch,
  url: string,
  getHeaders: HeaderSource | undefined,
  body: unknown,
  signal: AbortSignal | undefined,
): Promise<JsonReply> {
  const response = await fetchImplementation(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...((await getHeaders?.()) ?? {}),
    },
    body: JSON.stringify(body),
    ...(signal ? { signal } : {}),
  });
  let json: unknown;
  let jsonValid = true;
  try {
    json = await response.json();
  } catch {
    jsonValid = false;
  }
  return { ok: response.ok, status: response.status, json, jsonValid };
}

function resolveFetch(value: typeof fetch | undefined): typeof fetch {
  const fetchImplementation = value ?? globalThis.fetch;
  if (typeof fetchImplementation !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A fetch implementation is required.",
    );
  }
  return fetchImplementation;
}

function toSigningRequest(
  prepared: CantonPrivyPreparedOperation,
): CantonEd25519SigningRequest {
  return {
    operationId: prepared.operationId,
    purpose: prepared.purpose,
    partyId: prepared.partyId,
    publicKeyBase64: prepared.publicKeyBase64,
    publicKeyFingerprint: prepared.publicKeyFingerprint,
    synchronizerId: prepared.synchronizerId,
    payloadHex: prepared.payloadHex,
    payloadBase64: prepared.payloadBase64,
    issuedAt: prepared.issuedAt,
    expiresAt: prepared.expiresAt,
    ...(prepared.context ? { context: prepared.context } : {}),
  };
}

function normalizeSignature(value: unknown): Uint8Array {
  const signature = normalizePrivySignatureBytes(value);
  if (signature.length !== 64) {
    throw new CantonPrivyError(
      "PRIVY_SIGNATURE_INVALID",
      "verify",
      "Privy must return a 64-byte Ed25519 signature.",
    );
  }
  return signature;
}

function validatePrompt(
  prompt: CantonPrivyApprovalPrompt,
): CantonPrivyApprovalPrompt {
  const title = prompt?.title?.trim();
  const description = prompt?.description?.trim();
  const buttonText = prompt?.buttonText?.trim();
  if (!title || !description || !buttonText) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "Every Privy signing request requires an operation-specific prompt.",
    );
  }
  return { title, description, buttonText };
}

function validateTimeout(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > 5 * 60_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Privy signing timeout must be between 1 ms and 5 minutes.",
    );
  }
  return value;
}

function validateRequestTtl(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > 15 * 60_000) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The Canton signing request lifetime must be between 1 ms and 15 minutes.",
    );
  }
  return value;
}

function validateIdentifier(value: string, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized || normalized.length > 256 || /[\r\n]/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new CantonPrivyError(
      "SIGNING_ABORTED",
      "browser-sign",
      "Privy signing was cancelled.",
    );
  }
}

/** Rejects once `signal` aborts; never settles otherwise. Only for `Promise.race`, which handles the rejection. */
function abortPromise(signal: AbortSignal): Promise<never> {
  return new Promise<never>((_, reject) => {
    const abort = () =>
      reject(
        new CantonPrivyError(
          "SIGNING_ABORTED",
          "browser-sign",
          "Privy signing was cancelled.",
        ),
      );
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
}

function linkAbortSignal(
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

function isUserRejection(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return /reject|cancel|declin/iu.test(`${error.name} ${error.message}`);
}

function bytesToHex(bytes: Uint8Array): string {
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

/** The `error` or `message` string of a JSON error body, bounded, or null. */
function readErrorDetail(body: unknown): string | null {
  if (!isRecord(body)) return null;
  return boundedText(body["error"] ?? body["message"]);
}
