import {
  CantonPrivyError,
  bytesToBase64,
  normalizePrivySignatureBytes,
  normalizeEd25519PublicKeyForCanton,
  parseCantonPrivyOperationReceipt,
  parseCantonPrivyPreparedOperation,
  solanaAddressToEd25519PublicKeyBase64,
  validateCantonSigningRequest,
  verifyCantonEd25519Signature,
  type CantonEd25519Signer,
  type CantonEd25519SigningRequest,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
  type CantonSigningContextValue,
} from "./index.js";

/** What the application asks its backend to prepare. Its meaning is the application's. */
export type CantonPrivyTransactionIntent = Readonly<
  Record<string, CantonSigningContextValue>
>;

export interface PrivySolanaBrowserWallet {
  readonly address: string;
  readonly standardWallet?: { readonly name?: string | null };
}

export interface PrivySolanaSignMessageInput<
  TWallet extends PrivySolanaBrowserWallet,
> {
  readonly wallet: TWallet;
  readonly message: Uint8Array;
  readonly options: {
    readonly uiOptions: CantonPrivyApprovalPrompt & {
      readonly isCancellable: true;
      readonly showWalletUIs: true;
    };
  };
}

export type PrivySolanaSignMessage<TWallet extends PrivySolanaBrowserWallet> = (
  input: PrivySolanaSignMessageInput<TWallet>,
) => Promise<unknown>;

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
  readonly prompt: (
    request: CantonEd25519SigningRequest,
  ) => CantonPrivyApprovalPrompt;
  readonly timeoutMs?: number;
  readonly maxRequestTtlMs?: number;
  readonly now?: () => number;
}): PrivyBrowserCantonSigner {
  const publicKeyBase64 = solanaAddressToEd25519PublicKeyBase64(
    options.wallet.address,
  );
  const timeoutMs = validateTimeout(options.timeoutMs ?? 30_000);
  const maxRequestTtlMs = validateRequestTtl(
    options.maxRequestTtlMs ?? 15 * 60_000,
  );
  const now = options.now ?? Date.now;

  return {
    controlMode: "browser",
    chainType: "solana",
    walletAddress: options.wallet.address,
    walletLabel:
      options.wallet.standardWallet?.name?.trim() || "Privy Solana wallet",
    publicKeyBase64,
    async signCantonPayload(request, signOptions) {
      if (signOptions?.signal?.aborted) {
        throw new CantonPrivyError(
          "SIGNING_ABORTED",
          "browser-sign",
          "Privy signing was cancelled.",
        );
      }
      const parsed = validateCantonSigningRequest(request, {
        publicKeyBase64,
        maxTtlMs: maxRequestTtlMs,
        now,
      });
      const prompt = validatePrompt(options.prompt(parsed));
      const payload = hexToBytes(parsed.payloadHex);
      const remainingTtlMs = Date.parse(parsed.expiresAt) - now();
      const expiresBeforeTimeout = remainingTtlMs <= timeoutMs;
      const effectiveTimeoutMs = Math.min(timeoutMs, remainingTtlMs);
      const controller = new AbortController();
      const cleanup = linkAbortSignal(signOptions?.signal, controller);
      let timeout: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise<never>((_, reject) => {
        timeout = setTimeout(() => {
          reject(
            new CantonPrivyError(
              expiresBeforeTimeout
                ? "SIGNING_REQUEST_EXPIRED"
                : "SIGNING_TIMEOUT",
              expiresBeforeTimeout ? "input" : "browser-sign",
              expiresBeforeTimeout
                ? "The Canton signing request expired before it was approved."
                : "Privy signing timed out before the user approved it.",
              { retryable: !expiresBeforeTimeout },
            ),
          );
        }, effectiveTimeoutMs);
      });
      const abortedPromise = new Promise<never>((_, reject) => {
        controller.signal.addEventListener(
          "abort",
          () =>
            reject(
              new CantonPrivyError(
                "SIGNING_ABORTED",
                "browser-sign",
                "Privy signing was cancelled.",
              ),
            ),
          { once: true },
        );
      });

      try {
        const rawResult = await Promise.race([
          options.signMessage({
            wallet: options.wallet,
            message: payload,
            options: {
              uiOptions: {
                ...prompt,
                isCancellable: true,
                showWalletUIs: true,
              },
            },
          }),
          timeoutPromise,
          abortedPromise,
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
        const currentRequest = validateCantonSigningRequest(parsed, {
          publicKeyBase64,
          maxTtlMs: maxRequestTtlMs,
          now,
        });
        const signature = normalizeSignature(rawResult);
        const signatureBase64 = bytesToBase64(signature);
        if (
          !(await verifyCantonEd25519Signature({
            publicKeyBase64,
            payloadHex: currentRequest.payloadHex,
            signatureBase64,
          }))
        ) {
          throw new CantonPrivyError(
            "PRIVY_SIGNATURE_INVALID",
            "verify",
            "Privy returned a signature that does not match the selected wallet.",
          );
        }
        if (signOptions?.signal?.aborted) {
          throw new CantonPrivyError(
            "SIGNING_ABORTED",
            "browser-sign",
            "Privy signing was cancelled.",
          );
        }
        validateCantonSigningRequest(currentRequest, {
          publicKeyBase64,
          maxTtlMs: maxRequestTtlMs,
          now,
        });
        return { signatureBase64 };
      } finally {
        if (timeout !== undefined) clearTimeout(timeout);
        cleanup();
      }
    },
  };
}

export interface CantonPrivyBrowserTransport {
  readonly prepareParty: (input: {
    readonly audience: string;
    readonly requestId: string;
    readonly partyHint: string;
    readonly publicKeyBase64: string;
    readonly signal?: AbortSignal;
  }) => Promise<CantonPrivyPreparedOperation>;
  /** Asks the backend to prepare a Canton transaction for the party to sign (purpose `interactive-submission`). */
  readonly prepareTransaction?: (input: {
    readonly audience: string;
    readonly requestId: string;
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly intent: CantonPrivyTransactionIntent;
    readonly signal?: AbortSignal;
  }) => Promise<CantonPrivyPreparedOperation>;
  readonly submitOperation: (input: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    readonly publicKeyBase64: string;
    readonly signatureBase64: string;
    readonly signal?: AbortSignal;
  }) => Promise<CantonPrivyOperationReceipt>;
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
  /** Requires `transport.prepareTransaction`. */
  readonly prepareTransaction: (
    input: CantonPrivyTransactionInput,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyPreparedOperation>;
  /** Prepares a transaction, asks the user to approve it in Privy, and submits the signature. */
  readonly submitTransaction: (
    input: CantonPrivyTransactionInput,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<CantonPrivyOperationReceipt>;
}

export interface CantonPrivyTransactionInput {
  readonly requestId: string;
  /** The signer's party. The prepared transaction must act as this party. */
  readonly partyId: string;
  readonly intent: CantonPrivyTransactionIntent;
}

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
    expected?:
      | {
          readonly purpose: "external-party-topology";
          readonly requestId: string;
          readonly partyHint: string;
        }
      | {
          readonly purpose: "interactive-submission";
          readonly requestId: string;
          readonly partyId: string;
        },
  ): CantonPrivyPreparedOperation => {
    const prepared = parseCantonPrivyPreparedOperation(input);
    if (prepared.audience !== audience) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The prepared Canton operation has the wrong audience.",
      );
    }
    if (
      normalizeEd25519PublicKeyForCanton(prepared.publicKeyBase64) !==
      normalizeEd25519PublicKeyForCanton(options.signer.publicKeyBase64)
    ) {
      throw new CantonPrivyError(
        "SIGNER_PARTY_MISMATCH",
        "input",
        "The prepared Canton operation targets another Privy wallet.",
      );
    }
    if (
      expected &&
      (prepared.purpose !== expected.purpose ||
        prepared.requestId !== expected.requestId ||
        (expected.purpose === "external-party-topology"
          ? prepared.partyId.split("::", 1)[0] !== expected.partyHint
          : prepared.partyId !== expected.partyId))
    ) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The prepared Canton party does not match the requested operation.",
      );
    }
    const validatedRequest = validateCantonSigningRequest(
      toSigningRequest(prepared),
      {
        publicKeyBase64: options.signer.publicKeyBase64,
        maxTtlMs: maxPreparedTtlMs,
        now,
      },
    );
    return { ...prepared, ...validatedRequest };
  };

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
        { purpose: "external-party-topology", requestId, partyHint },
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
        (prepared.purpose === "interactive-submission") !==
          (receipt.outcome === "submitted")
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
    async prepareTransaction(input, callOptions) {
      if (!options.transport.prepareTransaction) {
        throw new CantonPrivyError(
          "INVALID_SIGNING_REQUEST",
          "input",
          "The transport cannot prepare transactions.",
        );
      }
      const requestId = validateIdentifier(input.requestId, "requestId");
      const partyId = validateIdentifier(input.partyId, "partyId");
      return validatePrepared(
        // Called as a method, so a transport that uses `this` keeps its receiver.
        await options.transport.prepareTransaction({
          audience,
          requestId,
          partyId,
          publicKeyBase64: options.signer.publicKeyBase64,
          intent: input.intent,
          ...(callOptions?.signal ? { signal: callOptions.signal } : {}),
        }),
        { purpose: "interactive-submission", requestId, partyId },
      );
    },
    async submitTransaction(input, callOptions) {
      const prepared = await client.prepareTransaction(input, callOptions);
      return client.approveAndSubmit(prepared, callOptions);
    },
  };
  return client;
}

export function createCantonPrivyFetchTransport(options: {
  readonly preparePartyUrl: string;
  /** Enables `prepareTransaction`. */
  readonly prepareTransactionUrl?: string;
  readonly submitOperationUrl: string;
  readonly getHeaders?: () =>
    | Readonly<Record<string, string>>
    | Promise<Readonly<Record<string, string>>>;
  readonly fetch?: typeof fetch;
}): CantonPrivyBrowserTransport {
  const fetchImplementation = options.fetch ?? globalThis.fetch;
  if (typeof fetchImplementation !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A fetch implementation is required.",
    );
  }

  const request = async (url: string, body: unknown, signal?: AbortSignal) => {
    let response: Response;
    try {
      response = await fetchImplementation(url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...((await options.getHeaders?.()) ?? {}),
        },
        body: JSON.stringify(body),
        ...(signal ? { signal } : {}),
      });
    } catch (cause) {
      throw new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        "The Canton application API could not be reached.",
        { retryable: true, cause },
      );
    }
    if (!response.ok) {
      const detail = await readErrorDetail(response);
      throw new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        `The Canton application API rejected the request (${String(response.status)})${detail ? `: ${detail}` : "."}`,
        {
          retryable: response.status >= 500,
          safeContext: { status: response.status },
        },
      );
    }
    try {
      return await response.json();
    } catch (cause) {
      throw new CantonPrivyError(
        "TRANSPORT_INVALID_RESPONSE",
        "transport",
        "The Canton application API returned invalid JSON.",
        { cause },
      );
    }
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
    ...(options.prepareTransactionUrl
      ? {
          async prepareTransaction(input: {
            readonly audience: string;
            readonly requestId: string;
            readonly partyId: string;
            readonly publicKeyBase64: string;
            readonly intent: CantonPrivyTransactionIntent;
            readonly signal?: AbortSignal;
          }) {
            return parseCantonPrivyPreparedOperation(
              await request(
                options.prepareTransactionUrl as string,
                {
                  audience: input.audience,
                  requestId: input.requestId,
                  partyId: input.partyId,
                  publicKeyBase64: input.publicKeyBase64,
                  intent: input.intent,
                },
                input.signal,
              ),
            );
          },
        }
      : {}),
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
  const title = prompt.title?.trim();
  const description = prompt.description?.trim();
  const buttonText = prompt.buttonText?.trim();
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
  const normalized = value.trim();
  if (!normalized || normalized.length > 256 || /[\r\n]/u.test(normalized)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `${label} is invalid.`,
    );
  }
  return normalized;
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

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

/** The `error` or `message` string of a JSON error body, bounded, or null. */
async function readErrorDetail(response: Response): Promise<string | null> {
  try {
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null) return null;
    const record = body as Record<string, unknown>;
    const value = record.error ?? record.message;
    if (typeof value !== "string" || !value.trim()) return null;
    const text = value.trim().replace(/[\r\n]+/gu, " ");
    return text.length > 300 ? `${text.slice(0, 300)}…` : text;
  } catch {
    return null;
  }
}
