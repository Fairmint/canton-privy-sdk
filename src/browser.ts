/**
 * The `user-signed` wallet kind: the user's Privy embedded wallet in the browser, which the user approves for every
 * signature. A `privy-managed` wallet is server-only (`@fairmint/canton-privy-sdk/server`); this entry refuses it.
 */
import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  CantonPrivyError,
  normalizePrivySignatureBytes,
  solanaAddressToEd25519PublicKeyBase64,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyCip103Client,
  type CantonPrivyPartyResult,
  type CantonPrivySigningIntent,
} from "./index.js";
import { decodeCip103Response, isRecord } from "./internal/cip103.js";
import {
  abortPromise,
  createCip103ProviderCore,
  linkAbortSignal,
  requireWalletKind,
  runOnboardingCore,
  throwIfAborted,
  throwIfAbortedBeforeDispatch,
  validateIdentifier,
  type CantonPrivyCip103Provider,
  type Cip103SigningSeam,
} from "./internal/provider.js";

export type { CantonPrivyCip103Provider };

// ---------------------------------------------------------------------------
// Approval: how the user approves each signature.

/**
 * How the user approves a signature. Every request is approved after the backend prepared it, so approval spends the
 * prepared operation's lifetime (5 minutes by default).
 *
 * - `privy-prompt`: Privy's own approval modal shows the prompt (`showWalletUIs: true`, cancellable).
 * - `app-confirm`: the app asks the user in its own UI first, then Privy signs without showing its UI
 *   (`showWalletUIs: false`, apiv2's "auto" signing mode). Only the Privy embedded wallet signs silently, so this mode
 *   is refused for any other wallet.
 */
export type CantonPrivyApproval =
  | {
      readonly mode: "privy-prompt";
      /** `describeCantonPrivySigningIntent(intent)` gives a ready prompt. */
      readonly prompt: (
        intent: CantonPrivySigningIntent,
      ) => CantonPrivyApprovalPrompt;
    }
  | {
      readonly mode: "app-confirm";
      /**
       * Required. Resolve true only after the user consented in the app's own UI. `async () => true` is an explicit
       * opt-in to unattended signing by any script running in the page.
       */
      readonly confirm: (
        intent: CantonPrivySigningIntent,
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

/** The user's Privy Solana wallet, and how the user approves each signature. */
export interface CantonPrivyUserSignedWallet<
  TWallet extends PrivySolanaBrowserWallet = PrivySolanaBrowserWallet,
> {
  readonly kind: "user-signed";
  readonly privyWallet: TWallet;
  /** `useSignMessage().signMessage` from `@privy-io/react-auth/solana`. */
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  readonly approval: CantonPrivyApproval;
  /** How long Privy may take to sign once approved. Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
}

// ---------------------------------------------------------------------------
// CIP-0103 provider and party onboarding.

/**
 * A CIP-0103 provider whose party's key is the user's Privy Solana wallet (`wallet.kind: "user-signed"`). Drop it into
 * `@fairmint/canton-node-sdk`'s `createWallet({ provider, partyId, network })` (node-sdk 0.0.286). It reaches the app's server, the Canton
 * node hosting the party, through `backend` (usually {@link createCantonPrivyFetchClient}).
 *
 * A write is: backend `prepare`, the user's approval of the prepared operation, Privy's Ed25519 signature over the
 * prepared hash (verified here), backend `execute`. See the README for the error codes.
 */
export async function createCantonPrivyCip103Provider<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  /** The backend's binding audience. */
  readonly audience: string;
  /** The party whose namespace is the wallet key's fingerprint. Pass it only after onboarding completed. */
  readonly partyId: string;
  /** `canton:<name>`, for example `canton:devnet`. */
  readonly networkId: string;
  readonly backend: CantonPrivyCip103Client;
  /** An extra `signMessage` policy; every message the built-in checks accept is allowed by default. */
  readonly allowMessage?: (message: string) => boolean;
  /** The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 15 minutes. */
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
}): Promise<CantonPrivyCip103Provider> {
  requireWalletKind(options.wallet, "user-signed");
  const now = options.now ?? Date.now;
  return createCip103ProviderCore({
    seam: createUserSignedSeam(options.wallet, now),
    audience: options.audience,
    partyId: options.partyId,
    networkId: options.networkId,
    client: options.backend,
    ...(options.allowMessage !== undefined
      ? { allowMessage: options.allowMessage }
      : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
  });
}

/**
 * Creates the external party whose key is the user's Privy wallet (`wallet.kind: "user-signed"`): backend
 * `prepareParty`, the user's approval of the topology, Privy's signature over its multi-hash (verified here), backend
 * `allocateParty`. Topology signing is outside CIP-0103, so this is the one call that is not a provider method; once
 * it resolves, pass `partyId` to {@link createCantonPrivyCip103Provider}.
 */
export async function onboardCantonPrivyParty<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  readonly audience: string;
  readonly backend: CantonPrivyCip103Client;
  /** The client's idempotency key for this onboarding. */
  readonly requestId: string;
  /** The party ID's hint: the part before `::`. */
  readonly partyHint: string;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  requireWalletKind(options.wallet, "user-signed");
  const now = options.now ?? Date.now;
  return runOnboardingCore({
    seam: createUserSignedSeam(options.wallet, now),
    audience: options.audience,
    client: options.backend,
    requestId: options.requestId,
    partyHint: options.partyHint,
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

type HeaderSource = () =>
  Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>;

/**
 * A {@link CantonPrivyCip103Client} that POSTs every call (the CIP-0103 ops and the onboarding ops) to the backend's
 * one route. Errors are `CantonPrivyCip103Error`s: the code in the response body when there is one, else -32005 for
 * HTTP 429 and -32603 otherwise.
 */
export function createCantonPrivyFetchClient(options: {
  readonly url: string;
  readonly getHeaders?: HeaderSource;
  readonly fetch?: typeof fetch;
}): CantonPrivyCip103Client {
  const fetchImplementation = resolveFetch(options.fetch);
  const url = validateIdentifier(options.url, "url");
  return {
    async call(op, account, params, callOptions) {
      let headers: Record<string, string>;
      try {
        headers = {
          "content-type": "application/json",
          ...((await options.getHeaders?.()) ?? {}),
        };
      } catch {
        // fetch was never called, so nothing was sent: a disconnect is 4900 and any other failure is not submitted.
        throwIfAbortedBeforeDispatch(callOptions.signal);
        throw new CantonPrivyCip103Error(
          CODES.internalError,
          "The Canton backend could not be reached.",
          { transport: "network", submitted: false },
        );
      }
      // Until fetch is called nothing was sent, so an abort here is not submitted.
      throwIfAbortedBeforeDispatch(callOptions.signal);
      let response: Response;
      try {
        response = await fetchImplementation(url, {
          method: "POST",
          headers,
          body: JSON.stringify({
            protocol: CANTON_PRIVY_CIP103_PROTOCOL,
            version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
            op,
            account: {
              partyId: account.partyId,
              publicKeyBase64: account.publicKeyBase64,
            },
            params,
          }),
          ...(callOptions.signal ? { signal: callOptions.signal } : {}),
        });
      } catch {
        throw new CantonPrivyCip103Error(
          CODES.internalError,
          "The Canton backend could not be reached.",
          { transport: "network" },
        );
      }
      let json: unknown;
      try {
        json = await response.json();
      } catch {
        json = undefined;
      }
      return decodeCip103Response({
        ok: response.ok,
        status: response.status,
        json,
      }) as never;
    },
  };
}

// ---------------------------------------------------------------------------
// The user-signed seam: approval, then Privy's `signMessage`.

const DEFAULT_TIMEOUT_MS = 120_000;

function createUserSignedSeam<TWallet extends PrivySolanaBrowserWallet>(
  wallet: CantonPrivyUserSignedWallet<TWallet>,
  now: () => number,
): Cip103SigningSeam<PrivySolanaSignUiOptions> {
  if (
    !isRecord(wallet.privyWallet) ||
    typeof wallet.privyWallet.address !== "string"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be the user's Privy Solana wallet.",
    );
  }
  if (typeof wallet.signMessage !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.signMessage must be Privy's Solana signMessage.",
    );
  }
  const publicKeyBase64 = solanaAddressToEd25519PublicKeyBase64(
    wallet.privyWallet.address,
  );
  validateApproval(wallet.approval, wallet.privyWallet);
  const approval = wallet.approval;
  const privyWallet = wallet.privyWallet;
  const signMessage = wallet.signMessage;
  const timeoutMs = validateTimeout(
    wallet.signingTimeoutMs ?? DEFAULT_TIMEOUT_MS,
  );
  return {
    kind: "user-signed",
    publicKeyBase64,
    providerType: "browser",
    authorize: (intent, { signal }) => approve(approval, intent, signal),
    async sign({ bytes, context, expiresAtMs, signal }) {
      const raw = await signWithPrivy({
        wallet: privyWallet,
        signMessage,
        timeoutMs,
        now,
        message: bytes,
        uiOptions: context,
        signal,
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      });
      return normalizePrivySignatureBytes(raw);
    },
  };
}

/**
 * Asks Privy to sign `message` and returns its raw answer. Bounded by the timeout and the request's expiry, and
 * cancellable through `signal`. The core verifies the signature.
 */
async function signWithPrivy<TWallet extends PrivySolanaBrowserWallet>(input: {
  readonly wallet: TWallet;
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  readonly timeoutMs: number;
  readonly now: () => number;
  readonly message: Uint8Array;
  readonly uiOptions: PrivySolanaSignUiOptions;
  readonly expiresAtMs?: number;
  readonly signal: AbortSignal;
}): Promise<unknown> {
  throwIfAborted(input.signal);
  const remainingTtlMs =
    input.expiresAtMs === undefined
      ? Number.POSITIVE_INFINITY
      : input.expiresAtMs - input.now();
  const expiresBeforeTimeout = remainingTtlMs <= input.timeoutMs;
  const effectiveTimeoutMs = Math.max(
    0,
    Math.min(input.timeoutMs, remainingTtlMs),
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
    const signing = Promise.resolve(
      input.signMessage({
        wallet: input.wallet,
        message: input.message,
        options: { uiOptions: input.uiOptions },
      }),
    );
    // If the timeout or the abort wins the race, a later rejection of the signing must not go unhandled. It cannot
    // change the outcome: the race already settled.
    signing.catch(() => undefined);
    return await Promise.race([
      signing,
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
  } finally {
    if (timeout !== undefined) clearTimeout(timeout);
    cleanup();
  }
}

/** Runs the approval and returns the Privy UI options it implies. */
async function approve(
  approval: CantonPrivyApproval,
  request: CantonPrivySigningIntent,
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
  if (confirmed !== true) {
    throw new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not approve the Canton request.",
    );
  }
  throwIfAborted(signal);
  return { showWalletUIs: false };
}

function validateApproval(
  approval: CantonPrivyApproval,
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

function validatePrompt(
  prompt: CantonPrivyApprovalPrompt,
): CantonPrivyApprovalPrompt {
  // The prompt reaches Privy's modal exactly as written: nothing is trimmed, collapsed or cut, so a message's trailing
  // line break or space (which `describeCantonPrivySigningIntent` writes as a visible escape) is shown as signed. A
  // field that is missing, not a string, or only whitespace is refused.
  const text = (value: unknown): value is string =>
    typeof value === "string" && /\S/u.test(value);
  const title: unknown = prompt?.title;
  const description: unknown = prompt?.description;
  const buttonText: unknown = prompt?.buttonText;
  if (!text(title) || !text(description) || !text(buttonText)) {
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

/**
 * The fetch to call. The global one is called as `globalThis.fetch(...)`, looked up at call time: a browser's fetch
 * is a Window method, and calling it with another receiver rejects with "Illegal invocation".
 */
function resolveFetch(value: typeof fetch | undefined): typeof fetch {
  if (typeof (value ?? globalThis.fetch) !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "A fetch implementation is required.",
    );
  }
  return value ?? ((input, init) => globalThis.fetch(input, init));
}

function isUserRejection(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return /reject|cancel|declin/iu.test(`${error.name} ${error.message}`);
}
