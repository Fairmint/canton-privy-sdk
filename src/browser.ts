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
  describeCantonPrivySigningIntent,
  normalizePrivySignatureBytes,
  solanaAddressToEd25519PublicKeyBase64,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyCip103Client,
  type CantonPrivyKnownContracts,
  type CantonPrivyPartyDiscovery,
  type CantonPrivyPartyResult,
  type CantonPrivySigningIntent,
} from "./index.js";
import { decodeCip103Response, isRecord } from "./internal/cip103.js";
import {
  abortPromise,
  createCip103ProviderCore,
  linkAbortSignal,
  listPartiesCore,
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
 * - `prompt` (the default): Privy's own approval modal shows a plain-language prompt (`showWalletUIs: true`,
 *   cancellable).
 * - `auto`: the app asks the user in its own UI (`appConfirm`), then Privy signs without showing its UI
 *   (`showWalletUIs: false`). Only Privy's embedded wallet can sign without its UI, so for any other wallet a signature
 *   in `auto` falls back to `prompt`: an external wallet always shows Privy's prompt.
 *
 * The mode can change at any time with `provider.setApproval(mode)`; it applies from the next signature.
 */
export type CantonPrivyApprovalMode = "auto" | "prompt";

/**
 * The app's own confirmation, for `auto`. Resolve true only after the user agreed in the app's UI; false is the user
 * declining (4001). `async () => true` is an explicit opt-in to unattended signing by any script running in the page.
 * `signal` aborts when the provider disconnects.
 */
export type CantonPrivyAppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

/**
 * @deprecated The rc.5 shape. Pass `approval: "auto" | "prompt"` with `appConfirm` and `prompt` instead:
 * `{ mode: "privy-prompt", prompt }` is `approval: "prompt", prompt`, and `{ mode: "app-confirm", confirm }` is
 * `approval: "auto", appConfirm: confirm` (except that the object form still refuses a non-embedded wallet).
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
      readonly confirm: CantonPrivyAppConfirm;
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

/**
 * Whether `wallet` is Privy's embedded wallet, the only one that signs without Privy's UI (`auto`). Wallet Standard's
 * `isPrivyWallet` decides when present, else the wallet's name `Privy`. Null-safe: no wallet is not embedded.
 */
export function isPrivyEmbeddedWallet(
  wallet: PrivySolanaBrowserWallet | null | undefined,
): boolean {
  if (!isRecord(wallet)) return false;
  const standard: unknown = wallet.standardWallet;
  if (!isRecord(standard)) return false;
  if (typeof standard["isPrivyWallet"] === "boolean") {
    return standard["isPrivyWallet"];
  }
  return standard["name"] === "Privy";
}

/** The user's Privy Solana wallet, and how the user approves each signature. */
export interface CantonPrivyUserSignedWallet<
  TWallet extends PrivySolanaBrowserWallet = PrivySolanaBrowserWallet,
> {
  readonly kind: "user-signed";
  readonly privyWallet: TWallet;
  /** `useSignMessage().signMessage` from `@privy-io/react-auth/solana`. */
  readonly signMessage: PrivySolanaSignMessage<TWallet>;
  /**
   * `"prompt"` (the default) or `"auto"`; see {@link CantonPrivyApprovalMode}. The deprecated rc.5 object form
   * ({@link CantonPrivyApproval}) is still accepted, but not together with `appConfirm` or `prompt`.
   */
  readonly approval?: CantonPrivyApprovalMode | CantonPrivyApproval;
  /** Required for `"auto"` (and for `setApproval("auto")`). Resolve true only after the user agreed in the app's UI. */
  readonly appConfirm?: CantonPrivyAppConfirm;
  /**
   * Privy's modal text in `"prompt"` (and in the external-wallet fallback of `"auto"`). Defaults to
   * `describeCantonPrivySigningIntent(intent, { knownContracts: knownContracts?.() })`.
   */
  readonly prompt?: (
    intent: CantonPrivySigningIntent,
  ) => CantonPrivyApprovalPrompt;
  /**
   * Read at every signature, so the default prompt can describe an accept, reject, withdraw or cancel by the contract it
   * acts on: for example `() => walletStateRef.current`, kept from `@fairmint/canton-node-sdk`'s `wallet.loadState()`.
   * A getter that throws is ignored.
   */
  readonly knownContracts?: () => CantonPrivyKnownContracts | null | undefined;
  /** How long Privy may take to sign once approved. Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
}

/**
 * The wallet an app selects by default among the user's Privy Solana wallets (`useWallets().wallets` from
 * `@privy-io/react-auth/solana`): the first Privy embedded wallet (the key Fairmint's flows create parties for, and
 * the only one that can sign in `auto`), else the first listed one, else null.
 */
export function pickPrivySolanaWallet<TWallet extends PrivySolanaBrowserWallet>(
  wallets: readonly TWallet[],
): TWallet | null {
  return (
    wallets.find((wallet) => isPrivyEmbeddedWallet(wallet)) ??
    wallets[0] ??
    null
  );
}

/** The fields of a Privy linked account that say whether it is an embedded Solana wallet. */
export interface PrivyLinkedAccountLike {
  readonly type?: string;
  /** The wallet's address (Privy's `WalletWithMetadata.address`). */
  readonly address?: string;
  readonly walletClientType?: string;
  readonly chainType?: string;
}

/**
 * Privy's `user` (`usePrivy().user`), structurally: its linked accounts, and its `id` where given
 * (`createCantonPrivySession` treats a change of `id` as another user).
 */
export interface PrivyUserLike {
  readonly id?: string | null;
  readonly linkedAccounts?: readonly PrivyLinkedAccountLike[] | null;
}

/**
 * Whether the Privy user already has a Solana embedded wallet: the check Privy's `createWallet` makes on
 * `user.linkedAccounts` before it refuses a create without `createAdditional`. An app that finds no listed wallet but
 * this true should wait for (or reload) Privy's wallet list rather than offer a create Privy would refuse.
 */
export function hasLinkedSolanaEmbeddedWallet(
  user: PrivyUserLike | null | undefined,
): boolean {
  const accounts = isRecord(user) ? user.linkedAccounts : undefined;
  if (!Array.isArray(accounts)) return false;
  return accounts.some(
    (account: unknown) =>
      isRecord(account) &&
      account["type"] === "wallet" &&
      account["walletClientType"] === "privy" &&
      account["chainType"] === "solana",
  );
}

/**
 * What an approval-mode switch shows for `wallet`, in the same shape as the provider's `getApproval()`: `requested` is
 * the mode the app asked for, `effective` is the mode the next signature would use, and `lockedReason` says why
 * `effective` cannot be `auto`. `effective` follows the provider's rule exactly: `auto` only when `requested` is
 * `auto` and `wallet` is Privy's embedded wallet, otherwise `prompt`. So with no wallet selected yet `effective` is
 * `prompt` (and `lockedReason` is null, since nothing is locked); a switch that should keep showing the user's choice
 * before login reads `requested`. An external wallet is locked to Privy's prompt (`lockedReason: "external-wallet"`).
 */
export function cantonPrivyApprovalState(
  wallet: PrivySolanaBrowserWallet | null | undefined,
  requested: CantonPrivyApprovalMode,
): {
  readonly requested: CantonPrivyApprovalMode;
  readonly effective: CantonPrivyApprovalMode;
  readonly lockedReason: "external-wallet" | null;
} {
  const embedded = isPrivyEmbeddedWallet(wallet);
  const effective = requested === "auto" && embedded ? "auto" : "prompt";
  const lockedReason =
    wallet !== null && wallet !== undefined && !embedded
      ? "external-wallet"
      : null;
  return Object.freeze({ requested, effective, lockedReason });
}

/**
 * The user's Privy Solana wallet as a {@link CantonPrivyUserSignedWallet}, for {@link onboardCantonPrivyParty},
 * {@link listCantonPrivyParties} and {@link createCantonPrivyCip103Provider} alike. `kind` is set for you; the other
 * fields are the wallet's, checked when it is used. In `auto`, `appConfirm` resolving false is the user declining:
 * the provider rejects with a `CantonPrivyCip103Error` 4001 and onboarding with a `CantonPrivyError` `USER_REJECTED`
 * (`isCantonPrivyUserRejection` recognizes both).
 */
export function createCantonPrivyUserSignedWallet<
  TWallet extends PrivySolanaBrowserWallet,
>(
  options: Omit<CantonPrivyUserSignedWallet<TWallet>, "kind">,
): CantonPrivyUserSignedWallet<TWallet> {
  return Object.freeze({ ...options, kind: "user-signed" as const });
}

/** The user-signed provider: a CIP-0103 provider whose approval mode can change without rebuilding it. */
export interface CantonPrivyUserSignedProvider extends CantonPrivyCip103Provider {
  /**
   * Applies from the next signature; a signature whose approval already started keeps its mode. Throws
   * `INVALID_SIGNING_REQUEST` for an unknown mode, or for `"auto"` without `appConfirm`. Does not rebuild, disconnect
   * or emit anything.
   */
  setApproval(mode: CantonPrivyApprovalMode): void;
  /** `requested` is what was set; `effective` is what the next signature uses (`"prompt"` for a non-embedded wallet). */
  getApproval(): {
    readonly requested: CantonPrivyApprovalMode;
    readonly effective: CantonPrivyApprovalMode;
  };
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
}): Promise<CantonPrivyUserSignedProvider> {
  requireWalletKind(options.wallet, "user-signed");
  const now = options.now ?? Date.now;
  const { seam, approval } = createUserSignedSeam(options.wallet, now);
  const provider = createCip103ProviderCore({
    seam,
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
  // The same object (the core registered it, and `on` returns it), with the approval controls added.
  return Object.assign(provider, {
    setApproval: approval.set,
    getApproval: approval.get,
  });
}

/**
 * Every party of the user's Privy wallet key that this participant knows (`partyId`, `partyHint`, `hostedHere`), and a
 * short `suggestedHint` the backend confirmed free, before any onboarding: show the parties as "found" and offer
 * "create another". Parties of the same key on other participants are not visible here. Read-only (backend
 * `listParties`): no approval, no signature, nothing submitted or recorded.
 *
 * `hintBase` is the suggestion's base (defaults to `wallet`). The hint is part of the party ID, which is public and
 * permanent on the Canton ledger: use an app label or a nickname the user picks, never a name, email or other personal
 * data. `complete: false` means this participant's list could not be read to the end; the suggested hints and rc.6's
 * default were then looked up exactly. A backend that cannot list (rc.6, or a `resolveAccount` refusing `listParties`)
 * answers no parties and rc.6's default hint as `suggestedHint`. Choose a party, then pass its `partyHint` (or a new
 * one) to {@link onboardCantonPrivyParty}.
 */
export async function listCantonPrivyParties<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  readonly backend: CantonPrivyCip103Client;
  readonly hintBase?: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyDiscovery> {
  requireWalletKind(options.wallet, "user-signed");
  const privyWallet: unknown = options.wallet.privyWallet;
  if (!isRecord(privyWallet) || typeof privyWallet["address"] !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be the user's Privy Solana wallet.",
    );
  }
  return listPartiesCore({
    client: options.backend,
    publicKeyBase64: solanaAddressToEd25519PublicKeyBase64(
      privyWallet["address"],
    ),
    ...(options.hintBase !== undefined ? { hintBase: options.hintBase } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/**
 * Creates or recovers the external party whose key is the user's Privy wallet (`wallet.kind: "user-signed"`).
 *
 * Without `partyHint`, it reads the key's parties first (`listParties`): a hosted one is recovered (rc.6's default
 * `privy-<16 hex>` first, else the first by hint: with several, the pick is silent), else a new party is created under
 * a short hint the backend confirmed free (`hintBase`, else `wallet`, made unique). Apps that let the user choose call
 * {@link listCantonPrivyParties} first and pass the chosen `partyHint`. The party ID is no longer derivable from the
 * key alone: store the returned `partyId`, or list it again.
 *
 * It then asks the backend for the exact party `partyHint::fingerprint` (`findParty`). When the participant has it,
 * the party is returned as `recovered` with no approval, no signature and no Privy UI. Otherwise: backend
 * `prepareParty`, the user's approval of the topology (in the wallet's approval mode), Privy's signature over its
 * multi-hash (verified here), backend `allocateParty`. An rc.5 backend without `findParty` goes straight to creation.
 *
 * Idempotent: the same key and hint always target the same party, and the default `requestId` is stable, so a retry
 * after a lost answer recovers the party (or the allocation reports `already-existed`). Topology signing is outside
 * CIP-0103, so this is the one call that is not a provider method; once it resolves, pass `partyId` to
 * {@link createCantonPrivyCip103Provider}.
 */
export async function onboardCantonPrivyParty<
  TWallet extends PrivySolanaBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  readonly audience: string;
  readonly backend: CantonPrivyCip103Client;
  /** The client's idempotency key for this onboarding. Defaults to a stable ID of the audience and party. */
  readonly requestId?: string;
  /** The party ID's hint: the part before `::`. Defaults to an existing hosted party, else a short new hint. */
  readonly partyHint?: string;
  /**
   * The base of the new hint when `partyHint` is left out. Defaults to `wallet`. The hint is public and permanent on
   * the ledger: an app label or a user-picked nickname, never personal data.
   */
  readonly hintBase?: string;
  readonly maxPreparedTtlMs?: number;
  readonly now?: () => number;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyResult> {
  requireWalletKind(options.wallet, "user-signed");
  const now = options.now ?? Date.now;
  return runOnboardingCore({
    seam: createUserSignedSeam(options.wallet, now).seam,
    audience: options.audience,
    client: options.backend,
    ...(options.requestId !== undefined
      ? { requestId: options.requestId }
      : {}),
    ...(options.partyHint !== undefined
      ? { partyHint: options.partyHint }
      : {}),
    ...(options.hintBase !== undefined ? { hintBase: options.hintBase } : {}),
    ...(options.maxPreparedTtlMs !== undefined
      ? { maxPreparedTtlMs: options.maxPreparedTtlMs }
      : {}),
    now,
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

type HeaderSource = () =>
  Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>;

/** The longest delay `setTimeout` honours; a longer one fires after 1 ms. */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/**
 * Settles with `pending`, or rejects as soon as `signal` aborts. `pending` is always observed (a later rejection is
 * not unhandled) and the abort listener is removed once either side settles.
 */
function raceAbort<T>(
  pending: T | Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(new Error("aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
    Promise.resolve(pending).then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

/**
 * A {@link CantonPrivyCip103Client} that POSTs every call (the CIP-0103 ops and the onboarding ops) to the backend's
 * one route. Errors are `CantonPrivyCip103Error`s: the code in the response body when there is one, else -32005 for
 * HTTP 429 and -32603 otherwise. A refusal's app reason (`error.data.reason`) is the error's `reason`.
 *
 * - `timeoutMs` bounds each call from the moment it is sent until its answer is read. A call that runs out is aborted
 *   and rejects with -32603 and `data: { transport: "timeout" }`: it was sent, so a write's outcome is unknown.
 * - `signal` aborts every call of this client (for example when the app rebuilds its wallet), on top of each call's own
 *   signal. An abort before a call is sent rejects it as not submitted, like a call's own signal.
 */
export function createCantonPrivyFetchClient(options: {
  readonly url: string;
  readonly getHeaders?: HeaderSource;
  readonly fetch?: typeof fetch;
  /** Per-call deadline in milliseconds, from dispatch to the answer read. Unbounded by default. */
  readonly timeoutMs?: number;
  /** Aborts every call of this client. */
  readonly signal?: AbortSignal;
}): CantonPrivyCip103Client {
  const fetchImplementation = resolveFetch(options.fetch);
  const url = validateIdentifier(options.url, "url");
  const timeoutMs = options.timeoutMs;
  if (
    timeoutMs !== undefined &&
    (!Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > MAX_TIMER_DELAY_MS)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "timeoutMs must be a positive whole number of milliseconds, at most 2147483647 (the timer limit, about 24.8 days).",
    );
  }
  const clientSignal = options.signal;
  return {
    async call(op, account, params, callOptions) {
      // One controller per call: the call's own signal and the client's signal abort it, and so does the deadline.
      const controller = new AbortController();
      const unlinkCall = linkAbortSignal(callOptions.signal, controller);
      const unlinkClient = linkAbortSignal(clientSignal, controller);
      let timer: ReturnType<typeof setTimeout> | undefined;
      let timedOut = false;
      const timeoutError = () =>
        new CantonPrivyCip103Error(
          CODES.internalError,
          "The Canton backend did not answer in time.",
          { transport: "timeout" },
        );
      try {
        let headers: Record<string, string>;
        try {
          // Nothing was sent yet: a client or call already aborted does not even ask for headers.
          throwIfAbortedBeforeDispatch(controller.signal);
          const acquired = options.getHeaders?.();
          headers = {
            "content-type": "application/json",
            ...((acquired === undefined
              ? undefined
              : await raceAbort(acquired, controller.signal)) ?? {}),
          };
        } catch {
          // fetch was never called, so nothing was sent: a disconnect is 4900 and any other failure is not submitted.
          throwIfAbortedBeforeDispatch(controller.signal);
          throw new CantonPrivyCip103Error(
            CODES.internalError,
            "The Canton backend could not be reached.",
            { transport: "network", submitted: false },
          );
        }
        // Until fetch is called nothing was sent, so an abort here is not submitted.
        throwIfAbortedBeforeDispatch(controller.signal);
        if (timeoutMs !== undefined) {
          timer = setTimeout(() => {
            timedOut = true;
            controller.abort();
          }, timeoutMs);
        }
        let response: Response;
        try {
          response = await raceAbort(
            fetchImplementation(url, {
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
              // Only when something can abort it, so a fetch without signal support still works unbounded.
              ...(callOptions.signal || clientSignal || timeoutMs !== undefined
                ? { signal: controller.signal }
                : {}),
            }),
            controller.signal,
          );
        } catch {
          if (timedOut) throw timeoutError();
          throw new CantonPrivyCip103Error(
            CODES.internalError,
            "The Canton backend could not be reached.",
            { transport: "network" },
          );
        }
        let json: unknown;
        try {
          // A body read that ignores the signal must not outlive the deadline either.
          json = await raceAbort(response.json(), controller.signal);
        } catch {
          json = undefined;
        }
        if (timedOut) throw timeoutError();
        // Aborted (by the client) while the body was read: the call was sent, so its outcome is unknown.
        if (controller.signal.aborted) {
          throw new CantonPrivyCip103Error(
            CODES.internalError,
            "The Canton backend could not be reached.",
            { transport: "network" },
          );
        }
        return decodeCip103Response({
          ok: response.ok,
          status: response.status,
          json,
        }) as never;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        unlinkCall();
        unlinkClient();
      }
    },
  };
}

// ---------------------------------------------------------------------------
// The user-signed seam: approval, then Privy's `signMessage`.

const DEFAULT_TIMEOUT_MS = 120_000;

interface ApprovalControls {
  readonly set: (mode: CantonPrivyApprovalMode) => void;
  readonly get: () => {
    readonly requested: CantonPrivyApprovalMode;
    readonly effective: CantonPrivyApprovalMode;
  };
}

function createUserSignedSeam<TWallet extends PrivySolanaBrowserWallet>(
  wallet: CantonPrivyUserSignedWallet<TWallet>,
  now: () => number,
): {
  readonly seam: Cip103SigningSeam<PrivySolanaSignUiOptions>;
  readonly approval: ApprovalControls;
} {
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
  const privyWallet = wallet.privyWallet;
  const signMessage = wallet.signMessage;
  const timeoutMs = validateTimeout(
    wallet.signingTimeoutMs ?? DEFAULT_TIMEOUT_MS,
  );
  const config = resolveApproval(wallet);
  const embedded = isPrivyEmbeddedWallet(privyWallet);
  // The only mutable approval state. `authorize` reads it once, synchronously, when a signature's approval starts, and
  // the context it returns never changes afterwards: a signature in flight keeps the mode it started with.
  let requested = config.requested;
  const effectiveOf = (
    mode: CantonPrivyApprovalMode,
  ): CantonPrivyApprovalMode =>
    mode === "auto" && embedded ? "auto" : "prompt";
  const approval: ApprovalControls = {
    set(mode) {
      requested = validateMode(mode, config.appConfirm);
    },
    get: () => Object.freeze({ requested, effective: effectiveOf(requested) }),
  };
  const seam: Cip103SigningSeam<PrivySolanaSignUiOptions> = {
    kind: "user-signed",
    publicKeyBase64,
    providerType: "browser",
    async authorize(intent, { signal }) {
      // Read before the first await: this signature's mode is fixed here.
      const effective = effectiveOf(requested);
      const appConfirm = config.appConfirm;
      if (effective === "auto" && appConfirm) {
        return confirmInApp(appConfirm, intent, signal);
      }
      return {
        ...validatePrompt(config.prompt(intent)),
        isCancellable: true,
        showWalletUIs: true,
      };
    },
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
  return { seam, approval };
}

/** The wallet's approval settings, from the new options or the deprecated rc.5 object. */
function resolveApproval<TWallet extends PrivySolanaBrowserWallet>(
  wallet: CantonPrivyUserSignedWallet<TWallet>,
): {
  readonly requested: CantonPrivyApprovalMode;
  readonly appConfirm: CantonPrivyAppConfirm | undefined;
  readonly prompt: (
    intent: CantonPrivySigningIntent,
  ) => CantonPrivyApprovalPrompt;
} {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  const { approval } = wallet;
  for (const [name, value] of [
    ["appConfirm", wallet.appConfirm],
    ["prompt", wallet.prompt],
    ["knownContracts", wallet.knownContracts],
  ] as const) {
    if (value !== undefined && typeof value !== "function") {
      throw invalid(`wallet.${name} must be a function.`);
    }
  }
  const knownContracts = wallet.knownContracts;
  const defaultPrompt = (intent: CantonPrivySigningIntent) => {
    let known: CantonPrivyKnownContracts | null | undefined;
    try {
      known = knownContracts?.();
    } catch {
      // A failing getter only costs the prompt its contract details.
      known = undefined;
    }
    return describeCantonPrivySigningIntent(
      intent,
      isRecord(known) ? { knownContracts: known } : {},
    );
  };
  if (isRecord(approval)) {
    if (wallet.appConfirm !== undefined || wallet.prompt !== undefined) {
      throw invalid(
        "Pass either the deprecated approval object or approval: 'auto' | 'prompt' with appConfirm and prompt, not both.",
      );
    }
    validateLegacyApproval(approval, wallet.privyWallet);
    return approval.mode === "privy-prompt"
      ? { requested: "prompt", appConfirm: undefined, prompt: approval.prompt }
      : {
          requested: "auto",
          appConfirm: approval.confirm,
          prompt: defaultPrompt,
        };
  }
  const requested = validateMode(approval ?? "prompt", wallet.appConfirm);
  return {
    requested,
    appConfirm: wallet.appConfirm,
    prompt: wallet.prompt ?? defaultPrompt,
  };
}

function validateMode(
  mode: unknown,
  appConfirm: CantonPrivyAppConfirm | undefined,
): CantonPrivyApprovalMode {
  if (mode !== "auto" && mode !== "prompt") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "approval must be 'auto' or 'prompt'.",
    );
  }
  if (mode === "auto" && appConfirm === undefined) {
    // Never a silent default: auto signs without Privy's UI, so the app's own confirmation is the only consent.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "auto signs without Privy's UI; pass appConfirm.",
    );
  }
  return mode;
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

/** Asks the app's own confirmation (`auto`); Privy then signs without its UI. */
async function confirmInApp(
  appConfirm: CantonPrivyAppConfirm,
  request: CantonPrivySigningIntent,
  signal: AbortSignal | undefined,
): Promise<PrivySolanaSignUiOptions> {
  throwIfAborted(signal);
  const controller = new AbortController();
  const cleanup = linkAbortSignal(signal, controller);
  let confirmed: unknown;
  try {
    const confirmation = Promise.resolve(
      appConfirm(request, { signal: controller.signal }),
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

/** The deprecated rc.5 approval object, checked exactly as rc.5 did. */
function validateLegacyApproval(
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

// ---------------------------------------------------------------------------
// Framework-free controllers: the Privy setup session, the approval dialog's queue, the identity-token reader.

export {
  createCantonPrivySession,
  type CantonPrivyBackendPurpose,
  type CantonPrivyHookState,
  type CantonPrivySession,
  type CantonPrivySessionApproval,
  type CantonPrivySessionChoice,
  type CantonPrivySessionContext,
  type CantonPrivySessionErrorPhase,
  type CantonPrivySessionInput,
  type CantonPrivySessionPartyChoice,
  type CantonPrivySessionPhase,
  type CantonPrivySessionRefusal,
  type CantonPrivySessionResult,
  type CantonPrivySessionSnapshot,
  type CantonPrivySessionStep,
  type CantonPrivyWalletOption,
  type CantonPrivyWalletStep,
  type CantonPrivyWriteLatch,
} from "./internal/session.js";
export {
  createCantonPrivyConfirmQueue,
  type CantonPrivyConfirmQueue,
  type CantonPrivyConfirmRequest,
} from "./internal/confirm-queue.js";
export {
  createPrivyIdentityTokenReader,
  type PrivyIdentityTokenReader,
} from "./internal/identity-token.js";
export type { StorageLike } from "./internal/observable.js";
