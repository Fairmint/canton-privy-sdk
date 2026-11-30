/**
 * The `user-signed` wallet kind: the user's Privy `canton` embedded wallet in the browser, which the user approves in
 * the app's own dialog for every signature. A `privy-managed` wallet is server-only
 * (`@fairmint/canton-privy-sdk/server`); this entry refuses it.
 */
import { CantonPrivyError } from "./core/errors.js";
import type { CantonPrivySigningIntent } from "./core/intent.js";
import type {
  CantonPrivyPartyDiscovery,
  CantonPrivyPartyResult,
} from "./core/party.js";
import { privyCantonWalletPublicKeyBase64 } from "./core/privy-keys.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "./core/rpc-errors.js";
import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  type CantonPrivyCip103Client,
} from "./core/wire.js";
import { decodeCip103Response, isRecord } from "./internal/cip103.js";
import {
  abortPromise,
  bytesToHex,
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
import { classifyPrivySignRejection } from "./internal/privy-decline.js";
import { privyRawSignatureToBytes } from "./internal/raw-signature.js";

export type { CantonPrivyCip103Provider };

// ---------------------------------------------------------------------------
// Approval: the app's own dialog approves each signature.

/**
 * The app's own approval of a signature: resolve true only after the user agreed in the app's UI, false when the user
 * declined (4001, `USER_REJECTED` in onboarding). Any other value, or a throw, is the app failing, not the user
 * declining: reported as a failure, never 4001, and nothing is signed. Privy shows no approval UI for a `canton` wallet's raw-hash signature (`useSignRawHash` takes no UI
 * options), so this is the only consent. Every request is approved after the backend prepared it, so approval spends
 * the prepared operation's lifetime (5 minutes by default). `async () => true` is an explicit opt-in to unattended
 * signing by any script running in the page. `signal` aborts when the provider disconnects.
 */
export type CantonPrivyAppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

// ---------------------------------------------------------------------------
// Privy's `canton` wallet and `signRawHash`, structurally (the SDK does not import Privy).

/**
 * The user's Privy `canton` wallet: a linked account of `usePrivy().user` (Privy's `WalletWithMetadata`), as
 * {@link privyCantonEmbeddedWallets} lists them.
 */
export interface PrivyCantonBrowserWallet {
  /** Privy's `canton` address: the Canton fingerprint of the wallet's key (`1220` and 64 lowercase hex characters). */
  readonly address: string;
  /**
   * Privy's public key for the wallet, hex (`00` and the 32-byte Ed25519 key). Required to sign or list parties: the
   * address is only the key's fingerprint, and it must be exactly the fingerprint of this key.
   */
  readonly publicKey?: string | null;
  /** `canton` when given; any other chain type is refused. */
  readonly chainType?: string;
  /** `privy` (Privy's embedded wallet) when given; any other wallet client is refused. */
  readonly walletClientType?: string;
}

/** What the SDK passes to Privy's `signRawHash`: the wallet's address, `chainType: "canton"`, and the hash as `0x` hex. */
export interface PrivyCantonSignRawHashInput {
  readonly address: string;
  /**
   * Always `"canton"`. Typed as a string so Privy's own `signRawHash` is assignable while its published types predate
   * `canton` in `CurveSigningChainType`.
   */
  readonly chainType: string;
  /** The prepared hash (or message bytes) to sign, unchanged: no rehash and no prefix. */
  readonly hash: `0x${string}`;
}

/** Whether `wallet` is a Privy `canton` embedded wallet: an address, and no other chain type or wallet client. */
export function isPrivyCantonEmbeddedWallet(
  wallet: PrivyCantonBrowserWallet | null | undefined,
): boolean {
  if (!isRecord(wallet) || typeof wallet["address"] !== "string") return false;
  const chainType: unknown = wallet["chainType"];
  const walletClientType: unknown = wallet["walletClientType"];
  return (
    (chainType === undefined || chainType === "canton") &&
    (walletClientType === undefined || walletClientType === "privy")
  );
}

/** The user's Privy `canton` wallet, and the app's own approval of each signature. */
export interface CantonPrivyUserSignedWallet<
  TWallet extends PrivyCantonBrowserWallet = PrivyCantonBrowserWallet,
> {
  readonly kind: "user-signed";
  readonly privyWallet: TWallet;
  /**
   * `useSignRawHash().signRawHash` from `@privy-io/react-auth/extended-chains` (>=3.51.4 <4). Called with the wallet's
   * address, `chainType: "canton"` and the hash; Privy shows no approval UI. With MFA on the wallet it may show its MFA
   * verification, and the user cancelling it is a decline (4001); any other rejection is a failure. Its signature is
   * verified against the wallet's key before anything is submitted.
   */
  signRawHash(input: PrivyCantonSignRawHashInput): Promise<unknown>;
  /** Required: the app's approval of every signature (see {@link CantonPrivyAppConfirm}). */
  readonly appConfirm: CantonPrivyAppConfirm;
  /** How long Privy may take to sign once approved. Defaults to 120 seconds; at most 5 minutes. */
  readonly signingTimeoutMs?: number;
}

/** The fields of a Privy linked account that say whether it is a Privy `canton` embedded wallet. */
export interface PrivyLinkedAccountLike {
  readonly type?: string;
  /** The wallet's address (Privy's `WalletWithMetadata.address`). */
  readonly address?: string;
  /** The wallet's public key (Privy's `WalletWithMetadata.publicKey`). */
  readonly publicKey?: string | null;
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

/** Whether a linked account is a Privy `canton` embedded wallet. */
function isLinkedCantonEmbeddedWallet(
  account: unknown,
): account is PrivyCantonBrowserWallet {
  return (
    isRecord(account) &&
    account["type"] === "wallet" &&
    account["walletClientType"] === "privy" &&
    account["chainType"] === "canton" &&
    typeof account["address"] === "string"
  );
}

/**
 * The user's Privy `canton` embedded wallets, from `user.linkedAccounts` (Privy has no wallet-list hook for extended
 * chains): every linked account of type `wallet`, wallet client `privy` and chain type `canton`.
 */
export function privyCantonEmbeddedWallets(
  user: PrivyUserLike | null | undefined,
): readonly PrivyCantonBrowserWallet[] {
  const accounts = isRecord(user) ? user.linkedAccounts : undefined;
  if (!Array.isArray(accounts)) return [];
  return accounts.filter((account: unknown) =>
    isLinkedCantonEmbeddedWallet(account),
  );
}

/**
 * Whether the Privy user already has a `canton` embedded wallet in `user.linkedAccounts`. An app that finds none
 * listed but this true should wait for (or reload) Privy's user rather than create a second wallet: another wallet is
 * another key, and so another party.
 */
export function hasLinkedCantonEmbeddedWallet(
  user: PrivyUserLike | null | undefined,
): boolean {
  const accounts = isRecord(user) ? user.linkedAccounts : undefined;
  if (!Array.isArray(accounts)) return false;
  // Any linked canton embedded wallet holds off a create, even one whose address Privy has not filled in yet.
  return accounts.some(
    (account: unknown) =>
      isRecord(account) &&
      account["type"] === "wallet" &&
      account["walletClientType"] === "privy" &&
      account["chainType"] === "canton",
  );
}

/**
 * The wallet an app selects by default among the user's Privy `canton` wallets: the first Privy `canton` embedded
 * wallet, else null.
 */
export function pickPrivyCantonWallet<TWallet extends PrivyCantonBrowserWallet>(
  wallets: readonly TWallet[],
): TWallet | null {
  return wallets.find((wallet) => isPrivyCantonEmbeddedWallet(wallet)) ?? null;
}

/**
 * The user's Privy `canton` wallet as a {@link CantonPrivyUserSignedWallet}, for {@link onboardCantonPrivyParty},
 * {@link listCantonPrivyParties} and {@link createCantonPrivyCip103Provider} alike. `kind` is set for you; the other
 * fields are the wallet's, checked when it is used. `appConfirm` resolving false, or the user cancelling Privy's MFA
 * step, is the user declining: the provider rejects with a `CantonPrivyCip103Error` 4001 and onboarding with a
 * `CantonPrivyError` `USER_REJECTED` (`isCantonPrivyUserRejection` recognizes both).
 */
export function createCantonPrivyUserSignedWallet<
  TWallet extends PrivyCantonBrowserWallet,
>(
  options: Omit<CantonPrivyUserSignedWallet<TWallet>, "kind">,
): CantonPrivyUserSignedWallet<TWallet> {
  return Object.freeze({ ...options, kind: "user-signed" as const });
}

// ---------------------------------------------------------------------------
// CIP-0103 provider and party onboarding.

/**
 * A CIP-0103 provider whose party's key is the user's Privy `canton` wallet (`wallet.kind: "user-signed"`). Drop it
 * into `@fairmint/canton-node-sdk`'s `createWallet({ provider, partyId, network })` (node-sdk 0.0.286). It reaches the
 * app's server, the Canton node hosting the party, through `backend` (usually {@link createCantonPrivyFetchClient}).
 *
 * A write is: backend `prepare`, the user's approval of the prepared operation (`appConfirm`), Privy's raw-hash
 * Ed25519 signature over the prepared hash (verified here against the party's key), backend `execute`. See the README
 * for the error codes.
 */
export async function createCantonPrivyCip103Provider<
  TWallet extends PrivyCantonBrowserWallet,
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
  /**
   * The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours
   * (`CANTON_PRIVY_MAX_PREPARED_TTL_MS`). Must be at least the backend's `ttlMs`.
   */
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
 * Every party of the user's Privy wallet key that this participant knows (`partyId`, `partyHint`, `hostedHere`), and a
 * short `suggestedHint` the backend confirmed free, before any onboarding: show the parties as "found" and offer
 * "create another". Parties of the same key on other participants are not visible here. Read-only (backend
 * `listParties`): no approval, no signature, nothing submitted or recorded.
 *
 * `hintBase` is the suggestion's base (defaults to `wallet`). The hint is part of the party ID, which is public and
 * permanent on the Canton ledger: use an app label or a nickname the user picks, never a name, email or other personal
 * data. `complete: false` means this participant's list could not be read to the end; the suggested hints were then
 * looked up exactly. A listing failure (-32601, 4100 and 4200 included) rejects, not submitted. Choose a party, then
 * pass its `partyHint` (or a new one) to {@link onboardCantonPrivyParty}.
 */
export async function listCantonPrivyParties<
  TWallet extends PrivyCantonBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  readonly backend: CantonPrivyCip103Client;
  readonly hintBase?: string;
  readonly signal?: AbortSignal;
}): Promise<CantonPrivyPartyDiscovery> {
  requireWalletKind(options.wallet, "user-signed");
  return listPartiesCore({
    client: options.backend,
    publicKeyBase64: cantonWalletKey(options.wallet.privyWallet),
    ...(options.hintBase !== undefined ? { hintBase: options.hintBase } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

/**
 * Creates or recovers the external party whose key is the user's Privy `canton` wallet (`wallet.kind: "user-signed"`).
 *
 * Without `partyHint`, it reads the key's parties first (`listParties`): a hosted one is recovered (the first by hint:
 * with several, the pick is silent), else, when the list is complete, a new party is created under a short hint the
 * backend confirmed free (`hintBase`, else `wallet`, made unique). When the list is incomplete and shows no hosted
 * party (another may exist beyond it), it reads the list once more; still incomplete with none hosted, it rejects with
 * `STATE_CONFLICT` (retryable) before anything is prepared, approved or signed: list the parties and pass `partyHint`. Apps that let the user choose call
 * {@link listCantonPrivyParties} first and pass the chosen `partyHint`. The party ID is not derivable from the
 * key alone: store the returned `partyId`, or list it again.
 *
 * It then asks the backend for the exact party `partyHint::fingerprint` (`findParty`). When the participant has it,
 * the party is returned as `recovered` with no approval, no signature and no Privy UI. Otherwise: backend
 * `prepareParty`, the user's approval of the topology (`appConfirm`), Privy's raw-hash signature over its
 * multi-hash (verified here), backend `allocateParty`. A failed lookup rejects and never leads to a creation.
 *
 * Idempotent: the same key and hint always target the same party, and the default `requestId` is stable, so a retry
 * after a lost answer recovers the party (or the allocation reports `already-existed`). Topology signing is outside
 * CIP-0103, so this is the one call that is not a provider method; once it resolves, pass `partyId` to
 * {@link createCantonPrivyCip103Provider}.
 */
export async function onboardCantonPrivyParty<
  TWallet extends PrivyCantonBrowserWallet,
>(options: {
  readonly wallet: CantonPrivyUserSignedWallet<TWallet>;
  readonly audience: string;
  readonly backend: CantonPrivyCip103Client;
  /** The client's idempotency key for this onboarding. Defaults to a stable ID of the audience and party. */
  readonly requestId?: string;
  /**
   * The party ID's hint: the part before `::`. Defaults to an existing hosted party, else a short new hint when the
   * participant's list is complete (see above).
   */
  readonly partyHint?: string;
  /**
   * The base of the new hint when `partyHint` is left out. Defaults to `wallet`. The hint is public and permanent on
   * the ledger: an app label or a user-picked nickname, never personal data.
   */
  readonly hintBase?: string;
  /** The longest prepared-operation lifetime accepted. Defaults to 5 minutes; at most 24 hours. */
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
// The user-signed seam: the app's approval, then Privy's `signRawHash`.

const DEFAULT_TIMEOUT_MS = 120_000;

/**
 * The wallet's Ed25519 key, after checking it is a Privy `canton` embedded wallet whose address is exactly its key's
 * Canton fingerprint.
 */
function cantonWalletKey(privyWallet: PrivyCantonBrowserWallet): string {
  if (!isRecord(privyWallet) || typeof privyWallet.address !== "string") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be the user's Privy canton wallet.",
    );
  }
  if (!isPrivyCantonEmbeddedWallet(privyWallet)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.privyWallet must be a Privy canton embedded wallet (chainType canton, walletClientType privy).",
    );
  }
  return privyCantonWalletPublicKeyBase64(privyWallet);
}

function createUserSignedSeam<TWallet extends PrivyCantonBrowserWallet>(
  wallet: CantonPrivyUserSignedWallet<TWallet>,
  now: () => number,
): Cip103SigningSeam<true> {
  const publicKeyBase64 = cantonWalletKey(wallet.privyWallet);
  if (typeof wallet.signRawHash !== "function") {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.signRawHash must be Privy's signRawHash (@privy-io/react-auth/extended-chains).",
    );
  }
  if (typeof wallet.appConfirm !== "function") {
    // Never a silent default: Privy shows no approval UI for a raw-hash signature, so the app's dialog is the only
    // consent.
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "wallet.appConfirm is required: Privy shows no approval UI for a canton wallet's signature.",
    );
  }
  const address = wallet.privyWallet.address;
  const signRawHash = wallet.signRawHash;
  const appConfirm = wallet.appConfirm;
  const timeoutMs = validateTimeout(
    wallet.signingTimeoutMs ?? DEFAULT_TIMEOUT_MS,
  );
  return {
    kind: "user-signed",
    publicKeyBase64,
    providerType: "browser",
    authorize: (intent, { signal }) => confirmInApp(appConfirm, intent, signal),
    async sign({ bytes, expiresAtMs, signal }) {
      const raw = await signWithPrivy({
        sign: () =>
          signRawHash({
            address,
            chainType: "canton",
            hash: `0x${bytesToHex(bytes)}`,
          }),
        timeoutMs,
        now,
        signal,
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      });
      return privyRawSignatureToBytes(raw);
    },
  };
}

/**
 * Asks Privy to sign and returns its raw answer. Bounded by the timeout and the request's expiry, and cancellable
 * through `signal`. The core verifies the signature.
 */
async function signWithPrivy(input: {
  readonly sign: () => Promise<unknown>;
  readonly timeoutMs: number;
  readonly now: () => number;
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
            ? "The Canton signing request expired before it was signed."
            : "Privy signing timed out.",
          { retryable: !expiresBeforeTimeout },
        ),
      );
    }, effectiveTimeoutMs);
  });
  try {
    let signing: Promise<unknown>;
    try {
      signing = Promise.resolve(input.sign());
    } catch (error) {
      signing = Promise.reject(error);
    }
    // If the timeout or the abort wins the race, a later rejection of the signing must not go unhandled. It cannot
    // change the outcome: the race already settled.
    signing.catch(() => undefined);
    return await Promise.race([
      signing,
      timeoutPromise,
      abortPromise(controller.signal),
    ]).catch((error: unknown) => {
      if (error instanceof CantonPrivyError) throw error;
      // Decided by Privy's error codes, never by the message: see classifyPrivySignRejection.
      const rejection = classifyPrivySignRejection(error);
      if (rejection !== "failure") {
        throw new CantonPrivyError(
          "USER_REJECTED",
          "browser-sign",
          rejection.declinedIn === "privy-mfa"
            ? "The user cancelled Privy's verification; nothing was signed."
            : "The user declined the app's signing prompt; nothing was signed.",
          { cause: error, safeContext: { declinedIn: rejection.declinedIn } },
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

/** Asks the app's own confirmation; Privy then signs without any UI of its own. */
async function confirmInApp(
  appConfirm: CantonPrivyAppConfirm,
  request: CantonPrivySigningIntent,
  signal: AbortSignal | undefined,
): Promise<true> {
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
  if (confirmed === false) {
    // The user declining in the app's own dialog: an explicit false, no message matching.
    throw new CantonPrivyError(
      "USER_REJECTED",
      "browser-sign",
      "The user did not approve the Canton request.",
      { safeContext: { declinedIn: "app-confirm" } },
    );
  }
  if (confirmed !== true) {
    // An app bug (appConfirm must resolve a boolean), not the user declining: a failure, never 4001. Nothing is signed
    // either way.
    throw new CantonPrivyError(
      "PRIVY_SIGNING_FAILED",
      "browser-sign",
      "appConfirm must resolve true or false; nothing was signed.",
    );
  }
  throwIfAborted(signal);
  return true;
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

// ---------------------------------------------------------------------------
// Framework-free controllers: the Privy setup session, the approval dialog's queue, the identity-token reader.

export {
  createCantonPrivySession,
  type CantonPrivyBackendPurpose,
  type CantonPrivyHookState,
  type CantonPrivySession,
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
export {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntent,
  type CantonPrivyOrganizationTicketCheck,
  type CantonPrivyOrganizationTicketRefusal,
} from "./internal/organization-ticket.js";
