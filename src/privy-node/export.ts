/**
 * Exporting a Privy `canton` wallet's private key on the server, encrypted to the caller's own HPKE key: the key never
 * enters this process in the clear.
 */

import type { WalletApiRequestSignatureInput } from "@privy-io/node";

import { base64ToBytes, bytesToBase64 } from "../core/encoding.js";
import { CantonPrivyError } from "../core/errors.js";
import {
  authorizationContextOf,
  type CantonPrivyAuthorizationKey,
} from "./authorization-key.js";
import type { PrivyNodeClient } from "./client.js";
import { isRecord, privyErrorStatus, privyFailure } from "./records.js";

/**
 * The HPKE suite Privy encrypts an exported key with (RFC 9180): what the recipient decrypts with, for example with
 * `@hpke/core` and `@hpke/chacha20poly1305` (`DhkemP256HkdfSha256`, `HkdfSha256`, `Chacha20Poly1305`), with no `info`
 * and no AAD.
 */
export const PRIVY_KEY_EXPORT_HPKE_SUITE = Object.freeze({
  kem: "DHKEM(P-256, HKDF-SHA256)",
  kdf: "HKDF-SHA256",
  aead: "ChaCha20Poly1305",
} as const);

/** The options of {@link exportPrivyCantonKey}. */
export interface ExportPrivyCantonKeyOptions {
  /** The app's `PrivyClient`: `wallets()` and `utils().requestSigner()`. */
  readonly client: Pick<PrivyNodeClient, "wallets" | "utils">;
  /** The Privy app ID the `client` was built with: part of the signed request. */
  readonly appId: string;
  /**
   * The `apiUrl` the `client` was built with: part of the signed request. Omitted, it is what the client defaults to:
   * the `PRIVY_API_BASE_URL` environment variable, else `https://api.privy.io`. A URL other than the client's makes
   * Privy refuse the signature (`WALLET_OWNERSHIP_MISMATCH`, `safeContext.hint` `"signed-url-or-app-id"`).
   */
  readonly apiUrl?: string;
  /** The wallet owner's authorization key: Privy exports only on its owner's signature, under the wallet's policies. */
  readonly authorizationKey: CantonPrivyAuthorizationKey;
  /** Privy's wallet ID. */
  readonly walletId: string;
  /**
   * Who can read the key: an HPKE recipient public key on P-256 (base64 DER SPKI), whose private key the caller keeps
   * (ideally in a KMS or an offline machine). Privy encrypts the key to it with {@link PRIVY_KEY_EXPORT_HPKE_SUITE}.
   */
  readonly recipient: {
    /** The recipient's P-256 public key, base64 DER SPKI. */
    readonly publicKeyDer: string;
  };
  /** Aborts the call. What already reached Privy is not undone. */
  readonly signal?: AbortSignal;
}

/** What {@link exportPrivyCantonKey} returns: the wallet's key, encrypted to the recipient. */
export interface PrivyCantonKeyExport {
  /** Privy's wallet ID. */
  readonly walletId: string;
  /** Privy's `address`: the key's Canton fingerprint, so the party it signs for. */
  readonly address: string;
  /** The HPKE suite to decrypt with. */
  readonly suite: typeof PRIVY_KEY_EXPORT_HPKE_SUITE;
  /** The HPKE encapsulated key (`enc`), base64. */
  readonly encapsulatedKey: string;
  /** The encrypted private key, base64. Its plaintext is the key as Privy exports it. */
  readonly ciphertext: string;
}

/** Privy's API, when neither the option nor `PRIVY_API_BASE_URL` names one (as in `@privy-io/node`'s client). */
const PRIVY_API_URL = "https://api.privy.io";

/** How long the signed export request is valid: long enough for clock skew, short enough not to be replayed later. */
const EXPORT_REQUEST_TTL_MS = 5 * 60_000;

/**
 * Exports a Privy `canton` wallet's private key (`POST /v1/wallets/:id/export`), encrypted with HPKE to the caller's
 * `recipient` key: the SDK sends the request itself, signed with the owner's `authorizationKey`, and returns Privy's
 * ciphertext without decrypting it (`@privy-io/node`'s `exportPrivateKey` is not used: it decrypts the key in this
 * process). Decrypt where the recipient's private key lives. Server only.
 *
 * Only a wallet that one authorization key owns alone (a server wallet) can be exported this way: the request carries
 * that one key's signature. An organization wallet, owned by a key quorum, needs an intent its members approve, which
 * the SDK does not support yet; Privy refuses it here (`WALLET_OWNERSHIP_MISMATCH`).
 *
 * An export is a security event: Privy sends `wallet.private_key_export`, and from then on the SDK refuses the wallet as
 * a server, organization or delegated wallet (Privy's `exported_at`). Move the party's assets to a new wallet
 * (docs/recovery.md). The policy `createPrivyCantonPolicy` creates denies `exportPrivateKey`, so a wallet under it
 * is refused (`PRIVY_POLICY_DENIED`, also for a bare HTTP 400 without Privy's `policy_violation` code): exporting needs
 * a policy that allows it, set deliberately.
 *
 * The wallet is read first: one Privy does not have (or archived) is `NO_CANTON_WALLET`, one of another chain
 * `WALLET_KIND_UNSUPPORTED`, both before anything is exported. A malformed option is `INVALID_SIGNING_REQUEST`, a bad
 * key `AUTHORIZATION_KEY_UNAVAILABLE`, Privy refusing the key's signature (the key does not own the wallet alone)
 * `WALLET_OWNERSHIP_MISMATCH` (a 401 or 403 that a wrong `appId` or `apiUrl` gives too: the signature then covers
 * another request). Errors never carry the key, the signature, the ciphertext or Privy's error.
 */
export async function exportPrivyCantonKey(
  options: ExportPrivyCantonKeyOptions,
): Promise<PrivyCantonKeyExport> {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.wallets !== "function" ||
    typeof options.client.utils !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const { client, walletId, signal } = options;
  const appId: unknown = options.appId;
  if (typeof appId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/u.test(appId)) {
    throw invalid("appId must be the Privy app ID the client was built with.");
  }
  const apiUrl = readApiUrl(options.apiUrl);
  if (
    typeof walletId !== "string" ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(walletId)
  ) {
    throw invalid("walletId must be a Privy wallet ID.");
  }
  const recipient = await readRecipient(options.recipient);
  const authorizationContext = authorizationContextOf(options.authorizationKey);
  const requestOptions = signal ? { signal } : undefined;

  let wallet: unknown;
  try {
    wallet = await client.wallets().get(walletId, null, requestOptions);
  } catch (error) {
    if (privyErrorStatus(error) === 404) throw noWallet();
    throw privyFailure(error, "wallet", "wallet lookup");
  }
  if (!isRecord(wallet) || wallet.id !== walletId) throw invalidResponse();
  if (wallet.archived_at != null) throw noWallet();
  if (wallet.chain_type !== "canton") {
    throw new CantonPrivyError(
      "WALLET_KIND_UNSUPPORTED",
      "wallet",
      "The Privy wallet is not a canton wallet; its key is never exported here.",
    );
  }
  const address = wallet.address;
  if (typeof address !== "string" || !address) throw invalidResponse();

  const body = {
    encryption_type: "HPKE" as const,
    recipient_public_key: recipient,
    export_seed_phrase: false,
  };
  const requestExpiry = String(Date.now() + EXPORT_REQUEST_TTL_MS);
  const input: WalletApiRequestSignatureInput = {
    version: 1,
    method: "POST",
    url: `${apiUrl}/v1/wallets/${walletId}/export`,
    body: { ...body },
    headers: { "privy-app-id": appId, "privy-request-expiry": requestExpiry },
  };
  const utils: unknown = client.utils();
  const requestSigner =
    isRecord(utils) && typeof utils.requestSigner === "function"
      ? (utils as { requestSigner(): unknown }).requestSigner()
      : undefined;
  if (
    !isRecord(requestSigner) ||
    typeof requestSigner.generateAuthorizationSignatures !== "function"
  ) {
    throw invalid(
      "client must be a PrivyClient from @privy-io/node (utils().requestSigner()).",
    );
  }
  let signatures: unknown;
  try {
    signatures = await (
      requestSigner as {
        generateAuthorizationSignatures(input: {
          authorizationContext: typeof authorizationContext;
          input: WalletApiRequestSignatureInput;
        }): Promise<unknown>;
      }
    ).generateAuthorizationSignatures({ authorizationContext, input });
  } catch {
    // The app's own key or KMS failed; its error may quote the key, so it is not kept.
    throw keyUnavailable();
  }
  if (
    !Array.isArray(signatures) ||
    signatures.length === 0 ||
    !signatures.every((item) => typeof item === "string" && item.length > 0)
  ) {
    throw keyUnavailable();
  }

  let exported: unknown;
  try {
    exported = await client.wallets()._export(
      walletId,
      {
        ...body,
        "privy-authorization-signature": (signatures as string[]).join(","),
        "privy-request-expiry": requestExpiry,
      },
      requestOptions,
    );
  } catch (error) {
    const status = privyErrorStatus(error);
    if (status === 401 || status === 403) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "Privy refused the authorization key's signature: the key does not own this wallet alone, or appId or apiUrl differ from the PrivyClient's (the signature covers both). Nothing was exported.",
        { safeContext: { privyStatus: status, hint: "signed-url-or-app-id" } },
      );
    }
    if (status === 404) throw noWallet();
    // Privy refuses a canton policy violation with a bare 400, without its `policy_violation` code (as on raw
    // signing): nothing was exported, and retrying cannot change the answer.
    throw privyFailure(
      error,
      "wallet",
      "key export",
      {},
      () =>
        new CantonPrivyError(
          "PRIVY_POLICY_DENIED",
          "wallet",
          "Privy refused the key export (HTTP 400): the wallet's Privy policy denied it, or Privy found the request invalid. Nothing was exported; not a transient failure.",
          { outcome: "not-submitted", safeContext: { privyStatus: 400 } },
        ),
    );
  }
  if (
    !isRecord(exported) ||
    (exported.encryption_type !== undefined &&
      exported.encryption_type !== "HPKE") ||
    !isBase64(exported.encapsulated_key) ||
    !isBase64(exported.ciphertext)
  ) {
    throw invalidResponse();
  }
  return Object.freeze({
    walletId,
    address,
    suite: PRIVY_KEY_EXPORT_HPKE_SUITE,
    encapsulatedKey: exported.encapsulated_key,
    ciphertext: exported.ciphertext,
  });
}

function readApiUrl(option: unknown): string {
  // `@privy-io/node`'s client: `baseURL ?? process.env.PRIVY_API_BASE_URL ?? "https://api.privy.io"`.
  const value =
    option === undefined ? (clientDefaultApiUrl() ?? PRIVY_API_URL) : option;
  if (typeof value !== "string") throw invalidApiUrl();
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw invalidApiUrl();
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw invalidApiUrl();
  }
  return value.replace(/\/+$/u, "");
}

/** `PRIVY_API_BASE_URL`, when this runtime has an environment and it is set: what the client defaults to. */
function clientDefaultApiUrl(): string | undefined {
  const env = (
    globalThis as { process?: { env?: Record<string, string | undefined> } }
  ).process?.env;
  const value = env?.["PRIVY_API_BASE_URL"];
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

/** The recipient's P-256 public key as canonical base64 DER SPKI, or `INVALID_SIGNING_REQUEST`. */
async function readRecipient(recipient: unknown): Promise<string> {
  const publicKeyDer = isRecord(recipient) ? recipient.publicKeyDer : undefined;
  const refused = () =>
    invalid(
      "recipient.publicKeyDer must be a P-256 public key (base64 DER SPKI), the HPKE recipient of the export.",
    );
  if (typeof publicKeyDer !== "string" || !publicKeyDer) throw refused();
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      Uint8Array.from(base64ToBytes(publicKeyDer.replace(/\s/gu, ""))).buffer,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      [],
    );
    return bytesToBase64(
      new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", key)),
    );
  } catch {
    throw refused();
  }
}

function isBase64(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    /^[A-Za-z0-9+/]+={0,2}$/u.test(value)
  );
}

function noWallet(): CantonPrivyError {
  return new CantonPrivyError(
    "NO_CANTON_WALLET",
    "wallet",
    "Privy has no wallet with this ID (or it is archived).",
  );
}

function keyUnavailable(): CantonPrivyError {
  return new CantonPrivyError(
    "AUTHORIZATION_KEY_UNAVAILABLE",
    "authorization-key",
    "The authorization key could not sign the export request.",
  );
}

function invalidResponse(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid key export.",
  );
}

function invalidApiUrl(): CantonPrivyError {
  return invalid(
    "apiUrl (or PRIVY_API_BASE_URL when apiUrl is omitted) must be the https URL the PrivyClient was built with.",
  );
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
