/**
 * `createPrivyCantonSigner`: a standalone Canton signer over a Privy `canton` wallet, for any Canton client (DA's wallet
 * SDK, node-sdk, a Wallet Gateway). The app's policy approves every signature, which Privy makes with the app's
 * authorization key and the SDK verifies before returning it.
 */

import { CantonPrivyError } from "../core/errors.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import { isRecord } from "../internal/cip103.js";
import type {
  CantonPrivyQuorumSigner,
  CantonPrivySigner,
} from "../internal/external-signer.js";
import { isParticipantUid } from "@fairmint/canton-protocol/topology";
import {
  createPrivyQuorumWalletSigner,
  createPrivyWalletSigner,
  readSignerPolicy,
  signerWalletKind,
  type CantonPrivySignerPolicy,
} from "../server/managed/signer.js";
import type {
  CantonPrivyServerWalletAdapter,
  PrivyAuthorizationKeyRef,
  PrivyServerWalletRecord,
} from "../server/managed/types.js";
import { managedWalletExternalId } from "../server/managed/wallet.js";
import type { CantonPrivyAuthorizationKey } from "./authorization-key.js";
import type { PrivyNodeClient } from "./client.js";
import { privyServerWallets } from "./wallet-adapter.js";

/** Which Privy wallet a signer signs with. */
export type CantonPrivySignerWallet =
  | {
      /** Privy's wallet ID. */
      readonly walletId: string;
    }
  | {
      /**
       * The app's stable key for the wallet, as a server wallet's `resourceKey`: the SDK derives the wallet's external
       * ID from it (apps never derive it), so a signer and `server.serverWallet({ resourceKey })` sign with one wallet.
       */
      readonly resourceKey: string;
      /**
       * True only for a new lifecycle: a wallet that is not found is created, owned by the app's key, with the policy's
       * `privyPolicyIds` (required then). False (the default): a missing wallet is `MANAGED_WALLET_REQUIRES_RECOVERY`.
       */
      readonly create?: boolean;
      /** Privy's display name for a wallet the signer creates. Defaults to `"Canton signer"`. */
      readonly displayName?: string;
    };

/** {@link createPrivyCantonSigner}'s options. */
export interface CreatePrivyCantonSignerOptions {
  /** The app's `PrivyClient` (`new PrivyClient({ appId, appSecret })`). */
  readonly client: PrivyNodeClient;
  /** The app's authorization key (as for `privyServerWallets`): it owns the wallet, or is a member of its quorum. */
  readonly authorizationKey: CantonPrivyAuthorizationKey;
  /** Which wallet it signs with. */
  readonly wallet: CantonPrivySignerWallet;
  /** Asked with the intent read from the bytes before every signature (or quorum intent). */
  readonly policy: CantonPrivySignerPolicy;
  /**
   * The participant that hosts the key's parties (`name::1220…`, without `PAR::`): a topology given no
   * `expected.participants` must be hosted there alone with `CONFIRMATION`. Absent: such a topology is refused.
   */
  readonly participantId?: string;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
  /** Aborts the wallet's lookup or creation; each signature takes its own. */
  readonly signal?: AbortSignal;
}

const OPTION_KEYS = new Set([
  "client",
  "authorizationKey",
  "wallet",
  "policy",
  "participantId",
  "now",
  "signal",
]);

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/** The participant ID option, checked. */
export function readParticipantId(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (!isParticipantUid(value)) {
    throw invalid(
      "participantId must be a participant's unique identifier (name::1220…, without PAR::).",
    );
  }
  return value;
}

/**
 * A standalone signer over the Privy wallet `wallet`, checked first: its key is its address's, it has no additional
 * signer, and its owner is the app's key (a {@link CantonPrivySigner}, which signs at once) or a key quorum (a
 * {@link CantonPrivyQuorumSigner}, whose signatures are Privy intents the members approve). Every signature follows the
 * external signer rule: the hash recomputed, the transaction bound to `expected` or the fallback (exactly the key's
 * party; the topology on `participantId`), the commands read from the bytes (`UNSUPPORTED_TRANSACTION` otherwise),
 * `policy` asked with that intent, and the signature verified against the key. Throws only `CantonPrivyError`.
 */
export async function createPrivyCantonSigner(
  options: CreatePrivyCantonSignerOptions,
): Promise<CantonPrivySigner | CantonPrivyQuorumSigner> {
  if (
    !isRecord(options) ||
    Object.keys(options).some((key) => !OPTION_KEYS.has(key))
  ) {
    throw invalid(
      "createPrivyCantonSigner takes { client, authorizationKey, wallet, policy, participantId? }.",
    );
  }
  const policy = readSignerPolicy(options.policy);
  const participantId = readParticipantId(options.participantId);
  const wallet = readWallet(options.wallet);
  if (wallet.create && policy.privyPolicyIds === undefined) {
    throw invalid(
      "Creating a wallet needs the policy's privyPolicyIds: the Privy policies it gets.",
    );
  }
  const now = options.now ?? Date.now;
  const { signal } = options;
  const privy = privyServerWallets(options.client, {
    authorizationKey: options.authorizationKey,
  });
  const appKey = await appKeyOf(privy, signal);
  const record = await findWallet(privy, wallet, appKey, policy, signal);
  const { kind, publicKey } = signerWalletKind(
    record,
    appKey.publicKeyDer,
    policy.privyPolicyIds,
  );
  const input = {
    privy,
    walletId: record.walletId,
    publicKey,
    policy,
    participantId: async () => participantId,
    now,
  };
  return kind === "key"
    ? createPrivyWalletSigner({ ...input, authorizationKeyRef: appKey.keyRef })
    : createPrivyQuorumWalletSigner(input);
}

type ReadWallet =
  | { readonly walletId: string; readonly create: false }
  | {
      readonly resourceKey: string;
      readonly create: boolean;
      readonly displayName: string;
    };

function readWallet(value: unknown): ReadWallet {
  if (isRecord(value) && Object.keys(value).length === 1) {
    const walletId = value["walletId"];
    if (
      typeof walletId === "string" &&
      /^[A-Za-z0-9_-]{1,128}$/u.test(walletId)
    ) {
      return { walletId, create: false };
    }
  }
  if (
    isRecord(value) &&
    Object.keys(value).every((key) =>
      ["resourceKey", "create", "displayName"].includes(key),
    ) &&
    typeof value["resourceKey"] === "string" &&
    value["resourceKey"].trim() !== "" &&
    value["resourceKey"].length <= 256 &&
    (value["create"] === undefined || typeof value["create"] === "boolean") &&
    (value["displayName"] === undefined ||
      (typeof value["displayName"] === "string" &&
        value["displayName"].length > 0 &&
        value["displayName"].length <= 100))
  ) {
    return {
      resourceKey: value["resourceKey"],
      create: value["create"] === true,
      displayName:
        typeof value["displayName"] === "string"
          ? value["displayName"]
          : "Canton signer",
    };
  }
  throw invalid(
    "wallet must be { walletId } or { resourceKey, create?, displayName? }.",
  );
}

/** The app's key: its reference and P-256 public key (a KMS key proves it holds its `publicKeyDer`). */
export async function appKeyOf(
  privy: CantonPrivyServerWalletAdapter,
  signal: AbortSignal | undefined,
): Promise<PrivyAuthorizationKeyRef> {
  const read = privy.appAuthorizationKey;
  if (typeof read !== "function") {
    throw new CantonPrivyError(
      "AUTHORIZATION_KEY_UNAVAILABLE",
      "authorization-key",
      "The app's authorization key is unavailable.",
    );
  }
  return read.call(privy, signal ? { signal } : {});
}

async function findWallet(
  privy: CantonPrivyServerWalletAdapter,
  wallet: ReadWallet,
  appKey: PrivyAuthorizationKeyRef,
  policy: CantonPrivySignerPolicy,
  signal: AbortSignal | undefined,
): Promise<PrivyServerWalletRecord> {
  if ("walletId" in wallet) {
    const found =
      typeof privy.getWallet === "function"
        ? await privy.getWallet({
            walletId: wallet.walletId,
            ...(signal ? { signal } : {}),
          })
        : null;
    if (found === null) {
      throw new CantonPrivyError(
        "NO_CANTON_WALLET",
        "wallet",
        "Privy has no canton wallet with this ID.",
      );
    }
    return found;
  }
  const externalId = managedWalletExternalId(wallet.resourceKey);
  const found = await privy.findWalletByExternalId({
    externalId,
    ...(signal ? { signal } : {}),
  });
  if (found !== null) {
    if (found.externalId !== externalId) {
      throw new CantonPrivyError(
        "WALLET_OWNERSHIP_MISMATCH",
        "wallet",
        "Privy answered a wallet of another external ID.",
      );
    }
    return found;
  }
  const { privyPolicyIds } = policy;
  if (!wallet.create || privyPolicyIds === undefined) {
    throw new CantonPrivyError(
      "MANAGED_WALLET_REQUIRES_RECOVERY",
      "wallet",
      "The signer's wallet does not exist: pass wallet.create for a new lifecycle, else recover it.",
    );
  }
  return privy.createWallet({
    externalId,
    displayName: wallet.displayName,
    ownerAuthorizationPublicKeyDer: appKey.publicKeyDer,
    policyIds: privyPolicyIds,
    // The key a server wallet of the same resource creates with: the two never create two wallets.
    idempotencyKey: deriveCantonPrivyStableId("privy_wallet", [
      wallet.resourceKey,
      externalId,
    ]),
    ...(signal ? { signal } : {}),
  });
}
