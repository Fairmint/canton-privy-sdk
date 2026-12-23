/** Privy webhooks: verified (svix) and narrowed to what the SDK and the app act on. */

import { CantonPrivyError } from "../core/errors.js";
import { canonicalPrivyUserId } from "../core/privy-keys.js";
import type { PrivyNodeWebhooks } from "./client.js";
import { field, isRecord } from "./records.js";

/** The intent events Privy sends (there is no `intent.expired`: a sweep closes expired intents). */
export type CantonPrivyIntentWebhookType =
  | "intent.created"
  | "intent.authorized"
  | "intent.executed"
  | "intent.failed"
  | "intent.rejected";

/**
 * The wallet events Privy sends. `wallet.private_key_export` and `wallet.archived` on a server or organization wallet
 * are a security alert: its key left Privy's custody, or the SDK can no longer sign with it.
 */
export type CantonPrivyWalletWebhookType =
  | "wallet.archived"
  | "wallet.restored"
  | "wallet.private_key_export"
  | "wallet.seed_phrase_export"
  | "wallet.recovered"
  | "user.wallet_created";

/** Events on a user's own account that matter to a wallet they own, or let the server sign with. */
export type CantonPrivyUserWebhookType =
  "user.deleted" | "user.unlinked_account" | "mfa.disabled";

/** A verified Privy webhook, narrowed. Never carries the raw payload. */
export type CantonPrivyWebhookEvent =
  | {
      readonly type: CantonPrivyIntentWebhookType;
      /** Privy's `event_id`, stable across repeat deliveries: deduplicate on it. */
      readonly eventId: string;
      /** Privy's `intent_id`: pass it to the organization's `resumeByIntent`. */
      readonly intentId: string;
      /** Privy's `intent_type` (`RAW_SIGN`, `KEY_QUORUM`, ...). */
      readonly intentType: string;
      /** The intent's status when Privy sent the event. Read the intent itself before acting on it. */
      readonly status: string;
      /**
       * `action_result.status_code` of an executed or failed intent, when Privy sent one. A failed raw sign with 400 is
       * Privy's policy refusing the signature (`PRIVY_POLICY_DENIED`).
       */
      readonly actionStatusCode?: number;
    }
  | {
      readonly type: Exclude<
        CantonPrivyWalletWebhookType,
        "user.wallet_created"
      >;
      /** Privy's `event_id`, stable across repeat deliveries: deduplicate on it. */
      readonly eventId: string;
      /** Privy's wallet ID. */
      readonly walletId: string;
      /** Privy's `address`: the key's Canton fingerprint for a `canton` wallet. */
      readonly address: string;
      /** Privy's chain type when the event names it (`canton` for the SDK's wallets). */
      readonly chainType?: string;
      /** The user the event names, canonical (without `did:privy:`), when it names one. */
      readonly userId?: string;
    }
  | {
      readonly type: "user.wallet_created";
      /** Privy's `event_id`, stable across repeat deliveries: deduplicate on it. */
      readonly eventId: string;
      /**
       * Privy's wallet ID, when the event carries one. Privy types this event's wallet as a linked account, whose `id`
       * may be null or absent (an external wallet has none): look the wallet up by address then.
       */
      readonly walletId?: string;
      /** Privy's `address`: the key's Canton fingerprint for a `canton` wallet. */
      readonly address: string;
      /** Privy's chain type when the event names it (`canton` for the SDK's wallets). */
      readonly chainType?: string;
      /** The user the event names, canonical (without `did:privy:`), when it names one. */
      readonly userId?: string;
    }
  | {
      readonly type: CantonPrivyUserWebhookType;
      /** Privy's `event_id`, stable across repeat deliveries: deduplicate on it. */
      readonly eventId: string;
      /** The user, canonical (without `did:privy:`). */
      readonly userId: string;
    }
  | {
      /** A login moved from one user to another; Privy deleted `fromUserId`. */
      readonly type: "user.transferred_account";
      /** Privy's `event_id`, stable across repeat deliveries: deduplicate on it. */
      readonly eventId: string;
      /** The user who had the login, canonical. */
      readonly fromUserId: string;
      /** The user who has it now, canonical. */
      readonly toUserId: string;
    }
  | {
      readonly type: "other";
      readonly eventId?: string;
      /**
       * Privy's own type (`user.created`, `mfa.enabled`, ...). A minor release may give an event its own `type`, and it
       * then no longer arrives as `other`.
       */
      readonly privyType: string;
    };

/** {@link verifyPrivyWebhook}'s options. */
export interface VerifyPrivyWebhookOptions {
  /** The app's `PrivyClient` (only `webhooks()` is called). */
  readonly client: { webhooks(): PrivyNodeWebhooks };
  /** The webhook's signing secret, when the client was not given one (`webhookSigningSecret`). */
  readonly signingSecret?: string;
  /** The request body exactly as received: the raw string, never a parsed object. */
  readonly payload: string;
  /** The request headers: a `Headers` or a record (names case-insensitive). */
  readonly headers: Headers | Readonly<Record<string, string>>;
}

const SVIX_HEADERS = ["svix-id", "svix-timestamp", "svix-signature"] as const;

const INTENT_TYPES: ReadonlySet<string> = new Set<CantonPrivyIntentWebhookType>(
  [
    "intent.created",
    "intent.authorized",
    "intent.executed",
    "intent.failed",
    "intent.rejected",
  ],
);

const WALLET_TYPES: ReadonlySet<string> = new Set<CantonPrivyWalletWebhookType>(
  [
    "wallet.archived",
    "wallet.restored",
    "wallet.private_key_export",
    "wallet.seed_phrase_export",
    "wallet.recovered",
    "user.wallet_created",
  ],
);

const USER_TYPES: ReadonlySet<string> = new Set<CantonPrivyUserWebhookType>([
  "user.deleted",
  "user.unlinked_account",
  "mfa.disabled",
]);

/**
 * Verifies a Privy webhook (Privy's `webhooks().verify`: the svix signature and a fresh timestamp) and narrows it.
 * Synchronous, like Privy's.
 *
 * Reads exactly `svix-id`, `svix-timestamp` and `svix-signature` (case-insensitive); any missing, empty or given twice
 * with different values is `WEBHOOK_INVALID` before Privy is called. Privy's refusal (a bad signature, a stale
 * timestamp, no signing secret) is `WEBHOOK_INVALID` too. No error carries the payload, a header or the secret.
 *
 * Intent events give `{ type, eventId, intentId, intentType, status, actionStatusCode? }`; wallet events `{ type,
 * eventId, walletId, address, chainType?, userId? }` (user IDs canonical, without `did:privy:`; `user.wallet_created`
 * names `walletId` only when Privy's linked wallet carries an ID); `user.deleted`, `user.unlinked_account` and
 * `mfa.disabled` `{ type, eventId, userId }`; `user.transferred_account` `{ type, eventId, fromUserId, toUserId }`; any
 * other type `{ type: "other", eventId?, privyType }`. A verified event without those fields is `PRIVY_INVALID_RESPONSE`.
 *
 * An event is a hint, never authority: before acting, read the intent through the organization (`resumeByIntent`),
 * which counts the approvals against the current signers.
 */
export function verifyPrivyWebhook(
  options: VerifyPrivyWebhookOptions,
): CantonPrivyWebhookEvent {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.webhooks !== "function"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "client must be a PrivyClient from @privy-io/node.",
    );
  }
  const { client, signingSecret, payload } = options;
  if (typeof payload !== "string" || payload.length === 0) {
    throw webhookInvalid("The webhook payload must be the raw request body.");
  }
  if (
    signingSecret !== undefined &&
    (typeof signingSecret !== "string" || signingSecret.length === 0)
  ) {
    throw webhookInvalid("signingSecret must be a non-empty string.");
  }
  const [id, timestamp, signature] = SVIX_HEADERS.map((name) =>
    readHeader(options.headers, name),
  );
  if (id === undefined || timestamp === undefined || signature === undefined) {
    throw webhookInvalid(
      "The webhook request lacks its svix-id, svix-timestamp or svix-signature header.",
    );
  }
  let verified: unknown;
  try {
    verified = client.webhooks().verify({
      payload,
      headers: {
        "svix-id": id,
        "svix-timestamp": timestamp,
        "svix-signature": signature,
      },
      ...(signingSecret !== undefined ? { signing_secret: signingSecret } : {}),
    });
  } catch {
    // Privy's InvalidWebhookError (and anything else): never its message, which may quote svix's reason.
    throw webhookInvalid(
      "Privy could not verify the webhook: a bad signature, a stale timestamp or no signing secret.",
    );
  }
  return narrow(verified);
}

function narrow(event: unknown): CantonPrivyWebhookEvent {
  if (!isRecord(event) || typeof event.type !== "string") {
    throw invalidEvent();
  }
  const { type } = event;
  const eventId = nonEmpty(event.event_id);
  if (INTENT_TYPES.has(type)) {
    const intentId = nonEmpty(event.intent_id);
    const intentType = nonEmpty(event.intent_type);
    const status = nonEmpty(event.status);
    const code: unknown = field(event, "action_result", "status_code");
    if (
      eventId === undefined ||
      intentId === undefined ||
      intentType === undefined ||
      status === undefined ||
      (code !== undefined &&
        (typeof code !== "number" || !Number.isSafeInteger(code)))
    ) {
      throw invalidEvent();
    }
    return Object.freeze({
      type: type as CantonPrivyIntentWebhookType,
      eventId,
      intentId,
      intentType,
      status,
      ...(typeof code === "number" ? { actionStatusCode: code } : {}),
    });
  }
  if (WALLET_TYPES.has(type)) {
    const created = type === "user.wallet_created";
    const wallet: unknown = created ? event.wallet : event;
    const walletId = nonEmpty(created ? field(wallet, "id") : event.wallet_id);
    const address = nonEmpty(
      created ? field(wallet, "address") : event.wallet_address,
    );
    const chainType = nonEmpty(field(wallet, "chain_type"));
    const userId = nonEmpty(
      created ? field(event, "user", "id") : event.user_id,
    );
    if (
      eventId === undefined ||
      address === undefined ||
      // Only `user.wallet_created` may name a wallet without an ID (a linked account's `id` is nullable).
      (walletId === undefined && !created) ||
      (created && !isNullishOrNonEmpty(field(wallet, "id")))
    ) {
      throw invalidEvent();
    }
    const extra = {
      ...(chainType !== undefined ? { chainType } : {}),
      ...(userId !== undefined ? { userId: canonicalPrivyUserId(userId) } : {}),
    };
    if (created) {
      return Object.freeze({
        type: "user.wallet_created" as const,
        eventId,
        ...(walletId !== undefined ? { walletId } : {}),
        address,
        ...extra,
      });
    }
    if (walletId === undefined) throw invalidEvent();
    return Object.freeze({
      type: type as Exclude<
        CantonPrivyWalletWebhookType,
        "user.wallet_created"
      >,
      eventId,
      walletId,
      address,
      ...extra,
    });
  }
  if (USER_TYPES.has(type)) {
    const userId = nonEmpty(
      type === "mfa.disabled" ? event.user_id : field(event, "user", "id"),
    );
    if (eventId === undefined || userId === undefined) throw invalidEvent();
    return Object.freeze({
      type: type as CantonPrivyUserWebhookType,
      eventId,
      userId: canonicalPrivyUserId(userId),
    });
  }
  if (type === "user.transferred_account") {
    const from = nonEmpty(field(event, "fromUser", "id"));
    const to = nonEmpty(field(event, "toUser", "id"));
    if (eventId === undefined || from === undefined || to === undefined) {
      throw invalidEvent();
    }
    return Object.freeze({
      type: "user.transferred_account" as const,
      eventId,
      fromUserId: canonicalPrivyUserId(from),
      toUserId: canonicalPrivyUserId(to),
    });
  }
  return Object.freeze({
    type: "other" as const,
    ...(eventId !== undefined ? { eventId } : {}),
    privyType: type,
  });
}

/** True for null, undefined or a non-empty string: a nullable wallet ID that is not malformed. */
function isNullishOrNonEmpty(value: unknown): boolean {
  return value === null || value === undefined || nonEmpty(value) !== undefined;
}

/** One header's value from `Headers` or a record, case-insensitively; undefined when absent, empty or ambiguous. */
function readHeader(headers: unknown, name: string): string | undefined {
  if (isRecord(headers) && typeof headers.get === "function") {
    let value: unknown;
    try {
      value = (headers as { get(name: string): unknown }).get(name);
    } catch {
      return undefined;
    }
    if (typeof value !== "string") return undefined;
    // `Headers` joins repeated values with ", ": a repeated svix header is never one value.
    return value && !value.includes(", ") ? value : undefined;
  }
  if (!isRecord(headers)) return undefined;
  let found: string | undefined;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name) continue;
    if (typeof value !== "string" || value.length === 0) return undefined;
    if (found !== undefined && found !== value) return undefined;
    found = value;
  }
  return found;
}

function nonEmpty(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function webhookInvalid(message: string): CantonPrivyError {
  return new CantonPrivyError("WEBHOOK_INVALID", "verify", message);
}

function invalidEvent(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "verify",
    "Privy sent a webhook event this SDK cannot read.",
  );
}
