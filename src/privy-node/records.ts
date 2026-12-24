/** Reading Privy's key quorums and intents into the core's records, and Privy's failures. */

import type { IntentStatus } from "@privy-io/node/resources";
import {
  CantonPrivyError,
  type CantonPrivyErrorCode,
  type CantonPrivyErrorPhase,
  type CantonPrivySafeContext,
} from "../core/errors.js";
import type {
  PrivyIntentApproval,
  PrivyIntentRecord,
  PrivyIntentStatus,
  PrivyKeyQuorumOwner,
  PrivyKeyQuorumRecord,
  PrivyKeyQuorumUpdateIntentRecord,
} from "../server/managed/types.js";
import { boundedRetryAfterMs } from "../core/privy-limits.js";
import {
  readPrivyChangeRequest,
  readPrivyRuleRequestTarget,
} from "../server/managed/change.js";

/**
 * Privy's key quorum (`key-quorums.get` or `create`) as the core reads it, strictly: an ID equal to the one asked for,
 * a positive integer threshold (none reads as 1), and arrays of non-empty strings for users, keys and nested quorums.
 * `PRIVY_INVALID_RESPONSE` otherwise.
 */

/**
 * A public key as Privy returns it, as the SDK's base64 DER SPKI. Privy answers a key quorum's keys and an intent's key
 * members as PEM (`-----BEGIN PUBLIC KEY-----`, the base64 wrapped every 64 characters, `-----END PUBLIC KEY-----`;
 * seen live), which would never equal the key the SDK sent.
 */
function privyPublicKeyDer(publicKey: string): string {
  return publicKey
    .replace(/-----(?:BEGIN|END) PUBLIC KEY-----/gu, "")
    .replace(/\s/gu, "");
}

export function readKeyQuorum(
  quorum: unknown,
  expectedId: string,
): PrivyKeyQuorumRecord {
  if (!isRecord(quorum) || quorum.id !== expectedId) throw invalidQuorum();
  const strings = (value: unknown, nullable: boolean): string[] => {
    if (value == null && nullable) return [];
    if (!Array.isArray(value)) throw invalidQuorum();
    return value.map((entry: unknown) => {
      if (typeof entry !== "string" || !entry) throw invalidQuorum();
      return entry;
    });
  };
  const keys: unknown = quorum.authorization_keys;
  const authorizationPublicKeysDer = strings(
    Array.isArray(keys)
      ? keys.map((key: unknown) => (isRecord(key) ? key.public_key : undefined))
      : keys,
    true,
  ).map(privyPublicKeyDer);
  const threshold: unknown = quorum.authorization_threshold ?? 1;
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1
  ) {
    throw invalidQuorum();
  }
  return {
    keyQuorumId: expectedId,
    threshold,
    userIds: strings(quorum.user_ids, true),
    authorizationPublicKeysDer,
    nestedKeyQuorumIds: strings(quorum.key_quorum_ids, true),
  };
}

/** A key quorum record without its (empty) nested quorums: the wallet's `keyQuorum`. */
export function ownerOf(record: PrivyKeyQuorumRecord): PrivyKeyQuorumOwner {
  return Object.freeze({
    keyQuorumId: record.keyQuorumId,
    threshold: record.threshold,
    userIds: Object.freeze([...record.userIds]),
    authorizationPublicKeysDer: Object.freeze([
      ...record.authorizationPublicKeysDer,
    ]),
  });
}

/** The most intents `listIntents` reads for one resource. */
export const MAX_LISTED_INTENTS = 1_000;

const INTENT_STATUSES: ReadonlySet<string> = new Set<IntentStatus>([
  "pending",
  "processing",
  "executed",
  "failed",
  "expired",
  "rejected",
  "dismissed",
] satisfies readonly PrivyIntentStatus[]);

/**
 * Privy's intent as a {@link PrivyIntentRecord}. Every intent needs its ID, resource, a known status and `expires_at` in
 * milliseconds since the epoch (Privy answers the requested `request_expiry` exactly). A `RAW_SIGN` intent's hash is at
 * `request_details.body.params.hash`, and an executed one's signature at `action_result.response_body.data.signature`,
 * the only place it was ever found. A `KEY_QUORUM` `PATCH` whose body holds only the fields an update sets, each well
 * formed, is a key-quorum update (an executed one needs a 2xx `action_result.status_code`); a `WALLET`, `POLICY` or
 * `RULE` intent whose request reads as exactly one resource change (`readPrivyChangeRequest`) is a `CHANGE` (the same
 * status-code rule); any other intent is `OTHER`, a `RAW_SIGN` of `bytes` instead of a hash included (Privy allows it;
 * the SDK never asks for one).
 *
 * A `RULE` intent's resource is its policy ({@link ruleIntentPolicyId}): Privy lists it among the policy's intents.
 * The core checks the resource, the hash or update, and every status's meaning.
 */
export function toIntentRecord(raw: unknown): PrivyIntentRecord {
  if (!isRecord(raw)) throw invalidIntent();
  const { intent_id: intentId, status } = raw;
  const intentType: unknown = raw.intent_type;
  const resourceId: unknown =
    intentType === "RULE" ? ruleIntentPolicyId(raw) : raw.resource_id;
  const expiresAtMs: unknown = raw.expires_at;
  const createdAtMs: unknown = raw.created_at;
  if (
    typeof intentId !== "string" ||
    !intentId ||
    typeof resourceId !== "string" ||
    !resourceId ||
    typeof intentType !== "string" ||
    !intentType ||
    typeof status !== "string" ||
    // A status this does not know is an invalid answer, never a closed intent.
    !INTENT_STATUSES.has(status) ||
    typeof expiresAtMs !== "number" ||
    !Number.isFinite(expiresAtMs) ||
    typeof createdAtMs !== "number" ||
    !Number.isFinite(createdAtMs)
  ) {
    throw invalidIntent();
  }
  const common = {
    intentId,
    status: status as PrivyIntentStatus,
    expiresAtMs,
    createdAtMs,
  };
  // Who approved: required on the intents the core reads (a raw sign, a key-quorum update), never "nobody".
  const approvals = () => ({
    approvals: intentApprovals(raw.authorization_details),
  });
  if (intentType === "RAW_SIGN") {
    const params = field(raw, "request_details", "body", "params");
    const hashHex: unknown = isRecord(params) ? params.hash : undefined;
    // Another holder of the app secret may open one of `bytes`: not the SDK's, but no reason to refuse the listing.
    if (
      hashHex === undefined &&
      isRecord(params) &&
      typeof params.bytes === "string"
    ) {
      return {
        ...common,
        intentType: "OTHER",
        privyIntentType: "RAW_SIGN",
        resourceId,
      };
    }
    if (typeof hashHex !== "string") throw invalidIntent();
    let signatureHex: string | undefined;
    if (status === "executed") {
      const signature = field(
        raw,
        "action_result",
        "response_body",
        "data",
        "signature",
      );
      if (typeof signature !== "string" || !signature) throw invalidIntent();
      signatureHex = signature;
    }
    // A `failed` intent whose action answered 400 is Privy's policy refusing the signature (seen live on DevNet).
    const actionStatusCode: unknown = field(
      raw,
      "action_result",
      "status_code",
    );
    if (
      actionStatusCode !== undefined &&
      (typeof actionStatusCode !== "number" ||
        !Number.isSafeInteger(actionStatusCode))
    ) {
      throw invalidIntent();
    }
    return {
      ...common,
      intentType: "RAW_SIGN",
      walletId: resourceId,
      hashHex,
      ...(signatureHex !== undefined ? { signatureHex } : {}),
      ...(typeof actionStatusCode === "number" ? { actionStatusCode } : {}),
      ...approvals(),
    };
  }
  const update =
    intentType === "KEY_QUORUM" ? keyQuorumUpdate(raw.request_details) : null;
  const change =
    intentType === "WALLET" || intentType === "POLICY" || intentType === "RULE"
      ? readPrivyChangeRequest({
          privyIntentType: intentType,
          method: field(raw, "request_details", "method"),
          url: field(raw, "request_details", "url"),
          body: field(raw, "request_details", "body"),
        })
      : undefined;
  if (update === null && change === undefined) {
    return {
      ...common,
      intentType: "OTHER",
      privyIntentType: intentType,
      resourceId,
    };
  }
  const statusCode: unknown = field(raw, "action_result", "status_code");
  if (
    statusCode !== undefined &&
    (typeof statusCode !== "number" || !Number.isSafeInteger(statusCode))
  ) {
    throw invalidIntent();
  }
  if (
    status === "executed" &&
    (statusCode === undefined || statusCode < 200 || statusCode > 299)
  ) {
    throw invalidIntent();
  }
  const executedAtMs: unknown = field(raw, "action_result", "executed_at");
  if (
    executedAtMs !== undefined &&
    (typeof executedAtMs !== "number" || !Number.isFinite(executedAtMs))
  ) {
    throw invalidIntent();
  }
  if (change !== undefined) {
    return {
      ...common,
      intentType: "CHANGE",
      privyIntentType: intentType as "WALLET" | "POLICY" | "RULE",
      resourceId,
      change,
      ...(statusCode !== undefined ? { actionStatusCode: statusCode } : {}),
      ...(executedAtMs !== undefined ? { executedAtMs } : {}),
      ...approvals(),
    };
  }
  if (update === null) throw invalidIntent();
  return {
    ...common,
    intentType: "KEY_QUORUM",
    keyQuorumId: resourceId,
    update,
    ...(statusCode !== undefined ? { actionStatusCode: statusCode } : {}),
    ...(executedAtMs !== undefined ? { executedAtMs } : {}),
    ...approvals(),
  };
}

/**
 * The policy a `RULE` intent changes, which the record names as its resource. Privy answers (live on its dev app, 10 December
 * 2026) a `policy` object and a request URL `/v1/policies/{policy}/rules[/{rule}]`; both must name the same policy. Its
 * `resource_id` is the rule for an update or delete, which must be the URL's rule, and empty for a create (`POST` to
 * `.../rules`, no rule exists yet): only there may it be empty or absent. An executed create leaves it empty too (seen
 * live, 10 and 15 December 2026). One that named the rule it made, which Privy was not seen to do, is accepted only when
 * the intent's own `policy` object lists that rule. `PRIVY_INVALID_RESPONSE` otherwise.
 */
function ruleIntentPolicyId(raw: Record<string, unknown>): string {
  const target = readPrivyRuleRequestTarget(
    field(raw, "request_details", "url"),
  );
  const policy: unknown = raw.policy;
  const resourceId: unknown = raw.resource_id;
  if (
    target === undefined ||
    !isRecord(policy) ||
    policy.id !== target.policyId
  ) {
    throw invalidIntent();
  }
  if (target.ruleId === undefined) {
    if (
      field(raw, "request_details", "method") !== "POST" ||
      (resourceId !== undefined &&
        resourceId !== "" &&
        !(raw.status === "executed" && policyListsRule(policy, resourceId)))
    ) {
      throw invalidIntent();
    }
  } else if (resourceId !== target.ruleId) {
    throw invalidIntent();
  }
  return target.policyId;
}

/** Whether a rule intent's `policy` object lists a rule whose ID is `ruleId`. */
function policyListsRule(
  policy: Record<string, unknown>,
  ruleId: unknown,
): boolean {
  const rules: unknown = policy.rules;
  return (
    typeof ruleId === "string" &&
    Array.isArray(rules) &&
    rules.some((rule) => isRecord(rule) && rule.id === ruleId)
  );
}

const KEY_QUORUM_UPDATE_FIELDS: ReadonlySet<string> = new Set([
  "authorization_threshold",
  "user_ids",
  "public_keys",
  "key_quorum_ids",
  "display_name",
]);

/**
 * A key-quorum intent's `PATCH` body as the fields it sets, or null for a delete, another method, an unknown field or a
 * malformed one (the intent is then `OTHER`, which never matches a ticket).
 */
function keyQuorumUpdate(
  details: unknown,
): PrivyKeyQuorumUpdateIntentRecord["update"] | null {
  if (!isRecord(details) || details.method !== "PATCH") return null;
  const body: unknown = details.body;
  if (
    !isRecord(body) ||
    !Object.keys(body).every((key) => KEY_QUORUM_UPDATE_FIELDS.has(key))
  ) {
    return null;
  }
  const strings = (value: unknown): readonly string[] | null | undefined => {
    if (value === undefined) return undefined;
    if (
      !Array.isArray(value) ||
      !value.every((entry: unknown) => typeof entry === "string" && entry)
    ) {
      return null;
    }
    return value as string[];
  };
  const threshold: unknown = body.authorization_threshold;
  const displayName: unknown = body.display_name;
  const userIds = strings(body.user_ids);
  const keys = strings(body.public_keys);
  const nested = strings(body.key_quorum_ids);
  if (
    (threshold !== undefined &&
      (typeof threshold !== "number" || !Number.isSafeInteger(threshold))) ||
    (displayName !== undefined && typeof displayName !== "string") ||
    userIds === null ||
    keys === null ||
    nested === null
  ) {
    return null;
  }
  return {
    ...(typeof threshold === "number" ? { threshold } : {}),
    ...(userIds !== undefined ? { userIds } : {}),
    ...(keys !== undefined ? { authorizationPublicKeysDer: keys } : {}),
    ...(nested !== undefined ? { nestedKeyQuorumIds: nested } : {}),
    ...(typeof displayName === "string" ? { displayName } : {}),
  };
}

/**
 * Privy's `authorization_details`, per quorum: its threshold, how many members approved, and who (user IDs and key
 * members' public keys with a numeric `signed_at`).
 *
 * The shape Privy answered on DevNet (30 November 2026, every executed and pending raw-sign intent read): one entry
 * `{ threshold, members, display_name }` for the wallet's owner quorum, with no `threshold_met` and no
 * `key_quorum_id`; each member `{ type: "user", user_id, signed_at }`, its `user_id` without `did:privy:` (the quorum's
 * `user_ids` carry it; the core compares both forms as one) and `signed_at` a number once that member signed, `null`
 * before. A `signed_at` that is `null` or absent is unsigned alike. Who approved is counted from `signed_at` only, never
 * from a `threshold_met`.
 *
 * Also read, for other answers Privy may give: a key member `{ type: "key", public_key, signed_at }`; an entry whose
 * single member is the owner `key_quorum`, read through to that quorum's threshold and members (a nested quorum among
 * them is `PRIVY_INVALID_RESPONSE`, since the core refuses a wallet whose quorum nests quorums); in any other entry a
 * nested quorum member, counted from its own members' `signed_at` against its threshold when it lists them, else from
 * its `threshold_met`, naming nobody.
 */
function intentApprovals(details: unknown): PrivyIntentApproval[] {
  if (!Array.isArray(details)) throw invalidIntent();
  const threshold = (value: unknown): number => {
    if (!Number.isSafeInteger(value) || (value as number) < 0) {
      throw invalidIntent();
    }
    return value as number;
  };
  const membersOf = (value: unknown): Record<string, unknown>[] => {
    if (!Array.isArray(value) || !value.every(isRecord)) throw invalidIntent();
    return value as Record<string, unknown>[];
  };
  /** A user or key member: signed once `signed_at` is a number; `null` and absent are unsigned alike. */
  const signedMember = (member: Record<string, unknown>): boolean => {
    if (
      member.signed_at != null &&
      (typeof member.signed_at !== "number" ||
        !Number.isFinite(member.signed_at))
    ) {
      throw invalidIntent();
    }
    const id = member.type === "user" ? member.user_id : member.public_key;
    if (typeof id !== "string" || !id) throw invalidIntent();
    return typeof member.signed_at === "number";
  };
  const signed = (member: Record<string, unknown>): boolean => {
    if (member.type === "user" || member.type === "key") {
      return signedMember(member);
    }
    if (member.type === "key_quorum") {
      if (member.members !== undefined) {
        const inner = membersOf(member.members);
        if (
          inner.some((entry) => entry.type !== "user" && entry.type !== "key")
        ) {
          throw invalidIntent();
        }
        const needed = threshold(member.threshold ?? 1);
        return inner.filter(signedMember).length >= Math.max(needed, 1);
      }
      if (
        member.threshold_met !== undefined &&
        typeof member.threshold_met !== "boolean"
      ) {
        throw invalidIntent();
      }
      return member.threshold_met === true;
    }
    throw invalidIntent();
  };
  const tally = (
    entryThreshold: number,
    members: readonly Record<string, unknown>[],
    keyQuorumId?: string,
  ): PrivyIntentApproval => {
    const approvedMembers = members.filter(signed);
    // Every member, signed or not, when all are users and keys (a nested quorum's members are not this entry's).
    const flat = members.every(
      (member) => member.type === "user" || member.type === "key",
    );
    return Object.freeze({
      threshold: entryThreshold,
      approved: approvedMembers.length,
      ...(keyQuorumId !== undefined ? { keyQuorumId } : {}),
      ...(flat
        ? {
            memberUserIds: Object.freeze(
              members
                .filter((member) => member.type === "user")
                .map((member) => member.user_id as string),
            ),
            memberAuthorizationPublicKeysDer: Object.freeze(
              members
                .filter((member) => member.type === "key")
                .map((member) =>
                  privyPublicKeyDer(member.public_key as string),
                ),
            ),
          }
        : {}),
      signedUserIds: Object.freeze(
        approvedMembers
          .filter((member) => member.type === "user")
          .map((member) => member.user_id as string),
      ),
      signedAuthorizationPublicKeysDer: Object.freeze(
        approvedMembers
          .filter((member) => member.type === "key")
          .map((member) => privyPublicKeyDer(member.public_key as string)),
      ),
    });
  };
  return details.map((entry: unknown) => {
    if (!isRecord(entry)) throw invalidIntent();
    const members = membersOf(entry.members);
    const [only] = members;
    if (members.length === 1 && only?.type === "key_quorum") {
      const inner = membersOf(only.members);
      if (inner.some((member) => member.type === "key_quorum")) {
        throw invalidIntent();
      }
      const keyQuorumId: unknown = only.key_quorum_id;
      if (
        keyQuorumId !== undefined &&
        (typeof keyQuorumId !== "string" || !keyQuorumId)
      ) {
        throw invalidIntent();
      }
      return tally(
        threshold(only.threshold),
        inner,
        typeof keyQuorumId === "string" ? keyQuorumId : undefined,
      );
    }
    return tally(threshold(entry.threshold), members);
  });
}

/** The value at `path` under `value`, or undefined where a step is not an object. */
export function field(value: unknown, ...path: readonly string[]): unknown {
  let current: unknown = value;
  for (const key of path) {
    current = isRecord(current) ? current[key] : undefined;
  }
  return current;
}

/** The HTTP status of a Privy API error (`@privy-io/node`'s `APIError`), or undefined for anything else. */
export function privyErrorStatus(error: unknown): number | undefined {
  return isRecord(error) &&
    "status" in error &&
    "headers" in error &&
    typeof error.status === "number"
    ? error.status
    : undefined;
}

/**
 * The Privy error codes the SDK reads (Privy's `@privy-io/api-base` `PrivyErrorCode` values), and nothing else: a code
 * outside this list is never reported or branched on.
 */
const PRIVY_ERROR_CODES = {
  mfa_required: "PRIVY_MFA_REQUIRED",
  missing_mfa_enrollment: "PRIVY_MFA_REQUIRED",
  missing_or_invalid_mfa: "PRIVY_MFA_FAILED",
  expired_or_invalid_mfa_token: "PRIVY_MFA_FAILED",
  policy_violation: "PRIVY_POLICY_DENIED",
  too_many_requests: "PRIVY_RATE_LIMITED",
} as const satisfies Readonly<Record<string, CantonPrivyErrorCode>>;

type PrivyErrorCodeName = keyof typeof PRIVY_ERROR_CODES;

/**
 * Privy's bounded error code (`code` in the JSON body of an `APIError`, `@privy-io/node`'s `error.error`), when it is
 * one {@link PRIVY_ERROR_CODES} lists. Never the message or any other field of the body.
 */
export function privyErrorCode(error: unknown): PrivyErrorCodeName | undefined {
  if (!isRecord(error) || !("headers" in error)) return undefined;
  const body: unknown = error.error;
  const code: unknown = isRecord(body) ? body.code : undefined;
  return typeof code === "string" && Object.hasOwn(PRIVY_ERROR_CODES, code)
    ? (code as PrivyErrorCodeName)
    : undefined;
}

/** The `Retry-After` of a Privy API error's response headers, bounded; undefined without one. */
export function privyRetryAfterMs(error: unknown): number | undefined {
  if (!isRecord(error)) return undefined;
  const headers: unknown = error.headers;
  let value: unknown;
  if (isRecord(headers) && typeof headers.get === "function") {
    try {
      value = (headers as { get(name: string): unknown }).get("retry-after");
    } catch {
      return undefined;
    }
  }
  return boundedRetryAfterMs(value);
}

/**
 * A Privy failure, without Privy's error: its message echoes the response body, and it carries the response headers.
 * Only Privy's HTTP status, its bounded error code ({@link privyErrorCode}) and `Retry-After` are read.
 *
 * - HTTP 415 (Unsupported Media Type) is a request whose shape Privy does not accept: an SDK bug or a version mismatch
 *   with Privy's API, never transient. `INVALID_SIGNING_REQUEST` with category `schema`, outcome `not-submitted` (Privy
 *   refused the request before acting on it), not retryable. Seen live on DevNet: `intents.reject` without a JSON body.
 * - Privy's code `mfa_required` or `missing_mfa_enrollment` is `PRIVY_MFA_REQUIRED`; `missing_or_invalid_mfa` or
 *   `expired_or_invalid_mfa_token` is `PRIVY_MFA_FAILED`; `policy_violation` is `PRIVY_POLICY_DENIED`. None retryable,
 *   outcome `not-submitted` (Privy refused before acting).
 * - HTTP 429 or the code `too_many_requests` is `PRIVY_RATE_LIMITED`: retryable, outcome `not-submitted`, with
 *   `retryAfterMs` from `Retry-After` (seconds or an HTTP date, at most one hour) when Privy sent it.
 * - Any other 400 is `badRequest()` when the caller gives one (a refused raw signature, a refused intent creation).
 * - Anything else is `PRIVY_UNAVAILABLE`, retryable for a connection failure, 408 and 5xx (with `retryAfterMs` when
 *   Privy sent `Retry-After`).
 *
 * `safeContext` carries `privyStatus` and, for a listed code, `privyCode`.
 */
export function privyFailure(
  error: unknown,
  phase: CantonPrivyErrorPhase,
  action: string,
  context: CantonPrivySafeContext = {},
  badRequest?: () => CantonPrivyError,
): CantonPrivyError {
  if (error instanceof CantonPrivyError) return error;
  const isApiError = isRecord(error) && "status" in error && "headers" in error;
  const status = privyErrorStatus(error);
  const privyCode = privyErrorCode(error);
  const retryAfterMs = privyRetryAfterMs(error);
  const safeContext: CantonPrivySafeContext = {
    ...context,
    ...(status === undefined ? {} : { privyStatus: status }),
    ...(privyCode === undefined ? {} : { privyCode }),
  };
  if (status === 415) {
    return new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      phase,
      `Privy refused the ${action} request's format (HTTP 415): a request-shape bug or a mismatch with Privy's API, not a transient failure.`,
      { category: "schema", outcome: "not-submitted", safeContext },
    );
  }
  const mapped =
    privyCode !== undefined
      ? PRIVY_ERROR_CODES[privyCode]
      : status === 429
        ? "PRIVY_RATE_LIMITED"
        : undefined;
  switch (mapped) {
    case "PRIVY_MFA_REQUIRED":
      return new CantonPrivyError(
        mapped,
        phase,
        `Privy refused the ${action}: the member must complete MFA first.`,
        { outcome: "not-submitted", safeContext },
      );
    case "PRIVY_MFA_FAILED":
      return new CantonPrivyError(
        mapped,
        phase,
        `Privy refused the ${action}: the member's MFA verification failed or expired.`,
        { outcome: "not-submitted", safeContext },
      );
    case "PRIVY_POLICY_DENIED":
      return new CantonPrivyError(
        mapped,
        phase,
        `Privy's policy refused the ${action}.`,
        { outcome: "not-submitted", safeContext },
      );
    case "PRIVY_RATE_LIMITED":
      return new CantonPrivyError(
        mapped,
        phase,
        `Privy rate-limited the ${action}; retry later.`,
        {
          retryable: true,
          outcome: "not-submitted",
          safeContext,
          ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
        },
      );
    case undefined:
      break;
  }
  if (status === 400 && badRequest !== undefined) return badRequest();
  const retryable =
    status === undefined
      ? isApiError // a connection failure or timeout; a local error is not retried
      : status === 408 || status === 429 || status >= 500;
  return new CantonPrivyError(
    "PRIVY_UNAVAILABLE",
    phase,
    `Privy ${action} failed.`,
    {
      retryable,
      safeContext,
      ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
    },
  );
}

export function invalidQuorum(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "wallet",
    "Privy returned an invalid key quorum.",
  );
}

function invalidIntent(): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_INVALID_RESPONSE",
    "raw-sign",
    "Privy returned an invalid intent.",
  );
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
