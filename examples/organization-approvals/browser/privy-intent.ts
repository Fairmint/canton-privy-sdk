/**
 * The member's side of an organization approval: what Privy itself says the member is approving.
 *
 * The app's server built the proposal, so it is the party being checked. Nothing the page shows or signs may rest on
 * its word alone: the page reads the intent from Privy with the member's own access token, checks the ticket against
 * that intent, then accepts the server's approval request only if it is exactly that intent's request, its signed
 * payload is that request's canonical bytes, and it can still be signed.
 *
 * No imports: plain `fetch` and structural types, so it runs (and is tested) without the SDK or Privy's SDK.
 */

/** A JSON value, as Privy's request bodies are. */
export type Json =
  | string
  | number
  | boolean
  | null
  | readonly Json[]
  | { readonly [key: string]: Json };

/** A Privy `RAW_SIGN` intent, as Privy answered `GET /v1/intents/<id>` to the member. */
export interface PrivyIntentAsRead {
  /** What `verifyCantonPrivyOrganizationTicket` takes as `intent`. */
  readonly intent: {
    readonly intentId: string;
    /** Privy's `resource_id`: the wallet the intent signs with. */
    readonly walletId: string;
    /** `request_details.body.params.hash`, lowercase hex without `0x`. */
    readonly hashHex: string;
  };
  /** `request_details`: the request the intent runs once approved, which the member's signature covers. */
  readonly request: {
    readonly method: string;
    readonly url: string;
    readonly body: Json;
  };
  /**
   * The `privy-request-expiry` header the authorization signs: `String(expires_at)` when the intent has a custom
   * expiry, absent otherwise (as `@privy-io/node`'s `intents.authorize` builds it).
   */
  readonly requestExpiry?: string;
}

/**
 * The approval request the app's server relays (`server.organization(spec).approvalRequest(ticket)`): Privy's
 * authorization signature input for the intent. Untrusted until {@link checkApprovalRequest} accepts it. It is
 * `PrivyAuthorizationRequest` from `@fairmint/canton-privy-sdk/browser` narrowed to a raw-sign intent's (`POST`).
 */
export interface ApprovalRequest {
  readonly intentId: string;
  readonly input: {
    readonly version: 1;
    readonly method: "POST";
    readonly url: string;
    readonly body: Json;
    readonly timestamp: number;
    readonly intent_id: string;
    readonly headers: {
      readonly "privy-app-id": string;
      readonly "privy-request-expiry"?: string;
    };
  };
  readonly payloadBase64: string;
  readonly signBeforeMs: number;
}

/** What `verifyCantonPrivyOrganizationTicket` returned: the intent it checked and the hash it recomputed. */
export type VerifiedTicket =
  | {
      readonly kind: "transaction";
      readonly intentId: string;
      readonly hashHex: string;
    }
  | {
      readonly kind: "party";
      readonly intentId: string;
      readonly multiHashHex: string;
    };

const HASH_HEX = /^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{4})?$/u;

/**
 * Privy's REST API. Per `@privy-io/node`'s `intents.get` (0.42), a user's access token retrieves only the intents that
 * user created, must approve, or has signed (others answer 404). Read live from a browser origin on 10 December 2026.
 */
export const PRIVY_API = "https://api.privy.io";

/** Privy refuses an intent authorization whose `timestamp` is more than 5 minutes from its server time. */
export const PRIVY_TIMESTAMP_WINDOW_MS = 5 * 60 * 1000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isJson(value: unknown, depth = 0): value is Json {
  if (depth > 32) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean")
    return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value))
    return value.every((item) => isJson(item, depth + 1));
  return (
    isRecord(value) &&
    Object.values(value).every((item) => isJson(item, depth + 1))
  );
}

/** Deep equality of two JSON values, whatever their key order. */
function sameJson(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) {
    return (
      Array.isArray(left) &&
      Array.isArray(right) &&
      left.length === right.length &&
      left.every((item: unknown, index) => sameJson(item, right[index]))
    );
  }
  if (isRecord(left) || isRecord(right)) {
    if (!isRecord(left) || !isRecord(right)) return false;
    const keys = Object.keys(left);
    return (
      keys.length === Object.keys(right).length &&
      keys.every(
        (key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]),
      )
    );
  }
  return Object.is(left, right);
}

/**
 * RFC 8785 (JCS) serialization, as the `canonicalize` package that `@privy-io/node`'s
 * `formatRequestForAuthorizationSignature` uses: object keys sorted by UTF-16 code units, no whitespace, primitives as
 * `JSON.stringify` writes them.
 */
export function canonicalJson(value: Json): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${(value as readonly Json[]).map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as { readonly [key: string]: Json };
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key]!)}`)
    .join(",")}}`;
}

/**
 * The bytes a member's authorization signature covers for this input, base64: `formatRequestForAuthorizationSignature`
 * (an intent's input keeps an empty body as is), UTF-8, base64.
 */
export function authorizationPayloadBase64(input: Json): string {
  const bytes = new TextEncoder().encode(canonicalJson(input));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Standard base64 normalized (padding, no whitespace), or undefined when it does not decode. */
function normalizedBase64(value: string): string | undefined {
  try {
    return btoa(atob(value));
  } catch {
    return undefined;
  }
}

function bodyHash(body: unknown): string | undefined {
  const params =
    isRecord(body) && isRecord(body["params"]) ? body["params"] : undefined;
  const hash = params?.["hash"];
  return typeof hash === "string" && HASH_HEX.test(hash)
    ? hash.replace(/^0x/u, "").toLowerCase()
    : undefined;
}

/**
 * Reads a pending `RAW_SIGN` intent from Privy with the member's own access token. Throws when Privy does not answer
 * it, or answers anything else: another intent, another kind, an intent no longer pending, no hash.
 */
export async function readPrivyIntent(options: {
  readonly appId: string;
  readonly intentId: string;
  readonly accessToken: string;
  readonly fetchImpl?: typeof fetch;
  readonly api?: string;
}): Promise<PrivyIntentAsRead> {
  const { appId, intentId, accessToken } = options;
  const fetchImpl: typeof fetch =
    options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  if (!appId || !intentId || !accessToken) {
    throw new Error(
      "Reading the intent from Privy needs the app ID, the intent ID and the member's token.",
    );
  }
  const response = await fetchImpl(
    `${options.api ?? PRIVY_API}/v1/intents/${encodeURIComponent(intentId)}`,
    {
      headers: {
        "privy-app-id": appId,
        authorization: `Bearer ${accessToken}`,
      },
    },
  );
  if (!response.ok) {
    throw new Error(
      `Privy did not return the intent to this member (${response.status}).`,
    );
  }
  const raw: unknown = await response.json();
  const details = isRecord(raw) ? raw["request_details"] : undefined;
  if (
    !isRecord(raw) ||
    raw["intent_id"] !== intentId ||
    raw["intent_type"] !== "RAW_SIGN" ||
    typeof raw["resource_id"] !== "string" ||
    raw["resource_id"] === "" ||
    !isRecord(details) ||
    typeof details["method"] !== "string" ||
    typeof details["url"] !== "string" ||
    !isJson(details["body"])
  ) {
    throw new Error("Privy's answer is not this intent's raw signature.");
  }
  if (raw["status"] !== "pending") {
    throw new Error(
      `The intent is ${String(raw["status"])}, not pending: there is nothing to approve.`,
    );
  }
  const hashHex = bodyHash(details["body"]);
  if (hashHex === undefined) throw new Error("Privy's intent names no hash.");
  let requestExpiry: string | undefined;
  if (raw["custom_expiry"] === true) {
    const expiresAt = raw["expires_at"];
    if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt)) {
      throw new Error("Privy's intent has a custom expiry but no expires_at.");
    }
    requestExpiry = String(expiresAt);
  }
  return {
    intent: { intentId, walletId: raw["resource_id"], hashHex },
    request: {
      method: details["method"],
      url: details["url"],
      body: details["body"],
    },
    ...(requestExpiry === undefined ? {} : { requestExpiry }),
  };
}

/**
 * Accepts the server's approval request only when it approves exactly the intent the member read from Privy, and the
 * ticket the page verified against that intent: same intent ID, Privy's own method, URL and body (so its hash is the
 * verified hash), this app's ID and the intent's own expiry header, no other field; `payloadBase64` is exactly the
 * canonical bytes of that input; `timestamp` is within Privy's 5-minute window of `now` and `signBeforeMs` is still
 * ahead, and no later than Privy accepts the timestamp. Throws otherwise; then nothing may be signed.
 */
export function checkApprovalRequest(options: {
  readonly request: unknown;
  readonly privy: PrivyIntentAsRead;
  readonly verified: VerifiedTicket;
  readonly appId: string;
  /** The clock, Unix ms (default `Date.now`). */
  readonly now?: () => number;
}): ApprovalRequest {
  const { request, privy, verified, appId } = options;
  const now = (options.now ?? Date.now)();
  const refuse = (why: string) =>
    new Error(`The approval request is refused: ${why}`);
  const verifiedHash =
    verified.kind === "transaction" ? verified.hashHex : verified.multiHashHex;
  if (
    verified.intentId !== privy.intent.intentId ||
    verifiedHash !== privy.intent.hashHex
  ) {
    throw refuse("the verified ticket is not the intent read from Privy.");
  }
  const input = isRecord(request) ? request["input"] : undefined;
  const headers = isRecord(input) ? input["headers"] : undefined;
  if (
    !isRecord(request) ||
    !isRecord(input) ||
    !isRecord(headers) ||
    input["version"] !== 1 ||
    typeof input["timestamp"] !== "number" ||
    typeof request["payloadBase64"] !== "string" ||
    typeof request["signBeforeMs"] !== "number"
  ) {
    throw refuse("it is not a Privy authorization request.");
  }
  if (
    request["intentId"] !== privy.intent.intentId ||
    input["intent_id"] !== privy.intent.intentId
  ) {
    throw refuse("it names another intent than the one read from Privy.");
  }
  if (
    input["method"] !== "POST" ||
    privy.request.method !== "POST" ||
    input["url"] !== privy.request.url ||
    !sameJson(input["body"], privy.request.body)
  ) {
    throw refuse("it is not the request of the intent read from Privy.");
  }
  if (bodyHash(input["body"]) !== verifiedHash) {
    throw refuse("it does not sign the verified hash.");
  }
  if (
    headers["privy-app-id"] !== appId ||
    !Object.keys(headers).every(
      (key) => key === "privy-app-id" || key === "privy-request-expiry",
    )
  ) {
    throw refuse("it is for another Privy app, or carries other headers.");
  }
  // Both are numbers: checked above.
  const timestamp = input["timestamp"] as number;
  const signBeforeMs = request["signBeforeMs"] as number;
  // Exactly the input `@privy-io/node`'s `intents.authorize` builds for this intent: nothing else is signed.
  const expected: Json = {
    version: 1,
    method: "POST",
    url: privy.request.url,
    body: privy.request.body,
    timestamp,
    intent_id: privy.intent.intentId,
    headers: {
      "privy-app-id": appId,
      ...(privy.requestExpiry === undefined
        ? {}
        : { "privy-request-expiry": privy.requestExpiry }),
    },
  };
  if (!sameJson(input, expected)) {
    throw refuse("its input is not exactly the intent's authorization input.");
  }
  if (
    normalizedBase64(request["payloadBase64"]) !==
    authorizationPayloadBase64(expected)
  ) {
    throw refuse("its payload is not the canonical bytes of its input.");
  }
  if (
    !Number.isSafeInteger(timestamp) ||
    Math.abs(now - timestamp) > PRIVY_TIMESTAMP_WINDOW_MS ||
    !Number.isSafeInteger(signBeforeMs) ||
    signBeforeMs <= now ||
    signBeforeMs > timestamp + PRIVY_TIMESTAMP_WINDOW_MS
  ) {
    throw refuse("it is expired, or its timestamp is not current.");
  }
  return request as unknown as ApprovalRequest;
}
