/**
 * Reads the Privy intent a member is asked to approve, in their own browser and with their own token: the app's server
 * built the proposal, so its copy of the intent proves nothing. Plain `fetch`; no Privy SDK.
 */

import { CantonPrivyError } from "../core/errors.js";
import { boundedRetryAfterMs } from "../core/privy-limits.js";
import { isRecord } from "../internal/cip103.js";
import type { CantonPrivyOrganizationIntent } from "../internal/organization-ticket.js";
import type { CantonPrivyOrganizationIntentRequest } from "./organization-approval.js";

const PRIVY_API = "https://api.privy.io";
/** A transaction's hash (32 bytes) or a topology's multi-hash (34). */
const HASH_HEX = /^(?:0x)?([0-9a-fA-F]{64}(?:[0-9a-fA-F]{4})?)$/u;

/** What {@link readCantonPrivyOrganizationIntent} takes. */
export interface ReadCantonPrivyOrganizationIntentOptions {
  /** The ticket's `intentId`. */
  readonly intentId: string;
  /** This app's Privy app ID. */
  readonly appId: string;
  /** The signed-in member's Privy access token (`usePrivy().getAccessToken()`). It goes to Privy only. */
  readonly accessToken: string;
  /** Stops the read (`SIGNING_ABORTED`). */
  readonly signal?: AbortSignal;
  /** Defaults to the global `fetch`. */
  readonly fetch?: typeof fetch;
}

/** A pending intent as Privy showed it to the member. */
export interface CantonPrivyOrganizationIntentAsRead {
  /** What `verifyCantonPrivyOrganizationTicket` takes as `intent`. */
  readonly intent: CantonPrivyOrganizationIntent;
  /** What `signCantonPrivyOrganizationApproval` takes as `intentRequest`. */
  readonly intentRequest: CantonPrivyOrganizationIntentRequest;
}

/**
 * Reads a proposal's intent from Privy (`GET /v1/intents/<id>`), for `verifyCantonPrivyOrganizationTicket` and
 * `signCantonPrivyOrganizationApproval`. Call it in the member's browser, never on the server.
 *
 * Privy shows a user only the intents they created, must approve or have signed: any other is `SIGNER_PARTY_MISMATCH`.
 * A refused token is `PRIVY_IDENTITY_REQUIRED`, an intent that is no longer pending `STATE_CONFLICT` (its
 * `safeContext.status` is Privy's), and an intent that signs no hash (a signers change) `PRIVY_INVALID_RESPONSE`.
 * `PRIVY_UNAVAILABLE` and `PRIVY_RATE_LIMITED` are retryable. It only reads, so every outcome is `not-submitted`.
 */
export async function readCantonPrivyOrganizationIntent(
  options: ReadCantonPrivyOrganizationIntentOptions,
): Promise<CantonPrivyOrganizationIntentAsRead> {
  if (
    !isRecord(options as unknown) ||
    ![options.intentId, options.appId, options.accessToken].every(
      (value) => typeof value === "string" && value.length > 0,
    )
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "readCantonPrivyOrganizationIntent takes { intentId, appId, accessToken }.",
    );
  }
  const { intentId, appId, accessToken, signal } = options;
  let response: Response;
  let raw: unknown;
  try {
    // Called as a global: a browser's fetch refuses any other receiver.
    const read: typeof fetch =
      options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    response = await read(
      `${PRIVY_API}/v1/intents/${encodeURIComponent(intentId)}`,
      {
        headers: {
          "privy-app-id": appId,
          authorization: `Bearer ${accessToken}`,
        },
        ...(signal ? { signal } : {}),
      },
    );
    raw = response.ok
      ? await response.json().catch((error: unknown) => {
          // A body that is not JSON is refused below; one that was cut off is not an answer.
          if (error instanceof SyntaxError) return undefined;
          throw error;
        })
      : undefined;
  } catch (cause) {
    if (signal?.aborted) {
      throw new CantonPrivyError(
        "SIGNING_ABORTED",
        "transport",
        "Reading the proposal from Privy was cancelled.",
        { cause },
      );
    }
    throw unavailable(cause);
  }
  if (!response.ok) throw refusal(response);
  const details = isRecord(raw) ? raw["request_details"] : undefined;
  const status = isRecord(raw) ? raw["status"] : undefined;
  if (
    !isRecord(raw) ||
    raw["intent_id"] !== intentId ||
    raw["intent_type"] !== "RAW_SIGN" ||
    typeof status !== "string" ||
    typeof raw["resource_id"] !== "string" ||
    raw["resource_id"] === "" ||
    !isRecord(details) ||
    typeof details["method"] !== "string" ||
    typeof details["url"] !== "string"
  ) {
    throw invalid("Privy's answer is not this proposal's signature intent.");
  }
  if (status !== "pending") {
    throw new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      "The proposal is no longer pending at Privy: there is nothing to approve.",
      { safeContext: { status: status.slice(0, 64) } },
    );
  }
  const { method, url, body } = details;
  const params = isRecord(body) ? body["params"] : undefined;
  const hash = isRecord(params) ? params["hash"] : undefined;
  const hashHex = typeof hash === "string" ? HASH_HEX.exec(hash)?.[1] : null;
  if (!hashHex) throw invalid("Privy's intent names no hash.");
  const expiresAt = raw["expires_at"];
  const custom = raw["custom_expiry"] === true;
  if (custom && !Number.isSafeInteger(expiresAt)) {
    throw invalid("Privy's intent has a custom expiry but no expires_at.");
  }
  return Object.freeze({
    intent: Object.freeze({
      intentId,
      walletId: raw["resource_id"],
      hashHex: hashHex.toLowerCase(),
    }),
    intentRequest: Object.freeze({
      method,
      url,
      body,
      // The `privy-request-expiry` header the member's signature covers, as `intents.authorize` builds it.
      ...(custom ? { requestExpiry: String(expiresAt) } : {}),
    }),
  });
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("PRIVY_INVALID_RESPONSE", "transport", message, {
    outcome: "not-submitted",
  });
}

function unavailable(cause?: unknown): CantonPrivyError {
  return new CantonPrivyError(
    "PRIVY_UNAVAILABLE",
    "transport",
    "Privy did not answer with the proposal; try again.",
    {
      retryable: true,
      outcome: "not-submitted",
      ...(cause === undefined ? {} : { cause }),
    },
  );
}

function refusal(response: Response): CantonPrivyError {
  const { status } = response;
  if (status === 401 || status === 403) {
    return new CantonPrivyError(
      "PRIVY_IDENTITY_REQUIRED",
      "identity",
      "Privy refused the member's access token: sign in again.",
    );
  }
  if (status === 404) {
    return new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "identity",
      "Privy shows this member no such proposal: they are not one of its approvers.",
      { safeContext: { reason: "intent" } },
    );
  }
  if (status === 429) {
    const retryAfterMs = boundedRetryAfterMs(
      response.headers.get("retry-after"),
    );
    return new CantonPrivyError(
      "PRIVY_RATE_LIMITED",
      "transport",
      "Privy rate-limited the read; try again later.",
      {
        retryable: true,
        ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
      },
    );
  }
  return status >= 500 ? unavailable() : invalid("Privy refused the read.");
}
