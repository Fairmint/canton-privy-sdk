/**
 * A member's approval of an organization proposal, signed in their own browser: no access token leaves the device.
 * Pure and structural over Privy's `useAuthorizationSignature()` (react-auth and Expo); no server code, no Privy SDK.
 */

import { CantonPrivyError } from "../core/errors.js";
import { PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS } from "../core/privy-limits.js";
import type { PrivyAuthorizationRequest } from "../core/wire-organization.js";
import { isRecord } from "../internal/cip103.js";
import {
  authorizationRequestHash,
  type CantonPrivyOrganizationTicketCheck,
  readPrivyAuthorizationRequest,
  sameJson,
} from "../internal/organization-ticket.js";
import {
  classifyPrivySignRejection,
  privySignFailureError,
} from "../internal/privy-decline.js";

/**
 * The Privy intent's request, as the member read it from Privy (`GET /v1/intents/<id>` with their own token), never as
 * the app's server relayed it.
 */
export interface CantonPrivyOrganizationIntentRequest {
  /** `request_details.method`: `POST` for a raw-sign intent. */
  readonly method: string;
  /** `request_details.url`. */
  readonly url: string;
  /** `request_details.body`. */
  readonly body: unknown;
  /** `String(expires_at)` when the intent has a custom expiry (`custom_expiry`), absent otherwise. */
  readonly requestExpiry?: string;
}

/** What {@link signCantonPrivyOrganizationApproval} takes. */
export interface SignCantonPrivyOrganizationApprovalOptions {
  /** `server.organization(spec).approvalRequest(ticket)`, as the app's server relayed it: untrusted, checked here. */
  readonly request: unknown;
  /**
   * What `verifyCantonPrivyOrganizationTicket` returned for this proposal, against the intent as read from Privy: the
   * request must be that intent's, over that hash. Show its `description` to the member before they approve.
   */
  readonly verified: CantonPrivyOrganizationTicketCheck;
  /**
   * The intent's request as the member read it from Privy, alongside the intent passed to
   * `verifyCantonPrivyOrganizationTicket`. The relayed request must carry exactly this URL, body and expiry header.
   */
  readonly intentRequest: CantonPrivyOrganizationIntentRequest;
  /** This app's Privy app ID (the one the page signs in with). The relayed request must name it. */
  readonly appId: string;
  /**
   * Privy's `useAuthorizationSignature().generateAuthorizationSignature` (`@privy-io/react-auth` or `@privy-io/expo`):
   * signs the request with the member's own authorization key, after Privy's own prompt (and MFA, when enrolled).
   */
  readonly generateAuthorizationSignature: (
    input: PrivyAuthorizationRequest["input"],
  ) => Promise<{ readonly signature: string }>;
  /**
   * The signed-in member's Privy user ID (`usePrivy().user.id`, with or without `did:privy:`), relayed with the
   * signature. The server cannot tell whose a signature is before Privy counts it: it checks afterwards that Privy
   * counted exactly this member, and refuses the proposal otherwise (`APPROVAL_ATTRIBUTION_MISMATCH`).
   */
  readonly userId: string;
  /** The clock, in milliseconds since the epoch. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/** A member's approval to relay to the app's server: `approve(ticket, { userId, signature, timestamp })`. */
export interface CantonPrivyOrganizationApprovalSignature {
  /** The member's Privy user ID, as `userId` was given. */
  readonly userId: string;
  /** Privy's authorization signature, base64: relay it unchanged. */
  readonly signature: string;
  /** The signed request's timestamp, in Unix milliseconds: relay it unchanged. */
  readonly timestamp: number;
}

/**
 * Signs a member's approval of an organization proposal in their browser: verify, then sign, then relay only the
 * signature with the member's user ID and the timestamp (no access token). Call it after `verifyCantonPrivyOrganizationTicket` checked the ticket against the intent read from Privy
 * (pass its result as `verified`), and once the member chose to approve what its `description` says.
 *
 * Refuses before anything is signed: a request that is not a Privy authorization request (`INVALID_SIGNING_REQUEST`);
 * one for another intent, another method or another hash than `verified`, or whose URL, body or expiry header differ
 * from `intentRequest`, or that names another app than `appId` (`SIGNER_PARTY_MISMATCH`, so an approval never signs
 * anything the member did not see); a request past its `signBeforeMs` or a proposal past its expiry, or a
 * request timestamped more than 5 minutes from this device's clock (`SIGNING_REQUEST_EXPIRED`: ask the server for a
 * fresh request). A member who cancels Privy's prompt or MFA, or a Privy refusal, is the error Privy's failure maps to
 * (`USER_REJECTED`, `PRIVY_MFA_REQUIRED`, `PRIVY_MFA_FAILED`, ...), outcome `not-submitted`.
 *
 * Transactions and party proposals only: a signers change's request (`PATCH`) is refused, since no browser check of a
 * signers ticket exists yet; approve a signers change on the server with the member's token or the app's key.
 */
export async function signCantonPrivyOrganizationApproval(
  options: SignCantonPrivyOrganizationApprovalOptions,
): Promise<CantonPrivyOrganizationApprovalSignature> {
  if (
    !isRecord(options as unknown) ||
    typeof options.generateAuthorizationSignature !== "function" ||
    !isRecord(options.intentRequest as unknown) ||
    typeof options.intentRequest.method !== "string" ||
    typeof options.intentRequest.url !== "string" ||
    (options.intentRequest.requestExpiry !== undefined &&
      typeof options.intentRequest.requestExpiry !== "string") ||
    typeof options.appId !== "string" ||
    options.appId.length === 0 ||
    typeof options.userId !== "string" ||
    options.userId.length === 0 ||
    options.userId.length > 256 ||
    /\s/u.test(options.userId)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "signCantonPrivyOrganizationApproval takes { request, verified, intentRequest, appId, userId, generateAuthorizationSignature }.",
    );
  }
  const { userId, intentRequest, appId } = options;
  const request = readPrivyAuthorizationRequest(options.request);
  const verified = readVerified(options.verified);
  const mismatch = (
    reason: "intent" | "hash" | "request" | "app",
    message: string,
  ) =>
    new CantonPrivyError("SIGNER_PARTY_MISMATCH", "verify", message, {
      safeContext: { reason },
    });
  if (request.intentId !== verified.intentId) {
    throw mismatch(
      "intent",
      "The approval request is for another intent than the verified ticket's.",
    );
  }
  if (
    request.input.method !== "POST" ||
    authorizationRequestHash(request) !== verified.hashHex
  ) {
    throw mismatch(
      "hash",
      "The approval request does not sign the verified ticket's hash.",
    );
  }
  // The whole request, not just its hash: Privy's signature covers the URL, body and headers too.
  if (
    intentRequest.method !== "POST" ||
    request.input.url !== intentRequest.url ||
    !sameJson(request.input.body, intentRequest.body) ||
    request.input.headers["privy-request-expiry"] !==
      intentRequest.requestExpiry
  ) {
    throw mismatch(
      "request",
      "The approval request is not the request of the intent read from Privy.",
    );
  }
  if (request.input.headers["privy-app-id"] !== appId) {
    throw mismatch("app", "The approval request is for another Privy app.");
  }
  const now = (options.now ?? Date.now)();
  if (
    now >= request.signBeforeMs ||
    now >= verified.expiresAtMs ||
    Math.abs(now - request.input.timestamp) >
      PRIVY_AUTHORIZATION_SIGNATURE_WINDOW_MS
  ) {
    throw new CantonPrivyError(
      "SIGNING_REQUEST_EXPIRED",
      "verify",
      "The approval request or its proposal expired, or this device's clock is far from the server's; ask for a fresh request.",
      { safeContext: { reason: "expired" } },
    );
  }
  let signed: unknown;
  try {
    signed = await options.generateAuthorizationSignature(request.input);
  } catch (error) {
    // The member cancelling Privy's prompt or MFA is a decline, never a retryable failure (as around signRawHash).
    const rejection = classifyPrivySignRejection(error);
    if (rejection !== "failure") {
      throw new CantonPrivyError(
        "USER_REJECTED",
        "browser-sign",
        "The member cancelled Privy's verification; nothing was signed.",
        {
          cause: error,
          outcome: "not-submitted",
          safeContext: { declinedIn: rejection.declinedIn },
        },
      );
    }
    throw privySignFailureError(error);
  }
  const signature = isRecord(signed) ? signed["signature"] : undefined;
  if (
    typeof signature !== "string" ||
    !/^[A-Za-z0-9+/]{1,1024}={0,2}$/u.test(signature)
  ) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "raw-sign",
      "Privy returned an invalid authorization signature.",
    );
  }
  return Object.freeze({
    userId,
    signature,
    timestamp: request.input.timestamp,
  });
}

/** The verified ticket's intent, hash (lowercase hex) and expiry, from either kind of check. */
function readVerified(value: unknown): {
  readonly intentId: string;
  readonly hashHex: string;
  readonly expiresAtMs: number;
} {
  const kind = isRecord(value) ? value["kind"] : undefined;
  const intentId = isRecord(value) ? value["intentId"] : undefined;
  const hash = isRecord(value)
    ? kind === "transaction"
      ? value["hashHex"]
      : value["multiHashHex"]
    : undefined;
  const expiresAtMs = isRecord(value) ? value["expiresAtMs"] : undefined;
  if (
    (kind !== "transaction" && kind !== "party") ||
    typeof intentId !== "string" ||
    typeof hash !== "string" ||
    !/^[0-9a-f]{64}(?:[0-9a-f]{4})?$/u.test(hash) ||
    typeof expiresAtMs !== "number"
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "verified must be what verifyCantonPrivyOrganizationTicket returned.",
      { safeContext: { reason: "input" } },
    );
  }
  return { intentId, hashHex: hash, expiresAtMs };
}
