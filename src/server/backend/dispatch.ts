/** One request: the envelope, the op's dispatch, and the error answer with its `onError` report. */

import {
  CantonPrivyCip103Error,
  type CantonPrivyCip103ErrorCategory,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
} from "../../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../../internal/cip103.js";
import { allocateParty } from "./allocate-party.js";
import {
  authenticate,
  authenticateAccount,
  requireOrganizationMark,
} from "./authenticate.js";
import type { BackendContext, Trace } from "./context.js";
import { cantonPrivyCip103HttpStatus, notSubmitted } from "./errors.js";
import { execute } from "./execute.js";
import { ledgerApi } from "./ledger-api.js";
import type { CantonPrivyCip103Response } from "./options.js";
import { organizationAction } from "./organization-op.js";
import { findParty, listParties, prepareParty } from "./parties.js";
import { prepare } from "./prepare.js";

/**
 * The backend's `handle` for one backend context: an async function named `handle` of length 3, the function the
 * backend returns as it is.
 */
export function createHandle<TAuth>(
  ctx: BackendContext<TAuth>,
): (
  body: unknown,
  auth: TAuth,
  handleOptions?: { readonly signal?: AbortSignal },
) => Promise<CantonPrivyCip103Response> {
  return async function handle(
    body: unknown,
    auth: TAuth,
    handleOptions?: { readonly signal?: AbortSignal },
  ): Promise<CantonPrivyCip103Response> {
    const { fail } = ctx;
    const trace: Trace = {};
    const signal = handleOptions?.signal;
    try {
      return {
        status: 200,
        body: { result: await dispatch(ctx, body, auth, trace, signal) },
      };
    } catch (error) {
      const failure =
        error instanceof CantonPrivyCip103Error
          ? error
          : fail(CODES.internalError, "Internal error.", undefined, error);
      report(ctx, failure, trace, auth);
      return {
        status: cantonPrivyCip103HttpStatus(failure.code),
        body: {
          error: {
            code: failure.code,
            message: failure.message,
            ...(failure.data !== undefined ? { data: failure.data } : {}),
          },
        },
      };
    }
  };
}

export function report<TAuth>(
  ctx: BackendContext<TAuth>,
  failure: CantonPrivyCip103Error,
  trace: Trace,
  auth: TAuth,
): void {
  const { causes, options } = ctx;
  const { onError } = options;
  if (!onError) return;
  const category = failure.data?.["category"];
  const cantonErrorId = failure.data?.["cantonErrorId"];
  const cause = causes.get(failure);
  let subject: unknown;
  try {
    subject = options.subjectOf?.(auth);
  } catch {
    subject = undefined;
  }
  try {
    const returned: unknown = onError(
      Object.freeze({
        ...(trace.op !== undefined ? { op: trace.op } : {}),
        ...(trace.partyId !== undefined ? { partyId: trace.partyId } : {}),
        code: failure.code,
        message: failure.message,
        ...(typeof category === "string"
          ? { category: category as CantonPrivyCip103ErrorCategory }
          : {}),
        ...(typeof cantonErrorId === "string" ? { cantonErrorId } : {}),
        ...(typeof subject === "string" ? { subject } : {}),
        ...(cause !== undefined ? { cause } : {}),
      }),
    );
    // An async hook's rejection must not become an unhandled rejection, and the answer does not wait for it.
    if (isRecord(returned) || typeof returned === "function") {
      const then = (returned as { then?: unknown }).then;
      if (typeof then === "function") {
        try {
          (then as (a: unknown, b: (reason: unknown) => void) => unknown).call(
            returned,
            undefined,
            () => undefined,
          );
        } catch {
          // A thenable that throws is the app's problem, not the answer's.
        }
      }
    }
  } catch {
    // The app's logging must not change the answer.
  }
}

export async function dispatch<TAuth>(
  ctx: BackendContext<TAuth>,
  body: unknown,
  auth: TAuth,
  trace: Trace,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  const { onboarding, organization, fail } = ctx;
  if (
    !isRecord(body) ||
    !hasOnlyKeys(body, ["protocol", "version", "op", "account", "params"]) ||
    body["protocol"] !== CANTON_PRIVY_CIP103_PROTOCOL ||
    body["version"] !== CANTON_PRIVY_CIP103_PROTOCOL_VERSION ||
    typeof body["op"] !== "string"
  ) {
    throw fail(CODES.invalidRequest, "Invalid request.");
  }
  const op = body["op"];
  if (
    op !== "prepare" &&
    op !== "execute" &&
    op !== "ledgerApi" &&
    op !== "prepareParty" &&
    op !== "allocateParty" &&
    op !== "findParty" &&
    op !== "listParties" &&
    op !== "organizationAction"
  ) {
    throw fail(CODES.methodNotFound, "Unknown operation.");
  }
  trace.op = op;
  const claimedAccount = body["account"];
  if (
    isRecord(claimedAccount) &&
    isBoundedIdentifier(claimedAccount["partyId"])
  ) {
    trace.partyId = claimedAccount["partyId"];
  }
  const params = body["params"];
  if (op === "organizationAction") {
    if (!organization) {
      throw fail(CODES.methodNotFound, "Organization approval is not offered.");
    }
    try {
      return await organizationAction(
        ctx,
        organization,
        await authenticate(ctx, body["account"], auth, op),
        params,
        auth,
      );
    } catch (error) {
      // A decision submits nothing (an expired token stays -32002: the operation may have executed earlier).
      throw notSubmitted(ctx, error);
    }
  }
  if (op === "listParties") {
    if (!onboarding) {
      throw fail(CODES.methodNotFound, "Party listing is not offered.");
    }
    try {
      return await listParties(
        ctx,
        onboarding,
        await authenticate(ctx, body["account"], auth, op),
        params,
        signal,
      );
    } catch (error) {
      // A listing submits nothing.
      throw notSubmitted(ctx, error);
    }
  }
  if (op === "findParty") {
    if (!onboarding) {
      throw fail(CODES.methodNotFound, "Party lookup is not offered.");
    }
    try {
      return await findParty(
        ctx,
        onboarding,
        await authenticate(ctx, body["account"], auth, op),
        params,
        auth,
      );
    } catch (error) {
      // A lookup submits nothing.
      throw notSubmitted(ctx, error);
    }
  }
  if (op === "prepareParty" || op === "allocateParty") {
    if (!onboarding) {
      throw fail(CODES.methodNotFound, "Party onboarding is not offered.");
    }
    if (op === "prepareParty") {
      try {
        const { account, organizationAccount } = await authenticateAccount(
          ctx,
          body["account"],
          auth,
          op,
        );
        requireOrganizationMark(ctx, organizationAccount, op, params);
        return await prepareParty(ctx, onboarding, account, params, auth);
      } catch (error) {
        // Preparing a party submits nothing.
        throw notSubmitted(ctx, error);
      }
    }
    const progress = { handedToLedger: false };
    try {
      const { account, organizationAccount } = await authenticateAccount(
        ctx,
        body["account"],
        auth,
        op,
      );
      requireOrganizationMark(ctx, organizationAccount, op, params);
      return await allocateParty(
        ctx,
        onboarding,
        account,
        params,
        progress,
        auth,
        signal,
      );
    } catch (error) {
      throw progress.handedToLedger ? error : notSubmitted(ctx, error);
    }
  }
  if (op === "execute") {
    const progress = { handedToLedger: false };
    try {
      const { account, organizationAccount } = await authenticateAccount(
        ctx,
        body["account"],
        auth,
        op,
      );
      return await execute(
        ctx,
        account,
        params,
        progress,
        auth,
        organizationAccount,
      );
    } catch (error) {
      throw progress.handedToLedger ? error : notSubmitted(ctx, error);
    }
  }
  if (op === "prepare") {
    try {
      const { account, organizationAccount } = await authenticateAccount(
        ctx,
        body["account"],
        auth,
        op,
      );
      requireOrganizationMark(ctx, organizationAccount, op, params);
      return await prepare(ctx, account, params, auth);
    } catch (error) {
      // Preparing submits nothing.
      throw notSubmitted(ctx, error);
    }
  }
  return ledgerApi(
    ctx,
    await authenticate(ctx, body["account"], auth, op),
    params,
  );
}
