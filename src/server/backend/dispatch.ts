/** One request: the envelope, the op's dispatch, and the error answer with its `onError` report. */

import { isCantonPrivyErrorCategory } from "../../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import { RPC_PROTOCOL, PROTOCOL_VERSION } from "../../core/wire.js";
import { readBackendCode } from "../../internal/backend-codes.js";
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
import type { CantonPrivyPolicyDecision } from "../../core/policy-types.js";
import type { BackendContext, Trace } from "./context.js";
import { newTrace, refusedDecisions } from "./decisions.js";
import { failureHttpStatus, notSubmitted } from "./errors.js";
import { execute } from "./execute.js";
import { ledgerApi } from "./ledger-api.js";
import type { CantonPrivyRpcResponse } from "./options.js";
import { organizationAction } from "./organization-op.js";
import { findParty, listParties, prepareParty } from "./parties.js";
import { prepare } from "./prepare.js";

/**
 * The backend's `handle` for one backend context: an async function named `handle` of length 3, the function the
 * backend returns as it is. `decisions` are the policy decisions taken before it (`policy.writes`), which start the
 * request's trace.
 */
export function createHandle<TAuth>(ctx: BackendContext<TAuth>): (
  body: unknown,
  auth: TAuth,
  handleOptions?: {
    readonly signal?: AbortSignal;
    readonly decisions?: readonly CantonPrivyPolicyDecision[];
  },
) => Promise<CantonPrivyRpcResponse> {
  return async function handle(
    body: unknown,
    auth: TAuth,
    handleOptions?: {
      readonly signal?: AbortSignal;
      readonly decisions?: readonly CantonPrivyPolicyDecision[];
    },
  ): Promise<CantonPrivyRpcResponse> {
    const { fail } = ctx;
    const trace = newTrace(handleOptions?.decisions);
    // The request's own context: the policy steps record their answers on its trace.
    const requestCtx: BackendContext<TAuth> = { ...ctx, trace };
    const signal = handleOptions?.signal;
    try {
      return {
        status: 200,
        body: {
          result: await dispatch(requestCtx, body, auth, trace, signal),
        },
      };
    } catch (error) {
      const failure =
        error instanceof CantonProviderError
          ? error
          : fail(CODES.internalError, "Internal error.", undefined, error);
      report(ctx, failure, trace, auth);
      return {
        status: failureHttpStatus(failure),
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
  failure: CantonProviderError,
  trace: Trace,
  auth: TAuth,
): void {
  const category = failure.data?.["category"];
  const cantonErrorId = failure.data?.["cantonErrorId"];
  const backendCode = readBackendCode(failure.data);
  const cause = ctx.causes.get(failure);
  const subject = ctx.subjectOf(auth);
  const decisions = refusedDecisions(trace.decisions);
  ctx.emit({
    ...(trace.op !== undefined ? { op: trace.op } : {}),
    ...(trace.partyId !== undefined ? { partyId: trace.partyId } : {}),
    code: failure.code,
    message: failure.message,
    status: failureHttpStatus(failure),
    ...(isCantonPrivyErrorCategory(category) ? { category } : {}),
    ...(backendCode !== undefined ? { backendCode } : {}),
    ...(typeof cantonErrorId === "string" ? { cantonErrorId } : {}),
    ...(subject !== undefined ? { subject } : {}),
    ...(cause !== undefined ? { cause } : {}),
    ...(decisions !== undefined ? { decisions } : {}),
  });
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
    body["protocol"] !== RPC_PROTOCOL ||
    body["version"] !== PROTOCOL_VERSION ||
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
        signal,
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
        return await prepareParty(
          ctx,
          onboarding,
          account,
          params,
          auth,
          signal,
        );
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
    // Never the request's signal: a signed operation is not abandoned halfway because the caller went away.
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
      return await prepare(ctx, account, params, auth, signal);
    } catch (error) {
      // Preparing submits nothing.
      throw notSubmitted(ctx, error);
    }
  }
  return ledgerApi(
    ctx,
    await authenticate(ctx, body["account"], auth, op),
    params,
    signal,
  );
}
