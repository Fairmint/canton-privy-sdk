/** The policy decision trace of one request: each step's answer, in order, for `onError` when a step refused. */

import type {
  CantonPrivyPolicyDecision,
  CantonPrivyPolicyRefusalCode,
  CantonPrivyPolicyStep,
} from "../../core/policy-types.js";
import { CantonProviderError } from "../../core/rpc-errors.js";
import type { BackendContext, Trace } from "./context.js";

/** Records one step's answer on the request's trace (a no-op outside a request, such as the server's own context). */
export function recordDecision<TAuth>(
  ctx: BackendContext<TAuth>,
  step: CantonPrivyPolicyStep,
  refusal?: {
    readonly code: CantonPrivyPolicyRefusalCode;
    readonly reason?: string | undefined;
  },
): void {
  ctx.trace?.decisions.push(decision(step, refusal));
}

export function decision(
  step: CantonPrivyPolicyStep,
  refusal?: {
    readonly code: CantonPrivyPolicyRefusalCode;
    readonly reason?: string | undefined;
  },
): CantonPrivyPolicyDecision {
  return Object.freeze(
    refusal === undefined
      ? { step, allowed: true }
      : {
          step,
          allowed: false,
          code: refusal.code,
          ...(refusal.reason !== undefined ? { reason: refusal.reason } : {}),
        },
  );
}

/**
 * Runs a step that throws its own refusal (the organization actor check): allowed when it returns. A refusal is
 * `THREW` when the error carries the hook's own failure as its cause, else `DENIED`.
 */
export async function tracedStep<TAuth, T>(
  ctx: BackendContext<TAuth>,
  step: CantonPrivyPolicyStep,
  run: () => Promise<T>,
): Promise<T> {
  let result: T;
  try {
    result = await run();
  } catch (error) {
    recordDecision(ctx, step, {
      code:
        error instanceof CantonProviderError && ctx.causes.has(error)
          ? "THREW"
          : "DENIED",
    });
    throw error;
  }
  recordDecision(ctx, step);
  return result;
}

/** The decisions `onError` receives: the request's, when its last step refused; otherwise none (no policy refused). */
export function refusedDecisions(
  decisions: readonly CantonPrivyPolicyDecision[],
): readonly CantonPrivyPolicyDecision[] | undefined {
  const last = decisions.at(-1);
  if (last === undefined || last.allowed) return undefined;
  return Object.freeze([...decisions]);
}

/** A trace for one request, starting from the decisions taken before the backend (`policy.writes`). */
export function newTrace(
  decisions: readonly CantonPrivyPolicyDecision[] = [],
): Trace {
  return { decisions: [...decisions] };
}
