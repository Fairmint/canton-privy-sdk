/**
 * The durable attribution of an organization proposal's signature approvals, kept in the backend's replay store.
 *
 * A member's browser signature is made with a key Privy holds for them and never exposes, so whose approval Privy
 * counts is known only after the SDK relayed it. Before relaying a signature approval of a transaction or party
 * proposal, the SDK holds the operation (`organizationAction` `hold`): the hold is a one-shot claim of its own key, per
 * member and attempt, so it survives a crash, a lost answer, an abort and every other instance. `execute` and
 * `allocateParty` refuse the operation while any of its members' holds is undecided, and for good once a mismatch was
 * recorded. The SDK decides each hold after Privy answered: `release` (Privy counted exactly the named member, or
 * nobody) or `close` with `reason: "attribution-mismatch"` (Privy counted someone else), which records the mismatch
 * and closes the operation. A hold the SDK never decides keeps the operation from executing until it expires.
 */

import { canonicalPrivyUserId } from "../../core/privy-keys.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type { CantonPrivyPreparedOperation } from "../../core/wire.js";
import type { BackendContext } from "./context.js";

/** How many signature approvals one member may relay for one operation (each attempt is held until decided). */
export const MAX_SIGNATURE_ATTEMPTS = 4;

/** The replay-store key of a member's attempt's hold (`hold`) or of its decision (`done`). */
export function attemptKey(
  claimKey: string,
  part: "hold" | "done",
  userId: string,
  attempt: number,
): string {
  return `${claimKey}:attribution:${part}:${attempt}:${canonicalPrivyUserId(userId)}`;
}

/** The replay-store key recording that a signature approval of the operation was misattributed. */
export function mismatchKey(claimKey: string): string {
  return `${claimKey}:attribution:mismatch`;
}

/** The store's `isClaimed`, strictly: exactly `true` or `false`, else it throws (never read as unclaimed). */
export async function isClaimedStrict<TAuth>(
  ctx: BackendContext<TAuth>,
  key: string,
): Promise<boolean> {
  const { isClaimed } = ctx.replayStore;
  if (typeof isClaimed !== "function") {
    throw new Error("The replay store has no isClaimed.");
  }
  const answer: unknown = await isClaimed.call(ctx.replayStore, {
    operationId: key,
  });
  if (answer !== true && answer !== false) {
    throw new Error("The replay store's isClaimed did not answer a boolean.");
  }
  return answer;
}

/**
 * Why the operation may not execute (or its party be allocated) now, from its signature approvals' attribution:
 * a recorded mismatch (`attribution: "mismatch"`, for good), or a member's hold the SDK has not decided yet
 * (`attribution: "pending"`, for now). Both are -32602 with `submitted: false`, before the claim, so the operation stays
 * unclaimed. Undefined when nothing holds it. A store without `isClaimed` holds nothing (`hold` refuses it), and a store
 * that fails to answer refuses the operation (`submitted: false`): it is never executed unchecked.
 */
export async function attributionRefusal<TAuth>(
  ctx: BackendContext<TAuth>,
  claimKey: string,
  members: readonly string[],
  operationId: string,
): Promise<CantonProviderError | undefined> {
  const { fail } = ctx;
  if (typeof ctx.replayStore.isClaimed !== "function") return undefined;
  try {
    if (await isClaimedStrict(ctx, mismatchKey(claimKey))) {
      return fail(
        CODES.invalidInput,
        "Privy counted a signature approval of this operation as another member's than the one it named; nothing was submitted, and it can never be.",
        {
          category: "not-allowed",
          attribution: "mismatch",
          operationId,
          submitted: false,
        },
      );
    }
    for (const userId of new Set(members.map(canonicalPrivyUserId))) {
      for (let attempt = 0; attempt < MAX_SIGNATURE_ATTEMPTS; attempt += 1) {
        if (
          !(await isClaimedStrict(
            ctx,
            attemptKey(claimKey, "hold", userId, attempt),
          ))
        ) {
          break;
        }
        if (
          !(await isClaimedStrict(
            ctx,
            attemptKey(claimKey, "done", userId, attempt),
          ))
        ) {
          return fail(
            CODES.invalidInput,
            "A member's signature approval of this operation has not been attributed yet; nothing was submitted.",
            {
              category: "not-allowed",
              attribution: "pending",
              operationId,
              submitted: false,
            },
          );
        }
      }
    }
  } catch (error) {
    return fail(
      CODES.internalError,
      "The attribution of this operation's approvals could not be read; nothing was submitted.",
      { submitted: false },
      error,
    );
  }
  return undefined;
}

/**
 * Holds the operation for one signature approval by `userId` (a member of `members`), before the SDK relays it: the
 * attempt's number, the first not yet held. Refused (`submitted: false`, nothing relayed) without `isClaimed`, once a
 * mismatch was recorded, while an earlier attempt by the member is undecided (in flight, or its answer lost), and once
 * the member's attempts are exhausted. -32002 when the operation is already claimed (closed or submitted).
 */
export async function holdSignatureApproval<TAuth>(
  ctx: BackendContext<TAuth>,
  claimKey: string,
  members: readonly string[],
  userId: string,
  operation: CantonPrivyPreparedOperation,
): Promise<number> {
  const { fail, badParams, replayStore } = ctx;
  if (typeof replayStore.isClaimed !== "function") {
    throw fail(
      CODES.invalidInput,
      "Signature approvals of an organization's transaction or party need a replay store with isClaimed; approve with an access token instead.",
      { category: "not-allowed", submitted: false },
    );
  }
  const member = canonicalPrivyUserId(userId);
  if (!members.some((id) => canonicalPrivyUserId(id) === member)) {
    throw badParams(
      "The approver is not a member of the organization's signers.",
    );
  }
  const refuse = (message: string, attribution?: "mismatch" | "pending") =>
    fail(CODES.invalidInput, message, {
      category: "not-allowed",
      ...(attribution !== undefined ? { attribution } : {}),
      operationId: operation.operationId,
      submitted: false,
    });
  try {
    if (await isClaimedStrict(ctx, claimKey)) {
      throw new CantonProviderError(
        CODES.resourceUnavailable,
        "This operation was already closed or submitted; its outcome is unknown.",
        { operationId: operation.operationId },
      );
    }
    if (await isClaimedStrict(ctx, mismatchKey(claimKey))) {
      throw refuse(
        "Privy counted a signature approval of this operation as another member's than the one it named; it can no longer be approved.",
        "mismatch",
      );
    }
    for (let attempt = 0; attempt < MAX_SIGNATURE_ATTEMPTS; attempt += 1) {
      const hold = attemptKey(claimKey, "hold", member, attempt);
      if (!(await isClaimedStrict(ctx, hold))) {
        if ((await replayStore.claim({ operationId: hold })) === true) {
          return attempt;
        }
        throw refuse(
          "Another signature approval by this member is in flight; nothing was relayed.",
          "pending",
        );
      }
      if (
        !(await isClaimedStrict(
          ctx,
          attemptKey(claimKey, "done", member, attempt),
        ))
      ) {
        throw refuse(
          "An earlier signature approval by this member has not been attributed (it is in flight, or its answer was lost); nothing was relayed.",
          "pending",
        );
      }
    }
    throw refuse(
      "This member relayed as many signature approvals of this operation as it may; approve with an access token instead.",
    );
  } catch (error) {
    if (error instanceof CantonProviderError) throw error;
    throw fail(
      CODES.internalError,
      "The signature approval could not be held; nothing was relayed.",
      { submitted: false },
      error,
    );
  }
}

/** The attempt's hold must exist: `release` and an attribution-mismatch `close` decide only a hold the SDK placed. */
export async function assertHeld<TAuth>(
  ctx: BackendContext<TAuth>,
  claimKey: string,
  userId: string,
  attempt: number,
): Promise<void> {
  const { badParams, fail } = ctx;
  let held: boolean;
  try {
    held = await isClaimedStrict(
      ctx,
      attemptKey(claimKey, "hold", userId, attempt),
    );
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The signature approval's hold could not be read.",
      { submitted: false },
      error,
    );
  }
  if (!held) {
    throw badParams(
      "No signature approval of this operation is held for this member and attempt.",
    );
  }
}

/** Records one claim in the store (`true` or `false` both mean it is recorded); a store failure is -32603. */
export async function record<TAuth>(
  ctx: BackendContext<TAuth>,
  key: string,
  message: string,
): Promise<void> {
  const { fail, replayStore } = ctx;
  let answer: unknown;
  try {
    answer = await replayStore.claim({ operationId: key });
  } catch (error) {
    throw fail(CODES.internalError, message, { submitted: false }, error);
  }
  if (answer !== true && answer !== false) {
    throw fail(CODES.internalError, message, { submitted: false });
  }
}
