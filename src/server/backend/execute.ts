/** `execute`: a signed submission verified and executed on the ledger. */

import type { PreparedTransactionMetadata } from "@fairmint/canton-protocol/transaction";
import type { Cip103Account } from "../../core/cip103-types.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type {
  CantonPrivyRpcOps,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import {
  isBoundedIdentifier,
  isRecord,
  parseCip103Commands,
  parseCip103DisclosedContracts,
} from "../../internal/cip103.js";
import type { VerifiedCantonPrivySubmission } from "../../internal/issuer.js";
import { signsMaxRecordTime } from "../../internal/hashing-schemes.js";
import { MAX_PREPARED_TTL_MS } from "../../internal/lifetime.js";
import { readPreparedExternalCalls } from "../../internal/prepared-transaction.js";
import { HASHING_SCHEMES } from "../ledger-shared.js";
import { checkPreparedTransaction, microsOf } from "../prepared-hash.js";
import { isClaimedStrict } from "./attribution.js";
import { readSubmission } from "./authenticate.js";
import type { BackendContext, Cip103SubmissionState } from "./context.js";
import {
  executeFailure,
  isPrivyOutageFailure,
  outcomeUnknown,
  verificationFailure,
} from "./errors.js";
import { CLOCK_SKEW_MS } from "./options.js";
import {
  assertActor,
  organizationTarget,
  signersChanged,
  assertAttributed,
  supersededOperation,
} from "./organization-op.js";
import {
  assertCommandAllowed,
  externalCallRefusal,
  type CommandCheck,
} from "./prepare.js";
import { tracedStep } from "./decisions.js";

/**
 * Execute's check of the transaction's times against the operation (a forged or buggy token), the first field that
 * does not fit or undefined. Prepare issued the operation after the participant answered, and its expiry is at most
 * the prepare request's time plus a lifetime of at most {@link MAX_PREPARED_TTL_MS} (another instance may
 * have prepared it), so a genuine `preparationTime` lies in `[expiresAt - MAX_PREPARED_TTL_MS - skew,
 * issuedAt + skew]`. Under this backend's V3 or V4 the transaction must carry a `maxRecordTime`, and any `maxRecordTime`
 * must be no later than the operation's expiry (prepare clamped the expiry to it, to the millisecond).
 */
export function preparedOperationTimesMismatch<TAuth>(
  ctx: BackendContext<TAuth>,
  metadata: PreparedTransactionMetadata,
  operation: { readonly issuedAt: string; readonly expiresAt: string },
): "preparationTime" | "maxRecordTime" | undefined {
  const { hashingSchemeVersion } = ctx;
  const issuedAtMs = Date.parse(operation.issuedAt);
  const expiresAtMs = Date.parse(operation.expiresAt);
  if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs)) {
    return "preparationTime";
  }
  const preparation = metadata.preparationTimeMicros;
  if (
    preparation <= 0n ||
    preparation < microsOf(expiresAtMs - MAX_PREPARED_TTL_MS - CLOCK_SKEW_MS) ||
    preparation > microsOf(issuedAtMs + CLOCK_SKEW_MS)
  ) {
    return "preparationTime";
  }
  const maxRecordTime = metadata.maxRecordTimeMicros;
  if (maxRecordTime === undefined) {
    return signsMaxRecordTime(hashingSchemeVersion)
      ? "maxRecordTime"
      : undefined;
  }
  // Prepare's own bounds (`checkPreparedTransactionTimes`): no later than the expiry, and after the transaction's
  // preparation. The second also refuses a time at or above 2^63 microseconds, which reads as a signed 64-bit value,
  // so before 1970.
  return maxRecordTime > microsOf(expiresAtMs) + 999n ||
    maxRecordTime <= preparation
    ? "maxRecordTime"
    : undefined;
}

/**
 * Why a verified operation's binding token cannot be executed, or undefined. Asked before the replay claim, so a
 * refusal (`submitted: false`) never spends it. Defense in depth: `prepare` already checked all of it, so this fails
 * only on a forged binding token (a leaked secret) or a bug, and the participant would refuse the pair anyway; or on an
 * external call the server's `externalCalls` option, as it is now, does not allow.
 */
export async function transactionMismatch<TAuth>(
  ctx: BackendContext<TAuth>,
  operation: CantonPrivyPreparedOperation,
  state: Cip103SubmissionState,
): Promise<CantonProviderError | undefined> {
  const { hashingSchemeVersion, fail } = ctx;
  if (
    !isRecord(state) ||
    typeof state.preparedTransaction !== "string" ||
    !HASHING_SCHEMES.includes(state.hashingSchemeVersion) ||
    typeof state.commandId !== "string"
  ) {
    return fail(
      CODES.internalError,
      "The prepared operation carries no transaction.",
    );
  }
  const commandId = state.commandId;
  // Deny by default: only an operation prepared under this backend's scheme. A token from an instance configured for
  // another scheme (a V2 one carries no signed maxRecordTime) fails closed, in-flight operations during a scheme
  // change included. Named apart from a failed check: it is the server's configuration, not a tampered operation.
  if (state.hashingSchemeVersion !== hashingSchemeVersion) {
    return fail(
      CODES.internalError,
      "The operation was prepared under another hashing scheme than this server uses; it cannot be executed here.",
      {
        commandId,
        submitted: false,
        category: "conflict",
        backendCode: "HASHING_SCHEME_CHANGED",
      },
      new Error(
        "The prepared operation's hashingSchemeVersion differs from the backend's.",
      ),
    );
  }
  // The transaction executed is the one whose hash the party signed, and what it says is the operation's: this party
  // only, this command, the operation's synchronizer (checked with the hash), a preparationTime the operation's own
  // times allow, and a ledger bound no later than the operation's expiry (required under V3 and V4, as at prepare).
  const checked = await checkPreparedTransaction(
    state.preparedTransaction,
    state.hashingSchemeVersion,
    operation.payloadHex,
    {
      partyId: operation.partyId,
      commandId,
      synchronizerId: operation.synchronizerId,
    },
  );
  if (!checked.ok && checked.reason !== "subject") {
    return fail(
      CODES.internalError,
      "The prepared operation does not match its transaction.",
      { commandId, submitted: false, category: "integrity" },
      checked.cause,
    );
  }
  const mismatch = checked.ok
    ? preparedOperationTimesMismatch(ctx, checked.metadata, operation)
    : checked.field;
  if (mismatch !== undefined) {
    return fail(
      CODES.internalError,
      "The prepared operation does not match its transaction.",
      { commandId, submitted: false, category: "integrity" },
      new Error(
        `The prepared transaction's ${mismatch} differs from the operation's.`,
      ),
    );
  }
  // The external calls the operation showed are the transaction's, every one (V4; none under V2 or V3, whose hash
  // refuses a transaction that makes one).
  if (state.hashingSchemeVersion === "HASHING_SCHEME_VERSION_V4") {
    const read = readPreparedExternalCalls(state.preparedTransaction);
    if (
      !read.ok ||
      JSON.stringify(read.externalCalls) !==
        JSON.stringify(operation.externalCalls ?? [])
    ) {
      return fail(
        CODES.internalError,
        "The prepared operation does not match its transaction.",
        { commandId, submitted: false, category: "integrity" },
        new Error(
          "The prepared transaction's external calls differ from the operation's.",
        ),
      );
    }
    // The `externalCalls` option in force now decides too, not only the one at prepare (another instance, or an
    // option tightened since).
    return externalCallRefusal(ctx, read.externalCalls, { commandId });
  }
  return undefined;
}

/**
 * What execute asks the command policy again: every command (1 to 32, in order), the disclosed contracts and the
 * caller's synchronizer and package preference, as its prepare kept them in the binding token's state. A state without
 * readable commands (a token issued before execute asked again) is refused (4100, `submitted: false`): nothing is
 * executed unchecked; prepare it again.
 */
export function executeCommandInput<TAuth>(
  ctx: BackendContext<TAuth>,
  auth: TAuth,
  account: Cip103Account,
  state: Cip103SubmissionState,
  organization: boolean,
): CommandCheck<TAuth> {
  const { fail } = ctx;
  const commands = parseCip103Commands(state["commands"]);
  const disclosedContracts = parseCip103DisclosedContracts(
    state["disclosedContracts"],
  );
  const requested = state["requestedSynchronizerId"];
  const preference = state["packageIdSelectionPreference"];
  if (
    !commands ||
    !disclosedContracts ||
    (requested !== undefined && !isBoundedIdentifier(requested)) ||
    (preference !== undefined &&
      (!Array.isArray(preference) || !preference.every(isBoundedIdentifier)))
  ) {
    throw fail(
      CODES.unauthorized,
      "The prepared operation carries no commands to check again; prepare it again.",
      { submitted: false },
    );
  }
  return {
    operation: organization ? "organization.execute" : "execute",
    caller: auth,
    account,
    organization,
    commands,
    disclosedContracts,
    ...(requested !== undefined ? { synchronizerId: requested as string } : {}),
    ...(preference !== undefined
      ? {
          packageIdSelectionPreference: Object.freeze([
            ...(preference as string[]),
          ]),
        }
      : {}),
  };
}

/** The `backendCode` of {@link transactionMismatch}'s refusals that the server's settings decide, not the operation. */
const SETTINGS_REFUSALS: ReadonlySet<unknown> = new Set([
  "HASHING_SCHEME_CHANGED",
  "EXTERNAL_CALL_REFUSED",
]);

/**
 * Whether the replay store says the operation was claimed, or did not answer. False for a store without `isClaimed`,
 * which cannot be asked without claiming.
 */
export async function mayBeClaimed<TAuth>(
  ctx: BackendContext<TAuth>,
  claimKey: string,
): Promise<boolean> {
  if (ctx.replayStore.isClaimed === undefined) return false;
  try {
    return await isClaimedStrict(ctx, claimKey);
  } catch {
    return true;
  }
}

/**
 * `refusal` (`submitted: false`), or outcome unknown when the operation may already have been submitted: a replay never
 * reads as safe to prepare again.
 */
export async function unlessClaimed<TAuth>(
  ctx: BackendContext<TAuth>,
  refusal: CantonProviderError,
  claimKey: string,
  /** Absent for a party, which has none. */
  commandId: string | undefined,
): Promise<CantonProviderError> {
  if (!(await mayBeClaimed(ctx, claimKey))) return refusal;
  return mayHaveRun(ctx, refusal, commandId);
}

/** Outcome unknown in place of `refusal`, which `onError` still gets the cause of. */
function mayHaveRun<TAuth>(
  ctx: BackendContext<TAuth>,
  refusal: CantonProviderError,
  commandId: string | undefined,
): CantonProviderError {
  return outcomeUnknown(
    ctx,
    commandId,
    "This operation may already have been submitted; its outcome is unknown.",
    undefined,
    ctx.causes.get(refusal),
  );
}

export async function execute<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  params: unknown,
  progress: { handedToLedger: boolean },
  auth: TAuth,
  /** `policy.account` said the account is an organization's: only an organization operation's token is executed. */
  organizationAccount: boolean,
): Promise<CantonPrivyRpcOps["execute"]["result"]> {
  const {
    hashingSchemeVersion,
    organization,
    issuer,
    ledger,
    deduplicationPeriodFor,
    fail,
    badParams,
    unauthorized,
  } = ctx;
  // `organization: true` (the organization functions): only an organization operation's token, so the hook is asked.
  let requireOrganization = organizationAccount;
  let submitted = params;
  if (isRecord(params) && "organization" in params) {
    if (params["organization"] !== true) {
      throw badParams("execute takes organization: true, or no organization.");
    }
    const { organization: _organization, ...rest } = params;
    requireOrganization = true;
    submitted = rest;
  }
  const submission = readSubmission(ctx, submitted);
  let verified: VerifiedCantonPrivySubmission<Cip103SubmissionState> & {
    readonly claim: () => Promise<void>;
  };
  let actorRefusal: CantonProviderError | undefined;
  /** Set when the organization's signers changed since prepare: the operation is closed instead. */
  let superseded: CantonProviderError | undefined;
  try {
    // The caller's own operations only, checked before the replay claim: a refused submission leaves it unclaimed.
    // The claim is made below, once the command policy decided again (an operation's own account only).
    verified = await issuer.verifyDeferringClaim<Cip103SubmissionState>(
      submission,
      {
        purpose: "interactive-submission",
        partyId: account.partyId,
        publicKeyDer: account.publicKeyDer,
      },
      {
        beforeClaim: async ({ operation, state }) => {
          // Every refusal here goes through this: the operation may have executed already (another call, an instance
          // with other settings), and then no hook's answer of today may read as "nothing was submitted".
          const refuse = async (
            refusal: CantonProviderError,
          ): Promise<CantonProviderError> => {
            actorRefusal = await unlessClaimed(
              ctx,
              refusal,
              issuer.claimKeyOf(operation),
              state.commandId,
            );
            return actorRefusal;
          };
          // Checked before the claim: nothing may refuse between the claim and the ledger with `submitted: false`.
          const mismatch = await transactionMismatch(ctx, operation, state);
          if (mismatch !== undefined) {
            // Under its earlier settings the server may have executed it, and changing them restarts the process: a
            // store that cannot look a claim up, or does not say it keeps them (an organization's always must), does
            // not know. An operation that does not match its transaction never ran under any settings.
            if (
              SETTINGS_REFUSALS.has(mismatch.data?.["backendCode"]) &&
              (ctx.replayStore.isClaimed === undefined ||
                (state.organization !== true &&
                  ctx.replayStore.shared !== true))
            ) {
              actorRefusal = mayHaveRun(ctx, mismatch, state.commandId);
              throw actorRefusal;
            }
            throw await refuse(mismatch);
          }
          // An organization operation's execute is an act for the organization too: asked before the claim, so a
          // refused caller leaves it unclaimed for an allowed one.
          if (state.organization !== true) {
            if (requireOrganization) {
              throw await refuse(
                badParams("The prepared operation is not an organization's."),
              );
            }
            return;
          }
          if (!organization) {
            throw await refuse(
              unauthorized("Organization approval is not offered."),
            );
          }
          // Whose approval the signature carries is Privy's record, which the backend cannot read: only the signers
          // it was prepared under may have approved it, so a signers change since then closes it (below), whoever
          // submits it, before any hook decides.
          let changed: boolean;
          try {
            changed = await signersChanged(
              ctx,
              organization,
              auth,
              account,
              "transaction",
              state,
            );
          } catch (error) {
            throw await refuse(
              error instanceof CantonProviderError
                ? error
                : unauthorized(undefined, error),
            );
          }
          if (changed) {
            superseded = badParams("superseded");
            throw superseded;
          }
          try {
            // A signature approval the SDK relayed and has not attributed yet, or found misattributed, holds it.
            await assertAttributed(
              ctx,
              organization,
              auth,
              account,
              "transaction",
              operation,
            );
            await tracedStep(ctx, "organization.actor", () =>
              assertActor(ctx, organization, {
                caller: auth,
                account,
                action: "execute",
                kind: "transaction",
                operationId: operation.operationId,
              }),
            );
            // The command policy in force now decides too, not only the one at prepare: removing an action (or a
            // rule that now denies) fails proposals still pending, before the claim.
            await assertCommandAllowed(
              ctx,
              executeCommandInput(ctx, auth, account, state, true),
              (backend) =>
                fail(
                  CODES.unauthorized,
                  "The command is no longer allowed for this organization.",
                  { category: "not-allowed", submitted: false, ...backend },
                ),
            );
          } catch (error) {
            throw await refuse(
              error instanceof CantonProviderError
                ? error
                : unauthorized(undefined, error),
            );
          }
        },
      },
    );
  } catch (error) {
    if (actorRefusal !== undefined && error === actorRefusal) throw error;
    if (superseded !== undefined && error === superseded) {
      return supersededOperation(
        ctx,
        organizationTarget(ctx, "transaction"),
        account,
        submission,
      );
    }
    throw verificationFailure(ctx, error);
  }
  const { operation, state, signatureBase64, claim } = verified;
  if (state.organization !== true) {
    // The command policy in force now decides too, not only the one at prepare: a rule that now denies (a switch
    // turned off, a caller no longer allowed) refuses a signed operation, so nothing reaches the ledger.
    let refusal: CantonProviderError | undefined;
    try {
      await assertCommandAllowed(
        ctx,
        executeCommandInput(ctx, auth, account, state, false),
      );
    } catch (error) {
      refusal =
        error instanceof CantonProviderError
          ? error
          : unauthorized(undefined, error);
    }
    if (refusal !== undefined) {
      // Claimed before refusing: a retry of an operation already accepted (its answer lost) is told its outcome is
      // unknown (-32002), never `submitted: false`; a first claim closes it, so the refusal is final and preparing
      // again is safe.
      try {
        await claim();
      } catch (error) {
        throw verificationFailure(ctx, error);
      }
      if (ctx.replayStore.shared !== true) {
        // A store that does not say it is shared and durable (the in-memory default among them) may hold this process's
        // claims only: an operation another instance (or this one before a restart) executed is claimed afresh here,
        // so the refusal cannot say nothing was submitted. A
        // policy's denial keeps its message and reason, as outcome unknown; any other refusal (a token without commands,
        // a policy that threw) gets the plain outcome-unknown message, never "prepare it again", and a Privy outage none
        // of its "try again" data. The cause is kept for `onError`.
        const { submitted: _submitted, ...data } = isPrivyOutageFailure(refusal)
          ? {}
          : (refusal.data ?? {});
        throw outcomeUnknown(
          ctx,
          state.commandId as string,
          // `data.category`, not `.category`, which every 4100 reads as "not-allowed".
          refusal.data?.["category"] === "not-allowed"
            ? refusal.message
            : undefined,
          data,
          ctx.causes.get(refusal),
        );
      }
      throw refusal;
    }
  }
  try {
    await claim();
  } catch (error) {
    throw verificationFailure(ctx, error);
  }
  // `transactionMismatch` accepted it before the claim.
  const { preparedTransaction, hashingSchemeVersion: scheme } =
    state as Cip103SubmissionState & {
      readonly preparedTransaction: string;
      readonly hashingSchemeVersion: (typeof HASHING_SCHEMES)[number];
    };
  const commandId = state.commandId as string;
  let result: unknown;
  progress.handedToLedger = true;
  try {
    result = await ledger.executeSubmissionAndWait({
      partyId: operation.partyId,
      publicKeyFingerprint: operation.publicKeyFingerprint,
      signatureBase64,
      preparedTransaction,
      hashingSchemeVersion: scheme,
      submissionId: operation.operationId,
      deduplicationPeriodMs: deduplicationPeriodFor(operation),
    });
  } catch (error) {
    throw executeFailure(ctx, error, commandId);
  }
  const updateId = isRecord(result) ? result["updateId"] : undefined;
  const completionOffset = isRecord(result)
    ? result["completionOffset"]
    : undefined;
  if (
    typeof updateId !== "string" ||
    updateId.length === 0 ||
    typeof completionOffset !== "number" ||
    !Number.isSafeInteger(completionOffset) ||
    completionOffset < 0
  ) {
    throw outcomeUnknown(ctx, commandId);
  }
  return { commandId, updateId, completionOffset };
}
