/** `execute`: a signed submission verified and executed on the ledger. */

import type { PreparedTransactionMetadata } from "@fairmint/canton-protocol/transaction";
import type { CantonPrivyCip103Account } from "../../core/cip103-types.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type {
  CantonPrivyCip103Wire,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import {
  isBoundedIdentifier,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
} from "../../internal/cip103.js";
import type { VerifiedCantonPrivySubmission } from "../../internal/issuer.js";
import { CANTON_PRIVY_MAX_PREPARED_TTL_MS } from "../../internal/lifetime.js";
import {
  type CantonPrivyTokenWalletCommand,
  parseCantonPrivyTokenWalletCommand,
} from "../../internal/token-wallet.js";
import { HASHING_SCHEMES } from "../ledger-shared.js";
import { checkPreparedTransaction, microsOf } from "../prepared-hash.js";
import { readSubmission } from "./authenticate.js";
import type { BackendContext, Cip103SubmissionState } from "./context.js";
import {
  executeFailure,
  outcomeUnknown,
  verificationFailure,
} from "./errors.js";
import {
  CANTON_PRIVY_CIP103_CLOCK_SKEW_MS,
  type CantonPrivyCip103AuthorizeInput,
} from "./options.js";
import {
  assertActor,
  organizationTarget,
  signersChanged,
  supersededOperation,
} from "./organization-op.js";
import { assertCommandAllowed } from "./prepare.js";

/**
 * Execute's check of the transaction's times against the operation (a forged or buggy token), the first field that
 * does not fit or undefined. Prepare issued the operation after the participant answered, and its expiry is at most
 * the prepare request's time plus a lifetime of at most {@link CANTON_PRIVY_MAX_PREPARED_TTL_MS} (another instance may
 * have prepared it), so a genuine `preparationTime` lies in `[expiresAt - CANTON_PRIVY_MAX_PREPARED_TTL_MS - skew,
 * issuedAt + skew]`. Under this backend's V3 the transaction must carry a `maxRecordTime`, and any `maxRecordTime`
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
    preparation <
      microsOf(
        expiresAtMs -
          CANTON_PRIVY_MAX_PREPARED_TTL_MS -
          CANTON_PRIVY_CIP103_CLOCK_SKEW_MS,
      ) ||
    preparation > microsOf(issuedAtMs + CANTON_PRIVY_CIP103_CLOCK_SKEW_MS)
  ) {
    return "preparationTime";
  }
  const maxRecordTime = metadata.maxRecordTimeMicros;
  if (maxRecordTime === undefined) {
    return hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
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
 * only on a forged binding token (a leaked secret) or a bug, and the participant would refuse the pair anyway.
 */
export async function transactionMismatch<TAuth>(
  ctx: BackendContext<TAuth>,
  operation: CantonPrivyPreparedOperation,
  state: Cip103SubmissionState,
): Promise<CantonPrivyCip103Error | undefined> {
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
  // change included.
  if (state.hashingSchemeVersion !== hashingSchemeVersion) {
    return fail(
      CODES.internalError,
      "The prepared operation does not match its transaction.",
      { commandId, submitted: false },
      new Error(
        "The prepared operation's hashingSchemeVersion differs from the backend's.",
      ),
    );
  }
  // The transaction executed is the one whose hash the party signed, and what it says is the operation's: this party
  // only, this command, the operation's synchronizer (checked with the hash), a preparationTime the operation's own
  // times allow, and a ledger bound no later than the operation's expiry (required under V3, as at prepare).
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
      { commandId, submitted: false },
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
      { commandId, submitted: false },
      new Error(
        `The prepared transaction's ${mismatch} differs from the operation's.`,
      ),
    );
  }
  return undefined;
}

/**
 * What an organization operation's execute asks the command policy again: the command, disclosed contracts and the
 * caller's synchronizer and package preference, as its prepare kept them in the binding token's state. A state
 * without a readable command is refused (4100, `submitted: false`): nothing is executed unchecked.
 */
export function organizationCommandInput<TAuth>(
  ctx: BackendContext<TAuth>,
  auth: TAuth,
  account: CantonPrivyCip103Account,
  state: Cip103SubmissionState,
): CantonPrivyCip103AuthorizeInput<TAuth> {
  const { organization, fail } = ctx;
  const command = parseCip103Command(state["command"]);
  const disclosedContracts = parseCip103DisclosedContracts(
    state["disclosedContracts"],
  );
  const requested = state["requestedSynchronizerId"];
  const preference = state["packageIdSelectionPreference"];
  if (
    !command ||
    !disclosedContracts ||
    (requested !== undefined && !isBoundedIdentifier(requested)) ||
    (preference !== undefined &&
      (!Array.isArray(preference) || !preference.every(isBoundedIdentifier)))
  ) {
    throw fail(
      CODES.unauthorized,
      "The organization operation carries no command to check again.",
      { submitted: false },
    );
  }
  let action: CantonPrivyTokenWalletCommand | null;
  try {
    action = parseCantonPrivyTokenWalletCommand(command);
  } catch {
    action = null;
  }
  return {
    auth,
    account,
    command,
    disclosedContracts,
    ...(requested !== undefined ? { synchronizerId: requested as string } : {}),
    ...(preference !== undefined
      ? {
          packageIdSelectionPreference: Object.freeze([
            ...(preference as string[]),
          ]),
        }
      : {}),
    action,
    organization: true,
  };
}

export async function execute<TAuth>(
  ctx: BackendContext<TAuth>,
  account: CantonPrivyCip103Account,
  params: unknown,
  progress: { handedToLedger: boolean },
  auth: TAuth,
  /** `resolveAccount` said the account is an organization's: only an organization operation's token is executed. */
  organizationAccount: boolean,
): Promise<CantonPrivyCip103Wire["execute"]["result"]> {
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
  let verified: VerifiedCantonPrivySubmission<Cip103SubmissionState>;
  let actorRefusal: CantonPrivyCip103Error | undefined;
  /** Set when the organization's signers changed since prepare: the operation is closed instead. */
  let superseded: CantonPrivyCip103Error | undefined;
  try {
    // The caller's own operations only, checked before the replay claim: a refused submission leaves it unclaimed.
    verified = await issuer.verifySubmission<Cip103SubmissionState>(
      submission,
      {
        purpose: "interactive-submission",
        partyId: account.partyId,
        publicKeyBase64: account.publicKeyBase64,
      },
      {
        beforeClaim: async ({ operation, state }) => {
          // Checked before the claim: nothing may refuse between the claim and the ledger with `submitted: false`.
          actorRefusal = await transactionMismatch(ctx, operation, state);
          if (actorRefusal !== undefined) throw actorRefusal;
          // An organization operation's execute is an act for the organization too: asked before the claim, so a
          // refused caller leaves it unclaimed for an allowed one.
          if (state.organization !== true) {
            if (!requireOrganization) return;
            actorRefusal = badParams(
              "The prepared operation is not an organization's.",
            );
            throw actorRefusal;
          }
          if (!organization) {
            actorRefusal = unauthorized(
              "Organization approval is not offered.",
            );
            throw actorRefusal;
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
            actorRefusal =
              error instanceof CantonPrivyCip103Error
                ? error
                : unauthorized(undefined, error);
            throw actorRefusal;
          }
          if (changed) {
            superseded = badParams("superseded");
            throw superseded;
          }
          try {
            await assertActor(ctx, organization, {
              auth,
              account,
              action: "execute",
              kind: "transaction",
              operationId: operation.operationId,
            });
            // The command policy in force now decides too, not only the one at prepare: removing an action (or a
            // rule that now denies) fails proposals still pending, before the claim.
            await assertCommandAllowed(
              ctx,
              organizationCommandInput(ctx, auth, account, state),
              () =>
                fail(
                  CODES.unauthorized,
                  "The command is no longer allowed for this organization.",
                  { category: "not-allowed", submitted: false },
                ),
            );
          } catch (error) {
            actorRefusal =
              error instanceof CantonPrivyCip103Error
                ? error
                : unauthorized(undefined, error);
            throw actorRefusal;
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
  const { operation, state, signatureBase64 } = verified;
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
