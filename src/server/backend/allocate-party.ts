/** Party onboarding: `allocateParty`. */

import type { Cip103Account } from "../../core/cip103-types.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type { CantonPrivyRpcOps } from "../../core/wire.js";
import type { CantonPrivyPartyAllocation } from "../../core/policy-types.js";
import { isRecord } from "../../internal/cip103.js";
import type { VerifiedCantonPrivySubmission } from "../../internal/issuer.js";
import { cantonPublicKeyFingerprint } from "../../internal/keys.js";
import { partyHostingOf, sameHosting } from "../../internal/party-hosting.js";
import { classifyLedgerFailure } from "../../internal/ledger-errors.js";
import { checkPartyTopology } from "../party-topology.js";
import { readSubmission } from "./authenticate.js";
import type { BackendContext } from "./context.js";
import { recordDecision, tracedStep } from "./decisions.js";
import { unlessClaimed } from "./execute.js";
import {
  CantonPrivyPartyOutcomeUnknownError,
  CantonPrivyPartyRefusedError,
  causeData,
  outcomeUnknown,
  partyRefusalData,
  privyOutageFailure,
  verificationFailure,
} from "./errors.js";
import {
  assertActor,
  organizationTarget,
  signersChanged,
  assertAttributed,
  supersededOperation,
} from "./organization-op.js";
import { hostingInForce, type PartyState } from "./parties.js";

/** What a party answers that its other hosts have not accepted yet. */
const PARTY_PENDING_MESSAGE =
  "The party is signed and waiting for its other hosts to accept. Connect again once they have.";

export async function allocateParty<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
  account: Cip103Account,
  params: unknown,
  progress: { handedToLedger: boolean },
  auth: TAuth,
  signal: AbortSignal | undefined,
): Promise<CantonPrivyRpcOps["allocateParty"]["result"]> {
  const proposal: OpenProposal = { claimKey: undefined };
  try {
    return await allocateOnce(
      ctx,
      party,
      account,
      params,
      progress,
      auth,
      signal,
      proposal,
    );
  } catch (error) {
    if (
      proposal.claimKey === undefined ||
      progress.handedToLedger ||
      !(error instanceof CantonProviderError) ||
      error.code === CODES.resourceUnavailable
    ) {
      throw error;
    }
    // Whatever refused it here, another call may have submitted the same proposal.
    throw await unlessClaimed(ctx, error, proposal.claimKey, undefined);
  }
}

/** The organization's proposal being allocated, until this call closes it. */
interface OpenProposal {
  claimKey: string | undefined;
}

async function allocateOnce<TAuth>(
  ctx: BackendContext<TAuth>,
  party: NonNullable<BackendContext<TAuth>["onboarding"]>,
  account: Cip103Account,
  params: unknown,
  progress: { handedToLedger: boolean },
  auth: TAuth,
  signal: AbortSignal | undefined,
  proposal: OpenProposal,
): Promise<CantonPrivyRpcOps["allocateParty"]["result"]> {
  const {
    organization,
    topologyIssuer,
    organizationPartyIssuer,
    now,
    fail,
    badParams,
    unauthorized,
  } = ctx;
  // `organization: true` (the organization party functions): an organization's party proposal, verified and claimed
  // once, after the actor hook allowed `execute`.
  let isOrganization = false;
  let submitted = params;
  if (isRecord(params) && "organization" in params) {
    if (params["organization"] !== true) {
      throw badParams(
        "allocateParty takes organization: true, or no organization.",
      );
    }
    if (!organization) {
      throw unauthorized("Organization approval is not offered.");
    }
    const { organization: _organization, ...rest } = params;
    isOrganization = true;
    submitted = rest;
  }
  const submission = readSubmission(ctx, submitted);
  let verified: VerifiedCantonPrivySubmission<PartyState>;
  /** An organization's proposal is claimed only just before the ledger is asked (see `ledgerAllocate`). */
  let claimBeforeDispatch: (() => Promise<void>) | undefined;
  let refusal: CantonProviderError | undefined;
  /** Set when the organization's signers changed since the proposal: it is closed instead. */
  let superseded: CantonProviderError | undefined;
  const expected = {
    purpose: "external-party-topology",
    partyId: account.partyId,
    publicKeyDer: account.publicKeyDer,
  } as const;
  try {
    if (isOrganization) {
      // Every check now, after the actor hook (a refused caller leaves it unclaimed). The replay claim (by proposal)
      // waits until just before the ledger is asked, so the app's `allocate` hook can still refuse the party, or
      // return without allocating, and leave the approved proposal allocatable. A proposal already allocated or
      // closed (rejected, expired) fails that claim and never reaches the ledger (again).
      const { claim, ...checked } =
        await organizationPartyIssuer.verifyDeferringClaim<PartyState>(
          submission,
          expected,
          {
            beforeClaim: async ({ operation, state }) => {
              if (!isRecord(state) || state["organization"] !== true) {
                refusal = badParams(
                  "The prepared party is not an organization's.",
                );
                throw refusal;
              }
              proposal.claimKey = organizationPartyIssuer.claimKeyOf(operation);
              // As for a transaction: only the signers it was proposed under may have approved it.
              let changed: boolean;
              try {
                changed = await signersChanged(
                  ctx,
                  organization!,
                  auth,
                  account,
                  "party",
                  state,
                );
              } catch (error) {
                refusal =
                  error instanceof CantonProviderError
                    ? error
                    : unauthorized(undefined, error);
                throw refusal;
              }
              if (changed) {
                superseded = badParams("superseded");
                throw superseded;
              }
              try {
                // As for a transaction: an undecided or misattributed signature approval holds it.
                await assertAttributed(
                  ctx,
                  organization!,
                  auth,
                  account,
                  "party",
                  operation,
                );
                await tracedStep(ctx, "organization.actor", () =>
                  assertActor(ctx, organization!, {
                    caller: auth,
                    account,
                    action: "execute",
                    kind: "party",
                    operationId: operation.operationId,
                  }),
                );
              } catch (error) {
                refusal =
                  error instanceof CantonProviderError
                    ? error
                    : unauthorized(undefined, error);
                throw refusal;
              }
            },
          },
        );
      verified = checked;
      claimBeforeDispatch = async () => {
        try {
          await claim();
        } catch (error) {
          // Already claimed (allocated, or closed), or the store did not answer: -32002, never "not submitted".
          throw verificationFailure(ctx, error);
        }
      };
    } else {
      // The token, signature, expiry, purpose and account are checked as for `execute`; only the replay claim is
      // skipped (see topologyIssuer), so a repeat reaches the ledger and reports `already-existed`. An
      // organization's proposal is refused here: only its own path asks the actor hook and claims it.
      verified = await topologyIssuer.verifySubmission<PartyState>(
        submission,
        expected,
        {
          beforeClaim: async ({ state }) => {
            if (isRecord(state) && state["organization"] === true) {
              refusal = badParams(
                "The prepared party is an organization's proposal: allocate it with organization: true.",
              );
              throw refusal;
            }
          },
        },
      );
    }
  } catch (error) {
    if (refusal !== undefined && error === refusal) throw error;
    if (superseded !== undefined && error === superseded) {
      proposal.claimKey = undefined;
      return supersededOperation(
        ctx,
        organizationTarget(ctx, "party"),
        account,
        submission,
      );
    }
    throw verificationFailure(ctx, error);
  }
  const { operation, state, signatureBase64 } = verified;
  if (
    !isRecord(state) ||
    typeof state.partyHint !== "string" ||
    !Array.isArray(state.topologyTransactions) ||
    !state.topologyTransactions.every(
      (transaction) => typeof transaction === "string",
    )
  ) {
    throw fail(
      CODES.internalError,
      "The prepared operation carries no party topology.",
    );
  }
  // The hosting in force now decides, not only the one at prepare (another instance, or `partyHosting` changed since):
  // the user approved the hosts the operation names.
  const { hosting, single, includesOwn } = await hostingInForce(ctx, party);
  if (!includesOwn || !sameHosting(operation.hosting ?? single, hosting)) {
    const message =
      "The party was prepared for other hosts than the server's partyHosting names now.";
    // An instance with the earlier setting may have submitted it, or be about to. Only an organization's proposal is
    // claimed: taking its claim in a store every instance shares proves that none did, and that none will.
    const closed =
      claimBeforeDispatch !== undefined &&
      ctx.replayStore.shared === true &&
      (await claimBeforeDispatch().then(
        () => true,
        () => false,
      ));
    if (!closed) {
      throw outcomeUnknown(
        ctx,
        undefined,
        "The party allocation outcome is unknown.",
        { partyId: operation.partyId },
        new Error(message),
      );
    }
    proposal.claimKey = undefined;
    throw fail(CODES.invalidInput, `${message} Prepare it again.`, {
      hostingChanged: true,
      submitted: false,
    });
  }
  // Defense in depth: the topology allocated is the one whose hash the party signed, for this party and key, on these
  // hosts. `prepareParty` already checked it, so this fails only on a forged binding token (a leaked secret) or
  // a bug; nothing reaches the ledger or the app's allocate hook.
  const checked = checkPartyTopology(
    state.topologyTransactions,
    operation.payloadHex,
    {
      partyId: operation.partyId,
      publicKeyDer: operation.publicKeyDer,
      hosting,
    },
  );
  if (!checked.ok) {
    throw fail(
      CODES.internalError,
      "The prepared party operation does not match its topology.",
      { submitted: false, category: "integrity" },
      checked.cause,
    );
  }
  // The hint the hook, `onAllocated` and the ledger port receive is the hint of the party allocated, not whatever
  // a forged token carries next to a genuine topology.
  if (
    state.partyHint.includes("::") ||
    operation.partyId !==
      `${state.partyHint}::${cantonPublicKeyFingerprint(operation.publicKeyDer)}`
  ) {
    throw fail(
      CODES.internalError,
      "The prepared party operation does not match its topology.",
      { submitted: false, category: "integrity" },
      new Error("The party hint is not the hint of the party."),
    );
  }
  const signedTopology = Object.freeze({
    synchronizerId: operation.synchronizerId,
    topologyTransactions: Object.freeze([
      ...(state.topologyTransactions as string[]),
    ]),
    signatureBase64,
    publicKeyFingerprint: operation.publicKeyFingerprint,
  });
  const ledgerAllocate = async (): Promise<CantonPrivyPartyAllocation> => {
    // Once `progress.handedToLedger` is set: a failed claim is -32002 like any failure from here on.
    await claimBeforeDispatch?.();
    let result: unknown;
    try {
      result = await party.ledger.allocate({
        partyId: operation.partyId,
        partyHint: state.partyHint,
        synchronizerId: operation.synchronizerId,
        publicKeyDer: operation.publicKeyDer,
        publicKeyFingerprint: operation.publicKeyFingerprint,
        multiHashHex: operation.payloadHex,
        signatureBase64,
        topologyTransactions: [...state.topologyTransactions],
        submissionId: operation.operationId,
        ...(ctx.partyHosting !== undefined
          ? { hosting: partyHostingOf(ctx.partyHosting) }
          : {}),
      });
    } catch (error) {
      throw new CantonPrivyPartyOutcomeUnknownError(signedTopology, error);
    }
    const outcome = isRecord(result) ? result["outcome"] : undefined;
    if (outcome === "pending") {
      return Object.freeze({ outcome, signedTopology });
    }
    if (outcome === "created" || outcome === "already-existed") {
      return Object.freeze({ outcome });
    }
    throw new CantonPrivyPartyOutcomeUnknownError(
      signedTopology,
      new Error("The ledger returned an invalid allocation."),
    );
  };
  let result: CantonPrivyPartyAllocation;
  try {
    result =
      party.allocate === undefined
        ? await (() => {
            progress.handedToLedger = true;
            return ledgerAllocate();
          })()
        : await allocateThroughHook(ctx, party.allocate, {
            auth,
            account,
            partyId: operation.partyId,
            partyHint: state.partyHint,
            ledgerAllocate,
            progress,
            signal,
          });
  } catch (error) {
    if (!progress.handedToLedger) throw error;
    // The claim's own -32002 (already allocated or closed) keeps its message.
    if (
      error instanceof CantonProviderError &&
      error.code === CODES.resourceUnavailable
    ) {
      throw error;
    }
    const failure =
      error instanceof CantonPrivyPartyOutcomeUnknownError
        ? error.cause
        : error;
    throw outcomeUnknown(
      ctx,
      undefined,
      "The party allocation outcome is unknown.",
      causeData(classifyLedgerFailure(failure)),
      failure,
    );
  }
  const { outcome } = result;
  if (outcome === "pending") {
    // Submitted, but not a party yet: `onAllocated` runs once `findParty` finds it.
    throw partyPending(ctx, operation.partyId);
  }
  try {
    await party.onAllocated?.(
      Object.freeze({
        caller: auth,
        account,
        partyId: operation.partyId,
        partyHint: state.partyHint,
        outcome,
        recovered: false,
      }),
    );
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The party was allocated but the app could not record it; onboard again to recover it.",
      { partyId: operation.partyId, submitted: true },
      error,
    );
  }
  return {
    operationId: operation.operationId,
    requestId: operation.requestId,
    partyId: operation.partyId,
    outcome,
    completedAt: new Date(now()).toISOString(),
  };
}

function partyPending<TAuth>(
  ctx: BackendContext<TAuth>,
  partyId: string,
  cause?: unknown,
): CantonProviderError {
  return outcomeUnknown(
    ctx,
    undefined,
    PARTY_PENDING_MESSAGE,
    { partyPending: true, partyId },
    cause,
  );
}

/**
 * Runs the app's `allocate` hook around the ledger allocation. Before the hook calls `allocate()`, nothing reached the
 * ledger: a {@link CantonPrivyPartyRefusedError} is "Party not allowed.", a Privy outage 503 and anything else -32603,
 * all left with
 * `progress.handedToLedger` false (not submitted). Afterwards the allocation's own result or failure stands.
 */
export async function allocateThroughHook<TAuth>(
  ctx: BackendContext<TAuth>,
  hook: NonNullable<
    NonNullable<BackendContext<TAuth>["onboarding"]>["allocate"]
  >,
  input: {
    readonly auth: TAuth;
    readonly account: Cip103Account;
    readonly partyId: string;
    readonly partyHint: string;
    readonly ledgerAllocate: () => Promise<CantonPrivyPartyAllocation>;
    readonly progress: { handedToLedger: boolean };
    readonly signal: AbortSignal | undefined;
  },
): Promise<CantonPrivyPartyAllocation> {
  const { fail } = ctx;
  let allocation: Promise<CantonPrivyPartyAllocation> | undefined;
  let pending = false;
  let open = true;
  const allocate = () => {
    if (!open) {
      return Promise.reject(
        new Error("allocate() was called after the allocate hook returned."),
      );
    }
    if (allocation === undefined) {
      input.progress.handedToLedger = true;
      // The hook allowed the party: it handed it to the ledger.
      recordDecision(ctx, "party.allocate");
      allocation = Promise.resolve()
        .then(input.ledgerAllocate)
        .then((result) => {
          pending = result.outcome === "pending";
          return result;
        });
      // The hook may not await it; its rejection is read below.
      allocation.catch(() => undefined);
    }
    return allocation;
  };
  try {
    await hook(
      Object.freeze({
        caller: input.auth,
        account: input.account,
        partyId: input.partyId,
        partyHint: input.partyHint,
        ...(input.signal ? { signal: input.signal } : {}),
        allocate,
      }),
    );
  } catch (error) {
    if (allocation === undefined) {
      if (error instanceof CantonPrivyPartyRefusedError) {
        recordDecision(ctx, "party.allocate", {
          code: "DENIED",
          reason: error.reason,
        });
        throw fail(
          CODES.invalidInput,
          "Party not allowed.",
          partyRefusalData(error),
          error,
        );
      }
      recordDecision(ctx, "party.allocate", { code: "THREW" });
      throw (
        privyOutageFailure(ctx, error) ??
        fail(
          CODES.internalError,
          "The party allocation hook failed.",
          undefined,
          error,
        )
      );
    }
    // The hook gave up on a party that waits for its other hosts: the user still has to know what to do next.
    throw pending ? partyPending(ctx, input.partyId, error) : error;
  } finally {
    open = false;
  }
  if (allocation === undefined) {
    recordDecision(ctx, "party.allocate", { code: "INVALID" });
    throw fail(
      CODES.internalError,
      "The party allocation hook returned without allocating the party.",
    );
  }
  return allocation;
}
