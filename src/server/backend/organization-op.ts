/** The `organizationAction` op and the organization checks `prepare`, `execute` and `allocateParty` share. */

import type { Cip103Account } from "../../core/cip103-types.js";
import type { CantonPrivyOrganizationApprover } from "../../core/organization-types.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type {
  CantonPrivyRpcOps,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type {
  CantonPrivyJsonValue,
  CantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import { MAX_BINDING_TOKEN_LENGTH } from "../../internal/schemas.js";
import type { PrivyKeyQuorumOwner } from "../managed/types.js";
import { validateKeyQuorumOwner } from "../managed/wallet.js";
import { keyQuorumDigest } from "../organization/signers-intent.js";
import type { BackendContext } from "./context.js";
import {
  MAX_SIGNATURE_ATTEMPTS,
  assertHeld,
  attemptKey,
  attributionRefusal,
  holdSignatureApproval,
  mismatchKey,
  record,
} from "./attribution.js";
import {
  outcomeUnknown,
  privyOutageFailure,
  verificationFailure,
} from "./errors.js";
import type {
  CantonPrivyOrganizationOperationActorInput,
  CantonPrivyOrganizationOperationKind,
} from "../../core/policy-types.js";

/**
 * The `policy.organization.actor` hook: exactly true, or 4100 with `submitted: false` (503 when it could not ask
 * Privy).
 */
export async function assertActor<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  input: CantonPrivyOrganizationOperationActorInput<TAuth>,
): Promise<void> {
  const { fail } = ctx;
  let allowed: unknown;
  try {
    allowed = await org.actor(Object.freeze({ ...input }));
  } catch (error) {
    throw (
      privyOutageFailure(ctx, error) ??
      fail(
        CODES.unauthorized,
        "The caller may not act for this organization.",
        { submitted: false },
        error,
      )
    );
  }
  if (allowed !== true) {
    throw fail(
      CODES.unauthorized,
      "The caller may not act for this organization.",
      { submitted: false },
    );
  }
}

/**
 * The digest of the organization's signers as the app declares them now (`organization.keyQuorum`). A throw or an
 * invalid answer is refused as {@link declaredSigners} says: nothing is issued or claimed.
 */
export async function currentSignersDigest<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: Cip103Account,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<string> {
  return keyQuorumDigest(await declaredSigners(ctx, org, auth, account, kind));
}

/**
 * The organization's signers as the app declares them now (`organization.keyQuorum`), validated. A throw or an invalid
 * answer is -32603 with `submitted: false` (503 when it could not ask Privy).
 */
export async function declaredSigners<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: Cip103Account,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<PrivyKeyQuorumOwner> {
  const { fail } = ctx;
  let declared: unknown;
  try {
    declared = await org.keyQuorum(
      Object.freeze({ caller: auth, account, kind }),
    );
  } catch (error) {
    throw (
      privyOutageFailure(ctx, error) ??
      fail(
        CODES.internalError,
        "The organization's signers could not be read.",
        { submitted: false },
        error,
      )
    );
  }
  try {
    return validateKeyQuorumOwner(declared, "organization.keyQuorum");
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The organization's signers are invalid.",
      { submitted: false },
      error,
    );
  }
}

/**
 * Refuses an organization operation's execute or allocation while a signature approval of it is held and undecided, or
 * once one was misattributed ({@link attributionRefusal}), before the claim: the operation stays unclaimed.
 */
export async function assertAttributed<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: Cip103Account,
  kind: CantonPrivyOrganizationOperationKind,
  operation: CantonPrivyPreparedOperation,
): Promise<void> {
  if (typeof ctx.replayStore.isClaimed !== "function") return;
  const quorum = await declaredSigners(ctx, org, auth, account, kind);
  const refusal = await attributionRefusal(
    ctx,
    organizationTarget(ctx, kind).issuer.claimKeyOf(operation),
    quorum.userIds,
    operation.operationId,
  );
  if (refusal !== undefined) throw refusal;
}

/** Were the organization's signers changed since the operation was prepared (its state's `signers` digest)? */
export async function signersChanged<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: Cip103Account,
  kind: CantonPrivyOrganizationOperationKind,
  state: unknown,
): Promise<boolean> {
  const recorded = isRecord(state) ? state["signers"] : undefined;
  // An operation without the digest was not prepared under any signers this backend knows: changed.
  return (
    recorded !== (await currentSignersDigest(ctx, org, auth, account, kind))
  );
}

/**
 * Closes an organization operation whose signers changed since it was prepared, and refuses its execute or
 * allocation: closed (the first claim) is -32000 with `submitted: false` and `superseded: true`, the only answer that
 * says nothing was submitted; already claimed (executed through another signature, or closed) is -32002.
 */
export async function supersededOperation<TAuth>(
  ctx: BackendContext<TAuth>,
  target: ReturnType<typeof organizationTarget>,
  account: Cip103Account,
  params: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
  },
): Promise<never> {
  const { fail } = ctx;
  let result: { readonly closed: boolean };
  try {
    result = await target.issuer.close<CantonPrivyJsonValue | undefined>(
      {
        operationId: params.operationId,
        requestId: params.requestId,
        bindingToken: params.bindingToken,
      },
      {
        purpose: target.purpose,
        partyId: account.partyId,
        publicKeyDer: account.publicKeyDer,
      },
      () => undefined,
    );
  } catch (error) {
    throw verificationFailure(ctx, error);
  }
  if (!result.closed) {
    throw outcomeUnknown(
      ctx,
      undefined,
      "This operation was already closed or submitted; its outcome is unknown.",
      { operationId: params.operationId },
    );
  }
  throw fail(
    CODES.invalidInput,
    "The organization's signers changed after this operation was prepared; nothing was submitted, and it can no longer be. Propose it again.",
    {
      category: "not-allowed",
      superseded: true,
      operationId: params.operationId,
      submitted: false,
    },
  );
}

/**
 * May the caller approve or reject this organization operation? The binding token must be this backend's, this
 * account's, unexpired and an organization operation's; then `policy.organization.actor` decides. Nothing is claimed or signed.
 */
export async function organizationAction<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  account: Cip103Account,
  params: unknown,
  auth: TAuth,
): Promise<CantonPrivyRpcOps["organizationAction"]["result"]> {
  const { onboarding, fail, badParams } = ctx;
  const action = isRecord(params) ? params["action"] : undefined;
  const reason = isRecord(params) ? params["reason"] : undefined;
  /** `hold`, `release` and an attribution-mismatch `close` name a member's signature approval. */
  const attribution =
    action === "hold" ||
    action === "release" ||
    (action === "close" && reason !== undefined);
  const fields = [
    "action",
    "operationId",
    "requestId",
    "bindingToken",
    ...(action === "close" ? ["payloadHex", "intentStatus"] : []),
  ];
  const kindParam = isRecord(params) ? params["kind"] : undefined;
  const approverParam = isRecord(params) ? params["approver"] : undefined;
  const approver = readApprover(approverParam);
  const attempt = isRecord(params) ? params["attempt"] : undefined;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, [
      ...fields,
      "kind",
      ...(action === "approve" || attribution ? ["approver"] : []),
      ...(action === "close" ? ["reason"] : []),
      ...(action === "release" || (action === "close" && attribution)
        ? ["attempt"]
        : []),
    ]) ||
    (approverParam !== undefined && approver === undefined) ||
    (reason !== undefined && reason !== "attribution-mismatch") ||
    (attribution &&
      (approver?.kind !== "user" || approver.credential !== "signature")) ||
    ((action === "release" || (action === "close" && attribution)) &&
      (typeof attempt !== "number" ||
        !Number.isSafeInteger(attempt) ||
        attempt < 0 ||
        attempt >= MAX_SIGNATURE_ATTEMPTS)) ||
    (kindParam !== undefined &&
      kindParam !== "party" &&
      kindParam !== "transaction") ||
    (action !== "approve" &&
      action !== "reject" &&
      action !== "inspect" &&
      action !== "close" &&
      action !== "hold" &&
      action !== "release") ||
    !fields.every(
      (field) =>
        typeof params[field] === "string" &&
        (params[field] as string).length > 0 &&
        (params[field] as string).length <= MAX_BINDING_TOKEN_LENGTH,
    )
  ) {
    throw badParams(
      "organizationAction takes { action: approve | reject | inspect, operationId, requestId, bindingToken, kind?: transaction | party, approver? (approve only) }, { action: hold, ..., approver (a member's signature) }, { action: release, ..., approver, attempt }, or { action: close, operationId, requestId, bindingToken, payloadHex, intentStatus, kind?, and reason: attribution-mismatch with approver and attempt }.",
    );
  }
  const kind: CantonPrivyOrganizationOperationKind =
    kindParam === "party" ? "party" : "transaction";
  if (kind === "party" && !onboarding) {
    throw fail(CODES.methodNotFound, "Party onboarding is not offered.");
  }
  const target = organizationTarget(ctx, kind);
  if (action === "close") {
    return closeOrganizationOperation(ctx, org, account, auth, target, {
      operationId: params["operationId"] as string,
      requestId: params["requestId"] as string,
      bindingToken: params["bindingToken"] as string,
      payloadHex: params["payloadHex"] as string,
      intentStatus: params["intentStatus"] as string,
      ...(attribution && approver?.kind === "user"
        ? { mismatch: { userId: approver.userId, attempt: attempt as number } }
        : {}),
    });
  }
  let inspected: {
    readonly operation: CantonPrivyPreparedOperation;
    readonly state: CantonPrivyJsonValue | undefined;
  };
  try {
    inspected = await target.issuer.inspect<CantonPrivyJsonValue | undefined>(
      {
        bindingToken: params["bindingToken"] as string,
        operationId: params["operationId"] as string,
        requestId: params["requestId"] as string,
      },
      {
        purpose: target.purpose,
        partyId: account.partyId,
        publicKeyDer: account.publicKeyDer,
      },
      // `inspect` reads the operation (a resume), expired or not, and decides nothing; `release` decides a hold
      // placed before it expired.
      { allowExpired: action === "inspect" || action === "release" },
    );
  } catch (error) {
    // An expired token is -32002 (outcome unknown), as for execute: the operation may have executed before it
    // expired (a final approval whose answer was lost), so it must never read as safe to propose again.
    throw verificationFailure(ctx, error);
  }
  if (!isRecord(inspected.state) || inspected.state["organization"] !== true) {
    throw badParams("The prepared operation is not an organization's.");
  }
  if (action === "hold" || action === "release") {
    // Only the organization facade sends these (the handler never relays `organizationAction`), each right after
    // `approve` asked the actor hook for this approver: a hold only restricts the operation, and a release decides
    // only the hold the SDK placed.
    const claimKey = target.issuer.claimKeyOf(inspected.operation);
    const userId = approver?.kind === "user" ? approver.userId : "";
    if (action === "hold") {
      const quorum = await declaredSigners(ctx, org, auth, account, kind);
      const held = await holdSignatureApproval(
        ctx,
        claimKey,
        quorum.userIds,
        userId,
        inspected.operation,
      );
      return {
        operationId: inspected.operation.operationId,
        action,
        operation: inspected.operation,
        attempt: held,
      };
    }
    await assertHeld(ctx, claimKey, userId, attempt as number);
    await record(
      ctx,
      attemptKey(claimKey, "done", userId, attempt as number),
      "The signature approval's attribution could not be recorded.",
    );
    return {
      operationId: inspected.operation.operationId,
      action,
      operation: inspected.operation,
    };
  }
  if (action !== "inspect") {
    await assertActor(ctx, org, {
      caller: auth,
      account,
      action,
      kind,
      operationId: inspected.operation.operationId,
      ...(approver !== undefined ? { approver } : {}),
    });
  }
  return {
    operationId: inspected.operation.operationId,
    action,
    operation: inspected.operation,
    ...((await alreadyClaimed(
      ctx,
      target.issuer.claimKeyOf(inspected.operation),
    ))
      ? { claimed: true as const }
      : {}),
  };
}

/**
 * The `approve` action's `approver`: the app's key, or a member's Privy user ID (bounded, one line) and how they
 * approve (`token` or `signature`); else undefined.
 */
function readApprover(
  value: unknown,
): CantonPrivyOrganizationApprover | undefined {
  if (!isRecord(value)) return undefined;
  if (hasOnlyKeys(value, ["kind"]) && value["kind"] === "authorization-key") {
    return Object.freeze({ kind: "authorization-key" });
  }
  const { userId, credential } = value;
  if (
    hasOnlyKeys(value, ["kind", "userId", "credential"]) &&
    value["kind"] === "user" &&
    (credential === "token" || credential === "signature") &&
    typeof userId === "string" &&
    userId.length > 0 &&
    userId.length <= 256 &&
    !/[\s]/u.test(userId)
  ) {
    return Object.freeze({ kind: "user", userId, credential });
  }
  return undefined;
}

/**
 * The issuer and purpose of an organization operation: a transaction's (`issuer`, claimed by operation ID) or a party
 * proposal's (`organizationPartyIssuer`, claimed by proposal).
 */
export function organizationTarget<TAuth>(
  ctx: BackendContext<TAuth>,
  kind: CantonPrivyOrganizationOperationKind,
): {
  readonly kind: CantonPrivyOrganizationOperationKind;
  readonly issuer: CantonPrivyOperationIssuer;
  readonly purpose: "interactive-submission" | "external-party-topology";
} {
  const { issuer, organizationPartyIssuer } = ctx;
  return kind === "party"
    ? {
        kind,
        issuer: organizationPartyIssuer,
        purpose: "external-party-topology",
      }
    : { kind, issuer, purpose: "interactive-submission" };
}

/**
 * Whether the replay store already holds a claim for the key, through its optional read-only `isClaimed`
 * (never a claim). False when the store has none, or did not answer: then only the operation's own close or execute
 * decides, as it always does.
 */
export async function alreadyClaimed<TAuth>(
  ctx: BackendContext<TAuth>,
  claimKey: string,
): Promise<boolean> {
  const { replayStore } = ctx;
  if (typeof replayStore.isClaimed !== "function") return false;
  try {
    return (await replayStore.isClaimed({ operationId: claimKey })) === true;
  } catch {
    return false;
  }
}

/**
 * Closes an organization operation whose Privy intent ended unsigned (`organizationAction` `close`): the binding
 * token must be this backend's, this account's and an organization operation's (expired or not), and `payloadHex`,
 * the hash the intent was over, must be its payload. For an intent still `pending` or `processing` (it may yet be
 * signed), the authenticated operation must have expired by this backend's clock, or the organization's signers must
 * have changed since it was prepared (it can never execute then). Then the operation is claimed in the replay store, as an execute
 * would claim it. Only a first claim proves no execute was ever accepted for it (and none can be any more): that is
 * the only answer that says nothing was submitted. Already claimed (an execute through another signature, or an
 * earlier close: the store cannot tell which), or a claim the store failed to answer, is -32002. The backend cannot
 * see that Privy reached the end the caller reports, so a close of an operation that has not expired by this
 * backend's clock (a `rejected`, `expired`, `failed` or `dismissed` intent) asks `policy.organization.actor` for `close` before
 * the claim: a refused caller leaves the operation open for the members. An expired operation closes without asking:
 * it can no longer be executed by anyone. With `reason: "attribution-mismatch"` (the SDK held a signature approval
 * before relaying it, and Privy counted another member than the one it named), the attempt's hold must exist: the
 * mismatch is recorded (the operation can never execute or be allocated from then on) and the operation claimed,
 * whatever the intent's status, without asking the hook (it follows from the hold, not from the caller's word).
 */
export async function closeOrganizationOperation<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  account: Cip103Account,
  auth: TAuth,
  target: ReturnType<typeof organizationTarget>,
  params: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    readonly payloadHex: string;
    readonly intentStatus: string;
    /** A misattributed signature approval: the member it named and the attempt the SDK held for it. */
    readonly mismatch?: { readonly userId: string; readonly attempt: number };
  },
): Promise<CantonPrivyRpcOps["organizationAction"]["result"]> {
  const { now, badParams } = ctx;
  const payloadHex = params.payloadHex.toLowerCase().replace(/^0x/u, "");
  const { intentStatus } = params;
  if (
    intentStatus !== "pending" &&
    intentStatus !== "processing" &&
    intentStatus !== "rejected" &&
    intentStatus !== "expired" &&
    intentStatus !== "failed" &&
    intentStatus !== "dismissed" &&
    intentStatus !== "executed"
  ) {
    throw badParams("close takes the intent's status.");
  }
  let refusal: unknown;
  let result: {
    readonly operation: CantonPrivyPreparedOperation;
    readonly closed: boolean;
  };
  try {
    result = await target.issuer.close<CantonPrivyJsonValue | undefined>(
      params,
      {
        purpose: target.purpose,
        partyId: account.partyId,
        publicKeyDer: account.publicKeyDer,
      },
      async ({ operation, state }) => {
        if (!isRecord(state) || state["organization"] !== true) {
          refusal = badParams(
            "The prepared operation is not an organization's.",
          );
        } else if (operation.payloadHex.toLowerCase() !== payloadHex) {
          refusal = badParams(
            "The intent is not over the prepared operation's payload.",
          );
        }
        if (refusal !== undefined) throw refusal;
        if (params.mismatch !== undefined) {
          // The SDK held this attempt before relaying it and found Privy counted another member: the mismatch is
          // recorded first (from then on `execute` and `allocateParty` refuse the operation for good), then the
          // operation is claimed. It follows from the hold, never from the caller's word or the actor hook.
          const claimKey = target.issuer.claimKeyOf(operation);
          try {
            await assertHeld(
              ctx,
              claimKey,
              params.mismatch.userId,
              params.mismatch.attempt,
            );
            await record(
              ctx,
              mismatchKey(claimKey),
              "The misattributed approval could not be recorded.",
            );
          } catch (error) {
            refusal = error;
            throw error;
          }
          return;
        }
        const live =
          (intentStatus === "pending" || intentStatus === "processing") &&
          now() < Date.parse(operation.expiresAt);
        // An executed intent the SDK refused to submit (the current signers did not approve it), or a pending one
        // opened under the old signers (the sweep): once the organization's signers changed since prepare, it can
        // never execute (`execute` would close it too), so it closes without asking, as an expired one does. Otherwise
        // an executed one is the caller's word, as below.
        let changed = false;
        if (intentStatus === "executed" || live) {
          try {
            changed = await signersChanged(
              ctx,
              org,
              auth,
              account,
              target.kind,
              state,
            );
          } catch (error) {
            refusal = error;
            throw error;
          }
        }
        if (live && !changed) {
          // A pending intent may still be signed: only the authenticated operation's own expiry, by this backend's
          // clock, or a change of the organization's signers ends it. Never the caller's word, so a live operation is
          // never closed.
          refusal = badParams(
            "The prepared operation has not expired and its signers are current, so a pending intent cannot close it.",
          );
          throw refusal;
        }
        if (!changed && now() < Date.parse(operation.expiresAt)) {
          // A live operation ended unsigned on the caller's word alone (the backend cannot ask Privy): the
          // deny-by-default hook decides, before anything is claimed.
          try {
            await assertActor(ctx, org, {
              caller: auth,
              account,
              action: "close",
              kind: target.kind,
              operationId: operation.operationId,
            });
          } catch (error) {
            refusal = error;
            throw error;
          }
        }
      },
    );
  } catch (error) {
    if (refusal !== undefined && error === refusal) throw error;
    throw verificationFailure(ctx, error);
  }
  if (!result.closed) {
    throw outcomeUnknown(
      ctx,
      undefined,
      "This operation was already closed or submitted; its outcome is unknown.",
      { operationId: result.operation.operationId },
    );
  }
  return {
    operationId: result.operation.operationId,
    action: "close",
    operation: result.operation,
  };
}
