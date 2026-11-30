/** The `organizationAction` op and the organization checks `prepare`, `execute` and `allocateParty` share. */

import type { CantonPrivyCip103Account } from "../../core/cip103-types.js";
import { CANTON_PRIVY_CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type {
  CantonPrivyCip103Wire,
  CantonPrivyPreparedOperation,
} from "../../core/wire.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type {
  CantonPrivyJsonValue,
  CantonPrivyOperationIssuer,
} from "../../internal/issuer.js";
import { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "../../internal/schemas.js";
import type { PrivyKeyQuorumOwner } from "../managed/types.js";
import { validateKeyQuorumOwner } from "../managed/wallet.js";
import { keyQuorumDigest } from "../organization/signers-intent.js";
import type { BackendContext } from "./context.js";
import { outcomeUnknown, verificationFailure } from "./errors.js";
import type {
  CantonPrivyOrganizationActorInput,
  CantonPrivyOrganizationOperationKind,
} from "./options.js";

/** The `organization.authorizeActor` hook: exactly true, or 4100 with `submitted: false`. */
export async function assertActor<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  input: CantonPrivyOrganizationActorInput<TAuth>,
): Promise<void> {
  const { fail } = ctx;
  let allowed: unknown;
  try {
    allowed = await org.authorizeActor(Object.freeze({ ...input }));
  } catch (error) {
    throw fail(
      CODES.unauthorized,
      "The caller may not act for this organization.",
      { submitted: false },
      error,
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
 * invalid answer is -32603 with `submitted: false`: nothing is issued or claimed.
 */
export async function currentSignersDigest<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: CantonPrivyCip103Account,
  kind: CantonPrivyOrganizationOperationKind,
): Promise<string> {
  const { fail } = ctx;
  let declared: unknown;
  try {
    declared = await org.keyQuorum(Object.freeze({ auth, account, kind }));
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The organization's signers could not be read.",
      { submitted: false },
      error,
    );
  }
  let quorum: PrivyKeyQuorumOwner;
  try {
    quorum = validateKeyQuorumOwner(declared, "organization.keyQuorum");
  } catch (error) {
    throw fail(
      CODES.internalError,
      "The organization's signers are invalid.",
      { submitted: false },
      error,
    );
  }
  return keyQuorumDigest(quorum);
}

/** Were the organization's signers changed since the operation was prepared (its state's `signers` digest)? */
export async function signersChanged<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  auth: TAuth,
  account: CantonPrivyCip103Account,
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
  account: CantonPrivyCip103Account,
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
        publicKeyBase64: account.publicKeyBase64,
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
 * account's, unexpired and an organization operation's; then `authorizeActor` decides. Nothing is claimed or signed.
 */
export async function organizationAction<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  account: CantonPrivyCip103Account,
  params: unknown,
  auth: TAuth,
): Promise<CantonPrivyCip103Wire["organizationAction"]["result"]> {
  const { onboarding, fail, badParams } = ctx;
  const action = isRecord(params) ? params["action"] : undefined;
  const fields = [
    "action",
    "operationId",
    "requestId",
    "bindingToken",
    ...(action === "close" ? ["payloadHex", "intentStatus"] : []),
  ];
  const kindParam = isRecord(params) ? params["kind"] : undefined;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, [...fields, "kind"]) ||
    (kindParam !== undefined && kindParam !== "party") ||
    (action !== "approve" &&
      action !== "reject" &&
      action !== "inspect" &&
      action !== "close") ||
    !fields.every(
      (field) =>
        typeof params[field] === "string" &&
        (params[field] as string).length > 0 &&
        (params[field] as string).length <=
          CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
    )
  ) {
    throw badParams(
      "organizationAction takes { action: approve | reject | inspect, operationId, requestId, bindingToken, kind? }, or { action: close, operationId, requestId, bindingToken, payloadHex, intentStatus, kind? }.",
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
        publicKeyBase64: account.publicKeyBase64,
      },
      // `inspect` reads the operation (a resume), expired or not, and decides nothing.
      { allowExpired: action === "inspect" },
    );
  } catch (error) {
    // An expired token is -32002 (outcome unknown), as for execute: the operation may have executed before it
    // expired (a final approval whose answer was lost), so it must never read as safe to propose again.
    throw verificationFailure(ctx, error);
  }
  if (!isRecord(inspected.state) || inspected.state["organization"] !== true) {
    throw badParams("The prepared operation is not an organization's.");
  }
  if (action !== "inspect") {
    await assertActor(ctx, org, {
      auth,
      account,
      action,
      kind,
      operationId: inspected.operation.operationId,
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
 * signed), the authenticated operation must have expired by this backend's clock. Then the operation is claimed in the replay store, as an execute
 * would claim it. Only a first claim proves no execute was ever accepted for it (and none can be any more): that is
 * the only answer that says nothing was submitted. Already claimed (an execute through another signature, or an
 * earlier close: the store cannot tell which), or a claim the store failed to answer, is -32002. The backend cannot
 * see that Privy reached the end the caller reports, so a close of an operation that has not expired by this
 * backend's clock (a `rejected`, `expired`, `failed` or `dismissed` intent) asks `authorizeActor` for `close` before
 * the claim: a refused caller leaves the operation open for the members. An expired operation closes without asking:
 * it can no longer be executed by anyone.
 */
export async function closeOrganizationOperation<TAuth>(
  ctx: BackendContext<TAuth>,
  org: NonNullable<BackendContext<TAuth>["organization"]>,
  account: CantonPrivyCip103Account,
  auth: TAuth,
  target: ReturnType<typeof organizationTarget>,
  params: {
    readonly operationId: string;
    readonly requestId: string;
    readonly bindingToken: string;
    readonly payloadHex: string;
    readonly intentStatus: string;
  },
): Promise<CantonPrivyCip103Wire["organizationAction"]["result"]> {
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
        publicKeyBase64: account.publicKeyBase64,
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
        } else if (
          (intentStatus === "pending" || intentStatus === "processing") &&
          now() < Date.parse(operation.expiresAt)
        ) {
          // A pending intent may still be signed: only the authenticated operation's own expiry, by this backend's
          // clock, ends it. Never the caller's word, so a live operation is never closed.
          refusal = badParams(
            "The prepared operation has not expired, so a pending intent cannot close it.",
          );
        }
        if (refusal !== undefined) throw refusal;
        // An executed intent the SDK refused to submit (the current signers did not approve it): once the
        // organization's signers changed since prepare, it can never execute (`execute` would close it too), so it
        // closes without asking, as an expired one does. Otherwise it is the caller's word, as below.
        let changed = false;
        if (intentStatus === "executed") {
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
        if (!changed && now() < Date.parse(operation.expiresAt)) {
          // A live operation ended unsigned on the caller's word alone (the backend cannot ask Privy): the
          // deny-by-default hook decides, before anything is claimed.
          try {
            await assertActor(ctx, org, {
              auth,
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
