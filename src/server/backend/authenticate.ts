/** The caller's account, as `policy.account` admits it, and the signed submission. */

import { readPartyNamespace } from "@fairmint/canton-protocol/party";
import type { Cip103Account } from "../../core/cip103-types.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type { CantonPrivySignedSubmission } from "../../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
} from "../../internal/cip103.js";
import { sameKey } from "../../internal/issuer.js";
import {
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
} from "../../internal/keys.js";
import { MAX_BINDING_TOKEN_LENGTH } from "../../internal/schemas.js";
import type { BackendContext } from "./context.js";
import { recordDecision } from "./decisions.js";
import { privyOutageFailure } from "./errors.js";
import type { CantonPrivyOperation } from "../../core/policy-types.js";

export async function authenticate<TAuth>(
  ctx: BackendContext<TAuth>,
  value: unknown,
  auth: TAuth,
  op: CantonPrivyOperation,
): Promise<Cip103Account> {
  return (await authenticateAccount(ctx, value, auth, op)).account;
}

/**
 * The account `policy.account` admitted, and whether it said the account is an organization's: such an account's
 * writes must be marked an organization's (see {@link requireOrganizationMark}).
 */
export async function authenticateAccount<TAuth>(
  ctx: BackendContext<TAuth>,
  value: unknown,
  auth: TAuth,
  op: CantonPrivyOperation,
): Promise<{
  readonly account: Cip103Account;
  readonly organizationAccount: boolean;
}> {
  const { unauthorized, options } = ctx;
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["partyId", "publicKeyDer"]) ||
    !isBoundedIdentifier(value["partyId"]) ||
    !isBoundedIdentifier(value["publicKeyDer"])
  ) {
    throw unauthorized("The account is invalid.");
  }
  const partyId = value["partyId"];
  let publicKeyDer: string;
  try {
    publicKeyDer = canonicalCantonPublicKey(value["publicKeyDer"]);
  } catch {
    throw unauthorized("The account key is invalid.");
  }
  if (
    readPartyNamespace(partyId) !== cantonPublicKeyFingerprint(publicKeyDer)
  ) {
    throw unauthorized(
      "The account's party namespace is not its key's fingerprint.",
    );
  }
  const claimed = Object.freeze({ partyId, publicKeyDer });
  let resolved: Cip103Account | null;
  try {
    resolved = await options.policy.account(auth, claimed, op);
  } catch (error) {
    recordDecision(ctx, "account", { code: "THREW" });
    throw privyOutageFailure(ctx, error) ?? unauthorized(undefined, error);
  }
  if (
    !isRecord(resolved) ||
    resolved.partyId !== partyId ||
    !sameKey(resolved.publicKeyDer, publicKeyDer) ||
    (resolved.organization !== undefined &&
      typeof resolved.organization !== "boolean")
  ) {
    recordDecision(ctx, "account", { code: "DENIED" });
    throw unauthorized();
  }
  recordDecision(ctx, "account");
  return {
    account: claimed,
    organizationAccount: resolved.organization === true,
  };
}

/**
 * An organization's account (`policy.account` said so) writes only as an organization: `op` must carry its
 * `organization` flag, so the actor hook is asked. Refused before any hook, ledger call or claim (-32602).
 */
export function requireOrganizationMark<TAuth>(
  ctx: BackendContext<TAuth>,
  organizationAccount: boolean,
  op: "prepare" | "prepareParty" | "allocateParty",
  params: unknown,
): void {
  const { fail } = ctx;
  if (!organizationAccount) return;
  if (isRecord(params) && params["organization"] !== undefined) return;
  throw fail(
    CODES.invalidParams,
    `This account is an organization's: ${op} must be marked organization.`,
    { submitted: false },
  );
}

export function readSubmission<TAuth>(
  ctx: BackendContext<TAuth>,
  params: unknown,
): CantonPrivySignedSubmission {
  const { badParams } = ctx;
  const fields = [
    "operationId",
    "requestId",
    "bindingToken",
    "publicKeyDer",
    "signatureBase64",
  ] as const;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, fields) ||
    !fields.every(
      (field) =>
        typeof params[field] === "string" &&
        (params[field] as string).length > 0 &&
        (params[field] as string).length <= MAX_BINDING_TOKEN_LENGTH,
    )
  ) {
    throw badParams("This operation takes a signed submission.");
  }
  return params as unknown as CantonPrivySignedSubmission;
}
