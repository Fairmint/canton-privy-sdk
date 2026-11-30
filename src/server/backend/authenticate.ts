/** The caller's account, as `resolveAccount` admits it, and the signed submission. */

import { readPartyNamespace } from "@fairmint/canton-protocol/party";
import type { CantonPrivyCip103Account } from "../../core/cip103-types.js";
import { CANTON_PRIVY_CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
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
import { CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH } from "../../internal/schemas.js";
import type { BackendContext } from "./context.js";
import type { CantonPrivyCip103Op } from "./options.js";

export async function authenticate<TAuth>(
  ctx: BackendContext<TAuth>,
  value: unknown,
  auth: TAuth,
  op: CantonPrivyCip103Op,
): Promise<CantonPrivyCip103Account> {
  return (await authenticateAccount(ctx, value, auth, op)).account;
}

/**
 * The account `resolveAccount` admitted, and whether it said the account is an organization's: such an account's
 * writes must be marked an organization's (see {@link requireOrganizationMark}).
 */
export async function authenticateAccount<TAuth>(
  ctx: BackendContext<TAuth>,
  value: unknown,
  auth: TAuth,
  op: CantonPrivyCip103Op,
): Promise<{
  readonly account: CantonPrivyCip103Account;
  readonly organizationAccount: boolean;
}> {
  const { unauthorized, options } = ctx;
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["partyId", "publicKeyBase64"]) ||
    !isBoundedIdentifier(value["partyId"]) ||
    !isBoundedIdentifier(value["publicKeyBase64"])
  ) {
    throw unauthorized("The account is invalid.");
  }
  const partyId = value["partyId"];
  let publicKeyBase64: string;
  try {
    publicKeyBase64 = canonicalCantonPublicKey(value["publicKeyBase64"]);
  } catch {
    throw unauthorized("The account key is invalid.");
  }
  if (
    readPartyNamespace(partyId) !== cantonPublicKeyFingerprint(publicKeyBase64)
  ) {
    throw unauthorized(
      "The account's party namespace is not its key's fingerprint.",
    );
  }
  const claimed = Object.freeze({ partyId, publicKeyBase64 });
  let resolved: CantonPrivyCip103Account | null;
  try {
    resolved = await options.resolveAccount(auth, claimed, { op });
  } catch (error) {
    throw unauthorized(undefined, error);
  }
  if (
    !isRecord(resolved) ||
    resolved.partyId !== partyId ||
    !sameKey(resolved.publicKeyBase64, publicKeyBase64) ||
    (resolved.organization !== undefined &&
      typeof resolved.organization !== "boolean")
  ) {
    throw unauthorized();
  }
  return {
    account: claimed,
    organizationAccount: resolved.organization === true,
  };
}

/**
 * An organization's account (`resolveAccount` said so) writes only as an organization: `op` must carry its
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
    "publicKeyBase64",
    "signatureBase64",
  ] as const;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, fields) ||
    !fields.every(
      (field) =>
        typeof params[field] === "string" &&
        (params[field] as string).length > 0 &&
        (params[field] as string).length <=
          CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
    )
  ) {
    throw badParams("This operation takes a signed submission.");
  }
  return params as unknown as CantonPrivySignedSubmission;
}
