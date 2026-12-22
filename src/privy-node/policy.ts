/** A Privy `canton` policy for server, organization and delegated wallets: allow signing, deny key export. */

import type { Policy } from "@privy-io/node";
import type { PolicyCreateParams } from "@privy-io/node/resources";
import { CantonPrivyError } from "../core/errors.js";
import { deriveCantonPrivyStableId } from "../core/privy-keys.js";
import type { PrivyNodeClient } from "./client.js";
import { boundedName, p256PublicKeyDer, shortenName } from "./key-quorum.js";
import { isRecord, privyFailure, readKeyQuorum } from "./records.js";

/** Privy's limit for a policy name. */
export const MAX_PRIVY_POLICY_NAME = 100;

/** Privy's limit for a policy rule name: a 54-character rule name was refused live on DevNet (30 November 2026). */
export const MAX_PRIVY_POLICY_RULE_NAME = 50;

/** The deny rule's name (within {@link MAX_PRIVY_POLICY_RULE_NAME}). */
const DENY_EXPORT_RULE_NAME = "Deny private key export";

/** The most policies {@link createPrivyCantonPolicy} reads looking for an earlier one. */
const MAX_LISTED_POLICIES = 10_000;

/** The options of {@link createPrivyCantonPolicy}. */
export interface CreatePrivyCantonPolicyOptions {
  /** The app's `PrivyClient`: `policies()` and `keyQuorums()`. */
  readonly client: Pick<PrivyNodeClient, "policies" | "keyQuorums">;
  /** The policy's name in Privy's dashboard: 1 to 100 characters on one line. With `owner`, it identifies the policy. */
  readonly name: string;
  /**
   * Who may change or delete the policy: an authorization key (`publicKeyDer`, P-256 base64 DER SPKI), or a key quorum
   * (`keyQuorumId`; an organization's own quorum, so the app secret alone can never loosen it).
   */
  readonly owner:
    { readonly publicKeyDer: string } | { readonly keyQuorumId: string };
  /** Private key export is always denied; the field exists to say so. */
  readonly denyExport?: true;
  /** The allow rule's name, at most 50 characters (Privy's limit). Defaults to `name` shortened to 50. */
  readonly ruleName?: string;
  /** Signing is allowed from this time on (epoch milliseconds, rounded up to Privy's whole seconds). */
  readonly validFromMs?: number;
  /** Signing is allowed only before this time (epoch milliseconds, rounded down to Privy's whole seconds). */
  readonly validUntilMs?: number;
}

/**
 * A `canton` policy at Privy for the wallets the SDK signs with: one rule that ALLOWs every method (`*`, optionally only
 * between `validFromMs` and `validUntilMs`), and one that DENIES `exportPrivateKey`, always. Privy cannot read a Canton
 * transaction, so this policy never judges content: the SDK's policy hooks (the wallet's `policy` and the backend's
 * command policy) are the semantic check. Pass the answer as the wallet's `privyPolicyIds: [policyId]`.
 *
 * Idempotent, by name and owner: before creating, it reads the app's policies (`policies().list()`, every page) for a
 * `canton` policy with this `name` whose owner is this owner (`owner_id` equal to `keyQuorumId`, or, for
 * `publicKeyDer`, the key quorum Privy made of exactly that one key), reads each match's rules (`policies().get`) and
 * returns the oldest whose rules are exactly the ones this call would create. A match with other rules is
 * `STATE_CONFLICT` (rename, or change it at Privy): never a looser policy. The create carries an idempotency key of the
 * owner, the name and the rules, so two concurrent calls within Privy's 24 hours make one policy.
 *
 * Refuses a name over 100 characters, a rule name over 50, and a window that is empty or out of range, before any
 * request (`INVALID_SIGNING_REQUEST`).
 */
export async function createPrivyCantonPolicy(
  options: CreatePrivyCantonPolicyOptions,
): Promise<{ readonly policyId: string }> {
  const request = readPolicyRequest(options);
  const { client } = options;
  const existing = await findPolicy(client, request);
  if (existing !== undefined) return Object.freeze({ policyId: existing });
  let policy: Policy;
  try {
    policy = await client.policies().create({
      version: "1.0",
      name: request.name,
      chain_type: "canton",
      ...("keyQuorumId" in request.owner
        ? { owner_id: request.owner.keyQuorumId }
        : { owner: { public_key: request.owner.publicKeyDer } }),
      rules: request.rules,
      idempotency_key: deriveCantonPrivyStableId("privy_policy", [
        "keyQuorumId" in request.owner
          ? `quorum:${request.owner.keyQuorumId}`
          : `key:${request.owner.publicKeyDer}`,
        request.name,
        JSON.stringify(request.rules),
      ]),
    });
  } catch (error) {
    throw privyFailure(error, "policy", "policy creation", request.context);
  }
  const policyId: unknown = isRecord(policy) ? policy.id : undefined;
  if (typeof policyId !== "string" || !policyId) {
    throw new CantonPrivyError(
      "PRIVY_INVALID_RESPONSE",
      "policy",
      "Privy returned an invalid policy.",
      { safeContext: request.context },
    );
  }
  return Object.freeze({ policyId });
}

type PolicyRule = PolicyCreateParams.Rule;

interface PolicyRequest {
  readonly name: string;
  readonly owner:
    { readonly keyQuorumId: string } | { readonly publicKeyDer: string };
  readonly rules: PolicyRule[];
  readonly context: { readonly keyQuorumId?: string };
}

/**
 * Checks a caller's allow rule name, as `option`, before any request: within {@link MAX_PRIVY_POLICY_RULE_NAME} and
 * distinct from the deny rule's name.
 */
export function allowRuleName(value: unknown, option: string): string {
  const ruleName = boundedName(value, MAX_PRIVY_POLICY_RULE_NAME, option);
  if (ruleName === DENY_EXPORT_RULE_NAME) {
    throw invalid(`${option} must differ from the deny rule's name.`);
  }
  return ruleName;
}

function readPolicyRequest(
  options: CreatePrivyCantonPolicyOptions,
): PolicyRequest {
  if (
    !isRecord(options) ||
    !isRecord(options.client) ||
    typeof options.client.policies !== "function" ||
    typeof options.client.keyQuorums !== "function"
  ) {
    throw invalid("client must be a PrivyClient from @privy-io/node.");
  }
  const name = boundedName(options.name, MAX_PRIVY_POLICY_NAME, "name");
  const ruleName =
    options.ruleName === undefined
      ? shortenName(name, MAX_PRIVY_POLICY_RULE_NAME)
      : allowRuleName(options.ruleName, "ruleName");
  if (ruleName === DENY_EXPORT_RULE_NAME) {
    throw invalid("ruleName must differ from the deny rule's name.");
  }
  const denyExport: unknown = options.denyExport;
  if (denyExport !== undefined && denyExport !== true) {
    throw invalid(
      "denyExport may only be true: private key export is always denied.",
    );
  }
  const owner: unknown = options.owner;
  let resolvedOwner: PolicyRequest["owner"];
  if (isRecord(owner) && "keyQuorumId" in owner && !("publicKeyDer" in owner)) {
    const id = owner.keyQuorumId;
    if (typeof id !== "string" || !id.trim() || id.trim() !== id) {
      throw invalid("owner.keyQuorumId must be a Privy key quorum ID.");
    }
    resolvedOwner = { keyQuorumId: id };
  } else if (
    isRecord(owner) &&
    "publicKeyDer" in owner &&
    !("keyQuorumId" in owner)
  ) {
    resolvedOwner = { publicKeyDer: p256PublicKeyDer(owner.publicKeyDer) };
  } else {
    throw invalid("owner must be { publicKeyDer } or { keyQuorumId }.");
  }
  const from = epochSeconds(options.validFromMs, "validFromMs", Math.ceil);
  const until = epochSeconds(options.validUntilMs, "validUntilMs", Math.floor);
  if (from !== undefined && until !== undefined && from >= until) {
    throw invalid(
      "validUntilMs must be at least a second after validFromMs (Privy compares whole seconds).",
    );
  }
  const always = {
    field_source: "system",
    field: "current_unix_timestamp",
    operator: "gt",
    value: "0",
  } as const;
  const window = [
    ...(from === undefined
      ? []
      : [{ ...always, operator: "gte" as const, value: String(from) }]),
    ...(until === undefined
      ? []
      : [{ ...always, operator: "lt" as const, value: String(until) }]),
  ];
  return {
    name,
    owner: resolvedOwner,
    rules: [
      {
        name: ruleName,
        method: "*",
        action: "ALLOW",
        // Privy requires a condition; without a window this one always holds.
        conditions: window.length > 0 ? window : [always],
      },
      {
        name: DENY_EXPORT_RULE_NAME,
        method: "exportPrivateKey",
        action: "DENY",
        conditions: [always],
      },
    ],
    context:
      "keyQuorumId" in resolvedOwner
        ? { keyQuorumId: resolvedOwner.keyQuorumId }
        : {},
  };
}

/** Epoch milliseconds as Privy's whole seconds, or undefined; `INVALID_SIGNING_REQUEST` when out of range. */
function epochSeconds(
  value: unknown,
  name: string,
  round: (seconds: number) => number,
): number | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value <= 0 ||
    value > 8_640_000_000_000_000
  ) {
    throw invalid(`${name} must be a positive integer of epoch milliseconds.`);
  }
  return round(value / 1000);
}

/** The oldest earlier policy with this name, owner and exactly these rules; `STATE_CONFLICT` for one with others. */
async function findPolicy(
  client: CreatePrivyCantonPolicyOptions["client"],
  request: PolicyRequest,
): Promise<string | undefined> {
  const candidates: { id: string; createdAt: number }[] = [];
  let read = 0;
  try {
    for await (const item of client.policies().list()) {
      read += 1;
      if (read > MAX_LISTED_POLICIES) {
        throw new CantonPrivyError(
          "PRIVY_INVALID_RESPONSE",
          "policy",
          `Privy listed more than ${String(MAX_LISTED_POLICIES)} policies; the earlier policy cannot be looked up.`,
          { safeContext: request.context },
        );
      }
      const entry: unknown = item;
      if (
        !isRecord(entry) ||
        entry.name !== request.name ||
        entry.chain_type !== "canton" ||
        typeof entry.id !== "string" ||
        !entry.id
      ) {
        continue;
      }
      if (!(await ownedBy(client, entry.owner_id, request))) continue;
      candidates.push({
        id: entry.id,
        createdAt:
          typeof entry.created_at === "number"
            ? entry.created_at
            : Number.MAX_SAFE_INTEGER,
      });
    }
  } catch (error) {
    throw privyFailure(error, "policy", "policy listing", request.context);
  }
  candidates.sort((a, b) => a.createdAt - b.createdAt);
  for (const candidate of candidates) {
    let policy: Policy;
    try {
      policy = await client.policies().get(candidate.id);
    } catch (error) {
      throw privyFailure(error, "policy", "policy lookup", request.context);
    }
    if (
      !sameRules(isRecord(policy) ? policy.rules : undefined, request.rules)
    ) {
      throw new CantonPrivyError(
        "STATE_CONFLICT",
        "policy",
        "A Privy policy with this name and owner exists with other rules; choose another name or change that policy at Privy.",
        { safeContext: { ...request.context, policyId: candidate.id } },
      );
    }
    return candidate.id;
  }
  return undefined;
}

/** Whether a listed policy's `owner_id` is the requested owner. */
async function ownedBy(
  client: CreatePrivyCantonPolicyOptions["client"],
  ownerId: unknown,
  request: PolicyRequest,
): Promise<boolean> {
  if (typeof ownerId !== "string" || !ownerId) return false;
  if ("keyQuorumId" in request.owner) {
    return ownerId === request.owner.keyQuorumId;
  }
  // A key owner: Privy keeps it as a key quorum of that one key.
  const quorum = readKeyQuorum(await client.keyQuorums().get(ownerId), ownerId);
  if (
    quorum.threshold !== 1 ||
    quorum.userIds.length > 0 ||
    (quorum.nestedKeyQuorumIds ?? []).length > 0 ||
    quorum.authorizationPublicKeysDer.length !== 1
  ) {
    return false;
  }
  try {
    return (
      p256PublicKeyDer(quorum.authorizationPublicKeysDer[0]) ===
      request.owner.publicKeyDer
    );
  } catch {
    return false;
  }
}

/** Privy's rules equal the requested ones: names, methods, actions and conditions, in any order, ignoring rule IDs. */
function sameRules(found: unknown, wanted: readonly PolicyRule[]): boolean {
  if (!Array.isArray(found) || found.length !== wanted.length) return false;
  const key = (rule: unknown): string | undefined => {
    if (!isRecord(rule) || !Array.isArray(rule.conditions)) return undefined;
    return JSON.stringify([
      rule.name,
      rule.method,
      rule.action,
      rule.conditions.map((condition: unknown) =>
        isRecord(condition)
          ? [
              condition.field_source,
              condition.field,
              condition.operator,
              condition.value,
            ]
          : null,
      ),
    ]);
  };
  const foundKeys = found.map(key).sort();
  const wantedKeys = wanted.map(key).sort();
  return foundKeys.every((entry, index) => entry === wantedKeys[index]);
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}
