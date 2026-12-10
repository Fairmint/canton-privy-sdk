/**
 * The Privy request of an organization wallet's resource change (its owner, additional signers, a policy or a policy
 * rule): what the adapter sends, and how a Privy intent's `request_details` read back as one change. Pure: shared by the
 * `/privy-node` adapter and the server's organization core, which compares the two exactly.
 */

import { CantonPrivyError } from "../../core/errors.js";
import { hasOnlyKeys, isRecord } from "../../internal/cip103.js";
import type {
  PrivyJsonValue,
  PrivyPolicyRule,
  PrivyResourceChange,
} from "./types.js";

/** Privy's limit for a policy name. */
const MAX_POLICY_NAME = 100;
/** Privy's limit for a policy rule name (a 54-character name was refused live on DevNet). */
const MAX_RULE_NAME = 50;
/** The most rules one policy change carries, and the most conditions one rule carries. */
const MAX_RULES = 32;
const MAX_CONDITIONS = 32;
/** The most additional signers one wallet change names. */
export const MAX_ADDITIONAL_SIGNERS = 16;
/** The largest a rule's conditions may be, as JSON, and how deep they may nest. */
const MAX_CONDITIONS_JSON = 16 * 1024;
const MAX_JSON_DEPTH = 8;

/** The Privy request a change is: its intent type, method, the URL path it acts on and the JSON body. */
export interface PrivyChangeRequest {
  readonly privyIntentType: "WALLET" | "POLICY" | "RULE";
  readonly method: "PATCH" | "POST" | "DELETE";
  /** The resource's path (`/v1/wallets/<id>`, `/v1/policies/<id>`, `/v1/policies/<id>/rules[/<id>]`). */
  readonly path: string;
  readonly body: { readonly [key: string]: PrivyJsonValue };
}

/** The request Privy runs once the intent is approved, for `change`. */
export function privyChangeRequest(
  change: PrivyResourceChange,
): PrivyChangeRequest {
  const segment = encodeURIComponent;
  switch (change.type) {
    case "wallet.owner":
      return {
        privyIntentType: "WALLET",
        method: "PATCH",
        path: `/v1/wallets/${segment(change.walletId)}`,
        body: { owner_id: change.keyQuorumId },
      };
    case "wallet.additionalSigners":
      return {
        privyIntentType: "WALLET",
        method: "PATCH",
        path: `/v1/wallets/${segment(change.walletId)}`,
        body: {
          additional_signers: change.signerIds.map((signerId) => ({
            signer_id: signerId,
            override_policy_ids: [],
          })),
        },
      };
    case "policy.update":
      return {
        privyIntentType: "POLICY",
        method: "PATCH",
        path: `/v1/policies/${segment(change.policyId)}`,
        body: {
          ...(change.name !== undefined ? { name: change.name } : {}),
          ...(change.rules !== undefined
            ? { rules: change.rules.map(ruleBody) }
            : {}),
        },
      };
    case "policy.owner":
      return {
        privyIntentType: "POLICY",
        method: "PATCH",
        path: `/v1/policies/${segment(change.policyId)}`,
        body: { owner_id: change.keyQuorumId },
      };
    case "rule.create":
      return {
        privyIntentType: "RULE",
        method: "POST",
        path: `/v1/policies/${segment(change.policyId)}/rules`,
        body: ruleBody(change.rule),
      };
    case "rule.update":
      return {
        privyIntentType: "RULE",
        method: "PATCH",
        path: `/v1/policies/${segment(change.policyId)}/rules/${segment(change.ruleId)}`,
        body: ruleBody(change.rule),
      };
    case "rule.delete":
      return {
        privyIntentType: "RULE",
        method: "DELETE",
        path: `/v1/policies/${segment(change.policyId)}/rules/${segment(change.ruleId)}`,
        body: {},
      };
  }
}

/**
 * The policy and rule a `RULE` intent's request URL names: `/v1/policies/{policyId}/rules` (a rule create, no rule) or
 * `/v1/policies/{policyId}/rules/{ruleId}`, optionally under `/v1/intents`. Undefined for any other URL. Never throws.
 */
export function readPrivyRuleRequestTarget(
  url: unknown,
): { readonly policyId: string; readonly ruleId?: string } | undefined {
  try {
    const path = requestPath(url);
    if (
      path === undefined ||
      path[0] !== "policies" ||
      path[2] !== "rules" ||
      (path.length !== 3 && path.length !== 4)
    ) {
      return undefined;
    }
    return path.length === 4
      ? { policyId: path[1] as string, ruleId: path[3] as string }
      : { policyId: path[1] as string };
  } catch {
    return undefined;
  }
}

/** A request URL's path after `/v1` (and `/intents`), each segment an ID; undefined for any other URL. */
function requestPath(url: unknown): string[] | undefined {
  if (typeof url !== "string" || url.length > 2_048) return undefined;
  const parts = new URL(url, "https://privy.invalid").pathname
    .split("/")
    .map((part) => decodeURIComponent(part));
  // "", "v1", ["intents"], resource...
  if (parts[0] !== "" || parts[1] !== "v1") return undefined;
  const path = parts.slice(parts[2] === "intents" ? 3 : 2);
  return path.some((part) => !isId(part)) ? undefined : path;
}

/**
 * A Privy intent's request read back as one change, or undefined for anything else (another method, path, field, or a
 * malformed body). The URL's path must be the resource's own (`/v1/...`) or its intents path (`/v1/intents/...`);
 * additional signers carry no override policies. Never throws.
 */
export function readPrivyChangeRequest(input: {
  readonly privyIntentType: string;
  readonly method: unknown;
  readonly url: unknown;
  readonly body: unknown;
}): PrivyResourceChange | undefined {
  try {
    return readRequest(input);
  } catch {
    return undefined;
  }
}

function readRequest(input: {
  readonly privyIntentType: string;
  readonly method: unknown;
  readonly url: unknown;
  readonly body: unknown;
}): PrivyResourceChange | undefined {
  const { method, privyIntentType } = input;
  const path = requestPath(input.url);
  if (path === undefined) return undefined;
  const body: unknown = input.body ?? {};
  if (!isRecord(body)) return undefined;
  const [resource, id, sub, ruleId] = path;
  if (privyIntentType === "WALLET") {
    if (method !== "PATCH" || resource !== "wallets" || path.length !== 2) {
      return undefined;
    }
    const walletId = id as string;
    if (hasOnlyKeys(body, ["owner_id"]) && isId(body["owner_id"])) {
      return {
        type: "wallet.owner",
        walletId,
        keyQuorumId: body["owner_id"],
      };
    }
    const signers = body["additional_signers"];
    if (
      !hasOnlyKeys(body, ["additional_signers"]) ||
      !Array.isArray(signers) ||
      signers.length > MAX_ADDITIONAL_SIGNERS
    ) {
      return undefined;
    }
    const signerIds = signers.map((entry: unknown) => {
      const overrides = isRecord(entry)
        ? entry["override_policy_ids"]
        : undefined;
      if (
        !isRecord(entry) ||
        !hasOnlyKeys(entry, ["signer_id", "override_policy_ids"]) ||
        !isId(entry["signer_id"]) ||
        (overrides !== undefined &&
          (!Array.isArray(overrides) || overrides.length > 0))
      ) {
        throw new Error("not a change");
      }
      return entry["signer_id"];
    });
    if (new Set(signerIds).size !== signerIds.length) return undefined;
    return { type: "wallet.additionalSigners", walletId, signerIds };
  }
  if (resource !== "policies") return undefined;
  const policyId = id as string;
  if (privyIntentType === "POLICY") {
    if (
      method === "PATCH" &&
      path.length === 2 &&
      hasOnlyKeys(body, ["owner_id"]) &&
      isId(body["owner_id"])
    ) {
      return { type: "policy.owner", policyId, keyQuorumId: body["owner_id"] };
    }
    if (
      method !== "PATCH" ||
      path.length !== 2 ||
      !hasOnlyKeys(body, ["name", "rules"]) ||
      (body["name"] === undefined && body["rules"] === undefined)
    ) {
      return undefined;
    }
    return readPolicyUpdate({ policyId, ...body }, "request");
  }
  if (privyIntentType !== "RULE" || sub !== "rules") return undefined;
  if (method === "POST" && path.length === 3) {
    return {
      type: "rule.create",
      policyId,
      rule: readPolicyRule(body, "request"),
    };
  }
  if (path.length !== 4) return undefined;
  if (method === "PATCH") {
    return {
      type: "rule.update",
      policyId,
      ruleId: ruleId as string,
      rule: readPolicyRule(body, "request"),
    };
  }
  if (method === "DELETE" && Object.keys(body).length === 0) {
    return { type: "rule.delete", policyId, ruleId: ruleId as string };
  }
  return undefined;
}

/**
 * A policy update's `name` and `rules`, checked: at least one; a name of 1 to 100 characters on one line; 1 to 32 rules
 * (an empty rule set denies every request, so the organization could no longer sign: refused).
 */
export function readPolicyUpdate(
  value: {
    readonly policyId: string;
    readonly name?: unknown;
    readonly rules?: unknown;
  },
  label: string,
): Extract<PrivyResourceChange, { readonly type: "policy.update" }> {
  const { name, rules } = value;
  if (name === undefined && rules === undefined) {
    throw invalid(`${label} must set name or rules (or both).`);
  }
  if (rules !== undefined) {
    if (!Array.isArray(rules) || rules.length > MAX_RULES) {
      throw invalid(
        `${label}.rules must be a list of at most ${String(MAX_RULES)} rules.`,
      );
    }
    if (rules.length === 0) {
      throw invalid(
        `${label}.rules must not be empty: a policy without rules denies every request, so the organization could no longer sign.`,
      );
    }
  }
  return {
    type: "policy.update",
    policyId: value.policyId,
    ...(name !== undefined
      ? { name: boundedLine(name, MAX_POLICY_NAME, `${label}.name`) }
      : {}),
    ...(rules !== undefined
      ? {
          rules: Object.freeze(
            (rules as readonly unknown[]).map((rule, index) =>
              readPolicyRule(rule, `${label}.rules[${String(index)}]`),
            ),
          ),
        }
      : {}),
  };
}

/**
 * One policy rule, checked and copied: exactly `{ name, method, action, conditions }`, a name of 1 to 50 characters on
 * one line, a method of 1 to 64 characters without spaces, `ALLOW` or `DENY`, and 1 to 32 conditions, each a JSON
 * object (finite numbers, at most 8 deep, 16 KiB in all). `INVALID_SIGNING_REQUEST` otherwise.
 */
export function readPolicyRule(value: unknown, label: string): PrivyPolicyRule {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["name", "method", "action", "conditions"])
  ) {
    throw invalid(`${label} must be { name, method, action, conditions }.`);
  }
  const method = value["method"];
  if (
    typeof method !== "string" ||
    method.length === 0 ||
    method.length > 64 ||
    /\s/u.test(method)
  ) {
    throw invalid(`${label}.method must be a Privy method name.`);
  }
  const action = value["action"];
  if (action !== "ALLOW" && action !== "DENY") {
    throw invalid(`${label}.action must be ALLOW or DENY.`);
  }
  const conditions = value["conditions"];
  if (
    !Array.isArray(conditions) ||
    conditions.length === 0 ||
    conditions.length > MAX_CONDITIONS
  ) {
    throw invalid(
      `${label}.conditions must hold 1 to ${String(MAX_CONDITIONS)} conditions.`,
    );
  }
  const copied = conditions.map((condition: unknown) => {
    const json = jsonValue(condition, 0);
    if (json === undefined || !isRecord(json) || Array.isArray(json)) {
      throw invalid(`${label}.conditions must be JSON objects.`);
    }
    return json as { readonly [key: string]: PrivyJsonValue };
  });
  if (JSON.stringify(copied).length > MAX_CONDITIONS_JSON) {
    throw invalid(`${label}.conditions are larger than 16 KiB.`);
  }
  return Object.freeze({
    name: boundedLine(value["name"], MAX_RULE_NAME, `${label}.name`),
    method,
    action,
    conditions: Object.freeze(copied),
  });
}

/** Whether two changes ask for exactly the same request (additional signers in any order). */
export function sameResourceChange(
  left: PrivyResourceChange,
  right: PrivyResourceChange,
): boolean {
  return canonicalChange(left) === canonicalChange(right);
}

function canonicalChange(change: PrivyResourceChange): string {
  const request = privyChangeRequest(
    change.type === "wallet.additionalSigners"
      ? { ...change, signerIds: [...change.signerIds].sort() }
      : change,
  );
  return canonicalJson([
    request.privyIntentType,
    request.method,
    request.path,
    request.body,
  ]);
}

/** JSON with every object's keys sorted. */
export function canonicalJson(value: PrivyJsonValue): string {
  if (Array.isArray(value)) {
    return `[${(value as readonly PrivyJsonValue[]).map(canonicalJson).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const record = value as { readonly [key: string]: PrivyJsonValue };
    return `{${Object.keys(record)
      .sort()
      .map(
        (key) =>
          `${JSON.stringify(key)}:${canonicalJson(record[key] as PrivyJsonValue)}`,
      )
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function ruleBody(rule: PrivyPolicyRule): {
  readonly [key: string]: PrivyJsonValue;
} {
  return {
    name: rule.name,
    method: rule.method,
    action: rule.action,
    conditions: [...rule.conditions],
  };
}

/** A copy of `value` as plain JSON (frozen), or undefined when it is not (a function, NaN, a cycle, too deep). */
function jsonValue(value: unknown, depth: number): PrivyJsonValue | undefined {
  if (depth > MAX_JSON_DEPTH) return undefined;
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string")
    return value.length <= 4_096 ? value : undefined;
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (Array.isArray(value)) {
    const items: PrivyJsonValue[] = [];
    for (const item of value as unknown[]) {
      const copied = jsonValue(item, depth + 1);
      if (copied === undefined) return undefined;
      items.push(copied);
    }
    return Object.freeze(items);
  }
  if (!isRecord(value)) return undefined;
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return undefined;
  const copy: { [key: string]: PrivyJsonValue } = {};
  for (const [key, item] of Object.entries(value)) {
    const copied = jsonValue(item, depth + 1);
    if (copied === undefined) return undefined;
    copy[key] = copied;
  }
  return Object.freeze(copy);
}

/** A Privy ID: 1 to 512 characters, no whitespace, no slash. */
function isId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 512 &&
    !/[\s/]/u.test(value)
  );
}

function boundedLine(value: unknown, max: number, label: string): string {
  if (
    typeof value !== "string" ||
    value.trim() !== value ||
    value.length === 0 ||
    value.length > max ||
    /[\r\n]/u.test(value)
  ) {
    throw invalid(
      `${label} must be 1 to ${String(max)} characters on one line, without surrounding spaces.`,
    );
  }
  return value;
}

function invalid(message: string): CantonPrivyError {
  return new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
}

/**
 * An adapter's change record (`PrivyChangeIntentRecord.change`), checked again in full and copied, or undefined when it
 * is not exactly one well-formed {@link PrivyResourceChange}.
 */
export function parseResourceChange(
  value: unknown,
): PrivyResourceChange | undefined {
  try {
    return readResourceChange(value);
  } catch {
    return undefined;
  }
}

function readResourceChange(value: unknown): PrivyResourceChange | undefined {
  if (!isRecord(value)) return undefined;
  const id = (key: string): string => {
    const field = value[key];
    if (!isId(field)) throw new Error("not an id");
    return field;
  };
  switch (value["type"]) {
    case "wallet.owner":
      if (!hasOnlyKeys(value, ["type", "walletId", "keyQuorumId"])) break;
      return Object.freeze({
        type: "wallet.owner",
        walletId: id("walletId"),
        keyQuorumId: id("keyQuorumId"),
      });
    case "wallet.additionalSigners": {
      const signerIds = value["signerIds"];
      if (
        !hasOnlyKeys(value, ["type", "walletId", "signerIds"]) ||
        !Array.isArray(signerIds) ||
        signerIds.length > MAX_ADDITIONAL_SIGNERS ||
        !signerIds.every(isId) ||
        new Set(signerIds).size !== signerIds.length
      ) {
        break;
      }
      return Object.freeze({
        type: "wallet.additionalSigners",
        walletId: id("walletId"),
        signerIds: Object.freeze([...(signerIds as string[])]),
      });
    }
    case "policy.update":
      if (!hasOnlyKeys(value, ["type", "policyId", "name", "rules"])) break;
      return Object.freeze(
        readPolicyUpdate(
          {
            policyId: id("policyId"),
            name: value["name"],
            rules: value["rules"],
          },
          "change",
        ),
      );
    case "policy.owner":
      if (!hasOnlyKeys(value, ["type", "policyId", "keyQuorumId"])) break;
      return Object.freeze({
        type: "policy.owner",
        policyId: id("policyId"),
        keyQuorumId: id("keyQuorumId"),
      });
    case "rule.create":
      if (!hasOnlyKeys(value, ["type", "policyId", "rule"])) break;
      return Object.freeze({
        type: "rule.create",
        policyId: id("policyId"),
        rule: readPolicyRule(value["rule"], "change.rule"),
      });
    case "rule.update":
      if (!hasOnlyKeys(value, ["type", "policyId", "ruleId", "rule"])) break;
      return Object.freeze({
        type: "rule.update",
        policyId: id("policyId"),
        ruleId: id("ruleId"),
        rule: readPolicyRule(value["rule"], "change.rule"),
      });
    case "rule.delete":
      if (!hasOnlyKeys(value, ["type", "policyId", "ruleId"])) break;
      return Object.freeze({
        type: "rule.delete",
        policyId: id("policyId"),
        ruleId: id("ruleId"),
      });
  }
  return undefined;
}
