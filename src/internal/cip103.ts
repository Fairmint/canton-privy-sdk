/**
 * Pure helpers the browser and server entries share. Not a package entry point: import them through `./browser` or
 * `./server`. Browser-safe: nothing here may import server code.
 */
import {
  MAX_COMMANDS_PER_SUBMISSION,
  type Cip103Command,
  type Cip103CommandKind,
  type Cip103DisclosedContract,
} from "../core/cip103-types.js";
import { CantonPrivyError } from "../core/errors.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../core/rpc-errors.js";
import type {
  CantonPrivyPreparedOperation,
  CantonSigningPurpose,
} from "../core/wire.js";
import { isLedgerString } from "@fairmint/canton-protocol/daml";
import { parsePartyId } from "@fairmint/canton-protocol/party";
import { canonicalCantonPublicKey } from "./keys.js";
import { parseCantonPrivyPreparedOperation } from "./operation.js";
import { validateCantonSigningRequest } from "./signing.js";

export const CIP103_COMMAND_KINDS: readonly Cip103CommandKind[] = [
  "CreateCommand",
  "ExerciseCommand",
  "CreateAndExerciseCommand",
  "ExerciseByKeyCommand",
];

const MAX_IDENTIFIER_LENGTH = 512;
const MAX_DISCLOSED_CONTRACTS = 100;
const MAX_CREATED_EVENT_BLOB_LENGTH = 1_048_576;
/** All of one submission's `createdEventBlob`s together. */
const MAX_TOTAL_CREATED_EVENT_BLOB_LENGTH = 2_097_152;
/** One command, serialized as JSON. */
const MAX_COMMAND_JSON_LENGTH = 262_144;
/** Nesting of one command's JSON (Daml values nest records, variants and lists). */
const MAX_COMMAND_DEPTH = 64;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function hasOnlyKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
): boolean {
  return Object.keys(value).every((key) => allowed.includes(key));
}

/**
 * A Canton command ID: a Daml-LF `LedgerString` (canton-protocol's `isLedgerString`: 1-255 ASCII letters, digits and
 * `._:-#/ `) with no leading or trailing space (the issuer trims the request ID it binds, so a padded ID would not
 * match the operation it prepared).
 */
export function isCip103CommandId(value: unknown): value is string {
  return (
    typeof value === "string" && isLedgerString(value) && value.trim() === value
  );
}

export function isBoundedIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_IDENTIFIER_LENGTH &&
    value.trim() === value &&
    !/[\r\n]/u.test(value)
  );
}

/** A string, trimmed, on one line and at most 300 characters, or null. */
export function boundedText(value: unknown): string | null {
  if (typeof value !== "string" || !value.trim()) return null;
  const text = value.trim().replace(/[\r\n]+/gu, " ");
  return text.length > 300 ? `${text.slice(0, 300)}…` : text;
}

/**
 * One command with exactly one known key and an object value, at most {@link MAX_COMMAND_DEPTH} levels deep and
 * {@link MAX_COMMAND_JSON_LENGTH} characters of JSON, or null.
 *
 * The result is a frozen deep copy of plain JSON (anything else is refused), so the caller cannot change what was
 * approved, prepared and signed after it was parsed.
 */
export function parseCip103Command(value: unknown): Cip103Command | null {
  if (!isRecord(value)) return null;
  const keys = Object.keys(value);
  if (keys.length !== 1) return null;
  const kind = keys[0] as Cip103CommandKind;
  if (!CIP103_COMMAND_KINDS.includes(kind)) return null;
  let body: unknown;
  try {
    body = snapshotJson(value[kind], MAX_COMMAND_DEPTH);
  } catch {
    return null;
  }
  if (!isRecord(body)) return null;
  if (JSON.stringify(body).length > MAX_COMMAND_JSON_LENGTH) return null;
  return Object.freeze({ [kind]: body }) as Cip103Command;
}

/**
 * 1 to {@link MAX_COMMANDS_PER_SUBMISSION} commands, each as {@link parseCip103Command} reads it (a frozen copy), in
 * order, or null.
 */
export function parseCip103Commands(
  value: unknown,
): readonly [Cip103Command, ...Cip103Command[]] | null {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > MAX_COMMANDS_PER_SUBMISSION
  ) {
    return null;
  }
  const commands: Cip103Command[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const command = index in value ? parseCip103Command(value[index]) : null;
    if (!command) return null;
    commands.push(command);
  }
  return Object.freeze(commands) as unknown as readonly [
    Cip103Command,
    ...Cip103Command[],
  ];
}

/**
 * A frozen deep copy of `value` if it is plain JSON nesting at most `depth` levels of objects and arrays; throws
 * otherwise (functions, `undefined`, symbols, bigints, non-finite numbers, sparse arrays, objects that are not plain,
 * or too deep). It stops at the limit, so it never recurses deeper.
 */
function snapshotJson(value: unknown, depth: number): unknown {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Not JSON.");
    return value;
  }
  if (typeof value !== "object" || depth === 0)
    throw new TypeError("Not JSON.");
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    for (let index = 0; index < value.length; index += 1) {
      if (!(index in value)) throw new TypeError("Not JSON.");
      copy.push(snapshotJson(value[index], depth - 1));
    }
    return Object.freeze(copy);
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("Not JSON.");
  }
  const copy: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    // Defined, not assigned: assigning an own `__proto__` key (JSON.parse makes them) would set the copy's prototype,
    // hiding the field from JSON.stringify while property reads still saw it.
    Object.defineProperty(copy, key, {
      value: snapshotJson((value as Record<string, unknown>)[key], depth - 1),
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
  return Object.freeze(copy);
}

/** The command's kind and body (it holds exactly one key once parsed), and the parsed, frozen command itself. */
export function cip103CommandParts(command: Cip103Command): {
  readonly kind: Cip103CommandKind;
  readonly body: Readonly<Record<string, unknown>>;
  readonly command: Cip103Command;
} | null {
  const parsed = parseCip103Command(command);
  if (!parsed) return null;
  const kind = Object.keys(parsed)[0] as Cip103CommandKind;
  const body = parsed[kind];
  return body ? { kind, body, command: parsed } : null;
}

/**
 * The optional fields a token-standard registry adds to each disclosed contract of a choice context
 * (`debugPackageName`, `debugPayload`, `debugCreatedAt`). DA's wallet-sdk passes them through as it gets them. They are
 * the registry's unverified hints: accepted, never checked, and dropped, so they reach neither the ledger nor an approval.
 */
const TOKEN_STANDARD_DEBUG_KEYS = [
  "debugPackageName",
  "debugPayload",
  "debugCreatedAt",
] as const;

/**
 * A list of disclosed contracts (`contractId` and `createdEventBlob` required; no other keys but the token-standard
 * registry's `debug*` fields, which are dropped), or null. The contract id
 * is required although the Ledger JSON API makes it optional: it authenticates the blob and is what the approval shows,
 * so two submissions that disclose different blobs never read the same. At most 100 contracts, each blob
 * at most 1 MiB and all blobs together at most 2 MiB.
 */
export function parseCip103DisclosedContracts(
  value: unknown,
): readonly Cip103DisclosedContract[] | null {
  if (!Array.isArray(value) || value.length > MAX_DISCLOSED_CONTRACTS) {
    return null;
  }
  const contracts: Cip103DisclosedContract[] = [];
  let totalBlobLength = 0;
  for (const item of value) {
    if (
      !isRecord(item) ||
      !hasOnlyKeys(item, [
        "templateId",
        "contractId",
        "createdEventBlob",
        "synchronizerId",
        ...TOKEN_STANDARD_DEBUG_KEYS,
      ])
    ) {
      return null;
    }
    const { templateId, contractId, createdEventBlob, synchronizerId } = item;
    if (
      typeof createdEventBlob !== "string" ||
      createdEventBlob.length === 0 ||
      createdEventBlob.length > MAX_CREATED_EVENT_BLOB_LENGTH
    ) {
      return null;
    }
    totalBlobLength += createdEventBlob.length;
    if (totalBlobLength > MAX_TOTAL_CREATED_EVENT_BLOB_LENGTH) return null;
    if (!isBoundedIdentifier(contractId)) return null;
    for (const field of [templateId, synchronizerId]) {
      if (field !== undefined && !isBoundedIdentifier(field)) return null;
    }
    contracts.push(
      Object.freeze({
        contractId,
        createdEventBlob,
        ...(templateId !== undefined
          ? { templateId: templateId as string }
          : {}),
        ...(synchronizerId !== undefined
          ? { synchronizerId: synchronizerId as string }
          : {}),
      }),
    );
  }
  return Object.freeze(contracts);
}

/**
 * Checks a prepared operation the backend returned before anything is signed: its audience, the signer's key, the
 * expected purpose, request and party, and that the signing request itself is valid and unexpired.
 */
export function validatePreparedOperation(
  input: unknown,
  expected: {
    readonly audience: string;
    readonly publicKeyDer: string;
    readonly maxTtlMs: number;
    readonly now: () => number;
    readonly purpose?: CantonSigningPurpose;
    readonly requestId?: string;
    readonly partyId?: string;
    readonly partyHint?: string;
  },
): CantonPrivyPreparedOperation {
  const prepared = parseCantonPrivyPreparedOperation(input);
  if (prepared.audience !== expected.audience) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The prepared Canton operation has the wrong audience.",
    );
  }
  if (
    canonicalCantonPublicKey(prepared.publicKeyDer) !==
    canonicalCantonPublicKey(expected.publicKeyDer)
  ) {
    throw new CantonPrivyError(
      "SIGNER_PARTY_MISMATCH",
      "input",
      "The prepared Canton operation targets another Privy wallet.",
    );
  }
  if (
    (expected.purpose !== undefined && prepared.purpose !== expected.purpose) ||
    (expected.requestId !== undefined &&
      prepared.requestId !== expected.requestId) ||
    (expected.partyId !== undefined && prepared.partyId !== expected.partyId) ||
    (expected.partyHint !== undefined &&
      parsePartyId(prepared.partyId)?.partyHint !== expected.partyHint)
  ) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The prepared Canton operation does not match the requested operation.",
    );
  }
  const {
    protocol: _protocol,
    version: _version,
    audience: _audience,
    requestId: _requestId,
    bindingToken: _bindingToken,
    externalCalls: _externalCalls,
    hosting: _hosting,
    ...signingRequest
  } = prepared;
  const validated = validateCantonSigningRequest(signingRequest, {
    publicKeyDer: expected.publicKeyDer,
    maxTtlMs: expected.maxTtlMs,
    now: expected.now,
  });
  return { ...prepared, ...validated };
}

/**
 * A reply's `data` without `transport`: that field marks the client transport's own failure (a timeout, a lost
 * connection), so a backend or proxy cannot send it and be read as the client's network failure.
 */
function wireData(
  data: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  if (!Object.hasOwn(data, "transport")) return data;
  return Object.fromEntries(
    Object.entries(data).filter(([key]) => key !== "transport"),
  );
}

/**
 * Reads one backend reply: its CIP-0103 `error` (thrown as a `CantonProviderError` with the body's code), an HTTP
 * failure without one (-32005 for 429, -32603 otherwise), or its `result`.
 */
export function decodeCip103Response(reply: {
  readonly ok: boolean;
  readonly status: number;
  readonly json: unknown;
}): unknown {
  const error =
    isRecord(reply.json) && isRecord(reply.json["error"])
      ? reply.json["error"]
      : undefined;
  const code = error?.["code"];
  if (error && typeof code === "number" && Number.isInteger(code)) {
    const message = boundedText(error["message"]);
    const data = error["data"];
    throw new CantonProviderError(
      code,
      message ?? "The Canton backend refused the request.",
      isRecord(data) ? wireData(data) : undefined,
    );
  }
  if (!reply.ok) {
    throw reply.status === 429
      ? new CantonProviderError(
          CODES.limitExceeded,
          "The Canton backend rate-limited the request.",
          { status: 429 },
        )
      : new CantonProviderError(
          CODES.internalError,
          `The Canton backend answered HTTP ${String(reply.status)}.`,
          { status: reply.status },
        );
  }
  if (!isRecord(reply.json) || !("result" in reply.json)) {
    throw new CantonProviderError(
      CODES.internalError,
      "The Canton backend returned an invalid response.",
    );
  }
  return reply.json["result"];
}
