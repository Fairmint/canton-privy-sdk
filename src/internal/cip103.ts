/**
 * Pure helpers the browser and server entries share. Not a package entry point: import them through `./browser` or
 * `./server`. Browser-safe: nothing here may import server code.
 */
import {
  CantonPrivyError,
  normalizeEd25519PublicKeyForCanton,
  parseCantonPrivyPreparedOperation,
  validateCantonSigningRequest,
  type CantonPrivyApprovalPrompt,
  type CantonPrivyCip103Command,
  type CantonPrivyCip103CommandKind,
  type CantonPrivyCip103DisclosedContract,
  type CantonPrivyPreparedOperation,
  type CantonSigningPurpose,
} from "../index.js";

/** What the user approves through the CIP-0103 provider: one transaction, or one message. */
export type CantonPrivyCip103ApprovalRequest =
  | {
      readonly kind: "transaction";
      readonly partyId: string;
      readonly commandId: string;
      /** Exactly one command (Canton's interactive submission takes one). */
      readonly command: CantonPrivyCip103Command;
      readonly disclosedContracts: readonly CantonPrivyCip103DisclosedContract[];
    }
  | {
      readonly kind: "message";
      readonly partyId: string;
      readonly message: string;
    };

export const CIP103_COMMAND_KINDS: readonly CantonPrivyCip103CommandKind[] = [
  "CreateCommand",
  "ExerciseCommand",
  "CreateAndExerciseCommand",
  "ExerciseByKeyCommand",
];

/**
 * Canton command IDs: 1-255 of letters, digits and `. _ : - # /` and space, with no leading or trailing space (the
 * issuer trims the request ID it binds, so a padded ID would not match the operation it prepared).
 */
const COMMAND_ID_PATTERN = /^[A-Za-z0-9._:\-#/ ]{1,255}$/u;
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

export function isCip103CommandId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    COMMAND_ID_PATTERN.test(value) &&
    value.trim() === value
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
export function parseCip103Command(
  value: unknown,
): CantonPrivyCip103Command | null {
  if (!isRecord(value)) return null;
  const keys = Object.keys(value);
  if (keys.length !== 1) return null;
  const kind = keys[0] as CantonPrivyCip103CommandKind;
  if (!CIP103_COMMAND_KINDS.includes(kind)) return null;
  let body: unknown;
  try {
    body = snapshotJson(value[kind], MAX_COMMAND_DEPTH);
  } catch {
    return null;
  }
  if (!isRecord(body)) return null;
  if (JSON.stringify(body).length > MAX_COMMAND_JSON_LENGTH) return null;
  return Object.freeze({ [kind]: body }) as CantonPrivyCip103Command;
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

/** The command's kind and body (it holds exactly one key once parsed). */
export function cip103CommandParts(command: CantonPrivyCip103Command): {
  readonly kind: CantonPrivyCip103CommandKind;
  readonly body: Readonly<Record<string, unknown>>;
} | null {
  const parsed = parseCip103Command(command);
  if (!parsed) return null;
  const kind = Object.keys(parsed)[0] as CantonPrivyCip103CommandKind;
  const body = parsed[kind];
  return body ? { kind, body } : null;
}

/**
 * A list of disclosed contracts (`createdEventBlob` required; no other keys), or null. At most 100 contracts, each blob
 * at most 1 MiB and all blobs together at most 2 MiB.
 */
export function parseCip103DisclosedContracts(
  value: unknown,
): readonly CantonPrivyCip103DisclosedContract[] | null {
  if (!Array.isArray(value) || value.length > MAX_DISCLOSED_CONTRACTS) {
    return null;
  }
  const contracts: CantonPrivyCip103DisclosedContract[] = [];
  let totalBlobLength = 0;
  for (const item of value) {
    if (
      !isRecord(item) ||
      !hasOnlyKeys(item, [
        "templateId",
        "contractId",
        "createdEventBlob",
        "synchronizerId",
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
    for (const field of [templateId, contractId, synchronizerId]) {
      if (field !== undefined && !isBoundedIdentifier(field)) return null;
    }
    contracts.push(
      Object.freeze({
        createdEventBlob,
        ...(templateId !== undefined
          ? { templateId: templateId as string }
          : {}),
        ...(contractId !== undefined
          ? { contractId: contractId as string }
          : {}),
        ...(synchronizerId !== undefined
          ? { synchronizerId: synchronizerId as string }
          : {}),
      }),
    );
  }
  return Object.freeze(contracts);
}

/** The namespace of a `hint::namespace` party ID, or null. */
export function readPartyNamespace(partyId: string): string | null {
  const parts = partyId.split("::");
  return parts.length === 2 && parts[0] && parts[1] ? parts[1] : null;
}

/**
 * Checks a prepared operation the backend returned before anything is signed: its audience, the signer's key, the
 * expected purpose, request and party, and that the signing request itself is valid and unexpired.
 */
export function validatePreparedOperation(
  input: unknown,
  expected: {
    readonly audience: string;
    readonly publicKeyBase64: string;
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
    normalizeEd25519PublicKeyForCanton(prepared.publicKeyBase64) !==
    normalizeEd25519PublicKeyForCanton(expected.publicKeyBase64)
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
      prepared.partyId.split("::", 1)[0] !== expected.partyHint)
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
    ...signingRequest
  } = prepared;
  const validated = validateCantonSigningRequest(signingRequest, {
    publicKeyBase64: expected.publicKeyBase64,
    maxTtlMs: expected.maxTtlMs,
    now: expected.now,
  });
  return { ...prepared, ...validated };
}

/** A plain-language default prompt for an approval request. Apps usually write their own. */
export function describeCantonPrivyCip103Request(
  request: CantonPrivyCip103ApprovalRequest,
): CantonPrivyApprovalPrompt {
  if (request.kind === "message") {
    return {
      title: "Sign a message",
      description: `Sign this message as ${shorten(request.partyId)}. It is not a transaction.\n\n${shorten(request.message, 600)}`,
      buttonText: "Sign message",
    };
  }
  const parts = cip103CommandParts(request.command);
  const body = parts?.body ?? {};
  const action =
    typeof body["choice"] === "string"
      ? body["choice"]
      : parts?.kind === "CreateCommand"
        ? "Create"
        : (parts?.kind ?? "Command");
  const target =
    typeof body["templateId"] === "string" ? body["templateId"] : "a contract";
  return {
    title: "Approve Canton transaction",
    description: `Sign ${action} on ${shorten(target)} as ${shorten(request.partyId)}.`,
    buttonText: "Approve",
  };
}

function shorten(value: string, max = 120): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
