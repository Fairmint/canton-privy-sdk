/** `prepare`: an interactive submission prepared, checked and bound to the caller. */

import {
  MAX_COMMANDS_PER_SUBMISSION,
  type Cip103Account,
  type Cip103Command,
  type Cip103DisclosedContract,
} from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import type { CantonPrivyCommandCheckInput } from "../../core/policy-types.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
} from "../../core/rpc-errors.js";
import type {
  CantonPrivyExternalCall,
  CantonPrivyRpcOps,
} from "../../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Commands,
  parseCip103DisclosedContracts,
} from "../../internal/cip103.js";
import {
  BINDING_TOKEN_TOO_LARGE,
  type CantonPrivyJsonValue,
} from "../../internal/issuer.js";
import { MAX_BINDING_TOKEN_LENGTH } from "../../internal/schemas.js";
import { readCip103Reason } from "../../internal/reason.js";
import { cantonPrivyPolicyRefusalCause } from "../../internal/rules.js";
import {
  SPLICE_REQUESTED_AT_MAX_AGE_MS,
  SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS,
} from "../../internal/lifetime.js";
import {
  parseCantonTokenCommand,
  type CantonTokenCommand,
} from "@fairmint/canton-protocol/token-standard";
import { readPreparedExternalCalls } from "../../internal/prepared-transaction.js";
import { HASHING_SCHEMES } from "../ledger-shared.js";
import {
  checkPreparedTransaction,
  checkPreparedTransactionTimes,
} from "../prepared-hash.js";
import type { BackendContext, Cip103SubmissionState } from "./context.js";
import { ledgerFailure, privyOutageFailure } from "./errors.js";
import { CLOCK_SKEW_MS } from "./options.js";
import { assertActor, currentSignersDigest } from "./organization-op.js";
import { recordDecision, tracedStep } from "./decisions.js";
import type { CantonLedgerPort } from "./ports.js";

/** A Canton prepared-transaction hash: SHA-256, 32 bytes, as hex. */
const PREPARED_HASH_HEX = /^[0-9a-fA-F]{64}$/u;

/**
 * The refusal of a submission whose binding token would be too large: the prepared transaction, its commands and the
 * caller's disclosed contracts must fit one token (`MAX_BINDING_TOKEN_LENGTH`).
 */
const TOO_LARGE_TO_PREPARE =
  "The submission is too large: its prepared transaction, commands and disclosed contracts must fit one binding token (1 MiB).";

/** How long a backend keeps the ledger's connected synchronizer. */
const SYNCHRONIZER_CACHE_MS = 60_000;

export async function prepare<TAuth>(
  ctx: BackendContext<TAuth>,
  account: Cip103Account,
  params: unknown,
  auth: TAuth,
  /** The caller's request: it stops the reads and the prepare. Nothing is submitted here. */
  signal: AbortSignal | undefined,
): Promise<CantonPrivyRpcOps["prepare"]["result"]> {
  const {
    hashingSchemeVersion,
    organization,
    organizationMaxTtlMs,
    issuer,
    ledger,
    now,
    ttlMs,
    fail,
    badParams,
  } = ctx;
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, [
      "commandId",
      "commands",
      "disclosedContracts",
      "synchronizerId",
      "packageIdSelectionPreference",
      "organization",
    ])
  ) {
    throw badParams(
      "prepare takes { commandId, commands, disclosedContracts?, synchronizerId?, packageIdSelectionPreference?, organization? }.",
    );
  }
  const commandId = params["commandId"];
  if (!isCip103CommandId(commandId)) {
    throw badParams("commandId is invalid.");
  }
  const commands = parseCip103Commands(params["commands"]);
  if (!commands) {
    throw badParams(
      `commands must hold 1 to ${String(MAX_COMMANDS_PER_SUBMISSION)} Ledger API commands, each exactly one command.`,
    );
  }
  const disclosedContracts =
    params["disclosedContracts"] === undefined
      ? []
      : parseCip103DisclosedContracts(params["disclosedContracts"]);
  if (!disclosedContracts) throw badParams("disclosedContracts is invalid.");
  const requested = params["synchronizerId"];
  if (requested !== undefined && !isBoundedIdentifier(requested)) {
    throw badParams("synchronizerId is invalid.");
  }
  const requestedPreference = params["packageIdSelectionPreference"];
  if (
    requestedPreference !== undefined &&
    (!Array.isArray(requestedPreference) ||
      requestedPreference.length > 100 ||
      !requestedPreference.every(isBoundedIdentifier))
  ) {
    throw badParams("packageIdSelectionPreference is invalid.");
  }
  // One copy, taken once checked: the policy, the participant and the token see the same list, whatever an in-process
  // caller does to its array meanwhile.
  const preference: readonly string[] | undefined =
    requestedPreference === undefined
      ? undefined
      : Object.freeze([...(requestedPreference as string[])]);
  const organizationParam = params["organization"];
  let requestedTtlMs: number | undefined;
  let signers: string | undefined;
  if (organizationParam !== undefined) {
    if (!organization) {
      throw fail(CODES.invalidParams, "Organization approval is not offered.", {
        submitted: false,
      });
    }
    if (
      !isRecord(organizationParam) ||
      !hasOnlyKeys(organizationParam, ["ttlMs"]) ||
      (organizationParam["ttlMs"] !== undefined &&
        (typeof organizationParam["ttlMs"] !== "number" ||
          !Number.isSafeInteger(organizationParam["ttlMs"]) ||
          organizationParam["ttlMs"] < 1_000 ||
          organizationParam["ttlMs"] > organizationMaxTtlMs))
    ) {
      throw badParams(
        `organization takes { ttlMs? }, from 1 second to ${String(organizationMaxTtlMs)} ms.`,
      );
    }
    requestedTtlMs = organizationParam["ttlMs"] as number | undefined;
    // Deny by default, before the command policy and its reads.
    await tracedStep(ctx, "organization.actor", () =>
      assertActor(ctx, organization, {
        caller: auth,
        account,
        action: "propose",
        kind: "transaction",
      }),
    );
    // The signers it is prepared under: its execute is refused once they change.
    signers = await currentSignersDigest(
      ctx,
      organization,
      auth,
      account,
      "transaction",
    );
  }

  const synchronizerAndPreference = {
    ...(requested !== undefined ? { synchronizerId: requested as string } : {}),
    ...(preference !== undefined
      ? {
          packageIdSelectionPreference: preference,
        }
      : {}),
  };
  // A transfer's or burn request's `executeBefore` bounds the lifetime, the earliest of them for several commands.
  const actions = commands.map((command): CantonTokenCommand | null => {
    try {
      return parseCantonTokenCommand(command);
    } catch {
      return null;
    }
  });
  // The binding token keeps the commands and the caller's disclosed contracts for execute's check, beside the prepared
  // transaction. Refused before the policy and the participant when they alone cannot fit one token.
  const keptBytes = new TextEncoder().encode(
    JSON.stringify({ commands, disclosedContracts }),
  ).length;
  if (Math.ceil((keptBytes * 4) / 3) > MAX_BINDING_TOKEN_LENGTH) {
    throw fail(CODES.invalidParams, TOO_LARGE_TO_PREPARE, { submitted: false });
  }
  const replaced = await assertCommandAllowed(ctx, {
    operation: "prepare",
    caller: auth,
    account,
    organization: organizationParam !== undefined,
    commands,
    disclosedContracts,
    ...synchronizerAndPreference,
    ...(signal !== undefined ? { signal } : {}),
  });
  // What the ledger is handed: the policy's replacement when it gave one. The binding token keeps the caller's list,
  // which execute asks the policy about again.
  const forwardedContracts = replaced ?? disclosedContracts;

  const synchronizerId = await resolveSynchronizer(
    ctx,
    requested,
    forwardedContracts,
    account.partyId,
    signal,
  );
  // Lifetime: min(ttlMs (or an organization operation's own `ttlMs`), the command's executeBefore, the maxRecordTime
  // the prepared transaction carries), never more than MAX_PREPARED_TTL_MS. Under hashing scheme V3 or V4 the
  // expiry goes to the participant as maxRecordTime and the transaction must carry it, so the synchronizer refuses the
  // transaction after it too. The issuer cuts it again at issuance, from the `issuedAt` it stamps, so time spent
  // preparing never carries the expiry past any of these bounds.
  const lifetimeMs = requestedTtlMs ?? ttlMs;
  const preparedAtMs = now();
  let notAfterMs = preparedAtMs + lifetimeMs;
  let boundByExecuteBefore = false;
  // The deadline field that bound the lifetime, named in the refusal ("executeBefore" for a transfer or burn request).
  let deadlineField = "executeBefore";
  for (const action of actions) {
    const bound = deadlineOf(action);
    if (bound === null) continue;
    const deadline = Date.parse(bound.at);
    if (Number.isFinite(deadline) && deadline <= notAfterMs) {
      notAfterMs = deadline;
      boundByExecuteBefore = true;
      deadlineField = bound.field;
    }
  }
  // Splice 0.10.x refuses a transfer or allocation whose requestedAt is over 24 hours old when the ledger processes
  // it, and a wallet stamps requestedAt when it builds the command, before the approval window opens: the operation
  // must expire safely before then.
  let boundByRequestedAt = false;
  let requestedAtOf = "transfer";
  for (const action of actions) {
    if (
      action?.action !== "transfer" &&
      action?.action !== "allocation.allocate"
    ) {
      continue;
    }
    const requestedAtDeadline =
      Date.parse(action.requestedAt) +
      SPLICE_REQUESTED_AT_MAX_AGE_MS -
      SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS;
    if (
      Number.isFinite(requestedAtDeadline) &&
      requestedAtDeadline <= notAfterMs
    ) {
      notAfterMs = requestedAtDeadline;
      boundByRequestedAt = true;
      boundByExecuteBefore = false;
      requestedAtOf = action.action === "transfer" ? "transfer" : "allocation";
    }
  }
  // The issuer's own floor: an operation must stay signable for at least a second. The default token-wallet policy
  // already refuses a past executeBefore; this guards a custom command policy.
  if (notAfterMs < preparedAtMs + 1_000) {
    throw fail(
      CODES.invalidParams,
      boundByRequestedAt
        ? `The ${requestedAtOf}'s requestedAt is too old to sign or approve it.`
        : `The command's ${deadlineField} leaves no time to sign or approve it.`,
      { submitted: false },
    );
  }
  let prepared: Awaited<ReturnType<CantonLedgerPort["prepareSubmission"]>>;
  try {
    const common = {
      partyId: account.partyId,
      commandId,
      commands,
      disclosedContracts: forwardedContracts,
      synchronizerId,
      ...(preference !== undefined
        ? { packageIdSelectionPreference: [...preference] }
        : {}),
      ...(signal !== undefined ? { signal } : {}),
    };
    // maxRecordTime exactly under V3 and V4, whose hash covers it.
    prepared = await ledger.prepareSubmission(
      hashingSchemeVersion !== "HASHING_SCHEME_VERSION_V2"
        ? {
            ...common,
            hashingSchemeVersion,
            maxRecordTime: new Date(notAfterMs).toISOString(),
          }
        : { ...common, hashingSchemeVersion },
    );
  } catch (error) {
    throw ledgerFailure(
      ctx,
      error,
      "The ledger could not prepare the command.",
      {
        submitted: false,
      },
      false,
      signal,
    );
  }
  if (
    !isRecord(prepared) ||
    typeof prepared.preparedTransaction !== "string" ||
    prepared.preparedTransaction.length === 0 ||
    typeof prepared.preparedTransactionHashHex !== "string" ||
    !PREPARED_HASH_HEX.test(prepared.preparedTransactionHashHex) ||
    !HASHING_SCHEMES.includes(prepared.hashingSchemeVersion)
  ) {
    throw fail(
      CODES.internalError,
      "The ledger returned an invalid prepared transaction.",
    );
  }
  // The backend chose the scheme; the participant does not get to pick a weaker one (V2 carries no maxRecordTime).
  if (prepared.hashingSchemeVersion !== hashingSchemeVersion) {
    throw fail(
      CODES.internalError,
      "The prepared transaction is not the requested command's; nothing was signed.",
      { submitted: false, category: "integrity" },
      new Error(
        "The prepared transaction's hashingSchemeVersion differs from the request's.",
      ),
    );
  }
  // Never the participant's word for what the party signs: the backend recomputes the hash from the transaction
  // bytes, refuses a mismatch before any signature (user or managed), and issues its own hash. The hash only
  // proves the participant hashed the bytes it returned. The bytes must also be this request's: acting as this party
  // only, under this command id, on this synchronizer (checked with the hash), prepared during this call, and (under
  // V3 or V4) expiring no later than the operation. The transaction's nodes are not compared with the approved command; the
  // participant is trusted for its ledger effects (see the README). The subject is checked before the times.
  const checked = await checkPreparedTransaction(
    prepared.preparedTransaction,
    hashingSchemeVersion,
    prepared.preparedTransactionHashHex,
    { partyId: account.partyId, commandId, synchronizerId },
  );
  if (!checked.ok) {
    if (checked.reason === "subject") {
      throw fail(
        CODES.internalError,
        "The prepared transaction is not the requested command's; nothing was signed.",
        { submitted: false, category: "integrity" },
        new Error(
          `The prepared transaction's ${checked.field} differs from the request's.`,
        ),
      );
    }
    throw fail(
      CODES.internalError,
      "The prepared transaction hash could not be verified against the transaction; nothing was signed.",
      { submitted: false, category: "integrity" },
      checked.cause,
    );
  }
  const { metadata } = checked;
  const times = checkPreparedTransactionTimes(metadata, {
    scheme: hashingSchemeVersion,
    requestedNotAfterMs: notAfterMs,
    preparedAtMs,
    checkedAtMs: now(),
    clockSkewMs: CLOCK_SKEW_MS,
  });
  if (!times.ok) {
    if (times.reason === "later") {
      throw fail(
        CODES.internalError,
        "The prepared transaction's maxRecordTime is later than requested; nothing was signed.",
        { submitted: false, category: "integrity" },
      );
    }
    if (times.reason === "no-time") {
      throw fail(
        CODES.internalError,
        "The prepared transaction's maxRecordTime leaves no time to sign; nothing was signed.",
        { submitted: false },
      );
    }
    const detail =
      times.reason === "missing"
        ? ` It carries none under ${hashingSchemeVersion}.`
        : times.reason === "not-after-preparation"
          ? " It is not after the transaction's preparationTime."
          : ` It is ${metadata.preparationTimeMicros.toString()}µs, outside the prepare call.`;
    throw fail(
      CODES.internalError,
      "The prepared transaction is not the requested command's; nothing was signed.",
      { submitted: false, category: "integrity" },
      new Error(
        `The prepared transaction's ${times.field} differs from the request's.${detail}`,
      ),
    );
  }
  // Under V4 the transaction may make external calls, which the commands do not show: read every one from the bytes
  // just hashed, and return them with the operation so the approval shows each in full. One that cannot be read, or
  // shown in full, is refused before anything is signed. V2 and V3 cannot hash a transaction that makes one.
  let externalCalls: readonly CantonPrivyExternalCall[] = [];
  if (hashingSchemeVersion === "HASHING_SCHEME_VERSION_V4") {
    const read = readPreparedExternalCalls(prepared.preparedTransaction);
    if (!read.ok) {
      throw fail(
        CODES.internalError,
        read.reason === "too-large"
          ? "The prepared transaction's external calls are too large to show; nothing was signed."
          : "The prepared transaction's external calls could not be read; nothing was signed.",
        { submitted: false },
        read.cause,
      );
    }
    externalCalls = read.externalCalls;
    // The app's `externalCalls` option: a call it does not allow is refused before the user is asked to sign.
    const refused = externalCallRefusal(ctx, externalCalls);
    if (refused !== undefined) throw refused;
  }
  try {
    return await issuer.issue<Cip103SubmissionState>({
      requestId: commandId,
      purpose: "interactive-submission",
      partyId: account.partyId,
      publicKeyDer: account.publicKeyDer,
      synchronizerId,
      payloadHex: checked.hashHex,
      context: {
        commandId,
        hashingSchemeVersion,
      },
      ...(externalCalls.length > 0 ? { externalCalls } : {}),
      state: {
        preparedTransaction: prepared.preparedTransaction,
        hashingSchemeVersion,
        commandId,
        // What execute asks the command policy about again, so the policy in force then decides too: every command,
        // in order (1 to 32), the caller's disclosed contracts, synchronizer and package preference.
        commands: commands as unknown as CantonPrivyJsonValue,
        disclosedContracts:
          disclosedContracts as unknown as CantonPrivyJsonValue,
        ...(requested !== undefined
          ? { requestedSynchronizerId: requested as string }
          : {}),
        ...(preference !== undefined
          ? { packageIdSelectionPreference: [...preference] }
          : {}),
        ...(organizationParam !== undefined && signers !== undefined
          ? { organization: true, signers }
          : {}),
      },
      ...(requestedTtlMs !== undefined ? { ttlMs: requestedTtlMs } : {}),
      // The requested bound, clamped to the transaction's own maxRecordTime.
      notAfterMs: times.notAfterMs,
    });
  } catch (error) {
    if (
      error instanceof CantonPrivyError &&
      error.code === "SIGNING_REQUEST_EXPIRED"
    ) {
      // Preparation used up what remained of the window; nothing was issued.
      throw boundByRequestedAt && times.notAfterMs === notAfterMs
        ? fail(
            CODES.invalidParams,
            `The ${requestedAtOf}'s requestedAt leaves no time to approve it.`,
            { submitted: false },
          )
        : boundByExecuteBefore && times.notAfterMs === notAfterMs
          ? fail(
              CODES.invalidParams,
              `The command's ${deadlineField} leaves no time to approve it.`,
              { submitted: false },
            )
          : fail(
              CODES.internalError,
              "Preparing the transaction used up its lifetime; nothing was signed.",
              { submitted: false },
            );
    }
    if (
      error instanceof CantonPrivyError &&
      error.message === BINDING_TOKEN_TOO_LARGE
    ) {
      throw fail(CODES.invalidParams, TOO_LARGE_TO_PREPARE, {
        submitted: false,
      });
    }
    throw fail(
      CODES.internalError,
      "The prepared transaction could not be issued.",
      undefined,
      error,
    );
  }
}

/**
 * The refusal of a transaction making an external call the server's `externalCalls` option does not allow (-32000,
 * `category: "not-allowed"`, `backendCode: "EXTERNAL_CALL_REFUSED"`, `submitted: false`), or undefined. The message and
 * `data` never carry the call; the cause (for `onError` only) names its position and extension, never its bytes.
 */
export function externalCallRefusal<TAuth>(
  ctx: BackendContext<TAuth>,
  externalCalls: readonly CantonPrivyExternalCall[],
  data?: { readonly commandId: string },
): CantonProviderError | undefined {
  const allowed = ctx.externalCallExtensions;
  if (allowed === undefined) return undefined;
  const index = externalCalls.findIndex(
    (call) => !allowed.has(call.extensionId),
  );
  if (index < 0) return undefined;
  return ctx.fail(
    CODES.invalidInput,
    "The prepared transaction makes an external call this server does not allow; nothing was submitted.",
    {
      ...data,
      category: "not-allowed",
      submitted: false,
      backendCode: "EXTERNAL_CALL_REFUSED",
    },
    new Error(
      `External call ${String(index + 1)} of ${String(externalCalls.length)} is to an extension externalCalls does not allow: ${JSON.stringify(externalCalls[index]!.extensionId)}.`,
    ),
  );
}

/** One command check: what the command policy is asked, before the backend builds its frozen input. */
export interface CommandCheck<TAuth> {
  readonly operation: CantonPrivyCommandCheckInput["operation"];
  readonly caller: TAuth;
  readonly account: Cip103Account;
  /** True for an organization operation. */
  readonly organization: boolean;
  /** 1 to `MAX_COMMANDS_PER_SUBMISSION` commands, in order. */
  readonly commands: readonly Cip103Command[];
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  readonly synchronizerId?: string;
  readonly packageIdSelectionPreference?: readonly string[];
  /** The caller's request, at `prepare` only: a check at execute runs to its end. */
  readonly signal?: AbortSignal;
}

/** The policy denial codes the backend forwards as `data.backendCode`. */
type CommandDenialCode = "DISCLOSED_CONTRACT_REFUSED" | "POLICY_DENIED";

/**
 * The command policy (`policy.commands`, else the default): only `{ allow: true }` allows. A denial is -32000
 * (`category: "not-allowed"`, with the policy's `code` as `backendCode` and its `reason`), a throw -32603 (503 when it
 * could not ask Privy), each with `submitted: false`. `refusal` replaces the denial's error (an organization's execute answers 4100), and gets the
 * `backendCode` the denial carries, if any. Returns the disclosed contracts the policy put in place of the caller's,
 * checked, when it replaced them at `prepare`; at `execute` a replacement is ignored.
 */
export async function assertCommandAllowed<TAuth>(
  ctx: BackendContext<TAuth>,
  check: CommandCheck<TAuth>,
  refusal?: (backend: {
    readonly backendCode?: CommandDenialCode;
  }) => CantonProviderError,
): Promise<readonly Cip103DisclosedContract[] | undefined> {
  const { commandPolicy, ledger, fail } = ctx;
  const input: CantonPrivyCommandCheckInput<TAuth> = Object.freeze({
    operation: check.operation,
    caller: check.caller,
    account: Object.freeze({
      partyId: check.account.partyId,
      publicKeyDer: check.account.publicKeyDer,
      organization: check.organization,
    }),
    commands: Object.freeze([...check.commands]),
    disclosedContracts: check.disclosedContracts,
    // Read-only: the policy reaches the ledger port's reads only, stopped with the request it is asked for.
    ledger: Object.freeze({
      read: (request: Parameters<CantonLedgerPort["read"]>[0]) =>
        ledger.read(
          request,
          ...(check.signal !== undefined ? [{ signal: check.signal }] : []),
        ),
    }),
    ...(check.synchronizerId !== undefined
      ? { synchronizerId: check.synchronizerId }
      : {}),
    ...(check.packageIdSelectionPreference !== undefined
      ? { packageIdSelectionPreference: check.packageIdSelectionPreference }
      : {}),
    ...(check.signal !== undefined ? { signal: check.signal } : {}),
  });
  let decision: unknown;
  try {
    decision = await commandPolicy.check(input);
  } catch (error) {
    recordDecision(ctx, "commands", { code: "THREW" });
    throw (
      privyOutageFailure(
        ctx,
        error,
        // An account's execute claims the operation before it refuses, so only a new one can be tried.
        check.operation === "execute"
          ? "Privy could not be asked; nothing was submitted. Prepare the operation again."
          : undefined,
      ) ??
      fail(
        CODES.internalError,
        "The command policy failed.",
        { submitted: false },
        error,
      )
    );
  }
  // Deny wins: anything but exactly `{ allow: true }` refuses.
  if (!isRecord(decision) || decision["allow"] !== true) {
    const denial = isRecord(decision) ? decision : {};
    const code = denial["code"];
    const backend: { readonly backendCode?: CommandDenialCode } =
      code === "DISCLOSED_CONTRACT_REFUSED" || code === "POLICY_DENIED"
        ? { backendCode: code }
        : {};
    const reason = readCip103Reason(denial["reason"]);
    recordDecision(ctx, "commands", {
      code: backend.backendCode ?? "DENIED",
      reason,
    });
    if (refusal) {
      const refused = refusal(backend);
      // The default policy's failed coverage read stays the refusal's cause, for `onError`.
      const cause = cantonPrivyPolicyRefusalCause(input);
      if (cause !== undefined && !ctx.causes.has(refused)) {
        ctx.causes.set(refused, cause);
      }
      throw refused;
    }
    throw fail(
      CODES.invalidInput,
      "Command not allowed.",
      {
        category: "not-allowed",
        submitted: false,
        ...backend,
        ...(reason !== undefined ? { reason } : {}),
      },
      // The default policy's reason when it refused for lack of an answer (a failed coverage read).
      cantonPrivyPolicyRefusalCause(input),
    );
  }
  // At execute the transaction is already prepared and signed: a replacement is ignored, not checked.
  if (check.operation !== "prepare") {
    recordDecision(ctx, "commands");
    return undefined;
  }
  const replaced = decision["replaceDisclosedContracts"];
  const parsed =
    replaced === undefined
      ? undefined
      : parseCip103DisclosedContracts(replaced);
  if (parsed === null) {
    recordDecision(ctx, "commands", { code: "INVALID" });
    throw fail(
      CODES.internalError,
      "The command policy's disclosed contracts are invalid.",
      { submitted: false },
    );
  }
  recordDecision(ctx, "commands");
  return parsed;
}

/**
 * The synchronizer a submission goes to: the one requested, else the one its disclosed contracts name, else the default
 * ({@link defaultSynchronizer}) for `partyId`.
 */
export async function resolveSynchronizer<TAuth>(
  ctx: BackendContext<TAuth>,
  requested: string | undefined,
  disclosed: readonly Cip103DisclosedContract[],
  partyId?: string,
  signal?: AbortSignal,
): Promise<string> {
  const { badParams } = ctx;
  if (requested !== undefined) return requested;
  const named = new Set(
    disclosed
      .map((contract) => contract.synchronizerId)
      .filter((value): value is string => value !== undefined),
  );
  if (named.size > 1) {
    throw badParams(
      "The disclosed contracts name different synchronizers; pass synchronizerId.",
    );
  }
  const [shared] = named;
  if (shared !== undefined) return shared;
  return defaultSynchronizer(ctx, partyId, signal);
}

/** Most parties whose connected synchronizer one backend keeps; past it, the cache starts over. */
const SYNCHRONIZER_CACHE_ENTRIES = 1_000;

/**
 * The configured `synchronizerId`, else the ledger's one connected synchronizer for `partyId` (the participant's own
 * without one), cached per party for {@link SYNCHRONIZER_CACHE_MS}.
 */
export async function defaultSynchronizer<TAuth>(
  ctx: BackendContext<TAuth>,
  partyId?: string,
  signal?: AbortSignal,
): Promise<string> {
  const { ledger, now, fail, options, synchronizerCache } = ctx;
  const notConfigured = (cause: unknown) =>
    fail(
      CODES.internalError,
      "No synchronizer is configured.",
      { submitted: false },
      cause,
    );
  if (options.synchronizerId !== undefined) {
    let configured: unknown;
    try {
      configured =
        typeof options.synchronizerId === "function"
          ? await options.synchronizerId()
          : options.synchronizerId;
    } catch (error) {
      throw notConfigured(error);
    }
    if (!isBoundedIdentifier(configured)) {
      throw notConfigured(new Error("synchronizerId gave no synchronizer."));
    }
    return configured;
  }
  const at = now();
  const cacheKey = partyId ?? "";
  const cached = synchronizerCache.get(cacheKey);
  if (cached !== undefined && at - cached.at < SYNCHRONIZER_CACHE_MS) {
    return cached.id;
  }
  let ids: unknown;
  try {
    ids = await ledger.connectedSynchronizers?.({
      ...(partyId !== undefined ? { partyId } : {}),
      ...(signal !== undefined ? { signal } : {}),
    });
  } catch (error) {
    throw notConfigured(error);
  }
  const unique = Array.isArray(ids)
    ? [...new Set(ids as unknown[])]
    : undefined;
  if (
    unique === undefined ||
    unique.length !== 1 ||
    !isBoundedIdentifier(unique[0])
  ) {
    throw notConfigured(
      new Error(
        `The participant is connected to ${String(unique?.length ?? 0)} synchronizers; pass synchronizerId.`,
      ),
    );
  }
  if (synchronizerCache.size >= SYNCHRONIZER_CACHE_ENTRIES) {
    synchronizerCache.clear();
  }
  synchronizerCache.set(cacheKey, { id: unique[0], at });
  return unique[0];
}

/**
 * The deadline that bounds an operation's lifetime, with the field it comes from: a transfer's or burn request's
 * `executeBefore`, a V1 allocation's `allocateBefore`, a V2 allocation's `settlementDeadline` (when it has one).
 */
function deadlineOf(
  action: CantonTokenCommand | null,
): { readonly at: string; readonly field: string } | null {
  switch (action?.action) {
    case "transfer":
    case "burn.request":
      return { at: action.executeBefore, field: "executeBefore" };
    case "allocation.allocate":
      if (action.standard === "v1") {
        return {
          at: action.settlement.allocateBefore,
          field: "allocateBefore",
        };
      }
      return action.allocation.settlementDeadline === null
        ? null
        : {
            at: action.allocation.settlementDeadline,
            field: "settlementDeadline",
          };
    default:
      return null;
  }
}
