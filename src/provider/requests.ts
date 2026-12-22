/** The provider's requests: `prepareExecuteAndWait`, `signMessage` and `ledgerApi`. */

import { hexToBytes } from "../core/encoding.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import {
  CantonProviderError,
  CIP103_ERROR_CODES as CODES,
  isCip103ErrorCode,
} from "../core/rpc-errors.js";
import {
  MAX_COMMANDS_PER_SUBMISSION,
  type Cip103Command,
  type Cip103DisclosedContract,
  type Cip103FailureError,
  type Cip103TxExecutedEvent,
} from "../core/cip103-types.js";
import type { CantonPrivyPreparedOperation } from "../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Commands,
  parseCip103DisclosedContracts,
  validatePreparedOperation,
} from "../internal/cip103.js";
import type { ProviderContext, ProviderTurn } from "./core.js";
import { afterSubmitError, beforeSubmitError, signingError } from "./errors.js";
import {
  MAX_MESSAGE_BYTES,
  MIN_MESSAGE_BYTES,
  messageTextBytes,
} from "../internal/message-text.js";
import {
  abortedBeforeDispatch,
  authorizeOperation,
  exceedsOnlyLifetime,
  lifetimeMessage,
  randomId,
  signVerified,
  throwIfAborted,
  withoutBindingToken,
} from "./seam.js";

const PREPARE_EXECUTE_KEYS = [
  "commands",
  "commandId",
  "actAs",
  "readAs",
  "disclosedContracts",
  "synchronizerId",
  "packageIdSelectionPreference",
] as const;

/** One transaction request's params, read and copied once: what is approved, prepared and signed. */
interface TransactionRequest {
  readonly commands: readonly [Cip103Command, ...Cip103Command[]];
  readonly commandId: string;
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  readonly synchronizerId: string | undefined;
  readonly preference: readonly string[] | undefined;
}

/**
 * Reads `prepareExecute`'s and `prepareExecuteAndWait`'s params: 1 to {@link MAX_COMMANDS_PER_SUBMISSION} commands,
 * acting as the wallet's party only. Every refusal is -32602 with `submitted: false`.
 */
function readTransactionRequest<TContext>(
  ctx: ProviderContext<TContext>,
  method: "prepareExecute" | "prepareExecuteAndWait",
  params: unknown,
): TransactionRequest {
  const { partyId, fail } = ctx;
  const badParams = (message: string) =>
    fail(CODES.invalidParams, message, { submitted: false });
  function read(): TransactionRequest {
    if (!isRecord(params) || !hasOnlyKeys(params, PREPARE_EXECUTE_KEYS)) {
      throw badParams(
        `${method} takes { commands, commandId?, actAs?, readAs?, disclosedContracts?, synchronizerId?, packageIdSelectionPreference? }.`,
      );
    }
    const commands = parseCip103Commands(params["commands"]);
    if (!commands) {
      throw badParams(
        `commands must hold 1 to ${String(MAX_COMMANDS_PER_SUBMISSION)} Ledger API commands, each exactly one of CreateCommand, ExerciseCommand, CreateAndExerciseCommand or ExerciseByKeyCommand.`,
      );
    }
    const rawCommandId = params["commandId"];
    if (rawCommandId !== undefined && !isCip103CommandId(rawCommandId)) {
      throw badParams(
        "commandId must be 1-255 characters of [A-Za-z0-9._:-#/ ], with no leading or trailing space.",
      );
    }
    for (const key of ["actAs", "readAs"] as const) {
      const parties = params[key];
      if (parties === undefined) continue;
      if (
        !Array.isArray(parties) ||
        !parties.every((party) => typeof party === "string")
      ) {
        throw badParams(`${key} must be a list of party IDs.`);
      }
      if (parties.some((party) => party !== partyId)) {
        throw badParams(`This wallet acts only as ${partyId}.`);
      }
    }
    const disclosedContracts =
      params["disclosedContracts"] === undefined
        ? []
        : parseCip103DisclosedContracts(params["disclosedContracts"]);
    if (!disclosedContracts) {
      throw badParams(
        "disclosedContracts is invalid (each needs its contractId and createdEventBlob).",
      );
    }
    const synchronizerId = params["synchronizerId"];
    if (synchronizerId !== undefined && !isBoundedIdentifier(synchronizerId)) {
      throw badParams("synchronizerId is invalid.");
    }
    // Copied before it is checked, like the commands and disclosed contracts, so the caller cannot change it while
    // approval is open, and the copy checked is the copy sent.
    const rawPreference = params["packageIdSelectionPreference"];
    const preference =
      rawPreference === undefined
        ? undefined
        : Array.isArray(rawPreference) && rawPreference.length <= 100
          ? Object.freeze(Array.from(rawPreference as unknown[]))
          : null;
    if (
      preference === null ||
      (preference !== undefined && !preference.every(isBoundedIdentifier))
    ) {
      throw badParams(
        "packageIdSelectionPreference must be a list of package IDs.",
      );
    }
    return {
      commands,
      commandId: rawCommandId ?? randomId(),
      disclosedContracts,
      synchronizerId: synchronizerId as string | undefined,
      preference: preference as readonly string[] | undefined,
    };
  }
  // A throwing getter or proxy in params is a parameter error too, never -32603 without `submitted: false`.
  try {
    return read();
  } catch (error) {
    if (error instanceof CantonProviderError) throw error;
    throw badParams(`${method} params could not be read.`);
  }
}

/**
 * Takes the transaction's place in line and announces it (`txChanged` `pending`), then runs it on its turn. Throws at
 * once when the provider refuses it (disconnected, or the line is full); otherwise returns the run.
 */
function startTransaction<TContext>(
  ctx: ProviderContext<TContext>,
  request: TransactionRequest,
): Promise<Cip103TxExecutedEvent> {
  const { commandId } = request;
  const turn = ctx.enqueue({ commandId });
  ctx.emit("txChanged", { status: "pending", commandId });
  return runTransaction(ctx, request, turn);
}

/**
 * `prepareExecuteAndWait`: the transaction, run to its end. Resolves to the `executed` event; rejects with the CIP-0103
 * error, after a `txChanged` `failed` event carrying it (none for -32002, outcome unknown: see
 * {@link createCip103ProviderCore}).
 */
export async function prepareExecuteAndWait<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<{ readonly tx: Cip103TxExecutedEvent }> {
  // Every failure here, before anything was prepared, carries `submitted: false` as the later ones do.
  ctx.requireConnected({ submitted: false });
  const request = readTransactionRequest(ctx, "prepareExecuteAndWait", params);
  return { tx: await startTransaction(ctx, request) };
}

/**
 * `prepareExecute`: checks the params and takes the transaction's place in line, then answers `null` at once. The same
 * run as `prepareExecuteAndWait` (one prepare, one binding token, executed at most once) continues in the background,
 * and its outcome arrives only as `txChanged` events: `pending`, `signed`, then `executed`, or `failed` with the
 * CIP-0103 `error` (-32002 included: the outcome is unknown, so do not resubmit under a new command ID).
 */
export function prepareExecute<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): null {
  ctx.requireConnected({ submitted: false });
  const request = readTransactionRequest(ctx, "prepareExecute", params);
  startTransaction(ctx, request).catch((error: unknown) => {
    // The `failed` event already went out for every code but -32002; this request has no other channel.
    if (
      error instanceof CantonProviderError &&
      error.code === CODES.resourceUnavailable
    ) {
      ctx.emit("txChanged", {
        status: "failed",
        commandId: request.commandId,
        error: failureError(error),
      });
    }
  });
  return null;
}

/** A CIP-0103 error as an event's `error`. */
function failureError(error: CantonProviderError): Cip103FailureError {
  return {
    code: error.code,
    message: error.message,
    ...(error.data !== undefined ? { data: error.data } : {}),
  };
}

async function runTransaction<TContext>(
  ctx: ProviderContext<TContext>,
  request: TransactionRequest,
  turn: Promise<ProviderTurn>,
): Promise<Cip103TxExecutedEvent> {
  const {
    publicKeyDer,
    fingerprint,
    partyId,
    audience,
    client,
    maxPreparedTtlMs,
    now,
    abortPhase,
    wireAccount,
    fail,
    emit,
  } = ctx;
  const {
    commands,
    commandId,
    disclosedContracts,
    synchronizerId,
    preference,
  } = request;
  let granted: ProviderTurn;
  try {
    granted = await turn;
  } catch (error) {
    // Refused while it waited (the provider disconnected): nothing was prepared.
    const refused =
      error instanceof CantonProviderError
        ? error
        : fail(CODES.disconnected, "The Privy Canton provider disconnected.", {
            commandId,
            submitted: false,
          });
    emit("txChanged", {
      status: "failed",
      commandId,
      error: failureError(refused),
    });
    throw refused;
  }
  const { signal } = granted;
  let submitted = false;
  try {
    // The provider may have disconnected between the turn being granted and this request resuming.
    throwIfAborted(signal, abortPhase);
    const preparedRaw = await client.call(
      "prepare",
      wireAccount,
      {
        commandId,
        commands,
        ...(disclosedContracts.length > 0 ? { disclosedContracts } : {}),
        ...(synchronizerId !== undefined ? { synchronizerId } : {}),
        ...(preference !== undefined
          ? { packageIdSelectionPreference: preference }
          : {}),
      },
      { signal },
    );
    throwIfAborted(signal, abortPhase);
    const expected = {
      audience,
      publicKeyDer,
      maxTtlMs: maxPreparedTtlMs,
      now,
      purpose: "interactive-submission",
      requestId: commandId,
      partyId,
    } as const;
    let prepared: CantonPrivyPreparedOperation;
    try {
      prepared = validatePreparedOperation(preparedRaw, expected);
    } catch (error) {
      throw fail(
        CODES.invalidInput,
        exceedsOnlyLifetime(preparedRaw, expected)
          ? lifetimeMessage(maxPreparedTtlMs)
          : "The backend returned a different operation; nothing was submitted.",
        { commandId, submitted: false },
        error,
      );
    }
    const recheck = () => {
      validatePreparedOperation(prepared, expected);
    };
    const signatureBase64 = await authorizeAndSign(
      ctx,
      Object.freeze({
        kind: "transaction",
        partyId,
        commandId,
        commands,
        disclosedContracts,
        ...(synchronizerId !== undefined ? { synchronizerId } : {}),
        ...(preference !== undefined
          ? { packageIdSelectionPreference: preference }
          : {}),
        prepared: withoutBindingToken(prepared),
      } as const),
      prepared,
      signal,
      recheck,
    );
    emit("txChanged", {
      status: "signed",
      commandId,
      payload: {
        signature: signatureBase64,
        signedBy: fingerprint,
        party: partyId,
      },
    });
    // A `txChanged` listener may have disconnected: nothing was sent yet.
    throwIfAborted(signal, abortPhase);
    submitted = true;
    const executed: unknown = await client.call(
      "execute",
      wireAccount,
      {
        operationId: prepared.operationId,
        requestId: prepared.requestId,
        bindingToken: prepared.bindingToken,
        publicKeyDer,
        signatureBase64,
      },
      { signal },
    );
    const updateId = isRecord(executed) ? executed["updateId"] : undefined;
    const completionOffset = isRecord(executed)
      ? executed["completionOffset"]
      : undefined;
    if (
      !isRecord(executed) ||
      executed["commandId"] !== commandId ||
      typeof updateId !== "string" ||
      updateId.length === 0 ||
      typeof completionOffset !== "number" ||
      !Number.isSafeInteger(completionOffset) ||
      completionOffset < 0
    ) {
      throw fail(
        CODES.internalError,
        "The backend returned an invalid execution result.",
      );
    }
    const event: Cip103TxExecutedEvent = {
      status: "executed",
      commandId,
      payload: { updateId, completionOffset },
    };
    emit("txChanged", event);
    return event;
  } catch (error) {
    // An abort the client found before dispatching `execute` sent nothing.
    const mapped =
      submitted && !abortedBeforeDispatch.has(error as object)
        ? afterSubmitError(ctx, error, commandId)
        : beforeSubmitError(ctx, error, commandId, signal);
    if (mapped.code !== CODES.resourceUnavailable) {
      emit("txChanged", {
        status: "failed",
        commandId,
        error: failureError(mapped),
      });
    }
    throw mapped;
  } finally {
    granted.end();
  }
}

/** Authorizes a prepared operation, then signs its payload, rechecking it around each step. */
export async function authorizeAndSign<TContext>(
  ctx: ProviderContext<TContext>,
  intent: CantonPrivySigningIntent,
  prepared: CantonPrivyPreparedOperation,
  signal: AbortSignal,
  recheck: () => void,
): Promise<string> {
  const { abortPhase, now, seam } = ctx;
  const expiresAtMs = Date.parse(prepared.expiresAt);
  const context = await authorizeOperation(seam, intent, {
    expiresAtMs,
    now,
    signal,
  });
  throwIfAborted(signal, abortPhase);
  recheck();
  return signVerified(seam, {
    bytes: hexToBytes(prepared.payloadHex),
    intent,
    context,
    expiresAtMs,
    signal,
    recheck,
    abortPhase,
  });
}

export async function signMessage<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<{ readonly signature: string }> {
  const {
    partyId,
    allowMessage,
    abortPhase,
    fail,
    requireConnected,
    enqueue,
    emit,
    seam,
  } = ctx;
  requireConnected();
  if (
    !isRecord(params) ||
    !hasOnlyKeys(params, ["message"]) ||
    typeof params["message"] !== "string"
  ) {
    throw fail(CODES.invalidParams, "signMessage takes { message: string }.");
  }
  const message = params["message"];
  // A lone surrogate is encoded as U+FFFD, so the text shown would not be the bytes signed: such a message is refused.
  const bytes = messageTextBytes(message);
  if (bytes === "surrogate") {
    throw fail(
      CODES.invalidParams,
      "Only well-formed text messages are signed (no lone UTF-16 surrogates).",
    );
  }
  if (bytes === "text") {
    throw fail(
      CODES.invalidParams,
      `Only text messages of ${String(MIN_MESSAGE_BYTES)}-${String(MAX_MESSAGE_BYTES)} bytes without control characters are signed.`,
    );
  }
  // A managed wallet has no user to read the message, so it signs none unless the app allows it explicitly.
  let allowed = seam.kind === "user";
  try {
    if (allowMessage) allowed = allowMessage(message);
  } catch {
    allowed = false;
  }
  if (allowed !== true) {
    throw fail(CODES.invalidParams, "This message is not allowed.");
  }
  const messageId = randomId();
  const turn = enqueue();
  emit("messageSignature", { status: "pending", messageId });
  let granted: ProviderTurn;
  try {
    granted = await turn;
  } catch (error) {
    const refused =
      error instanceof CantonProviderError
        ? error
        : fail(CODES.disconnected, "The Privy Canton provider disconnected.");
    emit("messageSignature", {
      status: "failed",
      messageId,
      error: failureError(refused),
    });
    throw refused;
  }
  const { signal } = granted;
  try {
    throwIfAborted(signal, abortPhase);
    const intent = Object.freeze({
      kind: "message",
      partyId,
      message,
    } as const);
    // A message has no expiry: its approval waits until the user answers or the provider disconnects.
    const context = await seam.authorize(intent, { signal });
    throwIfAborted(signal, abortPhase);
    const signature = await signVerified(seam, {
      bytes,
      intent,
      context,
      signal,
      recheck: () => undefined,
      abortPhase,
    });
    emit("messageSignature", {
      status: "signed",
      messageId,
      signature,
    });
    return { signature };
  } catch (error) {
    const mapped = signingError(ctx, error, signal);
    emit("messageSignature", {
      status: "failed",
      messageId,
      error: failureError(mapped),
    });
    throw mapped;
  } finally {
    granted.end();
  }
}

/** The `query` keys a ledger read takes, each a non-negative integer (a number, or its decimal digits). */
const LEDGER_QUERY_KEYS = ["limit", "stream_idle_timeout_ms"] as const;

export async function ledgerApi<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<unknown> {
  const { client, wireAccount, fail, requireConnected, track } = ctx;
  requireConnected();
  const usage = "ledgerApi takes { requestMethod, resource, body?, query? }.";
  if (!isRecord(params)) throw fail(CODES.invalidParams, usage);
  if (params["path"] !== undefined) {
    throw fail(
      CODES.unsupportedMethod,
      "ledgerApi path parameters are not supported: put the values in resource.",
    );
  }
  const requestMethod = params["requestMethod"];
  const resource = params["resource"];
  if (
    !hasOnlyKeys(params, [
      "requestMethod",
      "resource",
      "body",
      "query",
      "path",
    ]) ||
    typeof requestMethod !== "string" ||
    typeof resource !== "string" ||
    resource.length === 0 ||
    resource.length > 2_048
  ) {
    throw fail(CODES.invalidParams, usage);
  }
  const method = requestMethod.toLowerCase();
  if (method !== "get" && method !== "post") {
    throw fail(
      CODES.unsupportedMethod,
      `ledgerApi does not support ${requestMethod}.`,
    );
  }
  const query = readLedgerQuery(params["query"]);
  if (query === null) {
    throw fail(
      CODES.invalidParams,
      `ledgerApi query takes only ${LEDGER_QUERY_KEYS.join(" and ")}, each a non-negative integer.`,
    );
  }
  const { signal, release } = track();
  try {
    return await client.call(
      "ledgerApi",
      wireAccount,
      {
        requestMethod: method,
        resource,
        ...(params["body"] !== undefined ? { body: params["body"] } : {}),
        ...(Object.keys(query).length > 0 ? { query } : {}),
      },
      { signal },
    );
  } catch (error) {
    if (signal.aborted) {
      throw fail(CODES.disconnected, "The Privy Canton provider disconnected.");
    }
    if (error instanceof CantonProviderError && isCip103ErrorCode(error.code)) {
      // The backend serves reads only, so a transport failure (a timeout or a lost answer) submitted nothing.
      if (
        error.code === CODES.internalError &&
        error.data?.["transport"] !== undefined
      ) {
        throw fail(
          error.code,
          error.message,
          { ...error.data, submitted: false },
          error.cause,
        );
      }
      throw error;
    }
    throw fail(
      CODES.internalError,
      "The ledger read failed.",
      undefined,
      error,
    );
  } finally {
    release();
  }
}

/**
 * A ledger read's `query`: absent or `{}` is empty; otherwise only {@link LEDGER_QUERY_KEYS}, each a non-negative safe
 * integer or its decimal digits (an `undefined` value is dropped, as a URL would). Null when invalid.
 */
function readLedgerQuery(
  value: unknown,
): Readonly<Record<string, number>> | null {
  if (value === undefined) return {};
  if (!isRecord(value) || !hasOnlyKeys(value, LEDGER_QUERY_KEYS)) return null;
  const query: Record<string, number> = {};
  for (const key of LEDGER_QUERY_KEYS) {
    const raw = value[key];
    if (raw === undefined) continue;
    const number =
      typeof raw === "string" && /^[0-9]{1,15}$/u.test(raw) ? Number(raw) : raw;
    if (
      typeof number !== "number" ||
      !Number.isSafeInteger(number) ||
      number < 0
    ) {
      return null;
    }
    query[key] = number;
  }
  return Object.freeze(query);
}
