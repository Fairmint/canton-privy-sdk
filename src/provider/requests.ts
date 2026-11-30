/** The provider's requests: `prepareExecuteAndWait`, `signMessage` and `ledgerApi`. */

import { hexToBytes } from "../core/encoding.js";
import type { CantonPrivySigningIntent } from "../core/intent.js";
import {
  CantonPrivyCip103Error,
  CANTON_PRIVY_CIP103_ERROR_CODES as CODES,
  isCantonPrivyCip103ErrorCode,
} from "../core/rpc-errors.js";
import type { CantonPrivyPreparedOperation } from "../core/wire.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isCip103CommandId,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
  validatePreparedOperation,
} from "../internal/cip103.js";
import type { ProviderContext } from "./core.js";
import { afterSubmitError, beforeSubmitError, signingError } from "./errors.js";
import {
  abortedBeforeDispatch,
  randomId,
  signVerified,
  throwIfAborted,
  withoutBindingToken,
} from "./seam.js";

/** C0 controls other than tab and newline, DEL and C1 controls. A topology multi-hash starts with 0x12. */
const MESSAGE_CONTROL_PATTERN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

/** A UTF-16 surrogate not part of a pair (a `u` regex matches a pair as one code point, which is not `Cs`). */
const LONE_SURROGATE_PATTERN = /\p{Cs}/u;

const MIN_MESSAGE_BYTES = 64;

const MAX_MESSAGE_BYTES = 8_192;

const PREPARE_EXECUTE_KEYS = [
  "commands",
  "commandId",
  "actAs",
  "readAs",
  "disclosedContracts",
  "synchronizerId",
  "packageIdSelectionPreference",
] as const;

export async function prepareExecuteAndWait<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<unknown> {
  const {
    publicKeyBase64,
    fingerprint,
    partyId,
    audience,
    client,
    maxPreparedTtlMs,
    now,
    abortPhase,
    wireAccount,
    state,
    fail,
    requireConnected,
    track,
    acquire,
    provider,
  } = ctx;
  // Every failure here, before anything was prepared, carries `submitted: false` as the later ones do.
  requireConnected({ submitted: false });
  const badParams = (message: string) =>
    fail(CODES.invalidParams, message, { submitted: false });
  function readParams() {
    if (!isRecord(params) || !hasOnlyKeys(params, PREPARE_EXECUTE_KEYS)) {
      throw badParams(
        "prepareExecuteAndWait takes { commands, commandId?, actAs?, readAs?, disclosedContracts?, synchronizerId?, packageIdSelectionPreference? }.",
      );
    }
    const commands = params["commands"];
    const command =
      Array.isArray(commands) && commands.length === 1
        ? parseCip103Command(commands[0])
        : null;
    if (!command) {
      throw badParams("commands must hold exactly one Ledger API command.");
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
      throw badParams("disclosedContracts is invalid.");
    }
    const synchronizerId = params["synchronizerId"];
    if (synchronizerId !== undefined && !isBoundedIdentifier(synchronizerId)) {
      throw badParams("synchronizerId is invalid.");
    }
    // Copied before it is checked, like the command and disclosed contracts, so the caller cannot change it while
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
    const commandId = rawCommandId ?? randomId();
    return {
      command,
      commandId,
      disclosedContracts,
      synchronizerId: synchronizerId as string | undefined,
      preference: preference as readonly string[] | undefined,
    };
  }
  // A throwing getter or proxy in params is a parameter error too, never -32603 without `submitted: false`.
  let parsed: ReturnType<typeof readParams>;
  try {
    parsed = readParams();
  } catch (error) {
    if (error instanceof CantonPrivyCip103Error) throw error;
    throw badParams("prepareExecuteAndWait params could not be read.");
  }
  const { command, commandId, disclosedContracts, synchronizerId, preference } =
    parsed;

  acquire();
  const { signal, release } = track();
  let submitted = false;
  provider.emit("txChanged", { status: "pending", commandId });
  try {
    const preparedRaw = await client.call(
      "prepare",
      wireAccount,
      {
        commandId,
        command,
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
      publicKeyBase64,
      maxTtlMs: maxPreparedTtlMs,
      now,
      purpose: "interactive-submission",
      requestId: commandId,
      partyId,
    } as const;
    let prepared: CantonPrivyPreparedOperation;
    try {
      prepared = validatePreparedOperation(preparedRaw, expected);
    } catch {
      throw fail(
        CODES.invalidInput,
        "The backend returned a different operation; nothing was submitted.",
        { commandId, submitted: false },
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
        command,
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
    provider.emit("txChanged", {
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
        publicKeyBase64,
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
    const payload = { updateId, completionOffset };
    provider.emit("txChanged", { status: "executed", commandId, payload });
    return { tx: { status: "executed", commandId, payload } };
  } catch (error) {
    // An abort the client found before dispatching `execute` sent nothing.
    const mapped =
      submitted && !abortedBeforeDispatch.has(error as object)
        ? afterSubmitError(ctx, error, commandId)
        : beforeSubmitError(ctx, error, commandId, signal);
    if (mapped.code !== CODES.resourceUnavailable) {
      provider.emit("txChanged", { status: "failed", commandId });
    }
    throw mapped;
  } finally {
    release();
    state.busy = false;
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
  const { abortPhase, seam } = ctx;
  const context = await seam.authorize(intent, { signal });
  throwIfAborted(signal, abortPhase);
  recheck();
  return signVerified(seam, {
    bytes: hexToBytes(prepared.payloadHex),
    intent,
    context,
    expiresAtMs: Date.parse(prepared.expiresAt),
    signal,
    recheck,
    abortPhase,
  });
}

export async function signMessage<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<unknown> {
  const {
    partyId,
    allowMessage,
    abortPhase,
    state,
    fail,
    requireConnected,
    track,
    acquire,
    provider,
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
  if (LONE_SURROGATE_PATTERN.test(message)) {
    throw fail(
      CODES.invalidParams,
      "Only well-formed text messages are signed (no lone UTF-16 surrogates).",
    );
  }
  const bytes = new TextEncoder().encode(message);
  if (
    bytes.length < MIN_MESSAGE_BYTES ||
    bytes.length > MAX_MESSAGE_BYTES ||
    MESSAGE_CONTROL_PATTERN.test(message)
  ) {
    throw fail(
      CODES.invalidParams,
      `Only text messages of ${String(MIN_MESSAGE_BYTES)}-${String(MAX_MESSAGE_BYTES)} bytes without control characters are signed.`,
    );
  }
  // A managed wallet has no user to read the message, so it signs none unless the app allows it explicitly.
  let allowed = seam.kind === "user-signed";
  try {
    if (allowMessage) allowed = allowMessage(message);
  } catch {
    allowed = false;
  }
  if (allowed !== true) {
    throw fail(CODES.invalidParams, "This message is not allowed.");
  }
  acquire();
  const { signal, release } = track();
  const messageId = randomId();
  provider.emit("messageSignature", { status: "pending", messageId });
  try {
    const intent = Object.freeze({
      kind: "message",
      partyId,
      message,
    } as const);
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
    provider.emit("messageSignature", {
      status: "signed",
      messageId,
      signature,
    });
    return { signature };
  } catch (error) {
    provider.emit("messageSignature", { status: "failed", messageId });
    throw signingError(ctx, error, signal);
  } finally {
    release();
    state.busy = false;
  }
}

export async function ledgerApi<TContext>(
  ctx: ProviderContext<TContext>,
  params: unknown,
): Promise<unknown> {
  const { client, wireAccount, fail, requireConnected, track } = ctx;
  requireConnected();
  if (!isRecord(params)) {
    throw fail(
      CODES.invalidParams,
      "ledgerApi takes { requestMethod, resource, body? }.",
    );
  }
  if ("query" in params || "path" in params) {
    throw fail(
      CODES.unsupportedMethod,
      "ledgerApi query and path parameters are not supported.",
    );
  }
  const requestMethod = params["requestMethod"];
  const resource = params["resource"];
  if (
    !hasOnlyKeys(params, ["requestMethod", "resource", "body"]) ||
    typeof requestMethod !== "string" ||
    typeof resource !== "string" ||
    resource.length === 0 ||
    resource.length > 2_048
  ) {
    throw fail(
      CODES.invalidParams,
      "ledgerApi takes { requestMethod, resource, body? }.",
    );
  }
  const method = requestMethod.toLowerCase();
  if (method !== "get" && method !== "post") {
    throw fail(
      CODES.unsupportedMethod,
      `ledgerApi does not support ${requestMethod}.`,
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
      },
      { signal },
    );
  } catch (error) {
    if (signal.aborted) {
      throw fail(CODES.disconnected, "The Privy Canton provider disconnected.");
    }
    if (
      error instanceof CantonPrivyCip103Error &&
      isCantonPrivyCip103ErrorCode(error.code)
    ) {
      throw error;
    }
    throw fail(CODES.internalError, "The ledger read failed.");
  } finally {
    release();
  }
}
