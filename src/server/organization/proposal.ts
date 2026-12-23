/**
 * An organization's transaction proposal over a client-built submission (frozen "Organization action proposal"): the
 * app sends what it means (`action`, no template IDs) and the one command its builder made; the SDK reads the command
 * back, binds it to the action and the organization's party, checks the declared actions and sets the approval window
 * from the action's deadline. A raw submission (no `action`) carries up to `MAX_COMMANDS_PER_SUBMISSION` commands,
 * none of them a token command, or exactly one declared allocation. Every refusal here comes before any Privy call.
 * Server only.
 */

import {
  MAX_COMMANDS_PER_SUBMISSION,
  type Cip103Command,
  type Cip103DisclosedContract,
} from "../../core/cip103-types.js";
import { CantonPrivyError } from "../../core/errors.js";
import { CIP103_ERROR_CODES as CODES } from "../../core/rpc-errors.js";
import type {
  CantonInstrumentId,
  CantonTokenActionRequest,
  CantonTokenCommand,
} from "../../core/token-actions.js";
import {
  hasOnlyKeys,
  isBoundedIdentifier,
  isRecord,
  parseCip103Command,
  parseCip103DisclosedContracts,
} from "../../internal/cip103.js";
import {
  DA_MINT_OFFER_TEMPLATE,
  TRANSFER_INSTRUCTION_INTERFACE,
  TRANSFER_INSTRUCTION_V2_INTERFACE,
  parseCantonTokenCommand,
  targetsCantonToken,
} from "@fairmint/canton-protocol/token-standard";
import {
  LIST_LIMIT_ID,
  classifyLedgerFailure,
} from "../../internal/ledger-errors.js";
import type { CantonLedgerPort } from "../backend/ports.js";
import {
  DEFAULT_BURN_WINDOW_MS,
  DEFAULT_TRANSFER_WINDOW_MS,
  MIN_PROPOSAL_TTL_MS,
  TRANSFER_MAX_TTL_MS,
  actsAlone,
  bindingMatches,
  decimalUnits,
  isAllocationAction,
  offerTtl,
  settlementWindow,
  transferTtl,
  type CantonPrivyOrganizationTokenAction,
  type OrganizationTokenAccount,
  type OrganizationTokenActionRequest,
} from "./token-actions.js";

/** What a proposal is checked against: the organization's party and declared actions, the clock and the ledger. */
export interface OrganizationProposalContext {
  readonly partyId: string;
  readonly actions: readonly CantonPrivyOrganizationTokenAction[];
  readonly now: () => number;
  /** The server's `organization.maxTtlMs`: the longest approval window. */
  readonly maxTtlMs: number;
  /** The server's ledger port: an offer's deadline is read through it. */
  readonly ledger: Pick<CantonLedgerPort, "read">;
}

/**
 * A submission ready to prepare: its commands (one for an action proposal, one or more for a raw one), its disclosed
 * contracts, the approval window, the action it is.
 */
export interface CheckedOrganizationSubmission {
  readonly commands: readonly [Cip103Command, ...Cip103Command[]];
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
  readonly ttlMs: number;
  readonly action?: CantonPrivyOrganizationTokenAction;
}

const invalid = (message: string) =>
  new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);

const mismatch = (message: string) =>
  new CantonPrivyError("SUBMISSION_MISMATCH", "input", message);

/**
 * The approval window and deadline a transfer or burn request is built with: `executeBefore` (default: the end of the
 * longest window plus 24 hours for a transfer, 7 days for a burn) must leave
 * {@link CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS} after at least a minute of approval, else
 * `INVALID_SIGNING_REQUEST`. A transfer's window is also at most {@link TRANSFER_MAX_TTL_MS}.
 */
export function organizationDeadline(
  ctx: Pick<OrganizationProposalContext, "now" | "maxTtlMs">,
  options: unknown,
): { readonly executeBefore: Date; readonly ttlMs: number } {
  if (
    !isRecord(options) ||
    !hasOnlyKeys(options, ["type", "executeBefore"]) ||
    (options["type"] !== "transfer" && options["type"] !== "burn.request")
  ) {
    throw invalid(
      'deadline takes { type: "transfer" | "burn.request", executeBefore? }.',
    );
  }
  const given =
    options["executeBefore"] === undefined
      ? undefined
      : readDate(options["executeBefore"], "executeBefore");
  const transfer = options["type"] === "transfer";
  const window = settlementWindow(
    given,
    ctx.now(),
    transfer ? Math.min(ctx.maxTtlMs, TRANSFER_MAX_TTL_MS) : ctx.maxTtlMs,
    transfer ? DEFAULT_TRANSFER_WINDOW_MS : DEFAULT_BURN_WINDOW_MS,
  );
  return Object.freeze({
    executeBefore: window.executeBefore,
    ttlMs: window.ttlMs,
  });
}

/**
 * Checks a transaction proposal before anything is asked of Privy or the backend: its shape, then, for an action
 * proposal, the declared list (`POLICY_DENIED`), the one command read back and bound to the action and the party
 * (`SUBMISSION_MISMATCH`), and the approval window from the action's deadline. A raw submission (no `action`) is judged
 * by the server's command policy only, at prepare and again at execute; it may not carry a CNTN token command
 * (`POLICY_DENIED` when undeclared, else `SUBMISSION_MISMATCH`: propose it as its action), nor a command that targets
 * a token template or choice in a form the SDK does not read (by package ID, other arguments: `SUBMISSION_MISMATCH`).
 * A declared allocation is the exception: it comes raw, as the submission's only command and for the organization's own
 * tokens (`SUBMISSION_MISMATCH` otherwise), and becomes the proposal's action. The policies ask the app's rule about it.
 */
export async function checkOrganizationSubmission(
  ctx: OrganizationProposalContext,
  input: {
    readonly action?: unknown;
    readonly submission: unknown;
    readonly ttlMs?: unknown;
  },
): Promise<CheckedOrganizationSubmission> {
  const requestedTtl = readTtl(input.ttlMs, ctx.maxTtlMs);
  const request =
    input.action === undefined
      ? undefined
      : readTokenActionRequest(input.action, ctx.actions);
  const { commands, disclosedContracts } = readSubmission(input.submission);
  if (request === undefined) {
    // A CNTN token command is only proposed as its action, so the declared list, the binding and the deadline
    // limits always apply: a raw submission cannot carry one past them, alone or among other commands. An allocation
    // has no request to bind: it is recorded as the action, so every later step checks the declared list again.
    let action: CantonPrivyOrganizationTokenAction | undefined;
    for (const command of commands) {
      const token = parseCantonTokenCommand(command);
      if (token === null) {
        // A token template or choice in a form the SDK does not read (a package ID, another argument shape) is a
        // token command all the same: never let it through as an ordinary one.
        if (targetsCantonToken(command)) {
          throw mismatch(
            "The submission carries a token command in a form the SDK does not read: propose it with its action, in the SDK's form; nothing was proposed.",
          );
        }
        continue;
      }
      if (!(ctx.actions as readonly string[]).includes(token.action)) {
        throw new CantonPrivyError(
          "POLICY_DENIED",
          "policy",
          "The submission is a token action the organization does not declare; nothing was proposed.",
          { safeContext: { action: token.action } },
        );
      }
      if (isAllocationAction(token.action)) {
        if (commands.length !== 1) {
          throw mismatch(
            `The submission carries an ${token.action} among other commands: propose it on its own; nothing was proposed.`,
          );
        }
        if (!actsAlone(token, ctx.partyId)) {
          throw mismatch(
            `The submission's ${token.action} is not one the organization's party makes alone, with its own tokens; nothing was proposed.`,
          );
        }
        action = token.action;
        continue;
      }
      throw mismatch(
        `The submission is a ${token.action} command: propose it with its action, on its own; nothing was proposed.`,
      );
    }
    return Object.freeze({
      commands,
      disclosedContracts,
      ttlMs: requestedTtl ?? ctx.maxTtlMs,
      ...(action !== undefined ? { action } : {}),
    });
  }
  if (commands.length !== 1) {
    throw mismatch("An action proposal carries exactly one command.");
  }
  const command = commands[0] as Cip103Command;
  const parsed = parseCantonTokenCommand(command);
  if (parsed === null || parsed.action !== request.type) {
    throw mismatch(
      `The submission is not a ${request.type} command; nothing was proposed.`,
    );
  }
  const at = ctx.now();
  // A transfer's or burn's deadline: the one the app names, else the command's own (bound either way).
  const executeBefore =
    request.type === "transfer" || request.type === "burn.request"
      ? (request.executeBefore ?? commandDeadline(parsed))
      : undefined;
  if (!bindingMatches(parsed, request, ctx.partyId, executeBefore)) {
    throw mismatch(
      `The submission is not exactly the ${request.type} asked for (its contract, party, actors, receiver, accounts, amount, instrument, deadline or text differ); nothing was proposed.`,
    );
  }
  let ttlMs = ctx.maxTtlMs;
  switch (request.type) {
    case "transfer": {
      ttlMs = settlementWindow(
        executeBefore,
        at,
        Math.min(ctx.maxTtlMs, TRANSFER_MAX_TTL_MS),
        DEFAULT_TRANSFER_WINDOW_MS,
      ).ttlMs;
      if (parsed.action === "transfer") {
        ttlMs = transferTtl(parsed.requestedAt, at, ttlMs);
      }
      break;
    }
    case "burn.request":
      ttlMs = settlementWindow(
        executeBefore,
        at,
        ctx.maxTtlMs,
        DEFAULT_BURN_WINDOW_MS,
      ).ttlMs;
      break;
    case "transfer.accept":
    case "transfer.reject":
    case "mintOffer.accept":
    case "mintOffer.reject": {
      const offer = request.type.startsWith("mintOffer")
        ? "mint offer"
        : "transfer offer";
      const contractId =
        "mintOfferCid" in request
          ? request.mintOfferCid
          : "transferOfferCid" in request
            ? request.transferOfferCid
            : "";
      const deadline = await readOfferDeadline(
        ctx.ledger,
        ctx.partyId,
        offer,
        contractId,
        // The offer is read through the interface the command acts on.
        "standard" in parsed ? parsed.standard : "v1",
      );
      ttlMs = offerTtl(deadline, ctx.now(), ctx.maxTtlMs, offer);
      break;
    }
    default:
      break;
  }
  return Object.freeze({
    commands: [command] as const,
    disclosedContracts,
    ttlMs: Math.min(ttlMs, requestedTtl ?? ttlMs),
    action: request.type,
  });
}

function commandDeadline(command: CantonTokenCommand): Date | undefined {
  if (command.action !== "transfer" && command.action !== "burn.request") {
    return undefined;
  }
  const at = Date.parse(command.executeBefore);
  return Number.isFinite(at) ? new Date(at) : undefined;
}

function readTtl(value: unknown, maxTtlMs: number): number | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < MIN_PROPOSAL_TTL_MS ||
    value > maxTtlMs
  ) {
    throw invalid(
      "ttlMs must be an integer from 1 minute to the server's organization.maxTtlMs (24 hours at most).",
    );
  }
  return value;
}

function readSubmission(value: unknown): {
  readonly commands: readonly [Cip103Command, ...Cip103Command[]];
  readonly disclosedContracts: readonly Cip103DisclosedContract[];
} {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["commands", "disclosedContracts"]) ||
    !Array.isArray(value["commands"]) ||
    value["commands"].length === 0 ||
    value["commands"].length > MAX_COMMANDS_PER_SUBMISSION
  ) {
    throw invalid(
      `submission takes { commands (1 to ${String(MAX_COMMANDS_PER_SUBMISSION)} Ledger API commands; one for an action), disclosedContracts? }.`,
    );
  }
  const commands: Cip103Command[] = [];
  for (const item of value["commands"] as readonly unknown[]) {
    const command = parseCip103Command(item);
    if (!command) throw invalid("submission.commands has an invalid command.");
    commands.push(command);
  }
  const disclosed =
    value["disclosedContracts"] === undefined
      ? []
      : parseCip103DisclosedContracts(value["disclosedContracts"]);
  if (!disclosed) throw invalid("submission.disclosedContracts is invalid.");
  return {
    commands: Object.freeze(commands) as unknown as readonly [
      Cip103Command,
      ...Cip103Command[],
    ],
    disclosedContracts: Object.freeze([...disclosed]),
  };
}

function readDate(value: unknown, label: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw invalid(`${label} must be a valid Date.`);
  }
  return new Date(value.getTime());
}

function readParty(value: unknown, label: string): string {
  if (typeof value !== "string" || !isBoundedIdentifier(value)) {
    throw invalid(`action.${label} must be a party ID.`);
  }
  return value;
}

function readContractId(value: unknown): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 512 ||
    !/^[0-9a-f]+$/u.test(value)
  ) {
    throw invalid("action.contractId must be a contract ID.");
  }
  return value;
}

function readAmount(value: unknown): string {
  if (typeof value !== "string" || decimalUnits(value) === null) {
    throw invalid(
      "action.amount must be a positive decimal with at most 10 places.",
    );
  }
  return value;
}

function readInstrument(value: unknown): CantonInstrumentId {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["admin", "id"]) ||
    typeof value["admin"] !== "string" ||
    !isBoundedIdentifier(value["admin"]) ||
    typeof value["id"] !== "string" ||
    !isBoundedIdentifier(value["id"])
  ) {
    throw invalid("action.instrumentId must be { admin, id }.");
  }
  return Object.freeze({ admin: value["admin"], id: value["id"] });
}

function readAccount(
  value: unknown,
  label: string,
): OrganizationTokenAccount | undefined {
  if (value === undefined) return undefined;
  const provider = isRecord(value) ? value["provider"] : undefined;
  const id = isRecord(value) ? value["id"] : undefined;
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["provider", "id"]) ||
    !(
      provider === null ||
      (typeof provider === "string" && isBoundedIdentifier(provider))
    ) ||
    typeof id !== "string" ||
    (id !== "" && !isBoundedIdentifier(id))
  ) {
    throw invalid(
      `action.${label} must be { provider (a party ID or null), id }.`,
    );
  }
  return Object.freeze({ provider, id });
}

function readText(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length > 512) {
    throw invalid(`action.${label} must be text.`);
  }
  return value;
}

/**
 * The app's action, checked (`INVALID_SIGNING_REQUEST` for a malformed one) and declared (`POLICY_DENIED` for an
 * action outside the organization's list), as the internal request {@link bindingMatches} binds a command to.
 */
export function readTokenActionRequest(
  value: unknown,
  actions: readonly CantonPrivyOrganizationTokenAction[],
): OrganizationTokenActionRequest {
  const type = isRecord(value) ? value["type"] : undefined;
  if (!isRecord(value) || typeof type !== "string") {
    throw invalid("action must be { type, ... } (a CantonTokenActionRequest).");
  }
  const only = (...keys: string[]) => {
    if (!hasOnlyKeys(value, ["type", ...keys])) {
      throw invalid(`A ${type} action takes ${keys.join(", ")}.`);
    }
  };
  let request: OrganizationTokenActionRequest;
  switch (type as CantonTokenActionRequest["type"]) {
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw":
      only("contractId");
      request = {
        type: type as "transfer.accept",
        transferOfferCid: readContractId(value["contractId"]),
      };
      break;
    case "mintOffer.accept":
      only("contractId");
      request = {
        type: "mintOffer.accept",
        mintOfferCid: readContractId(value["contractId"]),
      };
      break;
    case "mintOffer.reject": {
      only("contractId", "reason");
      const reason = readText(value["reason"], "reason");
      request = {
        type: "mintOffer.reject",
        mintOfferCid: readContractId(value["contractId"]),
        ...(reason !== undefined ? { reason } : {}),
      };
      break;
    }
    case "burn.cancel":
      only("contractId");
      request = {
        type: "burn.cancel",
        burnRequestCid: readContractId(value["contractId"]),
      };
      break;
    case "preapproval.remove":
      only("contractId");
      request = {
        type: "preapproval.remove",
        preapprovalCid: readContractId(value["contractId"]),
      };
      break;
    case "lock.release":
      only("contractId");
      request = {
        type: "lock.release",
        lockedAmuletCid: readContractId(value["contractId"]),
      };
      break;
    case "preapproval.create": {
      only("instrumentAdmin", "instrumentIds");
      const ids: unknown = value["instrumentIds"];
      if (
        !Array.isArray(ids) ||
        ids.length > 10 ||
        !ids.every(
          (id: unknown) => typeof id === "string" && isBoundedIdentifier(id),
        ) ||
        new Set(ids).size !== ids.length
      ) {
        throw invalid(
          "action.instrumentIds must be up to 10 distinct instrument IDs.",
        );
      }
      request = {
        type: "preapproval.create",
        instrumentAdmin: readParty(value["instrumentAdmin"], "instrumentAdmin"),
        instrumentIds: Object.freeze([...(ids as string[])]),
      };
      break;
    }
    case "transfer": {
      only(
        "receiver",
        "amount",
        "instrumentId",
        "executeBefore",
        "memo",
        "senderAccount",
        "receiverAccount",
      );
      const memo = readText(value["memo"], "memo");
      const senderAccount = readAccount(
        value["senderAccount"],
        "senderAccount",
      );
      const receiverAccount = readAccount(
        value["receiverAccount"],
        "receiverAccount",
      );
      request = {
        type: "transfer",
        receiver: readParty(value["receiver"], "receiver"),
        amount: readAmount(value["amount"]),
        instrumentId: readInstrument(value["instrumentId"]),
        requirePreapproval: false,
        ...(memo !== undefined ? { memo } : {}),
        ...(senderAccount !== undefined ? { senderAccount } : {}),
        ...(receiverAccount !== undefined ? { receiverAccount } : {}),
        ...(value["executeBefore"] !== undefined
          ? { executeBefore: readDate(value["executeBefore"], "executeBefore") }
          : {}),
      };
      break;
    }
    case "burn.request": {
      only("amount", "instrumentId", "executeBefore", "reference");
      const reference = readText(value["reference"], "reference");
      request = {
        type: "burn.request",
        amount: readAmount(value["amount"]),
        instrumentId: readInstrument(value["instrumentId"]),
        ...(reference !== undefined ? { reference } : {}),
        ...(value["executeBefore"] !== undefined
          ? { executeBefore: readDate(value["executeBefore"], "executeBefore") }
          : {}),
      };
      break;
    }
    default:
      throw invalid(
        isAllocationAction(type)
          ? `${type} takes no action: propose its one command as the submission.`
          : `Unknown organization action: ${type.slice(0, 40)}.`,
      );
  }
  if (!actions.includes(request.type)) {
    throw new CantonPrivyError(
      "POLICY_DENIED",
      "policy",
      `${request.type} is not one of the organization's declared actions.`,
      { safeContext: { action: request.type } },
    );
  }
  return request;
}

/** The participant has no create event of that ID for the party: unknown, filtered out, or archived and pruned. */
const CONTRACT_EVENTS_NOT_FOUND = "CONTRACT_EVENTS_NOT_FOUND";

/**
 * An offer's deadline, read through the ledger port: a mint offer's `executeBefore` from its `MintOffer` contract, a
 * transfer offer's from its `TransferInstruction` interface view (V1 or V2, as `standard` says), or a V2 offer's
 * `expiresAt` when that is earlier.
 *
 * It reads the one contract by its ID, so the number of offers the party has does not matter. It looks in the party's
 * unpaged list instead when the participant has no create event of that ID (a contract that reached it by reassignment
 * or party replication is active without one) and when the read failed any other way (not served, or unknown to a port
 * of the app's own). A participant that says it is overloaded or unavailable is not asked twice. Canton 3.8 deprecates
 * the by-ID endpoint: where it is gone, only the list is left, with its limit.
 *
 * An archived offer, or one that neither read finds, is `STATE_CONFLICT`. An ID the participant does not find while the
 * list is over its limit is a failed read: the offer may still be active. A failed read, another contract's answer or
 * an offer without a readable view refuses. Nothing was proposed in any of them.
 */
export async function readOfferDeadline(
  ledger: Pick<CantonLedgerPort, "read">,
  partyId: string,
  offer: "mint offer" | "transfer offer",
  contractId: string,
  standard: "v1" | "v2",
): Promise<string> {
  const instructionInterface =
    standard === "v2"
      ? TRANSFER_INSTRUCTION_V2_INTERFACE
      : TRANSFER_INSTRUCTION_INTERFACE;
  const mint = offer === "mint offer";
  const unreadable = () =>
    new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      `The ${offer}'s deadline could not be read from the ledger; nothing was proposed.`,
      { outcome: "not-submitted" },
    );
  const failed = (cause: unknown) =>
    new CantonPrivyError(
      "TRANSPORT_FAILED",
      "transport",
      `The ledger could not be read for the ${offer}; nothing was proposed.`,
      { outcome: "not-submitted", retryable: true, cause },
    );
  const notActive = (cause?: unknown) =>
    new CantonPrivyError(
      "STATE_CONFLICT",
      "state",
      `That ${offer} is not active for the organization's party.`,
      cause !== undefined ? { cause } : {},
    );
  const deadlineOf = (created: Readonly<Record<string, unknown>>): string => {
    const deadline = mint
      ? mintOfferDeadline(created)
      : transferOfferDeadline(created, instructionInterface);
    if (deadline === undefined) throw unreadable();
    return deadline;
  };
  const eventFormat = {
    verbose: false,
    filtersByParty: {
      [partyId]: {
        cumulative: [
          {
            identifierFilter: mint
              ? {
                  TemplateFilter: {
                    value: {
                      templateId: DA_MINT_OFFER_TEMPLATE,
                      includeCreatedEventBlob: false,
                    },
                  },
                }
              : {
                  InterfaceFilter: {
                    value: {
                      interfaceId: instructionInterface,
                      includeInterfaceView: true,
                      includeCreatedEventBlob: false,
                    },
                  },
                },
          },
        ],
      },
    },
  };

  let byId: { readonly answer: unknown } | { readonly refusal: unknown };
  try {
    byId = {
      answer: await ledger.read({
        requestMethod: "post",
        resource: "/v2/events/events-by-contract-id",
        body: { contractId, eventFormat },
      }),
    };
  } catch (refusal) {
    const { category } = classifyLedgerFailure(refusal);
    if (
      category === "rate-limited" ||
      category === "timeout" ||
      category === "unavailable"
    ) {
      throw failed(refusal);
    }
    byId = { refusal };
  }
  if ("answer" in byId) {
    const archived = eventOf(byId.answer, "archived", "archivedEvent");
    if (archived?.["contractId"] === contractId) throw notActive();
    const created = eventOf(byId.answer, "created", "createdEvent");
    if (archived !== undefined || created?.["contractId"] !== contractId) {
      throw unreadable();
    }
    return deadlineOf(created);
  }

  const { refusal } = byId;
  const refused = classifyLedgerFailure(refusal);
  const readList = async (
    input: Parameters<CantonLedgerPort["read"]>[0],
  ): Promise<unknown> => {
    try {
      return await ledger.read(input);
    } catch (cause) {
      const { status, cantonErrorId } = classifyLedgerFailure(cause);
      if (status !== 413 && cantonErrorId !== LIST_LIMIT_ID) {
        throw failed(cause);
      }
      throw new CantonPrivyError(
        "TRANSPORT_FAILED",
        "transport",
        refused.cantonErrorId === CONTRACT_EVENTS_NOT_FOUND
          ? // Not "inactive": an offer that arrived by reassignment or party replication answers this too.
            `The participant did not find the ${offer} by its ID, and the party has more offers than the participant lists (http-list-max-elements-limit), so whether it is active is not known; nothing was proposed.`
          : `The ${offer} could not be read by its ID (/v2/events/events-by-contract-id), and the party has more offers than the participant lists (http-list-max-elements-limit); nothing was proposed.`,
        {
          outcome: "not-submitted",
          // A lost connection or an internal error may pass; an endpoint that is not served does not start to be.
          retryable:
            refused.category === "unknown" &&
            refused.status !== 501 &&
            !(isRecord(refusal) && refusal["code"] === CODES.unsupportedMethod),
          cause: refusal,
        },
      );
    }
  };
  const end = await readList({
    requestMethod: "get",
    resource: "/v2/state/ledger-end",
  });
  const offset = isRecord(end) ? end["offset"] : undefined;
  if (
    typeof offset !== "number" ||
    !Number.isSafeInteger(offset) ||
    offset < 0
  ) {
    throw unreadable();
  }
  const entries = await readList({
    requestMethod: "post",
    resource: "/v2/state/active-contracts",
    body: { activeAtOffset: offset, eventFormat },
  });
  if (!Array.isArray(entries)) throw unreadable();
  for (const entry of entries as readonly unknown[]) {
    const contractEntry = isRecord(entry) ? entry["contractEntry"] : undefined;
    const created = eventOf(contractEntry, "JsActiveContract", "createdEvent");
    if (created?.["contractId"] === contractId) return deadlineOf(created);
  }
  throw notActive(refusal);
}

/**
 * The event under `answer[side][event]`: undefined when the side is absent, and an empty one (which names no contract)
 * when it is there but unreadable.
 */
function eventOf(
  answer: unknown,
  side: string,
  event: string,
): Readonly<Record<string, unknown>> | undefined {
  const value = isRecord(answer) ? (answer[side] ?? undefined) : undefined;
  if (value === undefined) return undefined;
  const found = isRecord(value) ? value[event] : undefined;
  return isRecord(found) ? found : {};
}

function mintOfferDeadline(
  created: Readonly<Record<string, unknown>>,
): string | undefined {
  const args = created["createArgument"];
  const mint = isRecord(args) ? args["mint"] : undefined;
  const at = isRecord(mint) ? mint["executeBefore"] : undefined;
  return typeof at === "string" && Number.isFinite(Date.parse(at))
    ? at
    : undefined;
}

function transferOfferDeadline(
  created: Readonly<Record<string, unknown>>,
  instructionInterface: string,
): string | undefined {
  const views = created["interfaceViews"];
  const suffix = instructionInterface.slice(instructionInterface.indexOf(":"));
  if (Array.isArray(views)) {
    for (const view of views as readonly unknown[]) {
      if (
        !isRecord(view) ||
        typeof view["interfaceId"] !== "string" ||
        !view["interfaceId"].endsWith(suffix)
      ) {
        continue;
      }
      const value = view["viewValue"];
      const transfer = isRecord(value) ? value["transfer"] : undefined;
      const at = isRecord(transfer) ? transfer["executeBefore"] : undefined;
      if (typeof at !== "string" || !Number.isFinite(Date.parse(at))) continue;
      // V2 only, optional: a registry may expire the offer from then on, before the transfer's own deadline.
      const expires = isRecord(value) ? (value["expiresAt"] ?? null) : null;
      if (expires === null) return at;
      if (typeof expires !== "string" || !Number.isFinite(Date.parse(expires)))
        continue;
      return Date.parse(expires) < Date.parse(at) ? expires : at;
    }
  }
  return undefined;
}
