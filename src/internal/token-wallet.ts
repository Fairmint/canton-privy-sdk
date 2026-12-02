/**
 * The token-wallet commands `@fairmint/canton-node-sdk`'s `createWallet` builds, read back from a CIP-0103 command
 * as the frozen {@link CantonTokenCommand} (`../core/token-actions.ts`): the backend's default rules judge them, and the
 * approval describers show them. Pure and browser-safe: besides types it imports only canton-protocol's `parsePartyId`
 * (`./party`) and its Daml-LF value checks (`./daml`),
 * (from `./party`, which the root entry already loads), so the root entry can use it.
 *
 * Each reader accepts exactly node-sdk's shape (the same keys, no extras) and returns null for anything else, so a
 * rule built on it is deny by default and a describer falls back to the raw command.
 */
import {
  isContractId as isDamlContractId,
  parseNumeric,
} from "@fairmint/canton-protocol/daml";
import { parsePartyId } from "@fairmint/canton-protocol/party";
import type {
  CantonInstrumentId,
  CantonTokenCommand,
} from "../core/token-actions.js";

/** The Splice token-standard (CIP-56) transfer factory interface. */
export const TRANSFER_FACTORY_INTERFACE =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";
/** The Splice token-standard (CIP-56) transfer instruction interface (a pending transfer offer). */
export const TRANSFER_INSTRUCTION_INTERFACE =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction";
/** DA Utility Registry templates node-sdk's wallet writes to. */
export const DA_MINT_OFFER_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
export const DA_ALLOCATION_FACTORY_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory";
export const DA_BURN_REQUEST_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest";
export const DA_TRANSFER_PREAPPROVAL_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval";
/** Splice's locked Canton Coin holding (node-sdk's `AMULET_TEMPLATES.lockedAmulet`). */
export const AMULET_LOCKED_AMULET_TEMPLATE =
  "#splice-amulet:Splice.Amulet:LockedAmulet";
/**
 * The owner's release of its own expired Canton Coin lock (node-sdk's `ownerExpireLockCommand`, run by
 * `reclaimLockedTokens`). Splice makes the owner its only controller and asserts the lock's `expiresAt` has passed;
 * it archives the `LockedAmulet` and creates the same `Amulet` for the owner, unlocked, and nothing else.
 */
export const AMULET_OWNER_EXPIRE_LOCK_CHOICE = "LockedAmulet_OwnerExpireLockV2";

/** The token-standard metadata key node-sdk puts a transfer's memo under. */
export const TRANSFER_REASON_META_KEY =
  "splice.lfdecentralizedtrust.org/reason";
/** DA allows at most 10 instrument ids per preapproval (node-sdk's `MAX_PREAPPROVAL_INSTRUMENTS`). */
export const MAX_PREAPPROVAL_INSTRUMENTS = 10;
/** node-sdk's `BURN_REFERENCE_PATTERN`: no personal data (DA's operator and the registrar see it). */
export const BURN_REFERENCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/u;

/**
 * Splice 0.10.x (`ExternalPartyAmuletRules.daml`) refuses a Token Standard transfer or allocation whose `requestedAt` is
 * more than 24 hours old when the ledger processes it.
 */
export const SPLICE_REQUESTED_AT_MAX_AGE_MS = 24 * 60 * 60_000;
/**
 * Kept clear of {@link SPLICE_REQUESTED_AT_MAX_AGE_MS}: an operation's approval window ends this long before the
 * transfer's `requestedAt` turns 24 hours old, leaving time to submit and for clock skew.
 */
export const SPLICE_REQUESTED_AT_SAFETY_MARGIN_MS = 5 * 60_000;

const MAX_TEXT_LENGTH = 512;
const NAMESPACE_PATTERN = /^[0-9a-f]+$/u;
/** The longest transfer memo a rule accepts. */
export const MAX_TRANSFER_MEMO_LENGTH = 280;
/** The longest mint offer rejection reason a rule accepts. */
export const MAX_MINT_OFFER_REJECT_REASON_LENGTH = 280;
const ISO_TIME_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/u;

/**
 * Reads one CIP-0103 command as a token-wallet action, or null when it is not exactly one of node-sdk's
 * token-wallet commands (another template, choice or command kind, or an argument of another shape).
 */
export function parseCantonTokenCommand(
  command: unknown,
): CantonTokenCommand | null {
  if (!isRecord(command)) return null;
  const kinds = Object.keys(command);
  if (kinds.length !== 1) return null;
  const [kind] = kinds;
  const body = command[kind as string];
  if (!isRecord(body)) return null;
  try {
    if (kind === "CreateCommand") {
      if (
        !exactKeys(body, ["templateId", "createArguments"]) ||
        body["templateId"] !== DA_TRANSFER_PREAPPROVAL_TEMPLATE
      ) {
        return null;
      }
      return readPreapprovalCreate(body["createArguments"]);
    }
    if (kind !== "ExerciseCommand") return null;
    if (
      !exactKeys(body, ["templateId", "contractId", "choice", "choiceArgument"])
    ) {
      return null;
    }
    const { templateId, choice, choiceArgument } = body;
    const contractId = body["contractId"];
    if (!isContractId(contractId)) return null;
    switch (`${String(templateId)} ${String(choice)}`) {
      case `${TRANSFER_FACTORY_INTERFACE} TransferFactory_Transfer`:
        return readTransfer(contractId, choiceArgument);
      case `${TRANSFER_INSTRUCTION_INTERFACE} TransferInstruction_Accept`:
        return onlyExtraArgs("transfer.accept", contractId, choiceArgument);
      case `${TRANSFER_INSTRUCTION_INTERFACE} TransferInstruction_Reject`:
        return onlyExtraArgs("transfer.reject", contractId, choiceArgument);
      case `${TRANSFER_INSTRUCTION_INTERFACE} TransferInstruction_Withdraw`:
        return onlyExtraArgs("transfer.withdraw", contractId, choiceArgument);
      case `${DA_MINT_OFFER_TEMPLATE} MintOffer_Accept`:
        return onlyExtraArgs("mintOffer.accept", contractId, choiceArgument);
      case `${DA_MINT_OFFER_TEMPLATE} MintOffer_Reject`: {
        if (
          !isRecord(choiceArgument) ||
          !exactKeys(choiceArgument, ["reason", "extraArgs"]) ||
          choiceArgument["extraArgs"] !== null
        ) {
          return null;
        }
        const reason = choiceArgument["reason"];
        return isText(reason, MAX_MINT_OFFER_REJECT_REASON_LENGTH)
          ? { action: "mintOffer.reject", contractId, reason }
          : null;
      }
      case `${DA_ALLOCATION_FACTORY_TEMPLATE} AllocationFactory_RequestBurn`:
        return readBurn(contractId, choiceArgument);
      case `${DA_BURN_REQUEST_TEMPLATE} BurnRequest_Cancel`:
        return isRecord(choiceArgument) &&
          exactKeys(choiceArgument, ["extraArgs"]) &&
          choiceArgument["extraArgs"] === null
          ? { action: "burn.cancel", contractId }
          : null;
      case `${DA_TRANSFER_PREAPPROVAL_TEMPLATE} TransferPreapproval_Withdraw`: {
        if (
          !isRecord(choiceArgument) ||
          !exactKeys(choiceArgument, ["actor"])
        ) {
          return null;
        }
        const actor = choiceArgument["actor"];
        return isPartyId(actor)
          ? { action: "preapproval.remove", contractId, actor }
          : null;
      }
      case `${AMULET_LOCKED_AMULET_TEMPLATE} ${AMULET_OWNER_EXPIRE_LOCK_CHOICE}`:
        // The choice takes no argument; node-sdk sends `{}`.
        return isRecord(choiceArgument) && exactKeys(choiceArgument, [])
          ? { action: "lock.release", contractId }
          : null;
      default:
        return null;
    }
  } catch {
    // A throwing getter or proxy is not a command node-sdk built.
    return null;
  }
}

/** The `Module:Entity` of the token templates and interfaces above, whatever package reference names them. */
const TOKEN_TARGETS: ReadonlySet<string> = new Set(
  [
    TRANSFER_FACTORY_INTERFACE,
    TRANSFER_INSTRUCTION_INTERFACE,
    DA_MINT_OFFER_TEMPLATE,
    DA_ALLOCATION_FACTORY_TEMPLATE,
    DA_BURN_REQUEST_TEMPLATE,
    DA_TRANSFER_PREAPPROVAL_TEMPLATE,
  ].map((templateId) => qualifiedName(templateId) as string),
);

/** The choices of the token actions, on whatever template or interface they are exercised. */
const TOKEN_CHOICES: ReadonlySet<string> = new Set([
  "TransferFactory_Transfer",
  "TransferInstruction_Accept",
  "TransferInstruction_Reject",
  "TransferInstruction_Withdraw",
  "MintOffer_Accept",
  "MintOffer_Reject",
  "AllocationFactory_RequestBurn",
  "BurnRequest_Cancel",
  "TransferPreapproval_Withdraw",
  AMULET_OWNER_EXPIRE_LOCK_CHOICE,
]);

/** A template ID's `Module:Entity`, after its package reference (`#name` or a package ID); undefined otherwise. */
function qualifiedName(templateId: unknown): string | undefined {
  if (typeof templateId !== "string") return undefined;
  const at = templateId.indexOf(":");
  return at < 0 ? undefined : templateId.slice(at + 1);
}

/**
 * Whether a CIP-0103 command targets a token action by what it names, whatever its shape: any command kind whose
 * template's `Module:Entity` is a token template or interface (by package name or package ID), or whose choice is a
 * token action's. Broader than {@link parseCantonTokenCommand} on purpose: a command this is true of and that reader
 * cannot read is a token command in another form, never an ordinary one. Throws nothing.
 */
export function targetsCantonToken(command: unknown): boolean {
  try {
    if (!isRecord(command)) return false;
    for (const body of Object.values(command)) {
      if (!isRecord(body)) continue;
      const name = qualifiedName(body["templateId"]);
      if (name !== undefined && TOKEN_TARGETS.has(name)) return true;
      const choice = body["choice"];
      if (typeof choice === "string" && TOKEN_CHOICES.has(choice)) return true;
    }
    return false;
  } catch {
    // A throwing getter or proxy: treated as a token command (refused), never as an ordinary one.
    return true;
  }
}

function readTransfer(
  factoryId: string,
  argument: unknown,
): CantonTokenCommand | null {
  if (
    !isRecord(argument) ||
    !exactKeys(argument, ["expectedAdmin", "transfer", "extraArgs"])
  ) {
    return null;
  }
  const choiceContext = readExtraArgs(argument["extraArgs"]);
  if (!choiceContext) return null;
  const expectedAdmin = argument["expectedAdmin"];
  const transfer = argument["transfer"];
  if (
    !isPartyId(expectedAdmin) ||
    !isRecord(transfer) ||
    !exactKeys(transfer, [
      "sender",
      "receiver",
      "amount",
      "instrumentId",
      "requestedAt",
      "executeBefore",
      "inputHoldingCids",
      "meta",
    ])
  ) {
    return null;
  }
  const { sender, receiver, amount, requestedAt, executeBefore } = transfer;
  const instrumentId = readInstrumentId(transfer["instrumentId"]);
  const inputHoldingCids = readContractIds(transfer["inputHoldingCids"]);
  const meta = readMeta(transfer["meta"]);
  if (
    !isPartyId(sender) ||
    !isPartyId(receiver) ||
    !isAmount(amount) ||
    !instrumentId ||
    !isTime(requestedAt) ||
    !isTime(executeBefore) ||
    !inputHoldingCids ||
    !meta
  ) {
    return null;
  }
  const memo = meta[TRANSFER_REASON_META_KEY];
  return {
    action: "transfer",
    standard: "v1",
    factoryId,
    expectedAdmin,
    sender,
    receiver,
    amount,
    instrumentId,
    requestedAt,
    executeBefore,
    inputHoldingCids,
    choiceContext,
    ...(memo !== undefined ? { memo } : {}),
    meta,
  };
}

function readBurn(
  factoryId: string,
  argument: unknown,
): CantonTokenCommand | null {
  if (
    !isRecord(argument) ||
    !exactKeys(argument, ["expectedAdmin", "burn", "holdingCids", "extraArgs"])
  ) {
    return null;
  }
  const choiceContext = readExtraArgs(argument["extraArgs"]);
  if (!choiceContext) return null;
  const expectedAdmin = argument["expectedAdmin"];
  const burn = argument["burn"];
  const holdingCids = readContractIds(argument["holdingCids"]);
  if (
    !isPartyId(expectedAdmin) ||
    !holdingCids ||
    !isRecord(burn) ||
    !exactKeys(burn, [
      "instrumentId",
      "amount",
      "holder",
      "reference",
      "requestedAt",
      "executeBefore",
      "meta",
    ])
  ) {
    return null;
  }
  const { amount, holder, reference, requestedAt, executeBefore } = burn;
  const instrumentId = readInstrumentId(burn["instrumentId"]);
  const meta = readMeta(burn["meta"]);
  if (
    !instrumentId ||
    !isAmount(amount) ||
    !isPartyId(holder) ||
    typeof reference !== "string" ||
    !BURN_REFERENCE_PATTERN.test(reference) ||
    !isTime(requestedAt) ||
    !isTime(executeBefore) ||
    !meta ||
    Object.keys(meta).length > 0
  ) {
    return null;
  }
  return {
    action: "burn.request",
    factoryId,
    expectedAdmin,
    holder,
    amount,
    instrumentId,
    reference,
    requestedAt,
    executeBefore,
    holdingCids,
    choiceContext,
  };
}

function readPreapprovalCreate(args: unknown): CantonTokenCommand | null {
  if (
    !isRecord(args) ||
    !exactKeys(args, [
      "operator",
      "receiver",
      "instrumentAdmin",
      "instrumentAllowances",
    ])
  ) {
    return null;
  }
  const { operator, receiver, instrumentAdmin } = args;
  const allowances = args["instrumentAllowances"];
  if (
    !isPartyId(operator) ||
    !isPartyId(receiver) ||
    !isPartyId(instrumentAdmin) ||
    !Array.isArray(allowances) ||
    allowances.length > MAX_PREAPPROVAL_INSTRUMENTS
  ) {
    return null;
  }
  const instrumentIds: string[] = [];
  for (const allowance of allowances) {
    if (!isRecord(allowance) || !exactKeys(allowance, ["id"])) return null;
    const id = allowance["id"];
    if (!isIdentifier(id) || instrumentIds.includes(id)) return null;
    instrumentIds.push(id);
  }
  return {
    action: "preapproval.create",
    operator,
    receiver,
    instrumentAdmin,
    instrumentIds,
  };
}

/** `{ extraArgs: { context: { values }, meta: { values } } }` and nothing else. */
function onlyExtraArgs(
  action:
    | "transfer.accept"
    | "transfer.reject"
    | "transfer.withdraw"
    | "mintOffer.accept",
  contractId: string,
  argument: unknown,
): CantonTokenCommand | null {
  if (!isRecord(argument) || !exactKeys(argument, ["extraArgs"])) return null;
  const choiceContext = readExtraArgs(argument["extraArgs"]);
  return choiceContext ? { action, contractId, choiceContext } : null;
}

/**
 * Splice `ExtraArgs`: the registry's choice context and metadata, `{ context: { values }, meta: { values } }`, with
 * empty metadata. Returns the choice context's values (signed, so an approval shows them), or null.
 */
function readExtraArgs(
  value: unknown,
): Readonly<Record<string, unknown>> | null {
  if (!isRecord(value) || !exactKeys(value, ["context", "meta"])) return null;
  const { context, meta } = value;
  if (
    !isRecord(context) ||
    !exactKeys(context, ["values"]) ||
    !isRecord(context["values"]) ||
    !isRecord(meta) ||
    !exactKeys(meta, ["values"]) ||
    !isRecord(meta["values"]) ||
    Object.keys(meta["values"]).length !== 0
  ) {
    return null;
  }
  return context["values"];
}

/**
 * A transfer's metadata: `{}` or exactly the memo under {@link TRANSFER_REASON_META_KEY} (as node-sdk writes it). Any
 * other key (such as a forged `splice.lfdecentralizedtrust.org/tx-kind`) or an unbounded memo is refused.
 */
function readMeta(value: unknown): Readonly<Record<string, string>> | null {
  if (!isRecord(value) || !exactKeys(value, ["values"])) return null;
  const values = value["values"];
  if (!isRecord(values)) return null;
  const keys = Object.keys(values);
  if (keys.length === 0) return Object.freeze({});
  const memo = values[TRANSFER_REASON_META_KEY];
  if (
    keys.length !== 1 ||
    typeof memo !== "string" ||
    memo.length > MAX_TRANSFER_MEMO_LENGTH ||
    !isShowable(memo)
  ) {
    return null;
  }
  return Object.freeze({ [TRANSFER_REASON_META_KEY]: memo });
}

function readInstrumentId(value: unknown): CantonInstrumentId | null {
  if (!isRecord(value) || !exactKeys(value, ["admin", "id"])) return null;
  const { admin, id } = value;
  return isPartyId(admin) && isIdentifier(id)
    ? Object.freeze({ admin, id })
    : null;
}

/** A non-empty list of contract IDs. */
function readContractIds(value: unknown): readonly string[] | null {
  if (!Array.isArray(value) || value.length === 0) return null;
  for (const cid of value) if (!isContractId(cid)) return null;
  return Object.freeze([...(value as string[])]);
}

/** A positive Daml `Numeric 10` (canton-protocol's `parseNumeric`: up to 10 decimals, 28 integer digits). */
export function isAmount(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const numeric = parseNumeric(value);
  return numeric !== null && numeric.units > 0n;
}

export function isTime(value: unknown): value is string {
  return (
    typeof value === "string" &&
    ISO_TIME_PATTERN.test(value) &&
    Number.isFinite(Date.parse(value))
  );
}

/**
 * Characters an approval cannot show faithfully: C0/C1 controls, line and paragraph separators, every invisible format
 * character (zero-width U+200B-200D, U+2060, U+FEFF; bidirectional controls U+200E/F, U+202A-202E, U+2066-2069; soft
 * hyphen and the rest of Unicode's `Cf`), every other default-ignorable code point (combining grapheme joiner U+034F,
 * variation selectors U+FE00-FE0F and U+E0100-E01EF, Mongolian free variation selectors U+180B-180F, Hangul fillers
 * U+115F, U+1160, U+3164 and U+FFA0, ...), lone surrogates, private-use and unassigned code points, and the blank-glyph
 * fillers in none of those classes: the blank Braille pattern U+2800, KHITAN SMALL SCRIPT FILLER U+16FE4 and MUSICAL
 * SYMBOL NULL NOTEHEAD U+1D159.
 */
export const INVISIBLE_CHARACTERS =
  /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u{16FE4}\u{1D159}]/gu;

/** Whether `value` holds a character the approval cannot show as it is signed. */
export function hasInvisibleCharacters(value: string): boolean {
  return new RegExp(INVISIBLE_CHARACTERS.source, "u").test(value);
}

/**
 * Whether an approval shows `value` exactly as it is signed: no hidden characters, and in Unicode NFC, so a decomposed
 * `É` (`E` + U+0301) never reads as the composed one.
 */
function isShowable(value: string): boolean {
  return !hasInvisibleCharacters(value) && value.normalize("NFC") === value;
}

/** Non-empty, bounded text with no hidden characters, in NFC: what the approval shows is what is signed. */
function isText(value: unknown, max = MAX_TEXT_LENGTH): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= max &&
    isShowable(value)
  );
}

/**
 * A bounded identifier with no hidden characters and no whitespace the approval could not show as it is signed: the
 * only whitespace allowed is a single ASCII space between other characters, so `TOKEN A` and `TOKEN  A` (or a padded
 * id) can never read the same in an approval.
 */
function isIdentifier(value: unknown, max = MAX_TEXT_LENGTH): value is string {
  return isText(value, max) && !/[^\S ]|^ | $|  /u.test(value);
}

/**
 * A Canton party id, `hint::fingerprint`: the hint in Daml-LF's party alphabet without its space (letters, digits, `-`,
 * `_`, `:`), the namespace a hex fingerprint. No whitespace or other character an approval could show ambiguously.
 */
/**
 * A party ID by canton-protocol's rule (`parsePartyId`: a Daml-LF Party of at most 255 characters with exactly one
 * `::`), whose namespace is a key fingerprint's lowercase hex. A hint may hold ASCII spaces, as managed onboarding
 * allocates them; any other whitespace is not a Daml-LF Party character.
 */
function isPartyId(value: unknown): value is string {
  if (!isText(value)) return false;
  const parsed = parsePartyId(value);
  return parsed !== null && NAMESPACE_PATTERN.test(parsed.namespace);
}

/** A Canton contract id, as canton-protocol's `isContractId` checks it (V1: `00`, 32 bytes, a 0-94 byte suffix). */
function isContractId(value: unknown): value is string {
  return isText(value) && isDamlContractId(value);
}

/** Exactly these keys: every one present, nothing else. */
function exactKeys(
  value: Record<string, unknown>,
  keys: readonly string[],
): boolean {
  const own = Object.keys(value);
  return (
    own.length === keys.length &&
    keys.every((key) => Object.prototype.hasOwnProperty.call(value, key))
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
