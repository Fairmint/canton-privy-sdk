/**
 * The token-wallet commands `@fairmint/canton-node-sdk`'s `createWallet` builds, read back from a CIP-0103 command:
 * the backend's default rules judge them, and the approval describers show them. Pure and browser-safe; it imports
 * nothing, so the root entry can use it.
 *
 * Each reader accepts exactly node-sdk's shape (the same keys, no extras) and returns null for anything else, so a
 * rule built on it is deny by default and a describer falls back to the raw command.
 */

/** The Splice token-standard (CIP-56) transfer factory interface. */
export const TRANSFER_FACTORY_INTERFACE =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";
/** The Splice token-standard (CIP-56) transfer instruction interface (a pending transfer offer). */
export const TRANSFER_INSTRUCTION_INTERFACE =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction";
/**
 * The Splice token-standard V2 (CIP-0112) transfer instruction interface. Its accept, reject and withdraw choices take
 * `{ actors, extraArgs }`: the parties acting together, which a wallet sets to its own party alone. An offer that
 * implements both versions (a Canton NFT Profile mint offer, an equity certificate offer) may be answered through
 * either; node-sdk's wallet uses V2 whenever the contract implements it.
 */
export const TRANSFER_INSTRUCTION_V2_INTERFACE =
  "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferInstruction";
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
/** The reason node-sdk's `rejectMintOffer` sends; the only one the rules accept. */
export const MINT_OFFER_REJECT_REASON = "Rejected by the holder";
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

/** The token-wallet actions, named after `@fairmint/canton-node-sdk`'s wallet methods. */
export type CantonPrivyTokenWalletAction =
  | "transfer"
  | "acceptTransferOffer"
  | "rejectTransferOffer"
  | "withdrawTransferOffer"
  | "acceptTransferOfferV2"
  | "rejectTransferOfferV2"
  | "withdrawTransferOfferV2"
  | "acceptMintOffer"
  | "rejectMintOffer"
  | "requestBurn"
  | "cancelBurnRequest"
  | "createTransferPreapproval"
  | "removeTransferPreapproval"
  | "releaseExpiredLock";

export const CANTON_PRIVY_TOKEN_WALLET_ACTIONS: readonly CantonPrivyTokenWalletAction[] =
  Object.freeze([
    "transfer",
    "acceptTransferOffer",
    "rejectTransferOffer",
    "withdrawTransferOffer",
    "acceptTransferOfferV2",
    "rejectTransferOfferV2",
    "withdrawTransferOfferV2",
    "acceptMintOffer",
    "rejectMintOffer",
    "requestBurn",
    "cancelBurnRequest",
    "createTransferPreapproval",
    "removeTransferPreapproval",
    "releaseExpiredLock",
  ]);

export interface CantonPrivyInstrumentId {
  readonly admin: string;
  readonly id: string;
}

/** A token-wallet command, read back: what it does, with the fields an approval or a rule needs. */
export type CantonPrivyTokenWalletCommand =
  | {
      readonly action: "transfer";
      readonly factoryId: string;
      readonly expectedAdmin: string;
      readonly sender: string;
      readonly receiver: string;
      readonly amount: string;
      readonly instrumentId: CantonPrivyInstrumentId;
      readonly requestedAt: string;
      readonly executeBefore: string;
      readonly inputHoldingCids: readonly string[];
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
      /** The memo (`meta` reason), when the transfer carries one. */
      readonly memo?: string;
      readonly meta: Readonly<Record<string, string>>;
    }
  | {
      readonly action:
        | "acceptTransferOffer"
        | "rejectTransferOffer"
        | "withdrawTransferOffer"
        | "acceptMintOffer";
      readonly contractId: string;
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
    }
  | {
      /** The V2 (CIP-0112) `TransferInstruction` choices: the same offer actions, by `actors`. */
      readonly action:
        | "acceptTransferOfferV2"
        | "rejectTransferOfferV2"
        | "withdrawTransferOfferV2";
      readonly contractId: string;
      /** The parties acting together (`actors`), in the order signed. The default rules accept only the caller alone. */
      readonly actors: readonly string[];
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
    }
  | {
      readonly action: "cancelBurnRequest";
      readonly contractId: string;
    }
  | {
      readonly action: "rejectMintOffer";
      readonly contractId: string;
      readonly reason: string;
    }
  | {
      readonly action: "requestBurn";
      readonly factoryId: string;
      readonly expectedAdmin: string;
      readonly holder: string;
      readonly amount: string;
      readonly instrumentId: CantonPrivyInstrumentId;
      readonly reference: string;
      readonly requestedAt: string;
      readonly executeBefore: string;
      readonly holdingCids: readonly string[];
      /** The registry's choice context (`extraArgs.context.values`), as signed. */
      readonly choiceContext: Readonly<Record<string, unknown>>;
    }
  | {
      readonly action: "createTransferPreapproval";
      readonly operator: string;
      readonly receiver: string;
      readonly instrumentAdmin: string;
      /** Empty: every instrument of the admin. */
      readonly instrumentIds: readonly string[];
    }
  | {
      readonly action: "removeTransferPreapproval";
      readonly contractId: string;
      readonly actor: string;
    }
  | {
      /** The owner releases its own expired Canton Coin lock (`LockedAmulet_OwnerExpireLockV2`). */
      readonly action: "releaseExpiredLock";
      /** The `LockedAmulet`. */
      readonly contractId: string;
    };

const MAX_TEXT_LENGTH = 512;
const PARTY_ID_PATTERN = /^[A-Za-z0-9_-][A-Za-z0-9:_-]*::[0-9a-f]+$/u;
const CONTRACT_ID_PATTERN = /^[0-9a-f]+$/u;
/** The most `actors` a V2 transfer-instruction command is read with (node-sdk sends one). */
const MAX_ACTORS = 16;
/** The longest transfer memo a rule accepts. */
export const MAX_TRANSFER_MEMO_LENGTH = 280;
/** A Daml `Numeric 10` written as node-sdk writes amounts: digits, optionally a point and 1-10 decimals. */
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]{0,27})(?:\.[0-9]{1,10})?$/u;
const ISO_TIME_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/u;

/**
 * Reads one CIP-0103 command as a token-wallet action, or null when it is not exactly one of node-sdk's
 * token-wallet commands (another template, choice or command kind, or an argument of another shape).
 */
export function parseCantonPrivyTokenWalletCommand(
  command: unknown,
): CantonPrivyTokenWalletCommand | null {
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
        return onlyExtraArgs("acceptTransferOffer", contractId, choiceArgument);
      case `${TRANSFER_INSTRUCTION_INTERFACE} TransferInstruction_Reject`:
        return onlyExtraArgs("rejectTransferOffer", contractId, choiceArgument);
      case `${TRANSFER_INSTRUCTION_INTERFACE} TransferInstruction_Withdraw`:
        return onlyExtraArgs(
          "withdrawTransferOffer",
          contractId,
          choiceArgument,
        );
      case `${TRANSFER_INSTRUCTION_V2_INTERFACE} TransferInstruction_Accept`:
        return actorsAndExtraArgs(
          "acceptTransferOfferV2",
          contractId,
          choiceArgument,
        );
      case `${TRANSFER_INSTRUCTION_V2_INTERFACE} TransferInstruction_Reject`:
        return actorsAndExtraArgs(
          "rejectTransferOfferV2",
          contractId,
          choiceArgument,
        );
      case `${TRANSFER_INSTRUCTION_V2_INTERFACE} TransferInstruction_Withdraw`:
        return actorsAndExtraArgs(
          "withdrawTransferOfferV2",
          contractId,
          choiceArgument,
        );
      case `${DA_MINT_OFFER_TEMPLATE} MintOffer_Accept`:
        return onlyExtraArgs("acceptMintOffer", contractId, choiceArgument);
      case `${DA_MINT_OFFER_TEMPLATE} MintOffer_Reject`: {
        if (
          !isRecord(choiceArgument) ||
          !exactKeys(choiceArgument, ["reason", "extraArgs"]) ||
          choiceArgument["extraArgs"] !== null
        ) {
          return null;
        }
        const reason = choiceArgument["reason"];
        return reason === MINT_OFFER_REJECT_REASON
          ? { action: "rejectMintOffer", contractId, reason }
          : null;
      }
      case `${DA_ALLOCATION_FACTORY_TEMPLATE} AllocationFactory_RequestBurn`:
        return readBurn(contractId, choiceArgument);
      case `${DA_BURN_REQUEST_TEMPLATE} BurnRequest_Cancel`:
        return isRecord(choiceArgument) &&
          exactKeys(choiceArgument, ["extraArgs"]) &&
          choiceArgument["extraArgs"] === null
          ? { action: "cancelBurnRequest", contractId }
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
          ? { action: "removeTransferPreapproval", contractId, actor }
          : null;
      }
      case `${AMULET_LOCKED_AMULET_TEMPLATE} ${AMULET_OWNER_EXPIRE_LOCK_CHOICE}`:
        // The choice takes no argument; node-sdk sends `{}`.
        return isRecord(choiceArgument) && exactKeys(choiceArgument, [])
          ? { action: "releaseExpiredLock", contractId }
          : null;
      default:
        return null;
    }
  } catch {
    // A throwing getter or proxy is not a command node-sdk built.
    return null;
  }
}

function readTransfer(
  factoryId: string,
  argument: unknown,
): CantonPrivyTokenWalletCommand | null {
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
): CantonPrivyTokenWalletCommand | null {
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
    action: "requestBurn",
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

function readPreapprovalCreate(
  args: unknown,
): CantonPrivyTokenWalletCommand | null {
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
    action: "createTransferPreapproval",
    operator,
    receiver,
    instrumentAdmin,
    instrumentIds,
  };
}

/** `{ extraArgs: { context: { values }, meta: { values } } }` and nothing else. */
function onlyExtraArgs(
  action:
    | "acceptTransferOffer"
    | "rejectTransferOffer"
    | "withdrawTransferOffer"
    | "acceptMintOffer",
  contractId: string,
  argument: unknown,
): CantonPrivyTokenWalletCommand | null {
  if (!isRecord(argument) || !exactKeys(argument, ["extraArgs"])) return null;
  const choiceContext = readExtraArgs(argument["extraArgs"]);
  return choiceContext ? { action, contractId, choiceContext } : null;
}

/**
 * `{ actors: [party, ...], extraArgs: { context: { values }, meta: { values } } }` and nothing else: the V2
 * `TransferInstruction` choices' argument. `actors` is a non-empty list of distinct party ids, kept in its order.
 */
function actorsAndExtraArgs(
  action:
    | "acceptTransferOfferV2"
    | "rejectTransferOfferV2"
    | "withdrawTransferOfferV2",
  contractId: string,
  argument: unknown,
): CantonPrivyTokenWalletCommand | null {
  if (!isRecord(argument) || !exactKeys(argument, ["actors", "extraArgs"])) {
    return null;
  }
  const actors = argument["actors"];
  if (
    !Array.isArray(actors) ||
    actors.length === 0 ||
    actors.length > MAX_ACTORS ||
    !actors.every(isPartyId) ||
    new Set(actors).size !== actors.length
  ) {
    return null;
  }
  const choiceContext = readExtraArgs(argument["extraArgs"]);
  return choiceContext
    ? {
        action,
        contractId,
        actors: Object.freeze([...(actors as string[])]),
        choiceContext,
      }
    : null;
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

function readInstrumentId(value: unknown): CantonPrivyInstrumentId | null {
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

export function isAmount(value: unknown): value is string {
  return (
    typeof value === "string" &&
    DECIMAL_PATTERN.test(value) &&
    /[1-9]/u.test(value)
  );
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
function isPartyId(value: unknown): value is string {
  return isText(value) && PARTY_ID_PATTERN.test(value);
}

/** A Canton contract id: lowercase hex (`00` + discriminator + suffix), never whitespace. */
function isContractId(value: unknown): value is string {
  return isText(value) && CONTRACT_ID_PATTERN.test(value);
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
