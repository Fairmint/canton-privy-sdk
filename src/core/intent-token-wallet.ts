/** The approval prompt's description of a token-wallet command. */

import {
  MAX_TOKEN_LIST_LENGTH,
  type CantonTokenAccount,
  type CantonTokenMetadata,
} from "@fairmint/canton-protocol/token-standard";

import { CantonPrivyError } from "./errors.js";
import type {
  CantonInstrumentId,
  CantonTokenCommand,
  CantonTokenCommandOf,
} from "./token-actions.js";
import type { Show } from "./intent-text.js";
import {
  type CantonPrivyApprovalDetail,
  type CantonKnownContracts,
  contextLines,
} from "./intent.js";

/** A command described in plain language: the title, a one-line summary, the button and the facts. */
export interface DescribedCommand {
  readonly title: string;
  readonly summary: string;
  readonly buttonText: string;
  readonly details: readonly CantonPrivyApprovalDetail[];
}

export function describeTokenWalletCommand(
  command: CantonTokenCommand | null,
  partyId: string,
  known: CantonKnownContracts | undefined,
  show: Show,
): DescribedCommand | null {
  if (!command) return null;
  const party = (value: string) => (value === partyId ? "you" : show(value));
  switch (command.action) {
    case "transfer": {
      // A V1 factory checks the admin it is asked to expect; one that is not the instrument's is shown raw. V2 names no
      // expected admin: its accounts and actors are shown instead.
      if (
        command.standard === "v1" &&
        command.expectedAdmin !== command.instrumentId.admin
      ) {
        return null;
      }
      // "Your own" only when the signer is both sender and receiver; tokens of another sender are named as theirs.
      const mine = command.sender === partyId;
      const self = mine && command.receiver === partyId;
      return {
        title: self
          ? "Move your own tokens"
          : mine
            ? "Send tokens"
            : "Send another party's tokens",
        summary: `Send ${amountOf(show, command.amount, command.instrumentId)}${mine ? "" : ` from ${party(command.sender)}`} to ${party(command.receiver)}.`,
        buttonText: "Send",
        details: [
          { label: "Amount", value: show(command.amount) },
          ...instrumentLines(show, command.instrumentId),
          { label: "From", value: party(command.sender) },
          ...accountLines(show, "From", command.senderAccount),
          { label: "To", value: party(command.receiver) },
          ...accountLines(show, "To", command.receiverAccount),
          ...actorLines(party, command.actors),
          ...(command.memo !== undefined
            ? [{ label: "Memo", value: show(command.memo) }]
            : []),
          { label: "Requested at", value: show(command.requestedAt) },
          { label: "Offer expires", value: show(command.executeBefore) },
          { label: "Factory", value: show(command.factoryId) },
          {
            label: "Input holdings",
            value: show(command.inputHoldingCids.join(", ")),
          },
          ...contextLines(show, command.choiceContext),
        ],
      };
    }
    case "transfer.accept":
    case "transfer.reject":
    case "transfer.withdraw": {
      const verb =
        command.action === "transfer.accept"
          ? "Accept"
          : command.action === "transfer.reject"
            ? "Reject"
            : "Withdraw";
      // An offer is described only in the direction the action takes: the receiver accepts or rejects an incoming offer,
      // the sender withdraws an outgoing one. Any other match reads as an unknown offer.
      const withdraw = command.action === "transfer.withdraw";
      const offer = (
        withdraw
          ? known?.transferOffers?.outgoing
          : known?.transferOffers?.incoming
      )?.find(
        (candidate) =>
          candidate.contractId === command.contractId &&
          (withdraw ? candidate.sender : candidate.receiver) === partyId,
      );
      const what = offer
        ? amountOf(show, offer.amount, offer.instrumentId)
        : "a transfer offer";
      return {
        title: `${verb} transfer offer`,
        summary:
          command.action === "transfer.withdraw"
            ? offer
              ? `Withdraw your offer of ${what} to ${party(offer.receiver)}; the tokens come back to you.`
              : "Withdraw your transfer offer; the tokens come back to you."
            : `${verb} ${what}${offer ? ` from ${party(offer.sender)}` : ""}.`,
        buttonText: verb,
        details: offer
          ? [
              { label: "Amount", value: show(offer.amount) },
              ...instrumentLines(show, offer.instrumentId),
              { label: "From", value: party(offer.sender) },
              { label: "To", value: party(offer.receiver) },
              ...(offer.memo
                ? [{ label: "Memo", value: show(offer.memo) }]
                : []),
              { label: "Offer", value: show(command.contractId) },
              ...actorLines(party, command.actors),
              ...contextLines(show, command.choiceContext),
            ]
          : [
              { label: "Offer", value: show(command.contractId) },
              ...actorLines(party, command.actors),
              ...contextLines(show, command.choiceContext),
            ],
      };
    }
    case "mintOffer.accept":
    case "mintOffer.reject": {
      const accept = command.action === "mintOffer.accept";
      const offer = known?.mintOffers?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      const what = offer
        ? amountOf(show, offer.amount, offer.instrumentId)
        : "newly minted tokens";
      return {
        title: accept ? "Accept mint offer" : "Reject mint offer",
        summary: accept ? `Receive ${what}.` : `Decline ${what}.`,
        buttonText: accept ? "Accept" : "Reject",
        details: [
          ...(offer
            ? [
                { label: "Amount", value: show(offer.amount) },
                ...instrumentLines(show, offer.instrumentId),
                ...(offer.reference
                  ? [{ label: "Reference", value: show(offer.reference) }]
                  : []),
              ]
            : []),
          ...(command.action === "mintOffer.reject"
            ? [{ label: "Reason", value: show(command.reason) }]
            : []),
          { label: "Mint offer", value: show(command.contractId) },
          ...(command.action === "mintOffer.accept"
            ? contextLines(show, command.choiceContext)
            : []),
        ],
      };
    }
    case "burn.request":
      if (command.expectedAdmin !== command.instrumentId.admin) return null;
      return {
        title: "Request a burn",
        summary: `Ask the registrar to burn ${amountOf(show, command.amount, command.instrumentId)}. The amount is locked until the registrar acts or you cancel.`,
        buttonText: "Request burn",
        details: [
          { label: "Amount", value: show(command.amount) },
          ...instrumentLines(show, command.instrumentId),
          { label: "Holder", value: party(command.holder) },
          { label: "Reference", value: show(command.reference) },
          { label: "Requested at", value: show(command.requestedAt) },
          { label: "Request expires", value: show(command.executeBefore) },
          { label: "Factory", value: show(command.factoryId) },
          { label: "Holdings", value: show(command.holdingCids.join(", ")) },
          ...contextLines(show, command.choiceContext),
        ],
      };
    case "burn.cancel": {
      const request = known?.burnRequests?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      return {
        title: "Cancel burn request",
        summary: request
          ? `Cancel the burn of ${amountOf(show, request.amount, request.instrumentId)}; the amount is unlocked.`
          : "Cancel a burn request; its amount is unlocked.",
        buttonText: "Cancel burn",
        details: [
          ...(request
            ? [
                { label: "Amount", value: show(request.amount) },
                ...instrumentLines(show, request.instrumentId),
                { label: "Reference", value: show(request.reference) },
              ]
            : []),
          { label: "Burn request", value: show(command.contractId) },
        ],
      };
    }
    case "preapproval.create":
      return {
        title: "Create transfer preapproval",
        summary: `Let transfers of ${instrumentCount(command.instrumentIds)} from ${show(command.instrumentAdmin)} complete without asking you each time.`,
        buttonText: "Create preapproval",
        details: [
          { label: "Receiver", value: party(command.receiver) },
          {
            label: "Instrument admin",
            value: show(command.instrumentAdmin),
          },
          ...instrumentScope(show, command.instrumentIds),
          { label: "Operator", value: show(command.operator) },
        ],
      };
    case "preapproval.remove": {
      const preapproval = known?.transferPreapprovals?.find(
        (candidate) => candidate.contractId === command.contractId,
      );
      return {
        title: "Remove transfer preapproval",
        summary:
          "Stop accepting transfers automatically; later transfers arrive as offers.",
        buttonText: "Remove preapproval",
        details: [
          ...(preapproval
            ? [
                {
                  label: "Instrument admin",
                  value: show(preapproval.instrumentAdmin),
                },
                ...instrumentScope(show, preapproval.instrumentIds),
              ]
            : []),
          { label: "Preapproval", value: show(command.contractId) },
          { label: "Actor", value: party(command.actor) },
        ],
      };
    }
    case "lock.release": {
      // Only the signer's own locked holding is described by its amount; the ledger refuses anyone else's.
      const holding = known?.holdings?.find(
        (candidate) =>
          candidate.contractId === command.contractId &&
          candidate.owner === partyId &&
          candidate.locked === true,
      );
      return {
        title: "Unlock expired lock",
        summary: holding
          ? `Unlock ${amountOf(show, holding.amount, holding.instrumentId)}, your Canton Coin whose lock has expired; it becomes spendable again.`
          : "Unlock your Canton Coin whose lock has expired; it becomes spendable again.",
        buttonText: "Unlock",
        details: [
          ...(holding
            ? [
                { label: "Amount", value: show(holding.amount) },
                ...instrumentLines(show, holding.instrumentId),
                ...(holding.lockExpiresAt !== undefined
                  ? [
                      {
                        label: "Lock expired",
                        value: show(holding.lockExpiresAt),
                      },
                    ]
                  : []),
              ]
            : []),
          { label: "Locked holding", value: show(command.contractId) },
        ],
      };
    }
    case "allocation.allocate":
      return command.standard === "v1"
        ? describeAllocateV1(command, partyId, show)
        : describeAllocateV2(command, partyId, show);
    case "allocation.withdraw":
      return {
        title: "Withdraw allocation",
        summary:
          "Withdraw your allocation from its settlement; the locked tokens come back to you.",
        buttonText: "Withdraw",
        details: [
          { label: "Allocation", value: show(command.contractId) },
          ...actorLines(party, command.actors),
          ...contextLines(show, command.choiceContext),
        ],
      };
    case "allocation.execute":
      return {
        title: "Execute allocation",
        summary:
          "Settle this allocation as its executor: its tokens move from the sender to the receiver.",
        buttonText: "Execute",
        details: [
          { label: "Allocation", value: show(command.contractId) },
          ...contextLines(show, command.choiceContext),
        ],
      };
  }
}

type AllocateV1 = Extract<
  CantonTokenCommandOf<"allocation.allocate">,
  { readonly standard: "v1" }
>;
type AllocateV2 = Extract<
  CantonTokenCommandOf<"allocation.allocate">,
  { readonly standard: "v2" }
>;

/** A V1 allocation: one transfer leg, its settlement and deadlines. Shown raw when the factory expects another admin. */
function describeAllocateV1(
  command: AllocateV1,
  partyId: string,
  show: Show,
): DescribedCommand | null {
  const { settlement, transferLeg: leg } = command;
  if (command.expectedAdmin !== leg.instrumentId.admin) return null;
  checkMetadataSize(settlement.meta, leg.meta);
  const party = (value: string) => (value === partyId ? "you" : show(value));
  const mine = leg.sender === partyId;
  const extraExecutors = settlement.meta[EXTRA_EXECUTORS_META_KEY];
  return {
    title: mine ? "Allocate tokens" : "Allocate another party's tokens",
    summary: `Lock ${amountOf(show, leg.amount, leg.instrumentId)}${mine ? "" : ` of ${party(leg.sender)}`} for a settlement: its executor ${party(settlement.executor)}${
      extraExecutors === undefined
        ? ""
        : ", with the extra executors its metadata names (listed below),"
    } can send it to ${party(leg.receiver)} until ${show(settlement.settleBefore)}.`,
    buttonText: "Allocate",
    details: [
      { label: "Amount", value: show(leg.amount) },
      ...instrumentLines(show, leg.instrumentId),
      { label: "From", value: party(leg.sender) },
      { label: "To", value: party(leg.receiver) },
      { label: "Executor", value: party(settlement.executor) },
      ...(extraExecutors === undefined
        ? []
        : [{ label: "Extra executors", value: show(extraExecutors) }]),
      ...settlementLines(show, settlement.settlementRef),
      ...metadataLines(show, "Settlement metadata", settlement.meta),
      { label: "Transfer leg", value: show(command.transferLegId) },
      ...metadataLines(show, "Transfer leg metadata", leg.meta),
      {
        label: "Settlement requested at",
        value: show(settlement.requestedAt),
      },
      { label: "Allocate before", value: show(settlement.allocateBefore) },
      { label: "Settle before", value: show(settlement.settleBefore) },
      { label: "Requested at", value: show(command.requestedAt) },
      { label: "Factory", value: show(command.factoryId) },
      {
        label: "Input holdings",
        value: show(command.inputHoldingCids.join(", ")),
      },
      ...contextLines(show, command.choiceContext),
    ],
  };
}

/**
 * A V2 allocation: the authorizer's account, each transfer leg side it funds or receives, the settlement and its
 * deadline, and every metadata entry (the settlement's, each leg side's, the allocation's own). Every leg side is listed
 * (the prompt scrolls), up to the token reader's own bound ({@link MAX_TOKEN_LIST_LENGTH}, which it already enforces).
 * An allocation with no leg sides (iterated settlement only, which the standard allows) says so: its executors add the
 * legs at settlement, funded by what it reserves for the next iteration. With no settlement deadline (the standard
 * allows none), the summary says plainly that the holdings stay allocated until the allocation is withdrawn or settled
 * (or, committed, that it cannot be withdrawn at all). Whether iterated settlement is enabled is always shown: a null
 * `nextIterationFunding` disables it, any map (an empty one too) enables it.
 */
function describeAllocateV2(
  command: AllocateV2,
  partyId: string,
  show: Show,
): DescribedCommand {
  const { settlement, allocation } = command;
  const sides = allocation.transferLegSides;
  if (sides.length > MAX_TOKEN_LIST_LENGTH) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The allocation has too many transfer legs to show in full, so it cannot be approved.",
    );
  }
  checkMetadataSize(
    settlement.meta,
    allocation.meta,
    ...sides.map((side) => side.meta),
  );
  const party = (value: string) => (value === partyId ? "you" : show(value));
  const mine = allocation.authorizer.owner === partyId;
  const { settlementDeadline: deadline, committed } = allocation;
  // `nextIterationFunding`: null disables iterated settlement (settled once, with exactly these legs); a map, even an
  // empty one, enables it, reserving these amounts for the next iteration (splice-api-token-allocation-v2).
  const iterated = allocation.nextIterationFunding !== null;
  const funding = Object.entries(allocation.nextIterationFunding ?? {});
  const executors = settlement.executors.map(party).join(", ");
  const before = deadline === null ? "" : ` before ${show(deadline)}`;
  // With no leg sides (only with iterated settlement on, as the standard requires), the executors name the legs when
  // they settle (`extraTransferLegSides`), funded by the amounts reserved for the next iteration.
  const what =
    sides.length === 0
      ? `a settlement with no transfer legs yet: ${
          settlement.executors.length === 1
            ? `its executor ${executors} adds them`
            : `its executors ${executors} add them`
        } at settlement${before}, ${
          funding.length === 0
            ? "and it reserves no funding for the next iteration."
            : `funded by the ${funding.length === 1 ? "amount" : "amounts"} it reserves for the next iteration (listed below).`
        }`
      : `a settlement: ${
          sides.length === 1
            ? "1 transfer leg"
            : `${String(sides.length)} transfer legs`
        } (listed below), settled by ${executors}${before}.`;
  // When it can be withdrawn: a committed allocation not before its deadline, so never when it has none.
  const until =
    deadline === null
      ? committed
        ? " There is no settlement deadline and the allocation is committed: it cannot be withdrawn, and the tokens stay allocated until it is settled or cancelled."
        : " There is no settlement deadline: the tokens stay allocated until the allocation is withdrawn or settled."
      : committed
        ? " It is committed: it cannot be withdrawn before then."
        : "";
  return {
    title: mine ? "Allocate tokens" : "Allocate another party's tokens",
    summary: `Allocate ${mine ? "your" : `${party(allocation.authorizer.owner)}'s`} tokens to ${what}${until}${
      !iterated
        ? ""
        : sides.length === 0
          ? " Iterated settlement is enabled: it can be settled in several iterations."
          : " Iterated settlement is enabled: it can be settled in further iterations, not only once with exactly these legs."
    }`,
    buttonText: "Allocate",
    details: [
      { label: "Authorizer", value: party(allocation.authorizer.owner) },
      ...accountLines(show, "Authorizer", allocation.authorizer),
      ...actorLines(party, command.actors),
      { label: "Instrument admin", value: show(allocation.admin) },
      ...(sides.length === 0
        ? [
            {
              label: "Transfer legs",
              value: "None yet: the executors add them at settlement",
            },
          ]
        : []),
      ...sides.flatMap((side, index) => {
        const leg = `Leg ${String(index + 1)}`;
        const sends = side.side === "SenderSide";
        return [
          {
            label: leg,
            value: sends
              ? "The authorizer sends to the counterparty"
              : "The authorizer receives from the counterparty",
          },
          { label: `${leg} amount`, value: show(side.amount) },
          {
            label: `${leg} instrument`,
            value: show(side.instrumentId, { ascii: true }),
          },
          { label: `${leg} counterparty`, value: party(side.otherside.owner) },
          ...accountLines(show, `${leg} counterparty`, side.otherside),
          { label: `${leg} ID`, value: show(side.transferLegId) },
          ...metadataLines(show, `${leg} metadata`, side.meta),
        ];
      }),
      { label: "Executors", value: executors },
      ...settlementLines(show, settlement),
      ...metadataLines(show, "Settlement metadata", settlement.meta),
      {
        label: "Settlement deadline",
        value: deadline === null ? "None" : show(deadline),
      },
      {
        label: "Iterated settlement",
        value: iterated
          ? "Enabled"
          : "Disabled: settled once, with exactly these legs",
      },
      ...(iterated && funding.length === 0
        ? [{ label: "Next iteration funding", value: "None reserved" }]
        : funding.map(([instrumentId, amount], index) => ({
            label: `Next iteration funding ${String(index + 1)}`,
            value: `${show(amount)} of instrument ${show(instrumentId, { quote: true, ascii: true })}`,
          }))),
      {
        label: "Committed",
        value: committed
          ? deadline === null
            ? "Yes: with no settlement deadline, it cannot be withdrawn at all"
            : "Yes: it cannot be withdrawn before the settlement deadline"
          : "No",
      },
      ...metadataLines(show, "Allocation metadata", allocation.meta),
      { label: "Requested at", value: show(command.requestedAt) },
      { label: "Factory", value: show(command.factoryId) },
      {
        label: "Input holdings",
        value: show(command.inputHoldingCids.join(", ")),
      },
      ...contextLines(show, command.choiceContext),
    ],
  };
}

/**
 * The metadata key a V1 settlement names its extra executors under (Splice's `extraExecutorsMetaKey`, `cip-112/` +
 * `extra-executors`): party IDs joined by `,`. A registry that implements token standard V2 reads a V1 allocation's
 * executors as its executor followed by these (`executorsFromSettlementInfoV1`), and by default settling then needs the
 * instrument admin and every executor, cancelling every executor. V2 has no such key: its settlement names `executors`
 * itself, and Splice's `isValidSettlementInfoV2` refuses this key in a V2 settlement's metadata.
 */
const EXTRA_EXECUTORS_META_KEY = "cip-112/extra-executors";

/**
 * The most characters (keys and values together) of the metadata one allocation shows. The token reader bounds each
 * map (100 entries, each key and value at most 512 characters), not their sum over a settlement and 100 leg sides, so a
 * larger total is refused rather than cut.
 */
const MAX_METADATA_DISPLAY_LENGTH = 65_536;

/** Refuses an allocation whose metadata, in all, is too large to show in full. */
function checkMetadataSize(...metas: readonly CantonTokenMetadata[]): void {
  let length = 0;
  for (const meta of metas) {
    for (const [key, value] of Object.entries(meta)) {
      length += key.length + value.length;
    }
  }
  if (length > MAX_METADATA_DISPLAY_LENGTH) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The allocation's metadata is too large to show in full, so it cannot be approved.",
    );
  }
}

/**
 * Every metadata entry, as signed, one line each: the key (an identifier, written in ASCII) and the value (possibly
 * empty), both quoted so neither reads as more text, in the order the command lists them.
 */
function metadataLines(
  show: Show,
  label: string,
  meta: CantonTokenMetadata,
): CantonPrivyApprovalDetail[] {
  return Object.entries(meta).map(([key, value]) => ({
    label: `${label} ${show(key, { quote: true, ascii: true })}`,
    value: show(value, { quote: true }),
  }));
}

/** A settlement's reference: its ID (quoted, so it never reads as more text) and its contract, when it names one. */
function settlementLines(
  show: Show,
  reference: { readonly id: string; readonly cid: string | null },
): CantonPrivyApprovalDetail[] {
  return [
    { label: "Settlement", value: show(reference.id, { quote: true }) },
    ...(reference.cid !== null
      ? [{ label: "Settlement contract", value: show(reference.cid) }]
      : []),
  ];
}

/**
 * A V2 account's provider and ID, after the line naming its owner (none for V1, which has no accounts). The default
 * account (ID `""`) reads `Default account`, unquoted; any other ID is quoted, so no ID reads as the default.
 */
function accountLines(
  show: Show,
  label: string,
  account: CantonTokenAccount | undefined,
): CantonPrivyApprovalDetail[] {
  if (account === undefined) return [];
  return [
    {
      label: `${label} provider`,
      value: account.provider === null ? "None" : show(account.provider),
    },
    {
      label: `${label} account`,
      value:
        account.id === ""
          ? "Default account"
          : show(account.id, { quote: true, ascii: true }),
    },
  ];
}

/** A V2 choice's actors, each in full (`you` for the signer); none for V1. */
function actorLines(
  party: (value: string) => string,
  actors: readonly string[] | undefined,
): CantonPrivyApprovalDetail[] {
  return actors === undefined
    ? []
    : [{ label: "Actors", value: actors.map(party).join(", ") }];
}

function amountOf(
  show: Show,
  amount: string,
  instrumentId: CantonInstrumentId,
) {
  // The id may hold spaces, digits and any punctuation, so it is quoted (a quote in it escaped): "1" of "000 USDC" never
  // reads as 1000 USDC, and an id cannot continue the sentence ("USDC to you. Fee").
  return `${show(amount)} of instrument ${show(instrumentId.id, { quote: true, ascii: true })}`;
}

function instrumentLines(
  show: Show,
  instrumentId: CantonInstrumentId,
): CantonPrivyApprovalDetail[] {
  return [
    { label: "Instrument", value: show(instrumentId.id, { ascii: true }) },
    { label: "Instrument admin", value: show(instrumentId.admin) },
  ];
}

/** How many instruments a preapproval covers, in words no instrument id can imitate (ids are listed separately). */
function instrumentCount(ids: readonly string[]): string {
  return ids.length === 0
    ? "every instrument"
    : ids.length === 1
      ? "1 instrument (listed below)"
      : `${String(ids.length)} instruments (listed below)`;
}

/**
 * A preapproval's instruments, one line per id (`Instrument 1`, `Instrument 2`, ...), or a `Scope` line when it covers
 * every instrument of the admin: no list of ids, joined or not, reads like another list or like "every instrument".
 */
function instrumentScope(
  show: Show,
  ids: readonly string[],
): CantonPrivyApprovalDetail[] {
  return ids.length === 0
    ? [{ label: "Scope", value: "Every instrument of this admin" }]
    : ids.map((id, index) => ({
        label: `Instrument ${String(index + 1)}`,
        value: show(id, { ascii: true }),
      }));
}
