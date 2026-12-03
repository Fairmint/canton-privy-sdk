/** The approval prompt's description of a token-wallet command. */

import type {
  CantonInstrumentId,
  CantonTokenCommand,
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
      // The factory checks the admin it is asked to expect; one that is not the instrument's is shown raw, and so is a
      // transfer in another version of the standard.
      if (
        command.standard !== "v1" ||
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
          { label: "To", value: party(command.receiver) },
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
      // A transfer offer of another version of the standard is shown raw.
      if (command.standard !== "v1") return null;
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
              ...contextLines(show, command.choiceContext),
            ]
          : [
              { label: "Offer", value: show(command.contractId) },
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
    case "allocation.withdraw":
    case "allocation.execute":
      // No describer yet: the raw command is shown.
      return null;
  }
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
