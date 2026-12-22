/**
 * Where a party is hosted, as an approval shows it. A signed topology names every participant that hosts the party and
 * how many of them must confirm, so whoever approves it sees all of them.
 */
import { isParticipantUid } from "@fairmint/canton-protocol/topology";

import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivyApprovalDetail } from "../core/intent.js";
import type { Show } from "../core/intent-text.js";
import type { CantonPrivyTopologyHosting } from "../core/wire.js";
import { isRecord } from "./cip103.js";

/** What each permission lets a host do, after its UID. */
const PERMISSION_TEXT: Readonly<
  Record<
    CantonPrivyTopologyHosting["participants"][number]["permission"],
    string
  >
> = Object.freeze({
  CONFIRMATION: "confirms",
  OBSERVATION: "observes only",
  SUBMISSION: "can act for this party without its key",
});

/** How many hosts confirm the party's transactions: an observing host never does, one that may submit also does. */
export function confirmingHosts(
  participants: readonly { readonly permission: string }[],
): number {
  return participants.filter(({ permission }) => permission !== "OBSERVATION")
    .length;
}

/**
 * One `Host` line per participant, in the topology's order, then `Confirmations needed`. A hosting that cannot be shown
 * exactly, or that Canton would not accept, is refused: it is never approved half shown.
 */
export function hostingLines(
  hosting: unknown,
  show: Show,
): CantonPrivyApprovalDetail[] {
  const malformed = () =>
    new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The party's hosting is malformed, so it cannot be approved.",
    );
  if (!isRecord(hosting) || !Array.isArray(hosting["participants"])) {
    throw malformed();
  }
  const participants = (hosting["participants"] as unknown[]).map((entry) => {
    if (
      !isRecord(entry) ||
      !isParticipantUid(entry["participantUid"]) ||
      typeof entry["permission"] !== "string" ||
      !Object.hasOwn(PERMISSION_TEXT, entry["permission"])
    ) {
      throw malformed();
    }
    return {
      participantUid: entry["participantUid"],
      permission: entry["permission"] as keyof typeof PERMISSION_TEXT,
    };
  });
  const confirming = confirmingHosts(participants);
  const threshold = hosting["threshold"];
  if (
    typeof threshold !== "number" ||
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > confirming ||
    new Set(participants.map(({ participantUid }) => participantUid)).size !==
      participants.length
  ) {
    throw malformed();
  }
  return [
    ...participants.map(({ participantUid, permission }) => ({
      label: "Host",
      value: `${show(participantUid)} ${PERMISSION_TEXT[permission]}`,
    })),
    {
      label: "Confirmations needed",
      // In the line itself: the confirm queue passes a dialog the lines, not the summary.
      value: `${String(threshold)} of ${String(confirming)}${
        threshold === 1 && confirming > 1
          ? ". Any one of these confirming hosts can confirm for the party alone."
          : ""
      }`,
    },
  ];
}
