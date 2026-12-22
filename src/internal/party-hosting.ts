/**
 * Where a party is hosted: the app's `partyHosting` option, the hosting a signed topology states, and the lines an
 * approval shows for it. Browser-safe. It imports no other internal module: the schemas the core uses load it.
 */
import {
  decodePartyToParticipantTransaction,
  isParticipantUid,
  type ParticipantPermission,
} from "@fairmint/canton-protocol/topology";

import { CantonPrivyError } from "../core/errors.js";
import type { CantonPrivyApprovalDetail } from "../core/intent.js";
import type { Show } from "../core/intent-text.js";
import type { CantonPartyHosting } from "../core/party.js";
import type { CantonPrivyTopologyHosting } from "../core/wire.js";

/** The most hosts read: far more than one topology transaction the SDK accepts can name. */
const MAX_HOSTS = 64;

/** What each permission lets a host do, after its UID. */
const PERMISSION_TEXT: Readonly<Record<ParticipantPermission, string>> =
  Object.freeze({
    CONFIRMATION: "confirms",
    OBSERVATION: "observes only",
    SUBMISSION: "can act for this party without its key",
  });

/** Canton's `ParticipantPermission` numbers, as a decoded topology gives them. */
const PERMISSION_NAMES: Readonly<Record<number, ParticipantPermission>> =
  Object.freeze({ 1: "SUBMISSION", 2: "CONFIRMATION", 3: "OBSERVATION" });

/** How many hosts confirm the party's transactions: an observing host never does, one that may submit also does. */
export function confirmingHosts(
  participants: readonly { readonly permission: string }[],
): number {
  return participants.filter(({ permission }) => permission !== "OBSERVATION")
    .length;
}

/**
 * Whether `value` is a hosting Canton would accept and an approval can show: each participant once, by its unique
 * identifier and with a known permission, a threshold from 1 to the number of hosts that confirm, and nothing else.
 */
export function isTopologyHosting(
  value: unknown,
): value is CantonPrivyTopologyHosting {
  if (!hasExactly(value, ["participants", "threshold"])) return false;
  const { participants, threshold } = value;
  if (
    !Array.isArray(participants) ||
    participants.length > MAX_HOSTS ||
    // A copy, because `every` skips the holes of a sparse list.
    !Array.from(participants).every(
      (entry: unknown) =>
        hasExactly(entry, ["participantUid", "permission"]) &&
        isParticipantUid(entry["participantUid"]) &&
        typeof entry["permission"] === "string" &&
        Object.hasOwn(PERMISSION_TEXT, entry["permission"]),
    )
  ) {
    return false;
  }
  const hosts =
    participants as unknown as CantonPrivyTopologyHosting["participants"];
  return (
    new Set(hosts.map(({ participantUid }) => participantUid)).size ===
      hosts.length &&
    typeof threshold === "number" &&
    Number.isSafeInteger(threshold) &&
    threshold >= 1 &&
    threshold <= confirmingHosts(hosts)
  );
}

function hasExactly(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  );
}

/** A frozen copy of a checked hosting. */
export function copyHosting(
  hosting: CantonPrivyTopologyHosting,
): CantonPrivyTopologyHosting {
  return Object.freeze({
    participants: Object.freeze(
      hosting.participants.map(({ participantUid, permission }) =>
        Object.freeze({ participantUid, permission }),
      ),
    ),
    threshold: hosting.threshold,
  });
}

/** The default: `participantUid` alone, confirming. */
export function singleHosting(
  participantUid: string,
): CantonPrivyTopologyHosting {
  return copyHosting({
    participants: [{ participantUid, permission: "CONFIRMATION" }],
    threshold: 1,
  });
}

/** The same hosts with the same permissions, in any order, at the same threshold. */
export function sameHosting(
  left: CantonPrivyTopologyHosting,
  right: CantonPrivyTopologyHosting,
): boolean {
  const permissions = new Map(
    right.participants.map(({ participantUid, permission }) => [
      participantUid,
      permission,
    ]),
  );
  return (
    left.threshold === right.threshold &&
    left.participants.length === permissions.size &&
    left.participants.length === right.participants.length &&
    left.participants.every(
      ({ participantUid, permission }) =>
        permissions.get(participantUid) === permission,
    )
  );
}

/**
 * The app's `partyHosting`, checked. No host may have `SUBMISSION`: it could act for the party without its key.
 * `INVALID_SIGNING_REQUEST` otherwise.
 */
export function readPartyHosting(value: unknown): CantonPrivyTopologyHosting {
  const invalid = (message: string) =>
    new CantonPrivyError("INVALID_SIGNING_REQUEST", "input", message);
  if (!hasExactly(value, ["participants", "confirmationThreshold"])) {
    throw invalid(
      "partyHosting must be { participants, confirmationThreshold }: every participant that hosts the party, and how many must confirm.",
    );
  }
  const { participants, confirmationThreshold } = value;
  // Checked at threshold 1 first, so each refusal names what is wrong.
  const listed = { participants, threshold: 1 };
  if (
    !isTopologyHosting(listed) ||
    !isOnboardingHosting(listed) ||
    // Canton's UID grammar would take the prefix for part of the name, and no topology would ever match.
    listed.participants.some(({ participantUid }) =>
      participantUid.startsWith("PAR::"),
    )
  ) {
    throw invalid(
      "partyHosting.participants must list { participantUid, permission } entries: each participant once, by its unique identifier (name::1220…, no PAR:: prefix), with CONFIRMATION or OBSERVATION, and at least one CONFIRMATION.",
    );
  }
  const hosting = {
    participants: listed.participants,
    threshold: confirmationThreshold,
  };
  if (!isTopologyHosting(hosting)) {
    throw invalid(
      "partyHosting.confirmationThreshold must be an integer from 1 to the number of participants with CONFIRMATION.",
    );
  }
  return copyHosting(hosting);
}

/** A hosting a backend may create a party with: no host with `SUBMISSION`. */
export function isOnboardingHosting(
  hosting: CantonPrivyTopologyHosting,
): boolean {
  return hosting.participants.every(
    ({ permission }) => permission !== "SUBMISSION",
  );
}

/** A checked `partyHosting` in the option's own form, as a party port receives it. */
export function partyHostingOf(
  hosting: CantonPrivyTopologyHosting,
): CantonPartyHosting {
  return Object.freeze({
    participants: copyHosting(hosting)
      .participants as CantonPartyHosting["participants"],
    confirmationThreshold: hosting.threshold,
  });
}

/**
 * The hosting a topology transaction states, read from its bytes once `verifyPartyOnboardingTopology` accepted them:
 * what an approver is shown is what is signed. Throws when it cannot be read.
 */
export function readSignedHosting(
  transaction: string,
): CantonPrivyTopologyHosting {
  const { participants, threshold } =
    decodePartyToParticipantTransaction(transaction);
  return copyHosting({
    participants: participants.map(({ participantUid, permission }) => {
      const name = PERMISSION_NAMES[permission];
      if (name === undefined) throw new Error("Unknown hosting permission.");
      return { participantUid, permission: name };
    }),
    threshold,
  });
}

/**
 * One `Host` line per participant, in the topology's order, then `Confirmations needed`. A hosting that cannot be shown
 * exactly, or that Canton would not accept, is refused: it is never approved half shown.
 */
export function hostingLines(
  hosting: unknown,
  show: Show,
): CantonPrivyApprovalDetail[] {
  if (!isTopologyHosting(hosting)) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The party's hosting is malformed, so it cannot be approved.",
    );
  }
  const { participants, threshold } = hosting;
  const confirming = confirmingHosts(participants);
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
