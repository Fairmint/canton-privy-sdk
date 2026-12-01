/** Signing intents and the plain-language approval prompt the SDK writes for each. */

import { parseCantonTokenCommand } from "../internal/token-wallet.js";
import type { CantonInstrumentId } from "./token-actions.js";
import type { Cip103Command, Cip103DisclosedContract } from "./cip103-types.js";
import { CantonPrivyError } from "./errors.js";
import {
  lossless,
  type Marks,
  MAX_MESSAGE_DISPLAY_LENGTH,
  type Show,
} from "./intent-text.js";
import { describeTokenWalletCommand } from "./intent-token-wallet.js";
import type { CantonPrivyPreparedOperation } from "./wire.js";

export interface CantonPrivyApprovalPrompt {
  readonly title: string;
  readonly description: string;
  readonly buttonText: string;
  /** The description's facts as labelled lines, for the app's own dialog. */
  readonly details?: readonly CantonPrivyApprovalDetail[];
}

/**
 * What one signature is for, shown to whoever approves it: the user (`user`) or the app's policy
 * (`server`). Transactions and parties are approved after the backend prepared them, so `prepared` is the exact
 * operation that will be signed.
 */
export type CantonPrivySigningIntent =
  | {
      readonly kind: "transaction";
      readonly partyId: string;
      readonly commandId: string;
      /** The submission's commands, in order: at least one, at most 8. Today's backend submits exactly one. */
      readonly commands: readonly [Cip103Command, ...Cip103Command[]];
      readonly disclosedContracts: readonly Cip103DisclosedContract[];
      /** The synchronizer the caller asked for, when it named one. */
      readonly synchronizerId?: string;
      /**
       * The vetted package IDs the caller asked the ledger to prefer, when it named any. A preference can pin which
       * vetted version a `#pkg:Module:Entity` reference resolves to, so a policy that does not expect one should deny.
       */
      readonly packageIdSelectionPreference?: readonly string[];
      readonly prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">;
    }
  | {
      readonly kind: "message";
      readonly partyId: string;
      readonly message: string;
    }
  | {
      readonly kind: "party";
      /** The party being created: `partyHint::fingerprint`. */
      readonly partyId: string;
      readonly partyHint: string;
      readonly publicKeyDer: string;
      readonly prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">;
    }
  | {
      /**
       * Letting the app's server sign with the user's own wallet: its key quorum added as the wallet's additional signer
       * (`grantCantonPrivyServerSigner`). Nothing is signed on the ledger by the grant itself.
       */
      readonly kind: "delegation";
      /** The user's Privy `canton` address: its key's Canton fingerprint. */
      readonly address: string;
      /** The app's key quorum ID (Privy's `signerId`). */
      readonly signerId: string;
      /** The Privy policies the app's signer is held to instead of the wallet's own (`override_policy_ids`); may be empty. */
      readonly policyIds: readonly string[];
    }
  | {
      /**
       * Showing the user their wallet's private key in Privy's export modal (`exportCantonPrivyKey`). Nothing is signed;
       * once the key leaves Privy, the wallet is treated as compromised: the server refuses it as a delegated wallet.
       */
      readonly kind: "export";
      /** The user's Privy `canton` address: its key's Canton fingerprint. */
      readonly address: string;
    };

/** One labelled line of an approval prompt, for an app's own dialog. */
export interface CantonPrivyApprovalDetail {
  readonly label: string;
  readonly value: string;
}

/**
 * What {@link describeCantonPrivySigningIntent} returns: the prompt, always with `details`, and the same lines as
 * `[label, value]` pairs for a dialog that renders rows. Every value is shown in full (never shortened): the app's
 * dialog is the only consent, so render each value whole. A label may repeat (a `Warning` line); the order is
 * fixed.
 */
export interface CantonPrivyIntentDescription extends CantonPrivyApprovalPrompt {
  readonly details: readonly CantonPrivyApprovalDetail[];
  readonly lines: readonly (readonly [label: string, value: string])[];
}

/**
 * Contracts the app already read, so an approval that only names a contract (accept, reject, withdraw, cancel) can say
 * what it is. Structurally `@fairmint/canton-node-sdk`'s `WalletState` (`await wallet.loadState()`); any part may be
 * left out.
 */
export interface CantonKnownContracts {
  readonly mintOffers?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    readonly reference?: string;
  }[];
  readonly transferOffers?: {
    readonly incoming?: readonly CantonKnownTransferOffer[];
    readonly outgoing?: readonly CantonKnownTransferOffer[];
  };
  readonly burnRequests?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    readonly reference: string;
  }[];
  readonly transferPreapprovals?: readonly {
    readonly contractId: string;
    readonly instrumentAdmin: string;
    readonly instrumentIds: readonly string[];
  }[];
  /**
   * The party's holdings (node-sdk's `WalletState.holdings`): a locked one describes the release of its expired lock
   * (`reclaimLockedTokens`) by its amount and expiry.
   */
  readonly holdings?: readonly {
    readonly contractId: string;
    readonly owner: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    readonly locked: boolean;
    readonly lockExpiresAt?: string;
  }[];
}

export interface CantonKnownTransferOffer {
  readonly contractId: string;
  readonly sender: string;
  readonly receiver: string;
  readonly amount: string;
  readonly instrumentId: CantonInstrumentId;
  readonly memo?: string | null;
}

/** The options of {@link describeCantonPrivySigningIntent}. */
export interface DescribeCantonPrivySigningIntentOptions {
  readonly knownContracts?: CantonKnownContracts;
}

/**
 * A plain-language prompt for a signing intent, for the app's own approval dialog (`appConfirm`, the only consent: Privy
 * shows no approval UI for a `canton` wallet's raw-hash signature). Every token-wallet action `@fairmint/canton-node-sdk` builds is
 * described with what it moves and to whom: amounts, instruments (with their admin), the sender or receiver in full,
 * the memo or burn reference, a preapproval's admin and instruments. Pass `knownContracts` (node-sdk's
 * `wallet.loadState()`) to describe an accept, reject, withdraw, cancel or lock release by the contract it acts on.
 * Any other command shows its raw JSON, so an unrecognized command is never shown as something harmless.
 *
 * `details` has the same content as labelled lines, for an app's own dialog, and `lines` the same again as
 * `[label, value]` pairs.
 */
export function describeCantonPrivySigningIntent(
  intent: CantonPrivySigningIntent,
  options: DescribeCantonPrivySigningIntentOptions = {},
): CantonPrivyIntentDescription {
  // Every value shown, in the description and in `details`, goes through one lossless function: nothing is trimmed,
  // collapsed or cut, so two different signed commands or messages never read the same. A value too large to show in
  // full is refused instead. Anything marked adds a `Warning` line. `details` opens with an `Action` line (the title), so
  // an app's dialog built from `details` alone still tells accepting an offer from rejecting or withdrawing it.
  const marks: Marks = { hidden: false, escaped: false, marked: false };
  const show: Show = (value, options) => lossless(value, marks, options);
  if (intent.kind === "message") {
    // The wallet signs the message's UTF-8 bytes, and UTF-8 has no lone surrogate (it is encoded as U+FFFD), so such a
    // message would show code points it does not sign: it is refused.
    if (/\p{Cs}/u.test(intent.message)) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The message is not well-formed text (it has a lone surrogate), so it cannot be approved.",
      );
    }
    // The wallet signs the exact bytes, so a message too large to show in full is refused instead of cut.
    if (intent.message.length > MAX_MESSAGE_DISPLAY_LENGTH) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "The message is too large to show in full, so it cannot be approved.",
      );
    }
    const party = show(intent.partyId);
    return prompt(
      "Sign a message",
      `Sign this message as ${party}. It is not a transaction.`,
      [
        { label: "Party", value: party },
        {
          label: "Message",
          value: lossless(intent.message, marks, {
            multiline: true,
            max: MAX_MESSAGE_DISPLAY_LENGTH,
          }),
        },
      ],
      "Sign message",
      marks,
    );
  }
  if (intent.kind === "delegation")
    return describeDelegation(intent, show, marks);
  if (intent.kind === "export") return describeExport(intent, show, marks);
  if (intent.kind === "party") {
    return prompt(
      "Create Canton party",
      "Create a Canton party controlled by this wallet's key.",
      [
        { label: "Party", value: show(intent.partyId) },
        { label: "Party hint", value: show(intent.partyHint) },
      ],
      "Create party",
      marks,
    );
  }
  // One command is described by what it does. A list is shown raw for now, in order.
  const [only, ...rest] = intent.commands;
  const described =
    rest.length === 0
      ? describeTokenWalletCommand(
          parseCantonTokenCommand(only),
          intent.partyId,
          options.knownContracts,
          show,
        )
      : null;
  if (described) {
    return prompt(
      described.title,
      described.summary,
      [
        ...described.details,
        ...submissionLines(intent, show),
        { label: "Party", value: show(intent.partyId) },
        { label: "Expires", value: show(intent.prepared.expiresAt) },
      ],
      described.buttonText,
      marks,
    );
  }
  let raw: string;
  try {
    raw = JSON.stringify(rest.length === 0 ? only : intent.commands) ?? "null";
  } catch {
    raw = "(unreadable command)";
  }
  // The whole command is shown (in the description and in `details`), with hidden characters and unusual whitespace
  // marked. A command too large to show in full is refused (`lossless` throws).
  const command = lossless(raw, marks, {
    max: MAX_GENERIC_COMMAND_LENGTH,
    tooLarge:
      "The command is too large to show in full, so it cannot be approved.",
  });
  return prompt(
    "Approve Canton transaction",
    marks.hidden
      ? "The wallet cannot describe this command, and it contains hidden characters (shown as \\u{...}). Review it before you approve."
      : "The wallet cannot describe this command. Review it before you approve.",
    [
      { label: "Party", value: show(intent.partyId) },
      { label: rest.length === 0 ? "Command" : "Commands", value: command },
      {
        label: "Disclosed contracts",
        value: String(intent.disclosedContracts.length),
      },
      ...submissionLines(intent, show),
      { label: "Expires", value: show(intent.prepared.expiresAt) },
    ],
    "Approve",
    marks,
  );
}

/**
 * The parts of a transaction intent besides its command that change what is signed: each disclosed contract (its
 * contract id, required, authenticates its blob), the synchronizer and the package preference, when the caller named them.
 */
function submissionLines(
  intent: Extract<CantonPrivySigningIntent, { readonly kind: "transaction" }>,
  show: Show,
): CantonPrivyApprovalDetail[] {
  // A blob is named by the contract id that authenticates it; a blob without one would read like any other blob.
  for (const { contractId } of intent.disclosedContracts as readonly {
    readonly contractId?: unknown;
  }[]) {
    if (typeof contractId !== "string" || contractId.length === 0) {
      throw new CantonPrivyError(
        "INVALID_SIGNING_REQUEST",
        "input",
        "A disclosed contract has no contract id, so it cannot be approved.",
      );
    }
  }
  return [
    ...intent.disclosedContracts.map(
      ({ contractId, templateId, synchronizerId }, index) => ({
        label: `Disclosed contract ${String(index + 1)}`,
        value: show(JSON.stringify({ contractId, templateId, synchronizerId })),
      }),
    ),
    ...(intent.synchronizerId !== undefined
      ? [{ label: "Synchronizer", value: show(intent.synchronizerId) }]
      : []),
    ...(intent.packageIdSelectionPreference !== undefined &&
    intent.packageIdSelectionPreference.length > 0
      ? [
          {
            label: "Package preference",
            value: show(JSON.stringify(intent.packageIdSelectionPreference)),
          },
        ]
      : []),
  ];
}

/** The registry's choice context, shown in full when it is not empty (it is signed). */
export function contextLines(
  show: Show,
  context: Readonly<Record<string, unknown>>,
): CantonPrivyApprovalDetail[] {
  if (Object.keys(context).length === 0) return [];
  const json = JSON.stringify(context) as string | undefined;
  return [
    {
      label: "Choice context",
      value: show(json ?? "null", {
        max: MAX_GENERIC_COMMAND_LENGTH,
        tooLarge:
          "The command is too large to show in full, so it cannot be approved.",
      }),
    },
  ];
}

function prompt(
  title: string,
  summary: string,
  details: readonly CantonPrivyApprovalDetail[],
  buttonText: string,
  marks: Marks,
): CantonPrivyIntentDescription {
  const lines = [
    { label: "Action", value: title },
    ...(marks.hidden
      ? [{ label: "Warning", value: HIDDEN_WARNING }]
      : marks.escaped
        ? [{ label: "Warning", value: ESCAPED_WARNING }]
        : marks.marked
          ? [{ label: "Warning", value: MARKED_WARNING }]
          : []),
    ...details,
  ];
  return {
    title,
    // A multi-line value (a message) continues on indented lines. `lossless` marks every space that leads a line, so
    // no line of a value starts with one, and its text cannot pose as another `Label: value` line.
    description: [
      summary,
      "",
      ...lines.map(
        ({ label, value }) => `${label}: ${value.replace(/\n/gu, "\n  ")}`,
      ),
    ].join("\n"),
    buttonText,
    details: Object.freeze(lines.map((detail) => Object.freeze(detail))),
    lines: Object.freeze(
      lines.map(({ label, value }) => Object.freeze([label, value] as const)),
    ),
  };
}

/** The longest unrecognised command shown in full; a larger one is refused rather than cut. */
const MAX_GENERIC_COMMAND_LENGTH = 16_384;

const HIDDEN_WARNING = "Contains hidden characters";

const MARKED_WARNING = "Contains marked whitespace";

const ESCAPED_WARNING =
  "Contains right-to-left, look-alike or non-ASCII characters, or quotes (shown as \\u{...})";

/**
 * The grant of the app's server signer. TODO(H2): copy is H3's minimal proposal (title, summary, lines); the describer's
 * owner may reword it.
 */
function describeDelegation(
  intent: Extract<CantonPrivySigningIntent, { readonly kind: "delegation" }>,
  show: Show,
  marks: Marks,
): CantonPrivyIntentDescription {
  return prompt(
    "Let this app sign for you",
    "Allow this app's server to sign Canton transactions with your wallet, without asking you each time, until you revoke it. The app's own policy decides what it signs.",
    [
      { label: "Wallet", value: show(intent.address) },
      { label: "App signer", value: show(intent.signerId) },
      {
        label: "Privy policy",
        value:
          intent.policyIds.length === 0
            ? "The wallet's own policies"
            : show(intent.policyIds.join(", ")),
      },
    ],
    "Allow",
    marks,
  );
}

/**
 * The export of the wallet's private key. TODO(H2): copy is H3's minimal proposal (title, summary, lines); the
 * describer's owner may reword it.
 */
function describeExport(
  intent: Extract<CantonPrivySigningIntent, { readonly kind: "export" }>,
  show: Show,
  marks: Marks,
): CantonPrivyIntentDescription {
  return prompt(
    "Export your private key",
    "Privy will show this wallet's private key. Anyone who sees it can sign for your Canton party and move what it holds. Treat the wallet as exposed afterwards: move your assets to a new wallet.",
    [
      { label: "Wallet", value: show(intent.address) },
      {
        label: "After export",
        value: "The app's server no longer signs with this wallet",
      },
    ],
    "Show private key",
    marks,
  );
}
