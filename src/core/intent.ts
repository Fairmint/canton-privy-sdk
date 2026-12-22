/** Signing intents and the plain-language approval prompt the SDK writes for each. */

import { parseTemplateId } from "@fairmint/canton-protocol/daml";
import {
  hasInvisibleCharacters,
  parseCantonTokenCommand,
} from "@fairmint/canton-protocol/token-standard";
import type { CantonInstrumentId } from "./token-actions.js";
import { hostingLines } from "../internal/party-hosting.js";
import {
  type Cip103Command,
  type Cip103DisclosedContract,
  MAX_COMMANDS_PER_SUBMISSION,
} from "./cip103-types.js";
import { CantonPrivyError } from "./errors.js";
import {
  lossless,
  type Marks,
  MAX_FIELD_DISPLAY_LENGTH,
  MAX_MESSAGE_DISPLAY_LENGTH,
  type Show,
} from "./intent-text.js";
import {
  type DescribedCommand,
  describeTokenWalletCommand,
} from "./intent-token-wallet.js";
import {
  type CantonPrivyPreparedOperation,
  type CantonPrivyTopologyHosting,
  MAX_EXTERNAL_CALL_HEX_LENGTH,
  MAX_EXTERNAL_CALL_ID_LENGTH,
  MAX_EXTERNAL_CALLS,
} from "./wire.js";

/** What an approval dialog shows: a title, one sentence, a button label and, when given, labelled lines. */
export interface CantonPrivyApprovalPrompt {
  readonly title: string;
  /** What the user approves, in one sentence. */
  readonly description: string;
  /** The label of the button that approves. */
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
      /** The party the transaction acts as. */
      readonly partyId: string;
      /** The submission's command ID: the ledger's completion names it. */
      readonly commandId: string;
      /** The submission's commands, in order: 1 to `MAX_COMMANDS_PER_SUBMISSION`, all in one transaction. */
      readonly commands: readonly [Cip103Command, ...Cip103Command[]];
      /** The contracts disclosed with the submission. */
      readonly disclosedContracts: readonly Cip103DisclosedContract[];
      /** The synchronizer the caller asked for, when it named one. */
      readonly synchronizerId?: string;
      /**
       * The vetted package IDs the caller asked the ledger to prefer, when it named any. A preference can pin which
       * vetted version a `#pkg:Module:Entity` reference resolves to, so a policy that does not expect one should deny.
       */
      readonly packageIdSelectionPreference?: readonly string[];
      /** The prepared operation the signature is for, without its binding token. */
      readonly prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">;
    }
  | {
      readonly kind: "message";
      /** The party whose key signs the message. */
      readonly partyId: string;
      /** The exact text signed, as its UTF-8 bytes. */
      readonly message: string;
    }
  | {
      readonly kind: "party";
      /** The party being created: `partyHint::fingerprint`. */
      readonly partyId: string;
      /** The new party's hint, the part before `::`: public and permanent on the ledger. */
      readonly partyHint: string;
      /** The wallet's Ed25519 key, base64 DER: the party's only signing key. */
      readonly publicKeyDer: string;
      /**
       * Every participant the topology hosts the party on, and how many of them must confirm. A standalone signer
       * always reads it from the bytes it signs; onboarding through a backend gets it from the backend, and only when the
       * server sets `partyHosting` (otherwise the party is on the server's one participant). A dialog with its own words must show it: signing the topology accepts
       * these hosts.
       */
      readonly hosting?: CantonPrivyTopologyHosting;
      /** The prepared topology the signature is for, without its binding token. */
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
  /** Every line of the prompt, in a fixed order. */
  readonly details: readonly CantonPrivyApprovalDetail[];
  /** The same lines as `[label, value]` pairs. */
  readonly lines: readonly (readonly [label: string, value: string])[];
}

/**
 * Contracts the app already read, so an approval that only names a contract (accept, reject, withdraw, cancel) can say
 * what it is. Structurally `@fairmint/canton-node-sdk`'s `WalletState` (`await wallet.loadState()`); any part may be
 * left out.
 */
export interface CantonKnownContracts {
  /** The mint offers made to the party. */
  readonly mintOffers?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    readonly reference?: string;
  }[];
  /** The transfers waiting for the receiver to accept them. */
  readonly transferOffers?: {
    /** Offers the party may accept or reject. */
    readonly incoming?: readonly CantonKnownTransferOffer[];
    /** Offers the party may withdraw. */
    readonly outgoing?: readonly CantonKnownTransferOffer[];
  };
  /** The party's open burn requests. */
  readonly burnRequests?: readonly {
    readonly contractId: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    readonly reference: string;
  }[];
  /** The party's transfer preapprovals. */
  readonly transferPreapprovals?: readonly {
    readonly contractId: string;
    readonly instrumentAdmin: string;
    /** Empty: every instrument of `instrumentAdmin`. */
    readonly instrumentIds: readonly string[];
  }[];
  /**
   * The party's holdings (node-sdk's `WalletState.holdings`): a locked one describes the release of its expired lock
   * (`reclaimLockedTokens`) by its amount and expiry.
   */
  readonly holdings?: readonly {
    readonly contractId: string;
    /** The party that holds it. */
    readonly owner: string;
    readonly amount: string;
    readonly instrumentId: CantonInstrumentId;
    /** Whether a lock holds it. */
    readonly locked: boolean;
    /** When the lock expires, ISO-8601. */
    readonly lockExpiresAt?: string;
  }[];
}

/** A transfer offer the app already read (see {@link CantonKnownContracts}). */
export interface CantonKnownTransferOffer {
  /** The transfer instruction's contract ID. */
  readonly contractId: string;
  readonly sender: string;
  readonly receiver: string;
  /** A decimal string. */
  readonly amount: string;
  readonly instrumentId: CantonInstrumentId;
  readonly memo?: string | null;
}

/**
 * An app's own words for a command: `{ templateId, choice, describe }` for an `ExerciseCommand` of that template and
 * choice, or `{ templateId, create: true, describe }` for a `CreateCommand` of that template. The approval shows what
 * `describe` returns for the command's argument (`choiceArgument`, or `createArguments` of a create) instead of the
 * SDK's description or the raw command, always followed by the lines the SDK writes: the template, and for an exercise
 * the choice and contract. Any template may be described, Splice, Amulet, the token standard and the DA Utility
 * Registry included. A `CreateAndExerciseCommand` and an `ExerciseByKeyCommand` are never described: they show raw.
 *
 * An `allowChoices` rule with a `describe` and a `choice` or `create: true` is also a describer (extra fields are
 * ignored). `CantonRule` leaves all three optional, so type a rule that is both as `CantonRule & CantonChoiceDescriber`.
 *
 * `templateId` is matched exactly against the command's: the package-name reference (`#name:Module:Entity`, the form
 * to use: a package id changes with every package version) matches only a command written with that reference, and
 * `{ packageId, module, entity }` (a package id of 64 lowercase hex characters) only a command written with that
 * package id. `describe` must be lossless for amounts and parties: the app's dialog is the only consent.
 */
export type CantonChoiceDescriber = {
  /** The template whose commands it describes, matched exactly as the command writes it. */
  readonly templateId:
    | `#${string}:${string}:${string}`
    | {
        readonly packageId: string;
        readonly module: string;
        readonly entity: string;
      };
  /**
   * Returns the prompt for the command's argument, as Ledger API JSON. The raw command is shown when it throws or
   * answers no valid prompt.
   */
  describe(argument: unknown): CantonPrivyApprovalPrompt;
} & (
  | {
      /** The choice an `ExerciseCommand` exercises. */
      readonly choice: string;
      readonly create?: never;
    }
  | {
      /** Describes a `CreateCommand` of the template. */
      readonly create: true;
      readonly choice?: never;
    }
);

/** The options of {@link describeCantonPrivySigningIntent}. */
export interface DescribeCantonPrivySigningIntentOptions {
  /** The contracts the app already read, so an approval that only names a contract can say what it is. */
  readonly knownContracts?: CantonKnownContracts;
  /**
   * The app's describers (see {@link CantonChoiceDescriber}). They apply to any exercise or create command, Splice,
   * Amulet, the token standard and the DA Utility Registry included, and take precedence: a command an app describer
   * describes shows the app's words. The first describer whose template and choice (or `create: true`) match is used.
   * One that throws or returns anything but a valid prompt is not used: the SDK's own description applies (a
   * token-wallet action), else the raw JSON. The SDK always adds its own lines after the app's (the template, an
   * exercise's choice and contract, external calls, the submission, party and expiry). Default: none.
   */
  readonly describers?: readonly CantonChoiceDescriber[];
}

/**
 * A plain-language prompt for a signing intent, for the app's own approval dialog (`appConfirm`, the only consent: Privy
 * shows no approval UI for a `canton` wallet's raw-hash signature). Every token-wallet action `@fairmint/canton-node-sdk` builds is
 * described with what it moves and to whom: amounts, instruments (with their admin), the sender or receiver in full,
 * the memo or burn reference, a preapproval's admin and instruments. Pass `knownContracts` (node-sdk's
 * `wallet.loadState()`) to describe an accept, reject, withdraw, cancel or lock release by the contract it acts on.
 * Pass `describers` to describe any exercise or create command in the app's own words; an app describer's prompt takes
 * precedence over the SDK's own description. Any other command shows its raw JSON, so an unrecognized command is never
 * shown as something harmless. A transaction of several commands (at most {@link MAX_COMMANDS_PER_SUBMISSION}) shows one
 * section per command, in order, each opening with a `Command i of n` line. Every external call the prepared
 * transaction makes (`prepared.externalCalls`, hashing scheme V4) follows the commands, in full and uninterpreted: its
 * function, extension, config, input and output; more than 32 calls, or a value too large to show, refuse the intent.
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
        ...(intent.hosting !== undefined
          ? hostingLines(intent.hosting, show)
          : []),
      ],
      "Create party",
      marks,
    );
  }
  if (intent.commands.length > MAX_COMMANDS_PER_SUBMISSION) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `A transaction has at most ${String(MAX_COMMANDS_PER_SUBMISSION)} commands, so this one cannot be approved.`,
    );
  }
  // Each command is described by what it does: the app's describer when it gives a prompt, else the SDK's own
  // description of a token-wallet action, else its raw JSON.
  const sections = intent.commands.map((command) =>
    describeCommand(command, intent.partyId, options, show, marks),
  );
  // Every external call the transaction makes (V4), each in full: a transaction with one is never approved without it.
  const calls = externalCallLines(intent.prepared, show);
  const callsSentence =
    calls.count === 0
      ? ""
      : ` The transaction also makes ${String(calls.count)} external call${
          calls.count === 1 ? "" : "s"
        } to the participant's extensions, shown below; the wallet does not interpret them.`;
  const [first] = sections;
  if (sections.length === 1 && first?.kind === "described") {
    return prompt(
      first.title,
      `${first.summary}${callsSentence}`,
      [
        ...first.details,
        ...calls.lines,
        ...submissionLines(intent, show),
        { label: "Party", value: show(intent.partyId) },
        { label: "Expires", value: show(intent.prepared.expiresAt) },
      ],
      first.buttonText,
      marks,
    );
  }
  if (sections.length === 1 && first?.kind === "raw") {
    return prompt(
      "Approve Canton transaction",
      `${
        marks.hidden
          ? "The wallet cannot describe this command, and it contains hidden characters (shown as \\u{...}). Review it before you approve."
          : "The wallet cannot describe this command. Review it before you approve."
      }${callsSentence}`,
      [
        { label: "Party", value: show(intent.partyId) },
        { label: "Command", value: first.command },
        ...calls.lines,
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
  // Several commands: one section per command, in order. Each opens with a `Command i of n` line, so a section's lines
  // never read as another's.
  const count = String(sections.length);
  const raw = sections.flatMap((section, index) =>
    section.kind === "raw" ? [String(index + 1)] : [],
  );
  const lines = sections.flatMap(
    (section, index): CantonPrivyApprovalDetail[] => {
      const label = `Command ${String(index + 1)} of ${count}`;
      return section.kind === "described"
        ? [
            { label, value: section.title },
            { label: "Summary", value: section.summary },
            ...section.details,
          ]
        : [
            { label, value: "Not described (raw command)" },
            { label: "JSON", value: section.command },
          ];
    },
  );
  return prompt(
    `Approve ${count} commands`,
    [
      `This transaction runs ${count} commands, in order, all or none.`,
      ...(raw.length > 0
        ? [
            `The wallet cannot describe command ${raw.join(", ")}${
              marks.hidden
                ? ", and the transaction contains hidden characters (shown as \\u{...})"
                : ""
            }. Review it before you approve.`,
          ]
        : marks.hidden
          ? [
              "It contains hidden characters (shown as \\u{...}). Review it before you approve.",
            ]
          : []),
    ].join(" ") + callsSentence,
    [
      ...lines,
      ...calls.lines,
      ...submissionLines(intent, show),
      { label: "Party", value: show(intent.partyId) },
      { label: "Expires", value: show(intent.prepared.expiresAt) },
    ],
    "Approve",
    marks,
  );
}

/** One command of a transaction, described (by the SDK or the app) or shown raw. */
type CommandSection =
  | ({ readonly kind: "described" } & DescribedCommand)
  | { readonly kind: "raw"; readonly command: string };

function describeCommand(
  command: Cip103Command,
  partyId: string,
  options: DescribeCantonPrivySigningIntentOptions,
  show: Show,
  marks: Marks,
): CommandSection {
  // The app's own words come first, for any exercise or create command (Splice, Amulet, the token standard and the DA
  // Utility Registry included): an app describes its commands however it likes. Without a prompt from the app, the
  // SDK's own description of a token-wallet action applies, else the raw JSON.
  const app = describeAppChoice(command, options.describers, marks);
  if (app) return { kind: "described", ...app };
  const builtIn = describeTokenWalletCommand(
    parseCantonTokenCommand(command),
    partyId,
    options.knownContracts,
    show,
  );
  if (builtIn) return { kind: "described", ...builtIn };
  let raw: string;
  try {
    raw = JSON.stringify(command) ?? "null";
  } catch {
    raw = "(unreadable command)";
  }
  // The whole command is shown, with hidden characters and unusual whitespace marked. A command too large to show in
  // full is refused (`lossless` throws).
  return {
    kind: "raw",
    command: lossless(raw, marks, {
      max: MAX_GENERIC_COMMAND_LENGTH,
      tooLarge:
        "The command is too large to show in full, so it cannot be approved.",
    }),
  };
}

/** The app's description of an exercise or create command, or null (no matching describer, a bad prompt). */
function describeAppChoice(
  command: Cip103Command,
  describers: readonly CantonChoiceDescriber[] | undefined,
  marks: Marks,
): DescribedCommand | null {
  if (!Array.isArray(describers) || describers.length === 0) return null;
  // Everything here is the app's or the caller's: a throwing getter or proxy is a command (or describer) shown raw.
  try {
    const target = describedCommand(command);
    if (target === null) return null;
    const describer = (describers as readonly unknown[]).find(
      (candidate): candidate is CantonChoiceDescriber =>
        typeof candidate === "object" &&
        candidate !== null &&
        typeof (candidate as { describe?: unknown }).describe === "function" &&
        (target.create
          ? (candidate as { create?: unknown }).create === true &&
            (candidate as { choice?: unknown }).choice === undefined
          : (candidate as { choice?: unknown }).choice === target.choice) &&
        describerTemplateId(
          (candidate as { templateId?: unknown }).templateId,
        ) === target.templateId,
    );
    if (!describer) return null;
    // The prompt is checked on a scratch set of marks and used only whole: a prompt with one bad part is not used.
    const scratch: Marks = { hidden: false, escaped: false, marked: false };
    const checked = appPrompt(
      describer.describe(jsonCopy(target.argument)),
      scratch,
    );
    if (!checked) return null;
    const show: Show = (value, options) => lossless(value, scratch, options);
    const described: DescribedCommand = {
      ...checked,
      // What is created or exercised, written by the SDK: the app's words never replace the template, choice or
      // contract.
      details: [
        ...checked.details,
        { label: "Template", value: show(target.templateId) },
        ...(target.create
          ? []
          : [
              { label: "Choice", value: show(target.choice) },
              { label: "Contract", value: show(target.contractId) },
            ]),
      ],
    };
    marks.hidden ||= scratch.hidden;
    marks.escaped ||= scratch.escaped;
    marks.marked ||= scratch.marked;
    return described;
  } catch {
    return null;
  }
}

/** The argument as a describer gets it: a copy, so one that changes it never changes the command shown or returned. */
function jsonCopy(argument: unknown): unknown {
  return argument === undefined
    ? undefined
    : JSON.parse(JSON.stringify(argument));
}

/** What a describer judges of a command: an exercise, or a create; null for any other command, shown raw. */
type DescribedTarget =
  | {
      readonly create: false;
      readonly templateId: string;
      readonly choice: string;
      readonly contractId: string;
      readonly argument: unknown;
    }
  | {
      readonly create: true;
      readonly templateId: string;
      readonly argument: unknown;
    };

function describedCommand(command: Cip103Command): DescribedTarget | null {
  const kinds = Object.keys(command);
  if (kinds.length !== 1) return null;
  const create = kinds[0] === "CreateCommand";
  if (!create && kinds[0] !== "ExerciseCommand") return null;
  const body: unknown = create
    ? command.CreateCommand
    : command.ExerciseCommand;
  if (typeof body !== "object" || body === null) return null;
  const { templateId, choice, contractId, choiceArgument, createArguments } =
    body as Record<string, unknown>;
  if (typeof templateId !== "string") return null;
  if (create) return { create, templateId, argument: createArguments };
  if (typeof choice !== "string" || typeof contractId !== "string") return null;
  return { create, templateId, choice, contractId, argument: choiceArgument };
}

/**
 * A describer's template id as a command writes it, or null when it is not one (canton-protocol's `parseTemplateId`):
 * a string in package-name form, `#name:Module:Entity`, or `{ packageId, module, entity }` with a package id of 64
 * lowercase hex characters.
 */
function describerTemplateId(templateId: unknown): string | null {
  if (typeof templateId === "string") {
    const parsed = parseTemplateId(templateId);
    return parsed !== null && "name" in parsed.packageRef ? templateId : null;
  }
  if (typeof templateId !== "object" || templateId === null) return null;
  const { packageId, module, entity } = templateId as Record<string, unknown>;
  if (
    typeof packageId !== "string" ||
    typeof module !== "string" ||
    typeof entity !== "string"
  ) {
    return null;
  }
  const reference = `${packageId}:${module}:${entity}`;
  const parsed = parseTemplateId(reference);
  return parsed !== null && "id" in parsed.packageRef ? reference : null;
}

/** The longest title an app's prompt may have (a dialog heading). */
const MAX_APP_TITLE_LENGTH = 80;
/** The longest button text an app's prompt may have (a button). */
const MAX_APP_BUTTON_LENGTH = 40;
/** The longest description (summary) an app's prompt may have. */
const MAX_APP_DESCRIPTION_LENGTH = 1_024;
/** The most detail lines an app's prompt may have, so a prompt stays bounded. */
const MAX_APP_DETAILS = 32;
/** The longest detail label an app's prompt may have. */
const MAX_APP_LABEL_LENGTH = 64;

/**
 * An app's prompt, shown losslessly, or null. The title, button text, every label and every value may be any text,
 * in any language and with any punctuation, that is not empty or only whitespace and has no hidden or control
 * character (canton-protocol's `hasInvisibleCharacters`: C0/C1 controls, line and paragraph separators, invisible
 * format characters such as zero-width and bidi controls), within its length limit. Each is shown through `lossless`
 * like every other value (a look-alike or right-to-left character is written as an escape, with a `Warning` line). The
 * description goes through `lossless` too. The app may use any words, the SDK's own labels included; the SDK still adds
 * its own lines (template, choice, contract, external calls, the submission, party and expiry). A prompt with one bad
 * part is not used.
 */
function appPrompt(value: unknown, marks: Marks): DescribedCommand | null {
  if (typeof value !== "object" || value === null) return null;
  const { title, description, buttonText, details } = value as Record<
    string,
    unknown
  >;
  const text = (candidate: unknown, max: number): string | null =>
    typeof candidate === "string" &&
    candidate.length <= max &&
    candidate.trim() !== "" &&
    !hasInvisibleCharacters(candidate)
      ? lossless(candidate, marks, { max })
      : null;
  const shownTitle = text(title, MAX_APP_TITLE_LENGTH);
  const shownButton = text(buttonText, MAX_APP_BUTTON_LENGTH);
  if (
    shownTitle === null ||
    shownButton === null ||
    typeof description !== "string" ||
    description.length === 0
  ) {
    return null;
  }
  const lines: unknown[] =
    details === undefined ? [] : Array.isArray(details) ? [...details] : [];
  if (
    (details !== undefined && !Array.isArray(details)) ||
    lines.length > MAX_APP_DETAILS
  ) {
    return null;
  }
  const shown: CantonPrivyApprovalDetail[] = [];
  for (const line of lines) {
    if (typeof line !== "object" || line === null) return null;
    const { label, value: lineValue } = line as Record<string, unknown>;
    const shownLabel = text(label, MAX_APP_LABEL_LENGTH);
    const shownValue = text(lineValue, MAX_FIELD_DISPLAY_LENGTH);
    if (shownLabel === null || shownValue === null) return null;
    shown.push({ label: shownLabel, value: shownValue });
  }
  return {
    title: shownTitle,
    summary: lossless(description, marks, {
      max: MAX_APP_DESCRIPTION_LENGTH,
    }),
    buttonText: shownButton,
    details: shown,
  };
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

const EXTERNAL_CALL_TOO_LARGE =
  "An external call is too large to show in full, so it cannot be approved.";
const LOWERCASE_HEX_BYTES = /^(?:[0-9a-f]{2})*$/u;

/**
 * The prepared transaction's external calls (hashing scheme V4), each in full: `External call i of n` names the
 * function and its extension, then its config, input and output as lowercase hex (`(empty)` for no bytes). Nothing is
 * interpreted or shortened: more than {@link MAX_EXTERNAL_CALLS} calls, or a value longer than its bound, is refused,
 * and so is a malformed list (a call that cannot be shown exactly is never approved).
 */
function externalCallLines(
  prepared: Omit<CantonPrivyPreparedOperation, "bindingToken">,
  show: Show,
): { readonly count: number; readonly lines: CantonPrivyApprovalDetail[] } {
  const calls: unknown = (prepared as { readonly externalCalls?: unknown })
    .externalCalls;
  if (calls === undefined) return { count: 0, lines: [] };
  const malformed = () =>
    new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      "The transaction's external calls are malformed, so it cannot be approved.",
    );
  if (!Array.isArray(calls)) throw malformed();
  if (calls.length > MAX_EXTERNAL_CALLS) {
    throw new CantonPrivyError(
      "INVALID_SIGNING_REQUEST",
      "input",
      `The transaction makes more than ${String(MAX_EXTERNAL_CALLS)} external calls, too many to show, so it cannot be approved.`,
    );
  }
  const count = String(calls.length);
  const lines = (calls as readonly unknown[]).flatMap(
    (call, index): CantonPrivyApprovalDetail[] => {
      if (typeof call !== "object" || call === null) throw malformed();
      const { extensionId, functionId, config, input, output } = call as Record<
        string,
        unknown
      >;
      if (
        typeof extensionId !== "string" ||
        extensionId === "" ||
        typeof functionId !== "string" ||
        functionId === ""
      ) {
        throw malformed();
      }
      const id = (value: string) =>
        show(value, {
          quote: true,
          max: MAX_EXTERNAL_CALL_ID_LENGTH,
          tooLarge: EXTERNAL_CALL_TOO_LARGE,
        });
      const bytes = (value: unknown) => {
        if (typeof value !== "string") throw malformed();
        if (value.length > MAX_EXTERNAL_CALL_HEX_LENGTH) {
          throw new CantonPrivyError(
            "INVALID_SIGNING_REQUEST",
            "input",
            EXTERNAL_CALL_TOO_LARGE,
          );
        }
        if (!LOWERCASE_HEX_BYTES.test(value)) throw malformed();
        return value === "" ? "(empty)" : value;
      };
      const position = String(index + 1);
      return [
        {
          label: `External call ${position} of ${count}`,
          value: `Function ${id(functionId)} of extension ${id(extensionId)}`,
        },
        { label: `External call ${position} config`, value: bytes(config) },
        { label: `External call ${position} input`, value: bytes(input) },
        { label: `External call ${position} output`, value: bytes(output) },
      ];
    },
  );
  return { count: calls.length, lines };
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
 * The grant of the app's server signer. The copy is a minimal proposal (title, summary, lines); the describer's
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
 * The export of the wallet's private key. The copy is a minimal proposal (title, summary, lines); the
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
