/**
 * How the app's own confirmation dialog describes a signing intent: the only consent to a Privy `canton` wallet's
 * signature, since Privy shows no approval UI for a raw-hash signature. Pure: no React.
 */
import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";

export type AppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

export interface IntentSummary {
  readonly title: string;
  readonly rows: readonly (readonly [label: string, value: string])[];
}

/** What the app's own confirmation dialog shows for an intent. */
export function intentSummary(intent: CantonPrivySigningIntent): IntentSummary {
  if (intent.kind === "party") {
    return {
      title: "Create your Canton party",
      rows: [
        ["Party hint", intent.partyHint],
        ["Party", intent.partyId],
        ...hostRows(intent.hosting),
        ["Expires", intent.prepared.expiresAt],
      ],
    };
  }
  if (intent.kind === "message") {
    return {
      title: "Sign a message (not a transaction)",
      rows: [
        ["Party", intent.partyId],
        ["Message", intent.message],
      ],
    };
  }
  if (intent.kind === "delegation") {
    return {
      title: "Let this app sign for you",
      rows: [
        ["Wallet", intent.address],
        ["App signer", intent.signerId],
        [
          "Privy policy",
          intent.policyIds.length === 0
            ? "The wallet's own policies"
            : intent.policyIds.join(", "),
        ],
      ],
    };
  }
  if (intent.kind === "export") {
    return {
      title: "Export your private key",
      rows: [
        ["Wallet", intent.address],
        ["After export", "Treat this wallet as exposed: move your assets"],
      ],
    };
  }
  const [command, ...more] = intent.commands;
  if (more.length > 0) {
    return {
      title: "Approve a transaction",
      rows: [
        ["Party", intent.partyId],
        ["Command ID", intent.commandId],
        ["Disclosed contracts", String(intent.disclosedContracts.length)],
        ["Hash", `${intent.prepared.payloadHex.slice(0, 16)}…`],
        // Every command in full, so nothing the operation does is hidden from the only consent.
        ["Commands", JSON.stringify(intent.commands, null, 2)],
      ],
    };
  }
  const kinds = Object.keys(command);
  const kind = kinds.length === 1 ? kinds[0] : undefined;
  const commands = command as Readonly<
    Record<string, Readonly<Record<string, unknown>> | undefined>
  >;
  const body = (kind === undefined ? undefined : commands[kind]) ?? {};
  const choice = typeof body["choice"] === "string" ? body["choice"] : null;
  const contractId =
    typeof body["contractId"] === "string" ? body["contractId"] : null;
  const args =
    kind === "CreateCommand" ? body["createArguments"] : body["choiceArgument"];
  return {
    title:
      choice !== null
        ? `Approve ${choice}`
        : kind === "CreateCommand"
          ? "Approve a create"
          : "Approve a transaction",
    rows: [
      [
        "Template",
        typeof body["templateId"] === "string" ? body["templateId"] : "?",
      ],
      [
        "Action",
        choice ?? (kind === "CreateCommand" ? "Create" : (kind ?? "?")),
      ],
      ...(contractId !== null ? [["Contract", contractId] as const] : []),
      ...transferRows(args),
      ["Party", intent.partyId],
      ["Command ID", intent.commandId],
      ["Disclosed contracts", String(intent.disclosedContracts.length)],
      ["Hash", `${intent.prepared.payloadHex.slice(0, 16)}…`],
      // The full arguments, so nothing the operation does is hidden from the only consent.
      ["Arguments", JSON.stringify(args ?? null, null, 2)],
    ],
  };
}

/** Every host of the party, what it may do, and how many must confirm. */
function hostRows(
  hosting: Extract<CantonPrivySigningIntent, { kind: "party" }>["hosting"],
): readonly (readonly [label: string, value: string])[] {
  if (hosting === undefined) return [];
  return [
    ...hosting.participants.map(
      ({ participantUid, permission }) =>
        ["Host", `${participantUid} (${permission.toLowerCase()})`] as const,
    ),
    ["Confirmations needed", String(hosting.threshold)],
  ];
}

/** Receiver, amount, instrument and memo of a token-standard transfer (`TransferFactory_Transfer`), when present. */
function transferRows(
  args: unknown,
): readonly (readonly [label: string, value: string])[] {
  if (typeof args !== "object" || args === null) return [];
  const transfer = (args as Readonly<Record<string, unknown>>)["transfer"];
  if (typeof transfer !== "object" || transfer === null) return [];
  const t = transfer as Readonly<Record<string, unknown>>;
  const text = (value: unknown) =>
    typeof value === "string" || typeof value === "number"
      ? String(value)
      : "?";
  const instrument =
    typeof t["instrumentId"] === "object" && t["instrumentId"] !== null
      ? (t["instrumentId"] as Readonly<Record<string, unknown>>)
      : {};
  const meta =
    typeof t["meta"] === "object" && t["meta"] !== null
      ? ((t["meta"] as Readonly<Record<string, unknown>>)["values"] as
          Readonly<Record<string, unknown>> | undefined)
      : undefined;
  const memo = meta?.["splice.lfdecentralizedtrust.org/reason"];
  return [
    ["Sender", text(t["sender"])],
    ["Receiver", text(t["receiver"])],
    ["Amount", text(t["amount"])],
    [
      "Instrument",
      `${text(instrument["id"])} (admin ${text(instrument["admin"])})`,
    ],
    ...(typeof memo === "string" ? [["Memo", memo] as const] : []),
  ];
}
