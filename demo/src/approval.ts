/**
 * The two approval modes of a user-signed wallet, and how the app's own confirmation dialog describes a signing
 * intent. Pure: no React.
 */
import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyApprovalMode } from "@fairmint/canton-privy-sdk/browser";

/**
 * - `privy-prompt`: Privy's own modal shows every operation (`showWalletUIs: true`).
 * - `app-confirm`: the app's own dialog asks, then Privy signs with no UI (`showWalletUIs: false`; apiv2's "auto-sign").
 */
export type ApprovalMode = "privy-prompt" | "app-confirm";

export type AppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

/**
 * The SDK's approval mode for a demo mode: `prompt` (Privy's modal, with the SDK's default prompt) or `auto` (the
 * wallet's `appConfirm`, then Privy signs silently). Pass it as the wallet's `approval`, or to `provider.setApproval`
 * to switch a live provider without rebuilding it.
 */
export function sdkApprovalMode(mode: ApprovalMode): CantonPrivyApprovalMode {
  return mode === "privy-prompt" ? "prompt" : "auto";
}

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
  const kinds = Object.keys(intent.command);
  const kind = kinds.length === 1 ? kinds[0] : undefined;
  const commands = intent.command as Readonly<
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
      // The full arguments, so nothing the operation does is hidden from the only consent in app-confirm mode.
      ["Arguments", JSON.stringify(args ?? null, null, 2)],
    ],
  };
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
