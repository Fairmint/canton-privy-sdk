/**
 * The two approval modes of a user-signed wallet, and how the app's own confirmation dialog describes a signing
 * intent. Pure: no React.
 */
import {
  describeCantonPrivySigningIntent,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import type { CantonPrivyApproval } from "@fairmint/canton-privy-sdk/browser";

/**
 * - `privy-prompt`: Privy's own modal shows every operation (`showWalletUIs: true`).
 * - `app-confirm`: the app's own dialog asks, then Privy signs with no UI (`showWalletUIs: false`; apiv2's "auto-sign").
 */
export type ApprovalMode = "privy-prompt" | "app-confirm";

export type AppConfirm = (
  intent: CantonPrivySigningIntent,
  options: { readonly signal: AbortSignal },
) => Promise<boolean>;

/** The wallet's `approval` for a mode. `confirm` must resolve true only after the user agreed in the app's UI. */
export function buildApproval(
  mode: ApprovalMode,
  confirm: AppConfirm,
): CantonPrivyApproval {
  return mode === "privy-prompt"
    ? { mode: "privy-prompt", prompt: describeCantonPrivySigningIntent }
    : { mode: "app-confirm", confirm };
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
      ["Party", intent.partyId],
      ["Command ID", intent.commandId],
      ["Disclosed contracts", String(intent.disclosedContracts.length)],
      ["Hash", `${intent.prepared.payloadHex.slice(0, 16)}…`],
    ],
  };
}
