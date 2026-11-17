import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";

import { intentSummary } from "./approval";
import { useDialogFocus } from "./useDialogFocus";

/**
 * The app's own confirmation (app-confirm), in the app's style rather than Privy's: what the user agrees to before
 * Privy signs with no UI of its own.
 */
export function AppConfirmDialog({
  intent,
  onAnswer,
}: {
  readonly intent: CantonPrivySigningIntent;
  readonly onAnswer: (confirmed: boolean) => void;
}) {
  const summary = intentSummary(intent);
  const dialogRef = useDialogFocus<HTMLElement>(() => onAnswer(false));
  return (
    <div className="dialog-backdrop" role="presentation">
      <section
        aria-labelledby="app-confirm-title"
        aria-modal="true"
        className="approval-dialog app-confirm-dialog"
        ref={dialogRef}
        role="dialog"
      >
        <span className="dialog-badge app">Your app</span>
        <h2 id="app-confirm-title">{summary.title}</h2>
        <dl className="intent-rows">
          {summary.rows.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd
                className={
                  label === "Message"
                    ? "message"
                    : label === "Arguments"
                      ? "mono arguments"
                      : "mono"
                }
              >
                {value}
              </dd>
            </div>
          ))}
        </dl>
        <div className="dialog-note warning">
          This dialog is your app&apos;s UI and the only consent before signing:
          Privy signs without showing anything. Check the arguments above; they
          are exactly what will be signed.
        </div>
        <div className="dialog-actions">
          <button
            className="button button-secondary"
            onClick={() => onAnswer(false)}
            type="button"
          >
            Cancel
          </button>
          <button
            className="button button-primary"
            onClick={() => onAnswer(true)}
            type="button"
          >
            Confirm
          </button>
        </div>
      </section>
    </div>
  );
}
