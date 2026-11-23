import { useEffect, useState } from "react";

import { intentSummary } from "./approval";
import { useDialogFocus } from "./useDialogFocus";
import type { PendingConfirm } from "./useSimulatedPrivyWallet";

/** Confirm stays disabled this long after the dialog opens, so a click or key aimed at what was there before misses. */
const ARM_DELAY_MS = 500;

/**
 * The app's own confirmation (app-confirm), in the app's style rather than Privy's: what the user agrees to before
 * Privy signs with no UI of its own.
 *
 * Render it keyed by `request.id`: both buttons answer that request's id, never whatever request is open when the click
 * lands, and a new request remounts the dialog with Confirm disarmed.
 */
export function AppConfirmDialog({
  answerConfirm,
  request,
}: {
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  readonly request: PendingConfirm;
}) {
  const { id, intent } = request;
  const onAnswer = (confirmed: boolean) => answerConfirm(id, confirmed);
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
    return () => clearTimeout(timer);
  }, []);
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
            disabled={!armed}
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
