import { useEffect, useState } from "react";

import { intentSummary } from "./approval";
import { useDialogFocus } from "./useDialogFocus";
import type { PendingConfirm } from "./useAppConfirm";

/** Confirm stays disabled this long after the dialog opens, so a click or key aimed at what was there before misses. */
const ARM_DELAY_MS = 500;

/**
 * The app's own confirmation, the only consent to every signature: what the user agrees to before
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
        {/* The rows scroll on their own when the request is long: focusable, so the keyboard can scroll them too. */}
        <dl
          aria-label="What will be signed"
          className="intent-rows"
          tabIndex={0}
        >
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
        {intent.kind === "message" ? (
          <div className="dialog-note">
            A message, not a transaction: signing it moves nothing. A Network
            line in it is a label the app chose; signing does not show the party
            is on that network.
          </div>
        ) : null}
        <div className="dialog-note warning">
          This dialog is your app&apos;s UI and the only consent before signing:
          Privy signs without showing anything. Check the arguments above; they
          are exactly what will be signed.
        </div>
        <div className="dialog-actions">
          <button
            className="button button-secondary"
            data-initial-focus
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
