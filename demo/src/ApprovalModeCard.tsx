import type { ApprovalMode } from "./approval";

const README_APPROVAL_MODES =
  "https://github.com/Fairmint/canton-privy-sdk#user-signed-browser";

/**
 * The user-signed wallet's approval mode. Above onboarding, because creating the party is approved the same way.
 * Changing it rebuilds the provider; the party stays.
 */
export function ApprovalModeCard({
  disabled,
  mode,
  onChange,
}: {
  readonly disabled: boolean;
  readonly mode: ApprovalMode;
  readonly onChange: (mode: ApprovalMode) => void;
}) {
  return (
    <section className="panel approval-mode-card">
      <div className="panel-heading">
        <span className="section-number">00</span>
        <div>
          <h2>How the user approves each signature</h2>
          <p>
            Both modes run after the backend prepared the operation, so the time
            the user takes counts against its 5-minute lifetime.{" "}
            <a href={README_APPROVAL_MODES} rel="noreferrer" target="_blank">
              Approval modes in the README
            </a>
          </p>
        </div>
      </div>
      <div aria-label="Approval mode" className="segmented" role="radiogroup">
        <button
          aria-checked={mode === "privy-prompt"}
          className={mode === "privy-prompt" ? "active" : ""}
          disabled={disabled}
          onClick={() => onChange("privy-prompt")}
          role="radio"
          type="button"
        >
          <strong>Privy modal</strong>
          <small>privy-prompt</small>
        </button>
        <button
          aria-checked={mode === "app-confirm"}
          className={mode === "app-confirm" ? "active" : ""}
          disabled={disabled}
          onClick={() => onChange("app-confirm")}
          role="radio"
          type="button"
        >
          <strong>Auto-sign</strong>
          <small>app-confirm</small>
        </button>
      </div>
      {mode === "privy-prompt" ? (
        <p className="mode-explainer">
          The app asks Privy to show its own modal for every operation (
          <code>showWalletUIs: true</code>), and the user can cancel there. This
          is the default the SDK recommends. It is a UI choice the app makes,
          not a boundary the wallet enforces: script running in the page could
          still ask the embedded wallet to sign without UI.
        </p>
      ) : (
        <p className="mode-explainer warning">
          Your app shows its own confirmation, then Privy signs with{" "}
          <code>showWalletUIs: false</code> and shows no UI. The UX is smoother
          (apiv2&apos;s &quot;auto-sign&quot;), but your dialog is the only
          consent boundary: <code>confirm: async () =&gt; true</code> lets any
          script in the page sign. This works only for the Privy embedded
          wallet; the SDK refuses external wallets (
          <code>INVALID_SIGNING_REQUEST</code>).
        </p>
      )}
      <p className="quiet-copy">
        The simulated wallet reports <code>isPrivyWallet: true</code>, standing
        in for Privy&apos;s embedded wallet.
      </p>
    </section>
  );
}
