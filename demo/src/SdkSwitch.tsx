import {
  SDK_IDS,
  SDK_LABELS,
  type SdkId,
} from "../integrations/tokenWallet.js";

/** Which SDK the token wallet is built with: two separate code paths over the same simulated ledger. */
export function SdkSwitch({
  sdk,
  disabled,
  onChange,
}: {
  readonly sdk: SdkId;
  readonly disabled: boolean;
  readonly onChange: (sdk: SdkId) => void;
}) {
  return (
    <div className="sdk-switch" role="group" aria-label="Token wallet SDK">
      <span>Token wallet SDK</span>
      {SDK_IDS.map((id) => (
        <button
          aria-pressed={sdk === id}
          className={sdk === id ? "active" : ""}
          disabled={disabled}
          key={id}
          onClick={() => onChange(id)}
          type="button"
        >
          {SDK_LABELS[id]}
        </button>
      ))}
    </div>
  );
}
