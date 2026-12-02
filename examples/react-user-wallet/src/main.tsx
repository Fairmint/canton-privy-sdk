import { PrivyProvider } from "@privy-io/react-auth";
import {
  useCantonPrivy,
  useConfirmQueue,
} from "@fairmint/canton-privy-sdk/react";
import { createRoot } from "react-dom/client";

// The backend mounts `server.handle` here (see the README). Privy's tokens are sent by the hook.
const CANTON_URL = import.meta.env.VITE_CANTON_URL ?? "/api/canton";

/** The approval dialog. Every line is shown in full: this dialog is the user's only consent. */
function ApprovalDialog() {
  const { current, approve, reject } = useConfirmQueue();
  if (!current) return null;
  return (
    <dialog open key={current.id}>
      <h2>{current.title}</h2>
      <dl>
        {current.lines.map(([label, value], i) => (
          <div key={i}>
            <dt>{label}</dt>
            <dd style={{ overflowWrap: "anywhere" }}>{value}</dd>
          </div>
        ))}
      </dl>
      {/* Each answer names the request it answers: a stale click never settles another one. */}
      <button onClick={() => approve(current.id)}>Approve</button>
      <button onClick={() => reject(current.id)}>Reject</button>
    </dialog>
  );
}

function Wallet() {
  // Login, the user's `canton` wallet, the party and the CIP-0103 provider in one hook.
  const { snapshot, connect, onboard, provider, error } = useCantonPrivy({
    url: CANTON_URL,
  });

  async function whoAmI() {
    // Any CIP-0103 call works. `listAccounts` needs no signature.
    const accounts = await provider?.request({ method: "listAccounts" });
    console.log("accounts", accounts);
  }

  return (
    <main>
      <h1>Canton wallet</h1>
      <p>Step: {snapshot.phase}</p>
      {error && (
        <p role="alert">
          {error.code}: {error.message}
        </p>
      )}
      {snapshot.phase === "choose-party" && !snapshot.parties?.length && (
        <button onClick={() => onboard({ partyHint: "me" })}>
          Create party
        </button>
      )}
      {snapshot.phase === "ready" ? (
        <button onClick={whoAmI}>List accounts</button>
      ) : (
        <button onClick={connect} disabled={snapshot.busy}>
          Connect with Privy
        </button>
      )}
      <ApprovalDialog />
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <PrivyProvider appId={import.meta.env.VITE_PRIVY_APP_ID ?? ""}>
    <Wallet />
  </PrivyProvider>,
);
