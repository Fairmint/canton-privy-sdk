import { DappClient } from "@canton-network/dapp-sdk";
import {
  isCantonPrivyUserRejection,
  type CantonProviderError,
} from "@fairmint/canton-privy-sdk";
import { PrivyProvider } from "@privy-io/react-auth";
import { useMemo, useState } from "react";
import {
  useCantonPrivy,
  useConfirmQueue,
} from "@fairmint/canton-privy-sdk/react";
import { createRoot } from "react-dom/client";

// The backend mounts `server.handle` here. The dev server proxies /api to it (vite.config.ts). Set VITE_CANTON_URL for a
// backend on another origin that answers CORS. The hook sends Privy's tokens.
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
  // Login, the user's `canton` wallet, the party and the CIP-0103 provider in one hook. Call it once: a larger app shares
  // the result through a React context.
  const { snapshot, connect, onboard, provider, error } = useCantonPrivy({
    url: CANTON_URL,
  });

  // Canton's dapp-sdk over the user's wallet: the hook's provider is a CIP-0103 provider, which DappClient takes as it is.
  const dapp = useMemo(
    () => (provider ? new DappClient(provider) : null),
    [provider],
  );

  const [result, setResult] = useState("");

  // One transaction: the user approves it in the dialog, their Privy wallet signs it, the backend submits it.
  async function createNote() {
    if (!dapp) return;
    try {
      const { tx } = await dapp.prepareExecuteAndWait({
        commands: [
          {
            CreateCommand: {
              templateId: "#canton-privy-note:Note:Note",
              createArguments: { owner: snapshot.partyId, text: "Hello" },
            },
          },
        ],
      });
      setResult(`Executed: ${tx.payload.updateId}`);
    } catch (cause) {
      if (isCantonPrivyUserRejection(cause)) return;
      const { message, outcome } = cause as CantonProviderError;
      // `unknown`: it may have executed. Look it up before sending it again.
      setResult(`${message} (${outcome})`);
    }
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
      {snapshot.phase === "choose-party" &&
        !snapshot.busy &&
        !snapshot.parties?.length && (
          <button onClick={() => onboard({ partyHint: "me" })}>
            Create party
          </button>
        )}
      {snapshot.phase === "ready" ? (
        <>
          <p style={{ overflowWrap: "anywhere" }}>Party: {snapshot.partyId}</p>
          <button onClick={createNote}>Create a note</button>
        </>
      ) : (
        <button onClick={connect} disabled={snapshot.busy}>
          Connect with Privy
        </button>
      )}
      <p role="status">{result}</p>
      <ApprovalDialog />
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <PrivyProvider appId={import.meta.env.VITE_PRIVY_APP_ID ?? ""}>
    <Wallet />
  </PrivyProvider>,
);
