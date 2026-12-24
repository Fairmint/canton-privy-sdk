import { DappSDK } from "@canton-network/dapp-sdk";
import {
  DappProvider,
  useAccounts,
  useConnection,
  usePrepareExecuteAndWait,
} from "@canton-network/dapp-sdk-react";
import {
  isCantonPrivyUserRejection,
  type CantonProviderError,
} from "@fairmint/canton-privy-sdk";
import { createCantonPrivyProviderAdapter } from "@fairmint/canton-privy-sdk/browser";
import {
  useCantonPrivy,
  useConfirmQueue,
} from "@fairmint/canton-privy-sdk/react";
import { PrivyProvider } from "@privy-io/react-auth";
import { useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";

/** Makes the user's Privy wallet the one wallet of dapp-sdk-react's hooks. Everything below it is plain dapp-sdk-react. */
function CantonWallet({ children }: { readonly children: ReactNode }) {
  // The backend mounts `server.handle` here. The dev server proxies /api to it (vite.config.ts).
  const { session } = useCantonPrivy({
    url: import.meta.env.VITE_CANTON_URL ?? "/api/canton",
  });
  // One per mount: dapp-sdk's shared default would keep the adapter of an earlier mount.
  const [sdk] = useState(() => new DappSDK());
  const [options] = useState(() => ({
    defaultAdapters: [createCantonPrivyProviderAdapter({ session })],
    skipPicker: true,
  }));
  return (
    <DappProvider sdk={sdk} options={options}>
      {children}
    </DappProvider>
  );
}

/** The approval dialog. Every line is shown in full: this dialog is the user's only consent. */
function ApprovalDialog() {
  const { current, approve, reject } = useConfirmQueue();
  if (!current) return null;
  return (
    <dialog open key={current.id} aria-labelledby="approval-title">
      <h2 id="approval-title">{current.title}</h2>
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

function describe(error: Error): string {
  if (isCantonPrivyUserRejection(error)) return "Declined. Nothing was sent.";
  // `unknown`: it may have executed. Look it up before sending it again.
  const { message, outcome } = error as CantonProviderError;
  return outcome === undefined ? message : `${message} (${outcome})`;
}

function App() {
  const { isConnected, isInitialized, connect, disconnect, error } =
    useConnection();
  const { primaryAccount } = useAccounts();
  const note = usePrepareExecuteAndWait();
  const failure = note.error ?? error;
  // It may have executed: no second try until you have looked it up (docs/outcomes.md).
  const unknown =
    (note.error as CantonProviderError | undefined)?.outcome === "unknown";

  return (
    <main>
      <h1>Canton wallet</h1>
      {isConnected && primaryAccount ? (
        <>
          <p style={{ overflowWrap: "anywhere" }}>
            Party: {primaryAccount.partyId}
          </p>
          <button
            disabled={note.isPending || unknown}
            onClick={() =>
              note.mutate({
                commands: [
                  {
                    CreateCommand: {
                      templateId: "#canton-privy-note:Note:Note",
                      createArguments: {
                        owner: primaryAccount.partyId,
                        text: "Hello",
                      },
                    },
                  },
                ],
              })
            }
          >
            Create a note
          </button>
          <button onClick={() => void disconnect()}>Disconnect</button>
        </>
      ) : (
        <button disabled={!isInitialized} onClick={() => void connect()}>
          Connect with Privy
        </button>
      )}
      {note.data && (
        <p role="status">Executed: {note.data.tx.payload.updateId}</p>
      )}
      {failure && <p role="alert">{describe(failure)}</p>}
      <ApprovalDialog />
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <PrivyProvider appId={import.meta.env.VITE_PRIVY_APP_ID ?? ""}>
    <CantonWallet>
      <App />
    </CantonWallet>
  </PrivyProvider>,
);
