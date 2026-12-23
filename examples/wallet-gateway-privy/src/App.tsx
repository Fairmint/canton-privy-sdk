/**
 * Connects to the Wallet Gateway, shows the party, and sends transactions through it: test Canton Coin for the party, a
 * Canton Coin transfer, a new Note, and the Note_Edit choice on it. The user approves each one in the Gateway's window.
 */
import type { Wallet } from "@canton-network/dapp-sdk";
import { useState } from "react";

import {
  noteCreateCommand,
  noteEditCommand,
} from "../../devnet-reference/src/note-commands.js";
import {
  connect,
  newestNote,
  submit,
  tapSubmission,
  transferSubmission,
} from "./gateway";

export function App() {
  const [wallets, setWallets] = useState<readonly Wallet[] | null>(null);
  const [partyId, setPartyId] = useState("");
  const [recipient, setRecipient] = useState("");
  const [amount, setAmount] = useState("1.0");
  const [text, setText] = useState("hello");
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState<readonly string[]>([]);

  const step = async (label: string, run: () => Promise<string>) => {
    setBusy(true);
    let line: string;
    try {
      line = `${label}: ${await run()}`;
    } catch (error) {
      // wallet-sdk and dapp-sdk also throw plain objects.
      line = `${label} failed: ${error instanceof Error ? error.message : JSON.stringify(error)}`;
    }
    setLog((lines) => [...lines, line]);
    setBusy(false);
  };

  const onConnect = () =>
    step("connect", async () => {
      const found = await connect();
      setWallets(found);
      setPartyId(found[0]?.partyId ?? "");
      return `${String(found.length)} parties`;
    });
  const onTap = () =>
    step("tap update", async () =>
      submit(partyId, await tapSubmission(partyId, "100.0")),
    );
  const onTransfer = () =>
    step("transfer update", async () =>
      submit(
        partyId,
        await transferSubmission({ sender: partyId, recipient, amount }),
      ),
    );
  const onCreate = () =>
    step("create update", () =>
      submit(partyId, { commands: [noteCreateCommand(partyId, text)] }),
    );
  const onEdit = () =>
    step("edit update", async () => {
      const contractId = await newestNote(partyId);
      if (contractId === null) throw new Error("Create a note first.");
      return submit(partyId, { commands: [noteEditCommand(contractId, text)] });
    });

  const wallet = wallets?.find((candidate) => candidate.partyId === partyId);
  return (
    <main>
      <h1>Wallet Gateway with Privy keys</h1>
      <button disabled={busy} onClick={() => void onConnect()}>
        {wallets === null ? "Connect to the Gateway" : "Reload parties"}
      </button>
      {wallets?.length === 0 ? (
        <p>
          No party yet. Create one in the Gateway, with the signing provider
          Privy, then reload.
        </p>
      ) : null}
      {wallet ? (
        <>
          <p>
            <label>
              Party{" "}
              <select
                value={partyId}
                onChange={(event) => setPartyId(event.target.value)}
              >
                {wallets?.map((candidate) => (
                  <option key={candidate.partyId}>{candidate.partyId}</option>
                ))}
              </select>
            </label>{" "}
            on {wallet.networkId}, signed by{" "}
            <code>{wallet.signingProviderId}</code>
          </p>
          <h2>Canton Coin</h2>
          <p>
            <button disabled={busy} onClick={() => void onTap()}>
              Get 100 test CC
            </button>
          </p>
          <label>
            To party{" "}
            <input
              value={recipient}
              onChange={(event) => setRecipient(event.target.value.trim())}
            />
          </label>{" "}
          <label>
            Amount{" "}
            <input
              value={amount}
              onChange={(event) => setAmount(event.target.value.trim())}
            />
          </label>{" "}
          <button
            disabled={busy || recipient === ""}
            onClick={() => void onTransfer()}
          >
            Send
          </button>
          <h2>Write a note</h2>
          <label>
            Text{" "}
            <input
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
          </label>{" "}
          <button disabled={busy} onClick={() => void onCreate()}>
            Create a note
          </button>{" "}
          <button disabled={busy} onClick={() => void onEdit()}>
            Edit the newest note
          </button>
        </>
      ) : null}
      <h2>Log</h2>
      <pre>{log.join("\n")}</pre>
    </main>
  );
}
