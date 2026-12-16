/**
 * The DevNet reference page: Privy login, then every ledger step signed by the user's own Privy `canton` wallet after
 * the user approved it in this page's dialog. Each step that lands on the ledger appends an `EVIDENCE {...}` line to the
 * log; scripts/record-evidence.ts confirms those update ids on the ledger. The line carries the wallet's public key and
 * each signature the wallet made during the step (the bytes signed and Privy's signature), so a reviewer can check the
 * key against the party ID and the signatures against the key without ledger access.
 *
 * It uses the browser entry's functions directly, not `useCantonPrivy` from `/react`: the page allocates and drives two
 * parties of one key (sender and receiver), while the hook's session holds one.
 */
import {
  getIdentityToken,
  useIdentityToken,
  usePrivy,
} from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import {
  createCantonPrivyConfirmQueue,
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
  createPrivyIdentityTokenReader,
  onboardCantonPrivyParty,
  userWallet,
  type CantonPrivyConfirmRequest,
  type CantonPrivyUserWallet,
  type Cip103Provider,
} from "@fairmint/canton-privy-sdk/browser";
import {
  CantonPrivyError,
  isCantonPrivyUserRejection,
  privyCantonWalletPublicKeyDer,
} from "@fairmint/canton-privy-sdk";
import { rawEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";

import { noteEditRule } from "../../daml/note-policy.js";
import { build, type BuiltCommand, type ReferenceConfig } from "./api.js";
import { noteCreateCommand, noteEditCommand } from "./note-commands.js";

/** The evidence steps, as scripts/record-evidence.ts reads them. */
type EvidenceStep =
  | "party-allocation"
  | "receiver-party"
  | "cc-receive"
  | "cc-send"
  | "cc-send-accept"
  | "non-cc-create"
  | "non-cc-choice";

/** An active Note of the party, as `/api/build/notes` answers it. */
interface Note {
  readonly contractId: string;
  readonly text: string;
}

interface Parties {
  readonly sender: string | null;
  readonly receiver: string | null;
}

/** The bytes the wallet signed (`0x` hex, as the SDK gave them to Privy) and Privy's signature. */
interface SignedHash {
  readonly hash: string;
  readonly signature: string;
}

/** Privy's signature answer as text: the answer itself or its `signature` field (hex or base64). */
/**
 * Privy's answer as the SDK reads it (`signature` and `data` wrappers, then a string, bytes or a byte array), so every
 * signature the SDK used is logged. A shape it can't read is logged as `unreadable`, which the recorder reports as a
 * failed signature instead of leaving it out.
 */
function signatureText(answer: unknown): string {
  let candidate = answer;
  for (let depth = 0; depth < 8; depth += 1) {
    if (typeof candidate === "object" && candidate !== null) {
      if ("signature" in candidate) {
        candidate = candidate.signature;
        continue;
      }
      if ("data" in candidate) {
        candidate = candidate.data;
        continue;
      }
    }
    if (typeof candidate === "string") return candidate;
    if (candidate instanceof Uint8Array) return `0x${hex(candidate)}`;
    if (candidate instanceof ArrayBuffer) {
      return `0x${hex(new Uint8Array(candidate))}`;
    }
    if (
      Array.isArray(candidate) &&
      candidate.every(
        (item) =>
          typeof item === "number" &&
          Number.isInteger(item) &&
          item >= 0 &&
          item <= 255,
      )
    ) {
      return `0x${hex(Uint8Array.from(candidate as number[]))}`;
    }
    break;
  }
  return "unreadable";
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function errorText(error: unknown): string {
  if (isCantonPrivyUserRejection(error)) return "Declined: nothing was signed.";
  return error instanceof Error ? error.message : "The step failed.";
}

function ConfirmDialog({
  request,
  onAnswer,
}: {
  readonly request: CantonPrivyConfirmRequest;
  readonly onAnswer: (id: number, approved: boolean) => void;
}) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-title"
      className="dialog"
    >
      <h2 id="confirm-title">{request.title}</h2>
      <dl>
        {request.lines.map(([label, value], index) => (
          <div key={index}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <button
        type="button"
        data-testid="approve"
        onClick={() => onAnswer(request.id, true)}
      >
        Approve and sign
      </button>
      <button
        type="button"
        data-testid="decline"
        onClick={() => onAnswer(request.id, false)}
      >
        Decline
      </button>
    </div>
  );
}

export function App({ config }: { readonly config: ReferenceConfig }) {
  const { ready, authenticated, user, login, logout } = usePrivy();
  const { createWallet } = useCreateWallet();
  const { signRawHash } = useSignRawHash();
  // Every signature the wallet makes in the current step, for its EVIDENCE line: Privy's signRawHash, wrapped. The SDK
  // verifies each signature against the wallet's key before it submits anything; this only records them.
  const signed = useRef<SignedHash[]>([]);
  const recordingSignRawHash = useCallback<
    CantonPrivyUserWallet["signRawHash"]
  >(
    async (input) => {
      // Bind to the step's list now: the SDK can give up on a slow Privy answer (timeout, abort) while Privy's call
      // keeps running, and a late answer must land in the abandoned step's list, not the next step's.
      const bucket = signed.current;
      const answer = await signRawHash(
        input as Parameters<typeof signRawHash>[0],
      );
      bucket.push({ hash: input.hash, signature: signatureText(answer) });
      return answer;
    },
    [signRawHash],
  );
  const { identityToken } = useIdentityToken();

  // The identity token goes to server.ts in the `privy-id-token` header; the reader avoids hammering Privy.
  const tokenRef = useRef(identityToken);
  tokenRef.current = identityToken;
  const userIdRef = useRef(user?.id ?? null);
  userIdRef.current = user?.id ?? null;
  const readIdentityToken = useMemo(
    () =>
      createPrivyIdentityTokenReader({
        current: () => tokenRef.current,
        fetch: getIdentityToken,
        userId: () => userIdRef.current,
      }),
    [],
  );
  useEffect(() => {
    readIdentityToken.userChanged(user?.id ?? null);
  }, [readIdentityToken, user?.id, authenticated]);
  const headers = useCallback(async (): Promise<Record<string, string>> => {
    const token = await readIdentityToken();
    return token ? { "privy-id-token": token } : {};
  }, [readIdentityToken]);
  const transport = useMemo(
    () =>
      createCantonPrivyFetchTransport({
        url: "/api/canton",
        getHeaders: headers,
        timeoutMs: 120_000,
      }),
    [headers],
  );

  // The app's own approval dialog: the only consent (Privy shows no UI for a canton raw-hash signature). The Note rule's
  // describer gives Note_Edit the app's own prompt ("Edit note"); every other command shows the SDK's description.
  const queue = useMemo(
    () => createCantonPrivyConfirmQueue({ describers: [noteEditRule] }),
    [],
  );
  // One queue for the page's lifetime: not disposed on unmount, which StrictMode simulates in development.
  const confirmRequest = useSyncExternalStore(
    queue.subscribe,
    queue.getSnapshot,
  );

  // The user's Privy `canton` embedded wallet, or null until they have one.
  const wallet = useMemo<CantonPrivyUserWallet | null>(() => {
    try {
      return userWallet({
        user,
        signRawHash: recordingSignRawHash,
        confirm: queue.confirm,
      });
    } catch (error) {
      if (
        error instanceof CantonPrivyError &&
        error.code === "NO_CANTON_WALLET"
      ) {
        return null;
      }
      throw error;
    }
  }, [user, recordingSignRawHash, queue]);
  // The wallet's raw Ed25519 key (hex): its fingerprint is the namespace of every party it allocates.
  const publicKey = useMemo<string | null>(() => {
    if (!wallet) return null;
    try {
      return hex(
        rawEd25519PublicKey(privyCantonWalletPublicKeyDer(wallet.privyWallet)),
      );
    } catch {
      return null;
    }
  }, [wallet]);

  const [parties, setParties] = useState<Parties>({
    sender: null,
    receiver: null,
  });
  const [senderHint, setSenderHint] = useState("reference-sender");
  const [receiverHint, setReceiverHint] = useState("reference-receiver");
  const [amount, setAmount] = useState("10");
  const [noteText, setNoteText] = useState("My first Canton note");
  const [newNoteText, setNewNoteText] = useState("Edited with my Privy wallet");
  const [notes, setNotes] = useState<readonly Note[]>([]);
  const [notesTruncated, setNotesTruncated] = useState(false);
  const [editCid, setEditCid] = useState("");
  const [log, setLog] = useState<readonly string[]>([]);
  const [busy, setBusy] = useState(false);
  const providers = useRef(new Map<string, Promise<Cip103Provider>>());
  useEffect(() => providers.current.clear(), [wallet, transport]);

  const append = useCallback(
    (line: string) => setLog((lines) => [...lines, line]),
    [],
  );
  const evidence = useCallback(
    (
      step: EvidenceStep,
      fields: { updateId: string | null; partyId: string; outcome?: string },
    ) =>
      append(
        `EVIDENCE ${JSON.stringify({
          step,
          walletKind: "user",
          wiring: config.wiring,
          ...fields,
          ...(publicKey !== null ? { publicKey } : {}),
          signatures: [...signed.current],
        })}`,
      ),
    [append, config.wiring, publicKey],
  );

  /** The party's CIP-0103 provider (one per party), connected. */
  const providerFor = useCallback(
    (partyId: string): Promise<Cip103Provider> => {
      if (!wallet) throw new Error("No Privy canton wallet yet.");
      let provider = providers.current.get(partyId);
      if (!provider) {
        provider = createCantonPrivyProvider({
          wallet,
          audience: config.audience,
          partyId,
          networkId: config.networkId,
          transport,
        }).then(async (created) => {
          await created.request({ method: "connect" });
          return created;
        });
        providers.current.set(partyId, provider);
      }
      return provider;
    },
    [wallet, transport, config.audience, config.networkId],
  );

  /** Submits a built command as `partyId`: backend prepare, the user's approval, Privy's signature, backend execute. */
  const submit = useCallback(
    async (partyId: string, built: BuiltCommand): Promise<string> => {
      const provider = await providerFor(partyId);
      const result = (await provider.request({
        method: "prepareExecuteAndWait",
        params: {
          commands: built.commands,
          disclosedContracts: built.disclosedContracts,
        },
      })) as { tx?: { payload?: { updateId?: unknown } } };
      const updateId = result.tx?.payload?.updateId;
      if (typeof updateId !== "string")
        throw new Error("The provider returned no update id.");
      return updateId;
    },
    [providerFor],
  );

  const run = useCallback(
    async (label: string, step: () => Promise<void>) => {
      setBusy(true);
      signed.current = [];
      append(`${label}...`);
      try {
        await step();
      } catch (error) {
        append(`${label} failed: ${errorText(error)}`);
      } finally {
        setBusy(false);
      }
    },
    [append],
  );

  const createPrivyWallet = () =>
    run("Create the Privy canton wallet", async () => {
      if (wallet) return;
      // `chainType: "canton"`: Privy's types may predate it; the SDK checks the wallet it gets.
      await createWallet({
        chainType: "canton" as Parameters<typeof createWallet>[0]["chainType"],
      });
    });

  const onboard = (role: "sender" | "receiver") =>
    run(
      role === "sender" ? "Allocate the party" : "Allocate the receiver party",
      async () => {
        if (!wallet) throw new Error("No Privy canton wallet yet.");
        const result = await onboardCantonPrivyParty({
          wallet,
          audience: config.audience,
          transport,
          partyHint: role === "sender" ? senderHint : receiverHint,
        });
        setParties((current) => ({ ...current, [role]: result.partyId }));
        evidence(role === "sender" ? "party-allocation" : "receiver-party", {
          updateId: null,
          partyId: result.partyId,
          outcome: result.outcome,
        });
      },
    );

  const receive = () =>
    run("Receive CC (DevNet tap)", async () => {
      const sender = parties.sender;
      if (!sender) throw new Error("Allocate the party first.");
      const built = await build<BuiltCommand>(
        "tap",
        { partyId: sender, amount },
        await headers(),
      );
      evidence("cc-receive", {
        updateId: await submit(sender, built),
        partyId: sender,
      });
    });

  const send = () =>
    run("Send CC (TransferFactory_Transfer)", async () => {
      const { sender, receiver } = parties;
      if (!sender || !receiver) throw new Error("Allocate both parties first.");
      const built = await build<BuiltCommand>(
        "transfer",
        { sender, recipient: receiver, amount },
        await headers(),
      );
      evidence("cc-send", {
        updateId: await submit(sender, built),
        partyId: sender,
      });
    });

  const accept = () =>
    run("Accept the transfer as the receiver", async () => {
      const receiver = parties.receiver;
      if (!receiver) throw new Error("Allocate the receiver party first.");
      const { pending } = await build<{
        pending: readonly { contractId: string }[];
      }>("pending", { partyId: receiver }, await headers());
      const instruction = pending[0];
      if (!instruction)
        throw new Error(
          "No pending transfer for the receiver (a preapproval may have completed it).",
        );
      const built = await build<BuiltCommand>(
        "accept",
        { partyId: receiver, transferInstructionCid: instruction.contractId },
        await headers(),
      );
      evidence("cc-send-accept", {
        updateId: await submit(receiver, built),
        partyId: receiver,
      });
    });

  /** The sender's active notes; selects the first when the selected one is gone (edited or archived). */
  const refreshNotes = useCallback(
    async (partyId: string) => {
      const answer = await build<{
        notes: readonly Note[];
        truncated: boolean;
      }>("notes", { partyId }, await headers());
      setNotes(answer.notes);
      setNotesTruncated(answer.truncated);
      setEditCid((current) =>
        answer.notes.some((note) => note.contractId === current)
          ? current
          : (answer.notes[0]?.contractId ?? ""),
      );
    },
    [headers],
  );

  const createNote = () =>
    run("Create a note (non-CC)", async () => {
      const sender = parties.sender;
      if (!sender) throw new Error("Allocate the party first.");
      evidence("non-cc-create", {
        updateId: await submit(sender, {
          commands: [noteCreateCommand(sender, noteText)],
          disclosedContracts: [],
        }),
        partyId: sender,
      });
      await refreshNotes(sender).catch((error: unknown) =>
        append(`Reading the notes failed: ${errorText(error)}`),
      );
    });

  const editNote = () =>
    run("Edit the note (Note_Edit)", async () => {
      const sender = parties.sender;
      if (!sender) throw new Error("Allocate the party first.");
      if (!editCid) throw new Error("Create a note first.");
      evidence("non-cc-choice", {
        updateId: await submit(sender, {
          commands: [noteEditCommand(editCid, newNoteText)],
          disclosedContracts: [],
        }),
        partyId: sender,
      });
      await refreshNotes(sender).catch((error: unknown) =>
        append(`Reading the notes failed: ${errorText(error)}`),
      );
    });

  if (!ready) return <p>Loading Privy...</p>;

  return (
    <main>
      <h1>canton-privy-sdk DevNet reference</h1>
      <p>
        Network <code>{config.networkId}</code>, server wiring{" "}
        <code data-testid="wiring">{config.wiring}</code>.
      </p>

      <section>
        <h2>1. Connect with Privy</h2>
        {authenticated ? (
          <>
            <p>Signed in as {user?.id}.</p>
            <button type="button" onClick={() => void logout()}>
              Log out
            </button>
          </>
        ) : (
          <button type="button" data-testid="login" onClick={() => login()}>
            Log in
          </button>
        )}
        {authenticated && !wallet ? (
          <button
            type="button"
            data-testid="create-wallet"
            disabled={busy}
            onClick={() => void createPrivyWallet()}
          >
            Create my Privy canton wallet
          </button>
        ) : null}
        {wallet ? (
          <p>Privy canton wallet {wallet.privyWallet.address}</p>
        ) : null}
      </section>

      <section>
        <h2>2. Onboarding (party allocation)</h2>
        <label>
          Party hint (public and permanent: never personal data){" "}
          <input
            value={senderHint}
            onChange={(event) => setSenderHint(event.target.value)}
          />
        </label>
        <button
          type="button"
          data-testid="onboard"
          disabled={busy || !wallet}
          onClick={() => void onboard("sender")}
        >
          Allocate my party
        </button>
        <p data-testid="sender-party">{parties.sender ?? "No party yet."}</p>
        <label>
          Receiver hint (a second party of the same Privy key){" "}
          <input
            value={receiverHint}
            onChange={(event) => setReceiverHint(event.target.value)}
          />
        </label>
        <button
          type="button"
          data-testid="onboard-receiver"
          disabled={busy || !wallet}
          onClick={() => void onboard("receiver")}
        >
          Allocate the receiver party
        </button>
        <p data-testid="receiver-party">
          {parties.receiver ?? "No receiver party yet."}
        </p>
      </section>

      <section>
        <h2>3. Canton Coin</h2>
        <label>
          Amount (CC){" "}
          <input
            value={amount}
            onChange={(event) => setAmount(event.target.value)}
          />
        </label>
        <button
          type="button"
          data-testid="receive"
          disabled={busy || !parties.sender}
          onClick={() => void receive()}
        >
          Receive CC (DevNet tap)
        </button>
        <button
          type="button"
          data-testid="send"
          disabled={busy || !parties.sender || !parties.receiver}
          onClick={() => void send()}
        >
          Send CC to the receiver
        </button>
        <button
          type="button"
          data-testid="accept"
          disabled={busy || !parties.receiver}
          onClick={() => void accept()}
        >
          Accept as the receiver
        </button>
      </section>

      <section>
        <h2>4. Non-CC choice (a Note)</h2>
        <p>
          examples/daml&apos;s <code>canton-privy-note</code> package (its DAR
          uploaded to the participant): create a note as your party, then edit
          it with <code>Note_Edit</code>.
        </p>
        <label>
          Note text (on the ledger: never personal data){" "}
          <input
            value={noteText}
            onChange={(event) => setNoteText(event.target.value)}
          />
        </label>
        <button
          type="button"
          data-testid="note-create"
          disabled={busy || !parties.sender}
          onClick={() => void createNote()}
        >
          Create the note
        </button>
        <button
          type="button"
          data-testid="note-refresh"
          disabled={busy || !parties.sender}
          onClick={() => {
            const sender = parties.sender;
            if (sender) void run("Read my notes", () => refreshNotes(sender));
          }}
        >
          Read my notes
        </button>
        <label>
          Note to edit{" "}
          <select
            data-testid="note-select"
            value={editCid}
            onChange={(event) => setEditCid(event.target.value)}
          >
            {notes.map((note) => (
              <option key={note.contractId} value={note.contractId}>
                {note.text}
              </option>
            ))}
          </select>
        </label>
        {notesTruncated && (
          <p data-testid="notes-truncated">
            Showing the first {notes.length} notes; the party has more.
          </p>
        )}
        <label>
          New text{" "}
          <input
            value={newNoteText}
            onChange={(event) => setNewNoteText(event.target.value)}
          />
        </label>
        <button
          type="button"
          data-testid="note-edit"
          disabled={busy || !parties.sender || !editCid}
          onClick={() => void editNote()}
        >
          Edit the note
        </button>
      </section>

      <section>
        <h2>Log</h2>
        <pre data-testid="log">{log.join("\n")}</pre>
        <button
          type="button"
          onClick={() => {
            const url = URL.createObjectURL(
              new Blob([`${log.join("\n")}\n`], { type: "text/plain" }),
            );
            const link = document.createElement("a");
            link.href = url;
            link.download = "page-log.txt";
            link.click();
            URL.revokeObjectURL(url);
          }}
        >
          Download the log (for scripts/record-evidence.ts)
        </button>
      </section>

      {confirmRequest ? (
        <ConfirmDialog request={confirmRequest} onAnswer={queue.settle} />
      ) : null}
    </main>
  );
}
