/**
 * The DevNet reference page: Privy login, then every ledger step signed by the user's own Privy `canton` wallet after
 * the user approved it in this page's dialog. Each step that lands on the ledger appends an `EVIDENCE {...}` line to the
 * log; scripts/record-evidence.ts confirms those update ids on the ledger.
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
} from "@fairmint/canton-privy-sdk";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";

import { build, type BuiltCommand, type ReferenceConfig } from "./api.js";

/** The evidence steps, as scripts/record-evidence.ts reads them. */
type EvidenceStep =
  | "party-allocation"
  | "receiver-party"
  | "cc-receive"
  | "cc-send"
  | "cc-send-accept"
  | "non-cc-choice";

interface Parties {
  readonly sender: string | null;
  readonly receiver: string | null;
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

  // The app's own approval dialog: the only consent (Privy shows no UI for a canton raw-hash signature).
  const queue = useMemo(() => createCantonPrivyConfirmQueue(), []);
  // One queue for the page's lifetime: not disposed on unmount, which StrictMode simulates in development.
  const confirmRequest = useSyncExternalStore(
    queue.subscribe,
    queue.getSnapshot,
  );

  // The user's Privy `canton` embedded wallet, or null until they have one.
  const wallet = useMemo<CantonPrivyUserWallet | null>(() => {
    try {
      return userWallet({ user, signRawHash, confirm: queue.confirm });
    } catch (error) {
      if (
        error instanceof CantonPrivyError &&
        error.code === "NO_CANTON_WALLET"
      ) {
        return null;
      }
      throw error;
    }
  }, [user, signRawHash, queue]);

  const [parties, setParties] = useState<Parties>({
    sender: null,
    receiver: null,
  });
  const [senderHint, setSenderHint] = useState("reference-sender");
  const [receiverHint, setReceiverHint] = useState("reference-receiver");
  const [amount, setAmount] = useState("10");
  const [noteCommand, setNoteCommand] = useState(() =>
    config.noteChoice
      ? JSON.stringify(
          {
            ExerciseCommand: {
              templateId: config.noteChoice.templateId,
              contractId: "<the Note contract id>",
              choice: config.noteChoice.choice,
              choiceArgument: {},
            },
          },
          null,
          2,
        )
      : "",
  );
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
        `EVIDENCE ${JSON.stringify({ step, walletKind: "user", wiring: config.wiring, ...fields })}`,
      ),
    [append, config.wiring],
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

  // TODO(H2): replace the pasted command with H2's examples/daml Note builder and its `describe` rule.
  const noteChoice = () =>
    run("Exercise the non-CC choice", async () => {
      const sender = parties.sender;
      if (!sender) throw new Error("Allocate the party first.");
      const command = JSON.parse(noteCommand) as Record<string, unknown>;
      evidence("non-cc-choice", {
        updateId: await submit(sender, {
          commands: [command],
          disclosedContracts: [],
        }),
        partyId: sender,
      });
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
        <h2>4. Non-CC choice</h2>
        {config.noteChoice ? (
          <>
            <p>
              TODO(H2): H2&apos;s examples/daml Note choice. Until it lands, the
              server allows exactly <code>{config.noteChoice.templateId}</code>{" "}
              <code>{config.noteChoice.choice}</code>.
            </p>
            <textarea
              rows={10}
              cols={80}
              value={noteCommand}
              onChange={(event) => setNoteCommand(event.target.value)}
            />
            <button
              type="button"
              data-testid="note-choice"
              disabled={busy || !parties.sender}
              onClick={() => void noteChoice()}
            >
              Exercise it
            </button>
          </>
        ) : (
          <p>
            TODO(H2): set NOTE_TEMPLATE_ID and NOTE_CHOICE on the server
            (H2&apos;s examples/daml is not landed yet).
          </p>
        )}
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
