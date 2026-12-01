import {
  DappSDK,
  type PrepareExecuteAndWaitResult,
  type PrepareExecuteParams,
} from "@canton-network/dapp-sdk";
import {
  createCantonPrivyConfirmQueue,
  createCantonPrivyFetchTransport,
  createCantonPrivyProviderAdapter,
  createCantonPrivySession,
  type CantonPrivyConfirmRequest,
} from "@fairmint/canton-privy-sdk/browser";
import { useIdentityToken, usePrivy } from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import { useEffect, useState, useSyncExternalStore } from "react";

import { loadBackendContext } from "./config";
import { sessionForAdapter } from "./session-shim";

// TODO(H2): replace with the Note choice from examples/daml once it lands (its package name, template and party).
const SAMPLE = JSON.stringify(
  {
    commands: [
      {
        CreateCommand: {
          templateId: "#canton-privy-examples:Note:Note",
          createArguments: { owner: "<your party id>", text: "hello" },
        },
      },
    ],
    disclosedContracts: [],
  },
  null,
  2,
);

/** The submission the user typed: `commands` and optional `disclosedContracts`, as dapp-sdk takes them. */
type DisclosedContracts = NonNullable<
  PrepareExecuteParams["disclosedContracts"]
>;

function readSubmission(text: string): {
  readonly commands: PrepareExecuteParams["commands"];
  readonly disclosedContracts?: DisclosedContracts;
} {
  const value: unknown = JSON.parse(text);
  if (typeof value !== "object" || value === null || !("commands" in value)) {
    throw new Error("Enter { commands: [...], disclosedContracts?: [...] }.");
  }
  const { commands, disclosedContracts } = value as Record<string, unknown>;
  if (!Array.isArray(commands) || commands.length === 0) {
    throw new Error("commands must be a non-empty array.");
  }
  if (disclosedContracts !== undefined && !Array.isArray(disclosedContracts)) {
    throw new Error("disclosedContracts must be an array.");
  }
  // The provider checks every command and disclosed contract before anything is signed.
  return {
    commands: commands as PrepareExecuteParams["commands"],
    ...(disclosedContracts === undefined
      ? {}
      : {
          disclosedContracts: disclosedContracts as DisclosedContracts,
        }),
  };
}

function ConfirmDialog(props: {
  readonly request: CantonPrivyConfirmRequest;
  readonly settle: (id: number, approved: boolean) => void;
}) {
  const { request, settle } = props;
  return (
    <dialog open aria-labelledby="confirm-title">
      <h2 id="confirm-title">{request.title}</h2>
      <dl>
        {request.lines.map(([label, value], index) => (
          <div key={index}>
            <dt>{label}</dt>
            <dd>
              <code>{value}</code>
            </dd>
          </div>
        ))}
      </dl>
      <button onClick={() => settle(request.id, false)}>Decline</button>
      <button onClick={() => settle(request.id, true)}>Approve and sign</button>
    </dialog>
  );
}

/** One confirm queue, session, adapter and dapp-sdk instance for the page. */
interface Page {
  readonly queue: ReturnType<typeof createCantonPrivyConfirmQueue>;
  readonly session: ReturnType<typeof createCantonPrivySession>;
  readonly adapter: ReturnType<typeof createCantonPrivyProviderAdapter>;
  readonly sdk: DappSDK;
  /** The Privy identity token the backend reads from `privy-id-token`. */
  readonly tokenRef: { current: string | null };
  /** Whether `sdk.init` has run for this page. */
  readonly initialized: { current: boolean };
}

function createPage(): Page {
  const queue = createCantonPrivyConfirmQueue();
  const tokenRef: { current: string | null } = { current: null };
  const session = createCantonPrivySession({
    transport: ({ signal }) =>
      createCantonPrivyFetchTransport({
        // Same-origin: Vite proxies `/api` to the backend (vite.config.ts).
        url: "/api/canton",
        signal,
        getHeaders: async (): Promise<Record<string, string>> => {
          const token = tokenRef.current;
          return token ? { "privy-id-token": token } : {};
        },
      }),
    // The backend's facts, as it answers them, so the page binds to the audience and network it verifies.
    loadContext: loadBackendContext,
    confirm: queue.confirm,
  });
  const adapter = createCantonPrivyProviderAdapter({
    session: sessionForAdapter(session),
    name: "Privy",
  });
  return {
    queue,
    session,
    adapter,
    sdk: new DappSDK(),
    tokenRef,
    initialized: { current: false },
  };
}

export function App() {
  // The page is created in an effect and disposed by that same effect's cleanup, so StrictMode's replayed
  // setup and cleanup (and a remount) always get a live session instead of one an earlier cleanup disposed.
  const [page, setPage] = useState<Page | null>(null);
  useEffect(() => {
    const next = createPage();
    setPage(next);
    return () => next.session.dispose();
  }, []);
  return page ? <Wallet page={page} /> : <p>Starting…</p>;
}

function Wallet(props: { readonly page: Page }) {
  const { page } = props;
  const { ready, authenticated, user, login, logout } = usePrivy();
  // examples/devnet-reference reads the Privy identity token (the user's linked wallets) from `privy-id-token`.
  const { identityToken } = useIdentityToken();
  const { signRawHash } = useSignRawHash();
  const { createWallet } = useCreateWallet();
  page.tokenRef.current = identityToken;

  useEffect(() => {
    page.session.update({
      ready,
      authenticated,
      user,
      signRawHash,
      createWallet,
    });
  }, [page, ready, authenticated, user, signRawHash, createWallet]);

  const confirm = useSyncExternalStore(
    page.queue.subscribe,
    page.queue.getSnapshot,
  );
  const [log, setLog] = useState<string[]>([]);
  const [submission, setSubmission] = useState(SAMPLE);
  const [busy, setBusy] = useState(false);
  const append = (line: string) => setLog((lines) => [...lines, line]);

  const step = async (label: string, run: () => Promise<string>) => {
    setBusy(true);
    try {
      append(`${label}: ${await run()}`);
    } catch (error) {
      append(
        `${label} failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    } finally {
      setBusy(false);
    }
  };

  const connect = () =>
    step("connect", async () => {
      if (!page.initialized.current) {
        // Only the Privy wallet in dapp-sdk's picker (no default gateways).
        await page.sdk.init({
          defaultAdapters: [],
          additionalAdapters: [page.adapter],
        });
        page.initialized.current = true;
      }
      const connection = await page.sdk.connect();
      const accounts = await page.sdk.listAccounts();
      return `${connection.isConnected ? "connected" : "not connected"} as ${accounts.map((a) => a.partyId).join(", ")}`;
    });

  const submit = () =>
    step("prepareExecuteAndWait", async () => {
      const { commands, disclosedContracts } = readSubmission(submission);
      const result: PrepareExecuteAndWaitResult =
        await page.sdk.prepareExecuteAndWait({
          commands,
          ...(disclosedContracts === undefined ? {} : { disclosedContracts }),
        });
      // The update id is what examples/devnet-reference's evidence script confirms on the ledger.
      return JSON.stringify(result.tx);
    });

  return (
    <main>
      <h1>dapp-sdk with the Privy wallet</h1>
      {!ready ? (
        <p>Loading Privy…</p>
      ) : !authenticated ? (
        <button onClick={login}>Log in with Privy</button>
      ) : (
        <>
          <p>
            Logged in as {user?.email?.address ?? user?.id}.{" "}
            <button onClick={() => void logout()}>Log out</button>
          </p>
          <button disabled={busy} onClick={() => void connect()}>
            Connect with dapp-sdk
          </button>
          <h2>Submission</h2>
          <textarea
            aria-label="commands and disclosed contracts (JSON)"
            rows={14}
            cols={80}
            value={submission}
            onChange={(event) => setSubmission(event.target.value)}
          />
          <p>
            <button disabled={busy} onClick={() => void submit()}>
              sdk.prepareExecuteAndWait
            </button>
          </p>
        </>
      )}
      <h2>Log</h2>
      <pre>{log.join("\n")}</pre>
      {confirm ? (
        <ConfirmDialog
          key={confirm.id}
          request={confirm}
          settle={page.queue.settle}
        />
      ) : null}
    </main>
  );
}
