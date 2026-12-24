import {
  DappSDK,
  type PrepareExecuteParams,
  type StatusEvent,
} from "@canton-network/dapp-sdk";
import {
  isCantonPrivyUserRejection,
  type CantonProviderError,
} from "@fairmint/canton-privy-sdk";
import {
  connectCantonPrivy,
  createCantonPrivyConfirmQueue,
  createCantonPrivyProviderAdapter,
  createCantonPrivySession,
  createPrivyIdentityTokenReader,
  type CantonPrivyConfirmRequest,
} from "@fairmint/canton-privy-sdk/browser";
import {
  getIdentityToken,
  useIdentityToken,
  usePrivy,
} from "@privy-io/react-auth";
import {
  useCreateWallet,
  useSignRawHash,
} from "@privy-io/react-auth/extended-chains";
import { useEffect, useState, useSyncExternalStore } from "react";

/**
 * `?picker` opens dapp-sdk's wallet picker, for an app that offers other wallets too. Without it, Privy is the only wallet
 * and `connect()` goes straight to it: the picker is a separate window, and would cover this page's approval dialog.
 */
const PICKER = new URLSearchParams(window.location.search).has("picker");

/** examples/daml's Note, which the reference backend's policy allows for the caller's own party. */
const sample = (owner: string) =>
  JSON.stringify(
    {
      commands: [
        {
          CreateCommand: {
            templateId: "#canton-privy-note:Note:Note",
            createArguments: { owner, text: "hello" },
          },
        },
      ],
      disclosedContracts: [],
    },
    null,
    2,
  );

/** What a failure means for the user. dapp-sdk passes the provider's errors on as they are. */
function explain(error: unknown): string {
  if (isCantonPrivyUserRejection(error)) return "declined, nothing was sent";
  const { message, outcome } = error as CantonProviderError;
  switch (outcome) {
    case "unknown":
      // Sending it again could execute it twice: look the outcome up first (docs/integration-guide.md).
      return `${message} It may have executed: look it up before you send it again.`;
    case "rejected":
      return `${message} It did not execute.`;
    default:
      return message;
  }
}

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

/** What Privy's hooks answered on the last render, for the session's callbacks. */
interface Privy {
  readonly getAccessToken: () => Promise<string | null>;
  readonly identityToken: string | null;
  readonly userId: string | null;
}

function createPage() {
  const queue = createCantonPrivyConfirmQueue();
  const privy: { current: Privy } = {
    current: {
      getAccessToken: async () => null,
      identityToken: null,
      userId: null,
    },
  };
  // `getIdentityToken` fetches the user from Privy each time, and Privy soon answers 429: the hook's token comes first.
  const identityToken = createPrivyIdentityTokenReader({
    current: () => privy.current.identityToken,
    fetch: getIdentityToken,
    userId: () => privy.current.userId,
  });
  const backend = connectCantonPrivy({
    // Same-origin: Vite proxies `/api` to the backend (vite.config.ts).
    url: "/api/canton",
    // Both of Privy's tokens, as `verifyPrivyRequest` reads them.
    getHeaders: async (): Promise<Record<string, string>> => {
      const [access, identity] = await Promise.all([
        privy.current.getAccessToken(),
        identityToken(),
      ]);
      return {
        ...(access ? { authorization: `Bearer ${access}` } : {}),
        ...(identity ? { "privy-id-token": identity } : {}),
      };
    },
  });
  const session = createCantonPrivySession({
    transport: () => backend.transport,
    // The audience and network the backend verifies.
    loadContext: (signal) => backend.config({ signal }),
    confirm: queue.confirm,
    identityTokenReader: identityToken,
  });
  const adapter = createCantonPrivyProviderAdapter({ session, name: "Privy" });
  return {
    queue,
    session,
    privy,
    sdk: new DappSDK(),
    // `defaultAdapters` replaces dapp-sdk's own list of wallets.
    options: { defaultAdapters: [adapter], skipPicker: !PICKER },
  };
}
type Page = ReturnType<typeof createPage>;

export function App() {
  // Created in an effect and disposed by its cleanup, so StrictMode's replayed effects (and a remount) get a live
  // session.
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
  const { ready, authenticated, user, login, logout, getAccessToken } =
    usePrivy();
  const { signRawHash } = useSignRawHash();
  const { createWallet } = useCreateWallet();
  const { identityToken } = useIdentityToken();
  page.privy.current = {
    getAccessToken,
    identityToken,
    userId: user?.id ?? null,
  };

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
  const [partyId, setPartyId] = useState<string | null>(null);
  const [submission, setSubmission] = useState("");
  const [busy, setBusy] = useState(false);
  const append = (line: string) => setLog((lines) => [...lines, line]);

  /** The connected account's party, from dapp-sdk; the sample command names it as the owner. */
  const showAccount = async () => {
    const [account] = await page.sdk.listAccounts();
    setPartyId(account?.partyId ?? null);
    if (account) setSubmission(sample(account.partyId));
  };

  // A returning user's connection is restored here, with no prompt. A logout, or another user, ends it.
  useEffect(() => {
    if (!ready || !authenticated) return;
    let current = true;
    const onStatus = ({ connection }: StatusEvent) => {
      if (!connection.isConnected) setPartyId(null);
    };
    void (async () => {
      await page.sdk.init(page.options);
      if (!current) return;
      await page.sdk.onStatusChanged(onStatus);
      if (!current) {
        await page.sdk.removeOnStatusChanged(onStatus);
        return;
      }
      const { isConnected } = await page.sdk.isConnected();
      if (current && isConnected) await showAccount();
    })().catch((error: unknown) => append(`restore: ${explain(error)}`));
    return () => {
      current = false;
      setPartyId(null);
      void page.sdk.removeOnStatusChanged(onStatus);
    };
  }, [page, ready, authenticated, user?.id]);

  const step = async (label: string, run: () => Promise<string>) => {
    setBusy(true);
    try {
      append(`${label}: ${await run()}`);
    } catch (error) {
      append(`${label}: ${explain(error)}`);
    } finally {
      setBusy(false);
    }
  };

  const connect = () =>
    step("connect", async () => {
      await page.sdk.connect(page.options);
      await showAccount();
      return "connected";
    });

  const submit = () =>
    step("prepareExecuteAndWait", async () => {
      const { tx } = await page.sdk.prepareExecuteAndWait(
        readSubmission(submission),
      );
      // The update id is what examples/devnet-reference's evidence script confirms on the ledger.
      return JSON.stringify(tx);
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
          {partyId === null ? (
            <button disabled={busy} onClick={() => void connect()}>
              Connect with dapp-sdk
            </button>
          ) : (
            <p style={{ overflowWrap: "anywhere" }}>Party: {partyId}</p>
          )}
          <h2>Submission</h2>
          <textarea
            aria-label="commands and disclosed contracts (JSON)"
            rows={14}
            cols={80}
            value={submission}
            onChange={(event) => setSubmission(event.target.value)}
          />
          <p>
            <button
              disabled={busy || partyId === null}
              onClick={() => void submit()}
            >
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
