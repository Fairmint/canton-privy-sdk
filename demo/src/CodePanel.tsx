import nodeSdkPageVerifier from "../integrations/node-sdk/pageVerifier.ts?raw";
import nodeSdkServer from "../integrations/node-sdk/server.ts?raw";
import nodeSdkWallet from "../integrations/node-sdk/wallet.ts?raw";
import walletSdkClient from "../integrations/wallet-sdk/client.ts?raw";
import walletSdkRoutes from "../integrations/wallet-sdk/routes.ts?raw";
import walletSdkServer from "../integrations/wallet-sdk/server.ts?raw";
import walletSdkWallet from "../integrations/wallet-sdk/wallet.ts?raw";
import livePrivyWallet from "./useLivePrivyWallet.ts?raw";
import {
  SDK_IDS,
  SDK_LABELS,
  type SdkId,
} from "../integrations/tokenWallet.js";
import { sdkChoiceHref } from "./sdkChoice";

const BROWSER_CODE = `import { connectCantonPrivy, userWallet } from "@fairmint/canton-privy-sdk/browser";
import { useCantonPrivy } from "@fairmint/canton-privy-sdk/react";
import { useCreateWallet, useSignRawHash } from "@privy-io/react-auth/extended-chains";
import { usePrivy } from "@privy-io/react-auth";

// With React: one hook runs sign-in, wallet, onboarding and the CIP-0103 provider.
const canton = useCantonPrivy({ url: "/api/canton", confirm: myConfirmDialog });
await canton.connect();
const provider = canton.provider; // a CIP-0103 provider for the user's party

// Without React: the same flow in four calls.
const connection = connectCantonPrivy({
  url: "/api/canton", // the route your server mounts; GET answers audience and networkId
  getHeaders: async () => ({ authorization: \`Bearer \${await getAccessToken()}\` }),
});
const { user } = usePrivy();
const { signRawHash } = useSignRawHash();
// Privy shows no UI for a raw-hash signature, so your dialog is the consent.
const wallet = userWallet({ user, signRawHash, confirm: myConfirmDialog });
const { partyId } = await connection.onboard(wallet); // once per user
const provider = await connection.connect(wallet, { partyId });

// Submit through any CIP-0103 client; the server's policy decides, Privy signs.
await provider.request({ method: "prepareExecuteAndWait", params });`;

/** The one line that differs between the two wirings (as in `examples/devnet-reference/server.ts`). */
const LEDGER_CLIENT: Readonly<
  Record<SdkId, { readonly imports: string; readonly ledgerApi: string }>
> = {
  "wallet-sdk": {
    imports: `import { LedgerProvider } from "@canton-network/wallet-sdk";`,
    ledgerApi: `// DA's ledger client. createLedgerApiFetch is the zero-dependency alternative.
  ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),`,
  },
  "node-sdk": {
    imports: `// examples/devnet-reference/node-sdk-transport.ts (20 lines over canton-node-sdk's LedgerJsonApiClient)
import { nodeSdkLedgerApi, nodeSdkLedgerClient } from "./node-sdk-transport.js";

const client = nodeSdkLedgerClient({ network: "devnet", apiUrl: baseUrl, token });`,
    ledgerApi: `// canton-node-sdk's ledger client. createLedgerApiFetch is the zero-dependency alternative.
  ledgerApi: nodeSdkLedgerApi(client),`,
  },
};

function serverCode(sdk: SdkId): string {
  const { imports, ledgerApi } = LEDGER_CLIENT[sdk];
  return `${imports}
import {
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  tokenStandardPolicy,
} from "@fairmint/canton-privy-sdk/server";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node"; // needs @privy-io/node

const server = await createCantonPrivyServer({
  ${ledgerApi}
  userId, // the participant user that prepares and executes
  audience,
  networkId: "canton:devnet",
  secret, // 32+ bytes, shared by every instance
  replayStore: createInMemoryCantonPrivyReplayStore(), // first line; the ledger refuses replays across instances
  authenticate: verifyPrivyRequest({ client: privy }), // Privy's access and identity tokens: { subject, identity }
  policy: {
    writes: () => true, // every caller authenticate verified may write; () => false serves reads only
    // The verified Privy identity's linked key (assertPrivyIdentityLinkedCantonKey) and your key-to-party record.
    account: async (caller, claimed) => accountOf(caller, claimed),
    commands: tokenStandardPolicy({ rules: [noteRule] }),
    party: { allow: allowParty },
  },
  synchronizerId,
  onError: (event) => log.warn("canton server", event), // the real cause, server-side only
});
// One route for GET and POST:
app.all("/api/canton", (req) => server.handle(req));`;
}

interface Source {
  readonly file: string;
  readonly source: string;
  /** The static build's stand-in for the app server: shown, but not part of what a real app writes. */
  readonly standIn?: true;
}

/**
 * The token-wallet source of each path, page half then app server half, imported raw so the panel shows exactly the
 * code that runs.
 */
const TOKEN_WALLET_SOURCES: Readonly<Record<SdkId, readonly Source[]>> = {
  "node-sdk": [
    { file: "demo/integrations/node-sdk/wallet.ts", source: nodeSdkWallet },
    { file: "demo/integrations/node-sdk/server.ts", source: nodeSdkServer },
    {
      file: "demo/integrations/node-sdk/pageVerifier.ts",
      source: nodeSdkPageVerifier,
      standIn: true,
    },
  ],
  "wallet-sdk": [
    { file: "demo/integrations/wallet-sdk/wallet.ts", source: walletSdkWallet },
    { file: "demo/integrations/wallet-sdk/client.ts", source: walletSdkClient },
    { file: "demo/integrations/wallet-sdk/server.ts", source: walletSdkServer },
    { file: "demo/integrations/wallet-sdk/routes.ts", source: walletSdkRoutes },
  ],
};

/** Lines that are neither blank nor comments. */
function codeLines(source: string): number {
  let inBlock = false;
  let count = 0;
  for (const raw of source.split("\n")) {
    const line = raw.trim();
    if (inBlock) {
      if (line.includes("*/")) inBlock = false;
      continue;
    }
    if (line.startsWith("/*")) {
      inBlock = !line.includes("*/");
      continue;
    }
    if (line === "" || line.startsWith("//")) continue;
    count += 1;
  }
  return count;
}

/** The exact integrator code behind the panels above, for a real app (not the playground). */
export function CodePanel({ sdk }: { readonly sdk: SdkId }) {
  const sources = TOKEN_WALLET_SOURCES[sdk];
  const counted = sources.filter(({ standIn }) => !standIn);
  const lines = counted.reduce((sum, { source }) => sum + codeLines(source), 0);
  const other = SDK_IDS.find((id) => id !== sdk) ?? sdk;
  return (
    <details className="panel code-panel">
      <summary>
        <span className="section-number">{"</>"}</span>
        <span>
          <strong>The integrator code ({SDK_LABELS[sdk]})</strong>
          <small>What these panels do, written for a real app</small>
        </span>
      </summary>
      <h3>Browser</h3>
      <pre>{BROWSER_CODE}</pre>
      <p className="code-caption">
        In live Privy mode this page builds the wallet as above, with{" "}
        <code>userWallet</code> over Privy&apos;s own hooks, in{" "}
        <code>demo/src/useLivePrivyWallet.ts</code>:
      </p>
      <pre>{livePrivyWallet}</pre>
      <h3>App server</h3>
      <pre>{serverCode(sdk)}</pre>
      <h3>Token wallet with {SDK_LABELS[sdk]}</h3>
      <p className="code-caption">
        {lines} lines of code (comments and blank lines left out) in{" "}
        {counted.map(({ file }) => file).join(", ")}.{" "}
        <a href={sdkChoiceHref(other)}>Open the {SDK_LABELS[other]} path</a> to
        compare.
      </p>
      {sources.map(({ file, source, standIn }) => (
        <div key={file}>
          <p className="code-caption">
            <code>{file}</code>
            {standIn
              ? " (static build only: a stand-in for the app server, not counted)"
              : null}
          </p>
          <pre>{source}</pre>
        </div>
      ))}
      <p className="quiet-copy">
        The Canton side of this page is simulated. For runs against a real
        DevNet, see <code>docs/devnet-evidence.md</code> in the repository.
      </p>
    </details>
  );
}
