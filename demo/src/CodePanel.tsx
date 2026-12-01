// TODO(H1,H2,H3): names below follow handoff-01..04 contracts; reconcile in the final pass.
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

const SERVER_CODE = `import { LedgerProvider } from "@canton-network/wallet-sdk";
import {
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  tokenStandardPolicy,
} from "@fairmint/canton-privy-sdk/server";

const server = await createCantonPrivyServer({
  // DA's ledger client. createLedgerApiFetch is the zero-dependency alternative.
  ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),
  userId,
  audience,
  networkId: "canton:devnet",
  secret, // 32+ bytes, shared by every instance
  replayStore: createInMemoryCantonPrivyReplayStore(), // first line; the ledger refuses replays across instances
  authenticate, // the verified Privy session: { subject, identity }
  policy: {
    writes: (caller) => caller.signedIn, // deny by default
    account: async (caller, claimed) => accountOf(caller, claimed),
    commands: tokenStandardPolicy({ rules: [noteRule] }),
    party: { allow: allowParty },
  },
  synchronizerId,
  onError: (event) => log.warn("canton server", event), // the real cause, server-side only
});
// One route for GET and POST:
app.all("/api/canton", (req) => server.handle(req));`;

/** The exact integrator code behind the panels above, for a real app (not the playground). */
export function CodePanel() {
  return (
    <details className="panel code-panel">
      <summary>
        <span className="section-number">{"</>"}</span>
        <span>
          <strong>The integrator code</strong>
          <small>What these panels do, written for a real app</small>
        </span>
      </summary>
      <h3>Browser</h3>
      <pre>{BROWSER_CODE}</pre>
      <h3>App server</h3>
      <pre>{SERVER_CODE}</pre>
      <p className="quiet-copy">
        This page is a playground (simulation). For runs against a real DevNet,
        see <code>docs/devnet-evidence.md</code> in the repository.
      </p>
    </details>
  );
}
