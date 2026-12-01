const BROWSER_CODE = `import { createWallet, proveWalletOwnership } from "@fairmint/canton-node-sdk/wallets";
import {
  createCantonPrivyProvider,
  createCantonPrivyFetchTransport,
  onboardCantonPrivyParty,
  privyCantonEmbeddedWallets,
  type CantonPrivyUserWallet,
} from "@fairmint/canton-privy-sdk/browser";
import { describeCantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";

import { useCreateWallet, useSignRawHash } from "@privy-io/react-auth/extended-chains";

// The user's Privy canton embedded wallet (create it once with createWallet({ chainType: "canton" })): its address is
// the key's Canton fingerprint, and the party ID is <hint>::<address>.
const [privyWallet] = privyCantonEmbeddedWallets(user); // usePrivy().user.linkedAccounts
const { signRawHash } = useSignRawHash();
// The annotation keeps the literal kind, and types the confirm callback's intent.
const wallet: CantonPrivyUserWallet<typeof privyWallet> = {
  kind: "user",
  privyWallet,
  signRawHash, // Privy shows no UI for a raw-hash signature...
  appConfirm: (intent) => myConfirmDialog(describeCantonPrivySigningIntent(intent)), // ...so your dialog is the consent
};
const transport = createCantonPrivyFetchTransport({
  url: "/api/canton",
  getHeaders: async () => ({ authorization: \`Bearer \${await getAccessToken()}\` }),
});

// 1. Once per user, outside CIP-0103: create the party whose key is the Privy wallet.
const { partyId } = await onboardCantonPrivyParty({ wallet, audience, transport, requestId, partyHint });

// 2. The CIP-0103 provider for that party.
const provider = await createCantonPrivyProvider({
  wallet, audience, partyId, networkId: "canton:devnet", transport,
});

// 3. A token wallet over it: CIP-56 and DA Utility Registry actions.
const tokenWallet = createWallet({ provider, partyId, network: "devnet" }); // DA's registry API for DevNet
const state = await tokenWallet.loadState(); // holdings, balances, transfer offers, mint offers: one snapshot
const mintOffer = state.mintOffers[0];
if (mintOffer) await tokenWallet.acceptMintOffer(mintOffer.contractId);

const plan = await tokenWallet.planTransfer({ receiver, instrumentId, amount: "10", memo: "Lunch" });
// plan.kind is "direct" or "offer": show it, then submit exactly that plan once the user confirms.
await plan.submit();

// Each write changes the ledger: read a fresh snapshot before acting on offers.
const { transferOffers } = await tokenWallet.loadState();
const outgoing = transferOffers.outgoing[0];
if (outgoing) await tokenWallet.withdrawTransferOffer(outgoing.contractId); // the sender takes it back
const incoming = transferOffers.incoming[0];
if (incoming) {
  // The receiver either accepts or rejects; either one consumes the offer.
  if (wantIt) await tokenWallet.acceptTransferOffer(incoming.contractId);
  else await tokenWallet.rejectTransferOffer(incoming.contractId);
}

// Ownership: your server issues the challenge and verifies the proof (verifyWalletOwnership).
const proof = await proveWalletOwnership({ provider, partyId, network: "devnet" }, { challenge });`;

const SERVER_CODE = `import {
  tokenStandardPolicy,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  createLedgerApiFetch,
} from "@fairmint/canton-privy-sdk/server";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node"; // needs @privy-io/node

const server = await createCantonPrivyServer({
  // Any Ledger JSON API client with request(): DA's LedgerProvider, or the built-in fetch client. The built-in ports
  // forward the replay-guarding deduplication period.
  ledgerApi: createLedgerApiFetch({ url: ledgerApiUrl, token: participantToken }),
  userId, // the participant user that prepares and executes
  audience,
  networkId: "canton:devnet",
  secret, // 32+ bytes, shared by every instance
  replayStore: createInMemoryCantonPrivyReplayStore(), // first line; the ledger refuses replays across instances
  authenticate: verifyPrivyRequest({ client: privy }), // Privy's access and identity tokens: { subject, identity }
  policy: {
    writes: () => true, // deny by default: () => false serves reads only
    // The verified Privy identity's linked key (assertPrivyIdentityLinkedCantonKey) and your key-to-party record.
    account: async (caller, claimed) => accountOf(caller, claimed),
    // Omit it for the token wallet alone; here the app adds its note.
    commands: tokenStandardPolicy({ rules: [noteRule] }),
    party: { allow: allowParty },
  },
  synchronizerId,
  onError: (event) => log.warn("canton server", event), // the real cause, server-side only
});
// One route for GET and POST:
app.all("/api/canton", (req) => server.handle(req));`;

/** The exact integrator code behind the panels above, for a real app (not the simulation). */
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
        Also available, not simulated here: <code>tokenWallet.requestBurn</code>{" "}
        (a DA burn request) and{" "}
        <code>tokenWallet.createTransferPreapproval</code> (a DA transfer
        preapproval), both allowed by the token-wallet rules.
      </p>
    </details>
  );
}
