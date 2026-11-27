const BROWSER_CODE = `import { createWallet, proveWalletOwnership } from "@fairmint/canton-node-sdk/wallets";
import {
  createCantonPrivyCip103Provider,
  createCantonPrivyFetchClient,
  onboardCantonPrivyParty,
  privyCantonEmbeddedWallets,
  type CantonPrivyUserSignedWallet,
} from "@fairmint/canton-privy-sdk/browser";
import { describeCantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";

import { useCreateWallet, useSignRawHash } from "@privy-io/react-auth/extended-chains";

// The user's Privy canton embedded wallet (create it once with createWallet({ chainType: "canton" })): its address is
// the key's Canton fingerprint, and the party ID is <hint>::<address>.
const [privyWallet] = privyCantonEmbeddedWallets(user); // usePrivy().user.linkedAccounts
const { signRawHash } = useSignRawHash();
// The annotation keeps the literal kind, and types the confirm callback's intent.
const wallet: CantonPrivyUserSignedWallet<typeof privyWallet> = {
  kind: "user-signed",
  privyWallet,
  signRawHash, // Privy shows no UI for a raw-hash signature...
  appConfirm: (intent) => myConfirmDialog(describeCantonPrivySigningIntent(intent)), // ...so your dialog is the consent
};
const backend = createCantonPrivyFetchClient({
  url: "/api/canton",
  getHeaders: async () => ({ authorization: \`Bearer \${await getAccessToken()}\` }),
});

// 1. Once per user, outside CIP-0103: create the party whose key is the Privy wallet.
const { partyId } = await onboardCantonPrivyParty({ wallet, audience, backend, requestId, partyHint });

// 2. The CIP-0103 provider for that party.
const provider = await createCantonPrivyCip103Provider({
  wallet, audience, partyId, networkId: "canton:devnet", backend,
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
  cantonPrivyTokenWalletPolicy,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
} from "@fairmint/canton-privy-sdk/server";
import { createNodeSdkCip103Ledger } from "@fairmint/canton-privy-sdk/node-sdk"; // needs @fairmint/canton-node-sdk

const ledger = createNodeSdkCip103Ledger({ ledgerClient, userId }); // forwards the replay-guarding deduplication period
const backend = await createCantonPrivyCip103Backend({
  audience,
  secret, // 32+ bytes, shared by every instance
  replayStore: createInMemoryCantonPrivyReplayStore(), // first line; the ledger refuses replays across instances
  ledger,
  // The verified Privy identity's linked key (assertPrivyIdentityLinkedCantonKey) and your key-to-party record.
  resolveAccount: async (auth, claimed) => accountOf(auth, claimed),
  // Omit it for the token wallet alone; here the app adds its note.
  authorizeCommand: cantonPrivyTokenWalletPolicy({ ledger, rules: [noteRule] }),
  synchronizerId,
  onboarding: { ledger: partyLedger, authorizeParty },
  onError: (event) => log.warn("canton backend", event), // the real cause, server-side only
});
// One POST route, after authenticating the caller:
app.post("/api/canton", async (req, res) => {
  const reply = await backend.handle(req.body, await authenticate(req));
  res.status(reply.status).json(reply.body);
});`;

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
