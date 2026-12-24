# Send and receive tokens

Show a user's balance, send Canton Coin or any CIP-56 token, and accept or reject what they receive, with Canton's
`@canton-network/wallet-sdk`. It continues the [quickstart](../README.md#quickstart).

```mermaid
sequenceDiagram
    actor U as User
    participant P as Your page
    participant T as Your tokens route
    participant C as Canton route (this SDK)
    P->>T: send 10 to bob
    T->>T: is this party the caller's?
    T-->>P: command and disclosed contracts (wallet-sdk)
    P->>C: provider: prepare
    P->>U: approve?
    U-->>P: yes, and Privy signs
    P->>C: provider: execute
```

wallet-sdk reads the ledger with your participant user, so it runs on your server. It only builds commands here: the user
still approves and signs each one in the page, through the same provider as before.

## 1. The server route

The participant user can read every party it hosts. So the route checks that the party is the caller's **before** it reads
or builds anything.

<!-- docs-typecheck: prelude
import type { PrivyClient } from "@privy-io/node";
declare const privy: PrivyClient; -->

```ts
// app/api/tokens/route.ts, beside app/api/canton/route.ts. `privy` is the same PrivyClient.
import { SDK } from "@canton-network/wallet-sdk";
import { verifyPrivyRequest } from "@fairmint/canton-privy-sdk/privy-node";

const registryUrl = process.env.REGISTRY_URL!; // the token's registry. For Canton Coin on DevNet: Scan's /api/scan
const INSTRUMENT = "Amulet"; // Canton Coin's instrument ID

const auth = {
  method: "client_credentials",
  configUrl: process.env.LEDGER_OIDC_CONFIG_URL!,
  credentials: {
    clientId: process.env.LEDGER_CLIENT_ID!,
    clientSecret: process.env.LEDGER_CLIENT_SECRET!,
    audience: process.env.LEDGER_AUDIENCE!,
    scope: undefined,
  },
} as const;

const createSdk = () =>
  SDK.create({
    ledgerClientUrl: process.env.LEDGER_API_URL!,
    auth,
    token: { registries: [registryUrl], auth, registryAuth: "none" },
  });
let sdk: ReturnType<typeof createSdk> | undefined;
/** Created on the first request. A failed start is tried again. */
const walletSdk = () =>
  (sdk ??= createSdk().catch((error: unknown) => {
    sdk = undefined;
    throw error;
  }));

// Without personalWalletsOnly, a member of an organization could read the organization's holdings here.
const authenticate = verifyPrivyRequest({
  client: privy,
  personalWalletsOnly: true,
});

type Action =
  | { type: "wallet" }
  | { type: "send"; recipient: string; amount: string; memo?: string }
  | { type: "accept" | "reject" | "withdraw"; transferId: string };

export async function POST(request: Request): Promise<Response> {
  const caller = await authenticate(request);
  if (!caller) return new Response(null, { status: 401 });
  const { partyId, action } = (await request.json()) as {
    partyId: string;
    action: Action;
  };
  // A party ID ends in its key's fingerprint, and Privy says which keys are the caller's own.
  const owned = caller.identity.cantonWallets.some(({ address }) =>
    partyId.endsWith(`::${address}`),
  );
  if (!owned) return new Response(null, { status: 403 });

  const { utxos, transfer } = (await walletSdk()).token.v1;
  switch (action.type) {
    case "wallet": {
      const [holdings, pending] = await Promise.all([
        utxos.list({ partyId, includeLocked: false }),
        transfer.pending(partyId),
      ]);
      return Response.json({
        holdings: holdings.map(({ interfaceViewValue: h }) => ({
          instrument: h.instrumentId,
          amount: h.amount,
        })),
        transfers: pending.map(({ contractId, interfaceViewValue: t }) => ({
          transferId: contractId,
          incoming: t.transfer.receiver === partyId,
          sender: t.transfer.sender,
          receiver: t.transfer.receiver,
          instrument: t.transfer.instrumentId,
          amount: t.transfer.amount,
        })),
      });
    }
    case "send": {
      const [command, disclosedContracts] = await transfer.create({
        sender: partyId,
        recipient: action.recipient,
        amount: action.amount,
        instrumentId: INSTRUMENT,
        registryUrl,
        memo: action.memo ?? "",
      });
      return Response.json({ commands: [command], disclosedContracts });
    }
    case "accept":
    case "reject":
    case "withdraw": {
      const [command, disclosedContracts] = await transfer[action.type]({
        transferInstructionCid: action.transferId,
        registryUrl,
      });
      return Response.json({ commands: [command], disclosedContracts });
    }
    default:
      return new Response(null, { status: 400 });
  }
}
```

The provider's own checks do not depend on this route: the server's command policy judges each command again, and
refuses a transfer from any party but the caller's.

## 2. The page

```ts
import { getAccessToken } from "@privy-io/react-auth";
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "@fairmint/canton-privy-sdk";
import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

/** `useIdentityToken().identityToken`, read where you render. */
type IdentityToken = string | null;

async function tokens<T>(
  identityToken: IdentityToken,
  partyId: string,
  action: object,
): Promise<T> {
  const response = await fetch("/api/tokens", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${await getAccessToken()}`,
      "privy-id-token": identityToken ?? "",
    },
    body: JSON.stringify({ partyId, action }),
  });
  if (!response.ok) throw new Error(`tokens: HTTP ${response.status}`);
  return (await response.json()) as T;
}

/** Balance and open transfers. */
export const readWallet = (identityToken: IdentityToken, partyId: string) =>
  tokens<{
    holdings: { instrument: { admin: string; id: string }; amount: string }[];
    transfers: { transferId: string; incoming: boolean; amount: string }[];
  }>(identityToken, partyId, { type: "wallet" });

/** Sends, accepts, rejects or withdraws. The user approves it in your dialog. */
export async function submit(
  provider: Cip103Provider, // from useCantonPrivy
  identityToken: IdentityToken,
  partyId: string, // snapshot.partyId
  commandId: string, // your stored ID for this payment or answer
  action: object, // { type: "send", recipient, amount } or { type: "accept", transferId }
) {
  const built = await tokens<{
    commands: Cip103Command[];
    disclosedContracts: Cip103DisclosedContract[];
  }>(identityToken, partyId, action);
  const { DappClient } = await import("@canton-network/dapp-sdk");
  return new DappClient(provider).prepareExecuteAndWait({
    commandId,
    ...built,
  });
}
```

## Good to know

- **Read the identity token from Privy's `useIdentityToken` hook,** not with `getIdentityToken()` on each request. That
  function fetches the user from Privy every time, and Privy soon answers 429.
- **A transfer is usually an offer.** It completes when the receiver accepts, unless they set up a preapproval. Until
  then the sender can `withdraw` it.
- **A balance is a sum.** Add the amounts of one instrument (`admin` and `id` together) with a decimal library, never as
  JavaScript numbers. Two issuers can use the same `id`.
- **Never send twice.** Store `commandId` with the payment before the user signs. After an unknown outcome, look it up
  first ([Outcomes](outcomes.md)).
- **Another token** changes `REGISTRY_URL` and `INSTRUMENT`. Its registry may disclose contracts your policy does not know
  yet: [name them](token-standard.md#other-registries).
- **Many holdings.** The participant caps one list (200 contracts by default). Pass `continueUntilCompletion: true` to
  `utxos.list` for a party with more.

The code compiles against wallet-sdk 1.9.0 with TypeScript's `strict` on, which wallet-sdk's types need. CI does not run
a token transfer on a ledger. This page was run by hand on a LocalNet with a real Privy login: balance, accept, reject,
send and withdraw. That run left out `personalWalletsOnly`.
[`examples/devnet-reference`](../examples/devnet-reference/README.md) sends and accepts Canton Coin the same way.
