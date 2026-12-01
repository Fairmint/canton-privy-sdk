/**
 * The app server's side of the simulation: the SDK's real server over the in-memory participant. One server serves
 * both wallet kinds. Browser-safe, so the static build runs it in the page.
 */
import {
  tokenStandardPolicy,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyServer,
  type CantonPrivyServerWalletAdapter,
} from "@fairmint/canton-privy-sdk/server";

import {
  NOTE_TEMPLATE_ID,
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
  SIMULATION_SYNCHRONIZER_ID,
  type SimulationLedger,
} from "./simulationService.js";

/**
 * Who calls the server. The HTTP route passes `session` (a real app passes the verified Privy identity); only the
 * server's own wallet passes `managed`, never anything read from a request.
 */
export type SimulationAuth =
  | { readonly type: "session" }
  | { readonly type: "managed"; readonly publicKeyDer: string };

export type SimulationServer = CantonPrivyServer<SimulationAuth>;

const PARTY_HINT_PATTERN = /^[a-z][a-z0-9-]{1,31}$/u;

export async function createSimulationServer(
  ledger: SimulationLedger,
  options: {
    readonly now?: () => number;
    /** Privy's server-wallet API (in memory), for the server wallet. The page has none. */
    readonly privy?: CantonPrivyServerWalletAdapter;
  } = {},
): Promise<SimulationServer> {
  return createCantonPrivyServer<SimulationAuth>({
    audience: SIMULATION_AUDIENCE,
    networkId: SIMULATION_NETWORK_ID,
    // A fresh binding secret per process: the simulation keeps nothing across restarts.
    secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
    // In memory: fine for one simulation process. A real app with several instances (or serverless) needs a durable
    // replay store shared by every instance, or a replayed submission could run twice.
    replayStore: createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ledger: ledger.transactions,
    parties: ledger.parties,
    ...(options.privy ? { privy: options.privy } : {}),
    synchronizerId: SIMULATION_SYNCHRONIZER_ID,
    policy: {
      // The simulation has no sign-in: every session may write. A real app allows only its signed-in users.
      writes: () => true,
      // The simulation has no identity provider: a session may act as the key it claims. A real app checks the
      // verified Privy identity (`assertPrivyIdentityLinkedCantonKey`) and its own key-to-party record here.
      account: async (auth, claimed) =>
        auth.type === "session" || auth.publicKeyDer === claimed.publicKeyDer
          ? claimed
          : null,
      // Deny by default: the demo's own note, plus the token-wallet actions both SDK paths send (node-sdk's createWallet
      // and DA wallet-sdk's builders), each with its argument check (the SDK's default policy, unchanged). Nothing else
      // is prepared.
      commands: tokenStandardPolicy({
        rules: [{ templateId: NOTE_TEMPLATE_ID, create: true }],
        ...(options.now ? { now: options.now } : {}),
      }),
      party: {
        allow: ({ partyHint }) => PARTY_HINT_PATTERN.test(partyHint),
      },
    },
  });
}
