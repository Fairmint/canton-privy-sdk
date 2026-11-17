/**
 * The app server's side of the simulation: the SDK's real CIP-0103 backend over the in-memory participant. One backend
 * serves both wallet kinds. Browser-safe, so the static build runs it in the page.
 */
import {
  allowCantonPrivyCip103Choices,
  createCantonPrivyCip103Backend,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyCip103Backend,
} from "@fairmint/canton-privy-sdk/server";

import {
  NOTE_TEMPLATE_ID,
  SIMULATION_AUDIENCE,
  SIMULATION_SYNCHRONIZER_ID,
  type SimulationLedger,
} from "./simulationService.js";

/**
 * Who calls the backend. The HTTP route passes `session` (a real app passes the verified Privy identity); only the
 * server's managed provider passes `managed`, never anything read from a request.
 */
export type SimulationAuth =
  | { readonly type: "session" }
  | { readonly type: "managed"; readonly publicKeyBase64: string };

export type SimulationBackend = CantonPrivyCip103Backend<SimulationAuth>;

const PARTY_HINT_PATTERN = /^[a-z][a-z0-9-]{1,31}$/u;

export async function createSimulationBackend(
  ledger: SimulationLedger,
  options: { readonly now?: () => number } = {},
): Promise<SimulationBackend> {
  const notesOnly = allowCantonPrivyCip103Choices([
    { templateId: NOTE_TEMPLATE_ID, create: true },
  ]);
  return createCantonPrivyCip103Backend<SimulationAuth>({
    audience: SIMULATION_AUDIENCE,
    // A fresh binding secret per process: the simulation keeps nothing across restarts.
    secret: globalThis.crypto.getRandomValues(new Uint8Array(32)),
    replayStore: createInMemoryCantonPrivyReplayStore(),
    ...(options.now ? { now: options.now } : {}),
    ledger: ledger.transactions,
    // The simulation has no identity provider: a session may act as the key it claims. A real app checks the verified
    // Privy identity (`assertPrivyIdentityLinkedSolanaKey`) and its own key-to-party record here.
    resolveAccount: async (auth, claimed) =>
      auth.type === "session" ||
      auth.publicKeyBase64 === claimed.publicKeyBase64
        ? claimed
        : null,
    authorizeCommand: notesOnly,
    synchronizerId: SIMULATION_SYNCHRONIZER_ID,
    onboarding: {
      ledger: ledger.parties,
      authorizeParty: ({ partyHint }) => PARTY_HINT_PATTERN.test(partyHint),
    },
  });
}
