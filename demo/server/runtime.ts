import {
  ed25519PublicKeyBase64ToSolanaAddress,
  normalizeEd25519PublicKeyForCanton,
  type CantonPrivyCip103Account,
  type CantonPrivyPartyResult,
  type CantonPrivySigningIntent,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  onboardCantonPrivyParty,
  type CantonPrivyCip103Response,
  type CantonPrivyManagedWallet,
  type PrivyManagedCantonPolicy,
} from "@fairmint/canton-privy-sdk/server";

// The package root is Node-only (server code); the page imports only the browser-safe wallets entry.
import { verifyWalletOwnership } from "@fairmint/canton-node-sdk";
import type { WalletOwnershipChallenge } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";

import {
  InMemoryAuthorizationKeyStore,
  InMemoryPrivyAdapter,
} from "./inMemoryPrivy.js";
import {
  createSimulationBackend,
  type SimulationAuth,
  type SimulationBackend,
} from "./simulationBackend.js";
import {
  OWNERSHIP_DOMAIN,
  OwnershipChallenges,
  type OwnershipVerdict,
} from "./ownershipChallenges.js";
import {
  SIMULATION_AUDIENCE,
  SIMULATION_NETWORK_ID,
  SimulationHttpError,
  SimulationLedger,
  noteCommand,
  readNoteCommand,
  type SimulationState,
} from "./simulationService.js";

export interface ManagedSigner {
  readonly controlMode: "server";
  readonly address: string;
  readonly publicKeyBase64: string;
  readonly policyId: string;
}

/** What the inspector shows for one operation. */
export interface OperationSummary {
  readonly kind: "party" | "transaction";
  readonly partyId: string;
  /** The party operation's ID, or the transaction's command ID. */
  readonly reference: string;
  readonly outcome: string;
  readonly updateId?: string;
}

export interface ManagedOperationResult {
  readonly operation: OperationSummary;
  readonly signer: ManagedSigner;
}

const MANAGED_PARTY_HINT = /^[a-z][a-z0-9-]{1,31}$/u;

/**
 * The managed wallet's policy: there is no user in the loop, so it judges every intent. It allows the creation of a
 * party with a demo hint and a note its own party creates, and denies everything else (other commands, messages).
 */
export const managedPolicy: PrivyManagedCantonPolicy = {
  id: "local-demo-policy-v1",
  privyPolicyIds: ["local-demo-raw-sign"],
  async authorize(intent: CantonPrivySigningIntent) {
    if (intent.kind === "party" && MANAGED_PARTY_HINT.test(intent.partyHint)) {
      return {
        allow: true,
        decisionId: `local-demo:${intent.prepared.operationId}`,
      };
    }
    if (intent.kind === "transaction") {
      const note = readNoteCommand(intent.command);
      if (note && note.owner === intent.partyId) {
        return {
          allow: true,
          decisionId: `local-demo:${intent.prepared.operationId}`,
        };
      }
    }
    return {
      allow: false,
      reason: "The request is outside the local simulation policy.",
    };
  },
};

export class SimulationRuntime {
  readonly ledger: SimulationLedger;
  readonly #authorizationKeys = new InMemoryAuthorizationKeyStore();
  readonly #privy = new InMemoryPrivyAdapter(this.#authorizationKeys);
  readonly #now: () => number;
  readonly #backend: Promise<SimulationBackend>;
  readonly #challenges: OwnershipChallenges;

  constructor(options: { readonly now?: () => number } = {}) {
    this.#now = options.now ?? Date.now;
    this.#challenges = new OwnershipChallenges({ now: this.#now });
    this.ledger = new SimulationLedger({
      now: this.#now,
      isManagedKey: (publicKeyBase64) =>
        this.#privy.hasWalletKey(publicKeyBase64),
    });
    this.#backend = createSimulationBackend(this.ledger, { now: this.#now });
  }

  /** The HTTP route the browser's fetch client posts to: session auth only. */
  async handleCanton(body: unknown): Promise<CantonPrivyCip103Response> {
    return (await this.#backend).handle(body, { type: "session" });
  }

  async createManagedParty(input: {
    readonly requestId: string;
    readonly partyHint: string;
  }): Promise<ManagedOperationResult> {
    const party: CantonPrivyPartyResult = await onboardCantonPrivyParty({
      wallet: this.#managedWallet(),
      allowCreate: true,
      audience: SIMULATION_AUDIENCE,
      backend: await this.#backend,
      auth: managedAuth,
      requestId: input.requestId,
      partyHint: input.partyHint,
      now: this.#now,
    });
    return {
      operation: {
        kind: "party",
        partyId: party.partyId,
        // A recovered party was found on the ledger: nothing was signed, so there is no receipt.
        reference: party.recovered ? party.partyId : party.receipt.operationId,
        outcome: party.outcome,
      },
      signer: this.#signer(party.publicKeyBase64),
    };
  }

  async recordManagedNote(input: {
    readonly requestId: string;
    readonly partyId: string;
    readonly note: string;
  }): Promise<ManagedOperationResult> {
    const provider = await createCantonPrivyCip103Provider({
      wallet: this.#managedWallet(),
      audience: SIMULATION_AUDIENCE,
      partyId: input.partyId,
      networkId: SIMULATION_NETWORK_ID,
      backend: await this.#backend,
      auth: managedAuth,
      now: this.#now,
    });
    const result = (await provider.request({
      method: "prepareExecuteAndWait",
      params: {
        commands: [noteCommand(input.partyId, input.note)],
        commandId: input.requestId,
      },
    })) as { tx: { commandId: string; payload: { updateId: string } } };
    const account = (await provider.request({
      method: "getPrimaryAccount",
    })) as { publicKey: string };
    return {
      operation: {
        kind: "transaction",
        partyId: input.partyId,
        reference: result.tx.commandId,
        outcome: "executed",
        updateId: result.tx.payload.updateId,
      },
      signer: this.#signer(
        normalizeEd25519PublicKeyForCanton(account.publicKey),
      ),
    };
  }

  /** The simulated registrar offers the party a mint (outside CIP-0103: the registrar acts, not the wallet). */
  faucetMintOffer(partyId: string, amount: number): { contractId: string } {
    return this.ledger.faucetMintOffer(partyId, amount);
  }

  /** Simulated alice offers the party a transfer (outside CIP-0103: alice acts, not the wallet). */
  faucetIncomingTransfer(
    partyId: string,
    amount: number,
  ): { contractId: string } {
    return this.ledger.faucetIncomingTransfer(partyId, amount);
  }

  /** A single-use ownership challenge for the party (node-sdk's `proveWalletOwnership` signs it). */
  ownershipChallenge(partyId: string): WalletOwnershipChallenge {
    if (!this.ledger.getState().parties.some((p) => p.partyId === partyId)) {
      throw new SimulationHttpError(404, "Create the party first.");
    }
    return this.#challenges.issue(partyId, SIMULATION_NETWORK_ID);
  }

  /**
   * Verify a proof for an issued challenge, once, with node-sdk's `verifyWalletOwnership` and every expected field the
   * server issued: the nonce, domain, network, validity window and party.
   */
  verifyOwnership(nonce: string, proof: unknown): OwnershipVerdict {
    const issued = this.#challenges.take(nonce);
    if (!issued) {
      return {
        verified: false,
        verifiedBy: "server",
        reason: "unknown-challenge",
        message: "The challenge is unknown, already used or expired.",
      };
    }
    const { challenge, partyId } = issued;
    const result = verifyWalletOwnership(proof, {
      expectedNonce: challenge.nonce,
      expectedDomain: OWNERSHIP_DOMAIN,
      expectedPartyId: partyId,
      ...(challenge.network !== undefined
        ? { expectedNetwork: challenge.network }
        : {}),
      expectedIssuedAt: challenge.issuedAt,
      expectedExpiresAt: challenge.expiresAt,
      now: new Date(this.#now()),
    });
    return result.verified
      ? { verified: true, verifiedBy: "server", partyId: result.partyId }
      : {
          verified: false,
          verifiedBy: "server",
          reason: result.reason,
          message: result.message,
        };
  }

  getState(): SimulationState {
    return this.ledger.getState();
  }

  reset(): SimulationState {
    this.#privy.reset();
    this.#authorizationKeys.reset();
    this.#challenges.clear();
    return this.ledger.reset();
  }

  #managedWallet(): CantonPrivyManagedWallet {
    return {
      kind: "privy-managed",
      resourceKey: "local-demo-managed-party",
      chainType: "solana",
      displayName: "Local demo managed wallet",
      authorizationKey: this.#authorizationKeys.get(),
      privy: this.#privy,
      policy: managedPolicy,
    };
  }

  #signer(publicKeyBase64: string): ManagedSigner {
    return {
      controlMode: "server",
      address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
      publicKeyBase64,
      policyId: managedPolicy.id,
    };
  }
}

/** Called only after the managed wallet passed its checks: the key it carries is the one checked against Privy. */
function managedAuth(account: CantonPrivyCip103Account): SimulationAuth {
  return { type: "managed", publicKeyBase64: account.publicKeyBase64 };
}
