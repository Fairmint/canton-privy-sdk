import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";
import {
  ensurePrivyManagedCantonSigner,
  type PrivyManagedCantonPolicy,
  type PrivyServerCantonSigner,
} from "@fairmint/canton-privy-sdk/server";

import {
  InMemoryAuthorizationKeyStore,
  InMemoryPrivyAdapter,
} from "./inMemoryPrivy.js";
import {
  CantonSimulationService,
  SIMULATION_AUDIENCE,
  toSigningRequest,
  type SimulationState,
} from "./simulationService.js";

export interface ManagedOperationResult {
  readonly prepared: CantonPrivyPreparedOperation;
  readonly receipt: CantonPrivyOperationReceipt;
  readonly signer: {
    readonly controlMode: "server";
    readonly walletId: string;
    readonly address: string;
    readonly publicKeyBase64: string;
    readonly policyId: string;
  };
}

const managedPolicy: PrivyManagedCantonPolicy = {
  id: "local-demo-policy-v1",
  privyPolicyIds: ["local-demo-raw-sign"],
  async authorize(request) {
    const context = request.context;
    const allowedAction =
      context?.action === "create-party" || context?.action === "record-note";
    if (
      context?.audience !== SIMULATION_AUDIENCE ||
      context?.controlMode !== "managed" ||
      !allowedAction
    ) {
      return {
        allow: false,
        reason: "The request is outside the local simulation policy.",
      };
    }
    return {
      allow: true,
      decisionId: `local-demo:${request.operationId}`,
    };
  },
};

export class SimulationRuntime {
  readonly service: CantonSimulationService;
  readonly #authorizationKeys = new InMemoryAuthorizationKeyStore();
  readonly #privy = new InMemoryPrivyAdapter(this.#authorizationKeys);
  readonly #now: () => number;

  constructor(options: { readonly now?: () => number } = {}) {
    this.#now = options.now ?? Date.now;
    this.service = new CantonSimulationService({ now: this.#now });
  }

  async createManagedParty(input: {
    readonly requestId: string;
    readonly partyHint: string;
  }): Promise<ManagedOperationResult> {
    const signer = await this.#managedSigner();
    const prepared = this.service.prepareParty({
      audience: SIMULATION_AUDIENCE,
      requestId: input.requestId,
      partyHint: input.partyHint,
      publicKeyBase64: signer.publicKeyBase64,
      controlMode: "managed",
    });
    return this.#signAndSubmit(signer, prepared);
  }

  async recordManagedNote(input: {
    readonly requestId: string;
    readonly partyId: string;
    readonly note: string;
  }): Promise<ManagedOperationResult> {
    const signer = await this.#managedSigner();
    const prepared = this.service.prepareNote({
      audience: SIMULATION_AUDIENCE,
      requestId: input.requestId,
      partyId: input.partyId,
      note: input.note,
      publicKeyBase64: signer.publicKeyBase64,
      controlMode: "managed",
    });
    return this.#signAndSubmit(signer, prepared);
  }

  getState(): SimulationState {
    return this.service.getState();
  }

  reset(): SimulationState {
    this.#privy.reset();
    this.#authorizationKeys.reset();
    return this.service.reset();
  }

  async #managedSigner(): Promise<PrivyServerCantonSigner> {
    return ensurePrivyManagedCantonSigner({
      resourceKey: "local-demo-managed-party",
      chainType: "solana",
      displayName: "Local demo managed signer",
      authorizationKey: this.#authorizationKeys.get(),
      privy: this.#privy,
      policy: managedPolicy,
      allowCreate: true,
      now: this.#now,
    });
  }

  async #signAndSubmit(
    signer: PrivyServerCantonSigner,
    prepared: CantonPrivyPreparedOperation,
  ): Promise<ManagedOperationResult> {
    const signature = await signer.signCantonPayload(
      toSigningRequest(prepared),
    );
    const receipt = await this.service.submit({
      operationId: prepared.operationId,
      requestId: prepared.requestId,
      bindingToken: prepared.bindingToken,
      publicKeyBase64: signer.publicKeyBase64,
      signatureBase64: signature.signatureBase64,
    });
    return {
      prepared,
      receipt,
      signer: {
        controlMode: "server",
        walletId: signer.wallet.walletId,
        address: signer.wallet.address,
        publicKeyBase64: signer.publicKeyBase64,
        policyId: signer.policyId,
      },
    };
  }
}
