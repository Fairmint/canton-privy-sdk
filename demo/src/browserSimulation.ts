import {
  bytesToBase64,
  deriveCantonPrivyStableId,
  ed25519PublicKeyBase64ToSolanaAddress,
  type CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";
import type { CantonPrivyBrowserTransport } from "@fairmint/canton-privy-sdk/browser";

import {
  CantonSimulationService,
  SIMULATION_AUDIENCE,
} from "../server/simulationService.js";
import type { ManagedOperationResult, SimulationState } from "./types";

const MANAGED_POLICY_ID = "local-demo-policy-v1";
const MANAGED_RESOURCE_KEY = "local-demo-managed-party";

interface BrowserManagedSigner {
  readonly walletId: string;
  readonly address: string;
  readonly publicKeyBase64: string;
  sign(payloadHex: string): Promise<string>;
}

/**
 * Runs the same in-memory Canton + Privy simulation entirely in the browser so the
 * static Pages build needs no `/api` server. It never touches
 * `@fairmint/canton-privy-sdk/server`: the managed signer is a browser-safe WebCrypto
 * mock, so no server-only key material or Privy code ships to the browser.
 */
export class BrowserSimulation {
  readonly #service = new CantonSimulationService();
  #managed: BrowserManagedSigner | null = null;

  readonly transport: CantonPrivyBrowserTransport = {
    prepareParty: async (input) =>
      this.#service.prepareParty({
        audience: input.audience,
        requestId: input.requestId,
        partyHint: input.partyHint,
        publicKeyBase64: input.publicKeyBase64,
        controlMode: "browser",
      }),
    submitOperation: async (input) =>
      this.#service.submit({
        operationId: input.operationId,
        requestId: input.requestId,
        bindingToken: input.bindingToken,
        publicKeyBase64: input.publicKeyBase64,
        signatureBase64: input.signatureBase64,
      }),
  };

  async getSimulationState(): Promise<SimulationState> {
    return this.#service.getState();
  }

  async resetSimulation(): Promise<SimulationState> {
    this.#managed = null;
    return this.#service.reset();
  }

  async prepareBrowserNote(input: {
    readonly requestId: string;
    readonly partyId: string;
    readonly publicKeyBase64: string;
    readonly note: string;
  }): Promise<CantonPrivyPreparedOperation> {
    return this.#service.prepareNote({
      audience: SIMULATION_AUDIENCE,
      requestId: input.requestId,
      partyId: input.partyId,
      publicKeyBase64: input.publicKeyBase64,
      note: input.note,
      controlMode: "browser",
    });
  }

  async createManagedParty(input: {
    readonly requestId: string;
    readonly partyHint: string;
  }): Promise<ManagedOperationResult> {
    const signer = await this.#managedSigner();
    const prepared = this.#service.prepareParty({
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
    const prepared = this.#service.prepareNote({
      audience: SIMULATION_AUDIENCE,
      requestId: input.requestId,
      partyId: input.partyId,
      note: input.note,
      publicKeyBase64: signer.publicKeyBase64,
      controlMode: "managed",
    });
    return this.#signAndSubmit(signer, prepared);
  }

  async #signAndSubmit(
    signer: BrowserManagedSigner,
    prepared: CantonPrivyPreparedOperation,
  ): Promise<ManagedOperationResult> {
    assertManagedPolicy(prepared);
    const signatureBase64 = await signer.sign(prepared.payloadHex);
    const receipt = await this.#service.submit({
      operationId: prepared.operationId,
      requestId: prepared.requestId,
      bindingToken: prepared.bindingToken,
      publicKeyBase64: signer.publicKeyBase64,
      signatureBase64,
    });
    return {
      prepared,
      receipt,
      signer: {
        controlMode: "server",
        walletId: signer.walletId,
        address: signer.address,
        publicKeyBase64: signer.publicKeyBase64,
        policyId: MANAGED_POLICY_ID,
      },
    };
  }

  async #managedSigner(): Promise<BrowserManagedSigner> {
    if (this.#managed) return this.#managed;
    const keyPair = (await globalThis.crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const rawPublicKey = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    const publicKeyBase64 = bytesToBase64(rawPublicKey);
    const signer: BrowserManagedSigner = {
      walletId: deriveCantonPrivyStableId("memory_wallet", [
        MANAGED_RESOURCE_KEY,
        publicKeyBase64,
      ]),
      address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64),
      publicKeyBase64,
      async sign(payloadHex) {
        const signature = new Uint8Array(
          await globalThis.crypto.subtle.sign(
            { name: "Ed25519" },
            keyPair.privateKey,
            toArrayBuffer(hexToBytes(payloadHex)),
          ),
        );
        return bytesToBase64(signature);
      },
    };
    this.#managed = signer;
    return signer;
  }
}

/**
 * Mirrors the managed policy enforced by the Node runtime: only the local
 * simulation audience, managed control mode, and known actions may be signed.
 */
function assertManagedPolicy(prepared: CantonPrivyPreparedOperation): void {
  const context = prepared.context;
  const action = context?.action;
  const allowedAction = action === "create-party" || action === "record-note";
  if (
    context?.audience !== SIMULATION_AUDIENCE ||
    context?.controlMode !== "managed" ||
    !allowedAction
  ) {
    throw new Error("The request is outside the local simulation policy.");
  }
}

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from({ length: hex.length / 2 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16),
  );
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}
