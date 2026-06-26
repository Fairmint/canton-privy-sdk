import type { CantonPrivyWalletCandidate } from "@fairmint/canton-privy-sdk";

export type DemoStep = "connect" | "party" | "transfer" | "send";

export interface PreparedOperation {
  readonly operationTitle: string;
  readonly partyId: string;
  readonly payload: Record<string, unknown>;
  readonly preparedAt: string;
  readonly preparedHashHex: string;
}

export interface SubmittedOperation {
  readonly acceptedAt: string;
  readonly checks: readonly {
    readonly label: string;
    readonly value: string;
  }[];
  readonly updateId: string;
  readonly verified: boolean;
}

export interface CreatedParty {
  readonly createdAt: string;
  readonly partyId: string;
  readonly providerPartyId: string;
  readonly publicKeyFingerprint: string;
  readonly signerAddress: string;
  readonly synchronizerId: string;
  readonly updateId: string;
}

export interface MockTransferInstruction {
  readonly amount: string;
  readonly contractId: string;
  readonly instrumentId: string;
  readonly memo: string;
  readonly receiverPartyId: string;
  readonly senderPartyId?: string;
  readonly templateId: string;
  readonly transferPreapprovalContractId: string;
}

export interface MockBalanceSnapshot {
  readonly fetchedAt: string;
  readonly lockedBalance: string;
  readonly partyId: string;
  readonly raw: Record<string, unknown>;
  readonly totalBalance: string;
  readonly unlockedBalance: string;
}

export interface LocalWalletState {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64: string;
}
