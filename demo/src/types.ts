import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";

export type ControlMode = "browser" | "managed";

export interface SimulationParty {
  readonly partyId: string;
  readonly partyHint: string;
  readonly publicKeyBase64: string;
  readonly controlMode: ControlMode;
  readonly createdAt: string;
}

export interface SimulationNote {
  readonly noteId: string;
  readonly partyId: string;
  readonly text: string;
  readonly controlMode: ControlMode;
  readonly recordedAt: string;
}

export interface SimulationState {
  readonly simulationOnly: true;
  readonly parties: readonly SimulationParty[];
  readonly notes: readonly SimulationNote[];
  readonly operationCount: number;
}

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

export interface ActivityItem {
  readonly id: string;
  readonly title: string;
  readonly detail: string;
  readonly tone: "success" | "neutral";
}
