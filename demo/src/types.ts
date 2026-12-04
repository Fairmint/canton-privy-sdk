export type ControlMode = "browser" | "managed";

export interface SimulationParty {
  readonly partyId: string;
  readonly partyHint: string;
  readonly publicKeyDer: string;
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
  /** Active token contracts across every party. */
  readonly tokens: {
    readonly holdings: number;
    readonly mintOffers: number;
    readonly transferOffers: number;
  };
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
  readonly signer: {
    readonly controlMode: "server";
    readonly address: string;
    readonly publicKeyDer: string;
    readonly policyId: string;
  };
}

export interface ActivityItem {
  readonly id: string;
  readonly title: string;
  /** What adds to the title, or empty. */
  readonly detail: string;
  /** Teal, red or gray in the activity drawer. */
  readonly tone: "success" | "failure" | "neutral";
}
