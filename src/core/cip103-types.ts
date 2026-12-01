/** CIP-0103 (Canton dApp API) command, disclosed-contract and account types. */

/** One Ledger JSON API v2 command, as CIP-0103 `prepareExecuteAndWait` carries it: exactly one of these keys. */
export type Cip103CommandKind =
  | "CreateCommand"
  | "ExerciseCommand"
  | "CreateAndExerciseCommand"
  | "ExerciseByKeyCommand";

export type Cip103Command = Readonly<
  Partial<Record<Cip103CommandKind, Readonly<Record<string, unknown>>>>
>;

/**
 * A contract disclosed with a submission (Ledger JSON API v2 `DisclosedContract`). `contractId` is required here (the
 * ledger makes it optional): it authenticates the blob, and the approval names each disclosed contract by it.
 */
export interface Cip103DisclosedContract {
  readonly templateId?: string;
  readonly contractId: string;
  readonly createdEventBlob: string;
  readonly synchronizerId?: string;
}

/** The account the browser acts as, sent with every backend call. The backend pins every call to it. */
export interface Cip103Account {
  readonly partyId: string;
  /** The party's Ed25519 key, base64 (raw or DER); its Canton fingerprint is the party's namespace. */
  readonly publicKeyDer: string;
}
